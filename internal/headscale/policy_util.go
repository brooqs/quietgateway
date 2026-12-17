package headscale

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// The policy document model and HuJSON splicing helpers are adapted from
// headui (MIT License, Copyright (c) 2026 brooqs). They keep comments,
// formatting and key order of the operator's policy intact.

func setTopKey(raw, key string, value []byte) (string, error) {
	if strings.TrimSpace(raw) == "" {
		raw = "{\n}\n"
	}
	masked := maskHuJSONComments(raw)

	if start, end, ok := findTopMemberSpan(masked, key); ok {
		return raw[:start] + string(value) + raw[end:], nil
	}

	// Key missing: insert it as the last member of the root object.
	closeIdx := strings.LastIndexByte(masked, '}')
	if closeIdx < 0 {
		return "", fmt.Errorf("root JSON object not found")
	}
	closeIndent := indentOf(raw, closeIdx)
	body := strings.TrimRight(raw[:closeIdx], " \t\r\n")
	indent := closeIndent + "  "
	quoted, err := json.Marshal(key)
	if err != nil {
		return "", err
	}
	entry := indent + string(quoted) + ": " + string(value)
	if !strings.HasSuffix(body, "{") {
		entry = ",\n" + entry
	} else {
		body += "\n"
	}
	return body + entry + "\n" + closeIndent + "}" + raw[closeIdx+1:], nil
}

// findTopMemberSpan returns the byte range [start,end) holding the value of a
// root-level member — the text after the ':' and up to the comma that
// separates the next member. Offsets are valid in the original text too.
func findTopMemberSpan(masked, key string) (int, int, bool) {
	depth := 0
	inStr, esc := false, false
	strStart := -1
	for i := 0; i < len(masked); {
		c := masked[i]
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
				// A root-level string followed by ':' is a member key.
				if depth == 1 && strStart >= 0 {
					k := skipSpace(masked, i+1)
					if k < len(masked) && masked[k] == ':' {
						if got, _, ok := jsonStringAt(masked, strStart); ok && got == key {
							v := skipSpace(masked, k+1)
							if end, ok := valueEnd(masked, v); ok {
								return v, end, true
							}
						}
					}
				}
			}
			i++
			continue
		}
		switch c {
		case '"':
			inStr = true
			strStart = i
		case '{', '[':
			depth++
		case '}', ']':
			depth--
		}
		i++
	}
	return 0, 0, false
}

// valueEnd walks one JSON value starting at i and returns the offset just past
// it, excluding the comma that separates the next member.
func valueEnd(masked string, i int) (int, bool) {
	if i >= len(masked) {
		return 0, false
	}
	switch masked[i] {
	case '"':
		_, end, ok := jsonStringAt(masked, i)
		return end, ok
	case '{', '[':
		closeIdx := matchBracket(masked, i)
		if closeIdx < 0 {
			return 0, false
		}
		return closeIdx + 1, true
	}
	j := i
	for j < len(masked) {
		switch masked[j] {
		case ',', '}', ']', ' ', '\t', '\r', '\n':
			return j, j > i
		}
		j++
	}
	return j, j > i
}

// elementSpans returns the [start,end) text ranges of the elements of the
// root-level "acls" array, using offsets valid in both the masked copy and the
// original text.
func elementSpans(raw string) (spans [][]int, open, closeIdx int, ok bool) {
	masked := maskHuJSONComments(raw)
	open, closeIdx, ok = findAclsArray(masked)
	if !ok {
		return nil, 0, 0, false
	}
	depth := 0
	inStr, esc := false, false
	start := -1
	for i := open + 1; i < closeIdx; {
		c := masked[i]
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			i++
			continue
		}
		switch {
		case c == '"':
			if depth == 0 && start < 0 {
				start = i
			}
			inStr = true
			i++
		case c == '{' || c == '[':
			if depth == 0 && start < 0 {
				start = i
			}
			depth++
			i++
		case c == '}' || c == ']':
			depth--
			if depth == 0 && start >= 0 {
				spans = append(spans, []int{start, i + 1})
				start = -1
			}
			i++
		default:
			i++
		}
	}
	return spans, open, closeIdx, true
}

// deleteACLRaw drops the element at index i from the document's acls array,
// leaving the rest of the text (including comments) in place.
func deleteACLRaw(raw string, i int) (string, error) {
	spans, _, _, ok := elementSpans(raw)
	if !ok {
		return "", fmt.Errorf("policy has no acls array")
	}
	if i < 0 || i >= len(spans) {
		return "", fmt.Errorf("rule index %d is out of range (%d rules)", i, len(spans))
	}
	s, e := spans[i][0], spans[i][1]

	// Swallow the comma and whitespace that follow the removed element.
	rest := e
	for rest < len(raw) && (raw[rest] == ' ' || raw[rest] == '	') {
		rest++
	}
	if rest < len(raw) && raw[rest] == ',' {
		rest++
		for rest < len(raw) && (raw[rest] == ' ' || raw[rest] == '	') {
			rest++
		}
		if rest < len(raw) && raw[rest] == '\r' {
			rest++
		}
		if rest < len(raw) && raw[rest] == '\n' {
			rest++
		}
		e = rest
	} else {
		// Last element: there is no trailing comma, so the separator to remove
		// sits *before* it — indentation, the newline that closed the previous
		// element and then that element's comma. Walk back only as far as the
		// comma; if there is none (single-element array) leave the text alone.
		mark := s
		for mark > 0 && (raw[mark-1] == ' ' || raw[mark-1] == '	') {
			mark--
		}
		p := mark
		if p > 0 && (raw[p-1] == '\n' || raw[p-1] == '\r') {
			p--
			for p > 0 && (raw[p-1] == ' ' || raw[p-1] == '	') {
				p--
			}
			if p > 0 && raw[p-1] == ',' {
				s = p - 1
			}
		}
	}
	return raw[:s] + raw[e:], nil
}

// replaceACLRaw swaps the element at index i for rule, formatted with the same
// indentation as its siblings.
func replaceACLRaw(raw string, i int, rule aclRule) (string, error) {
	spans, open, closeIdx, ok := elementSpans(raw)
	if !ok {
		return "", fmt.Errorf("policy has no acls array")
	}
	if i < 0 || i >= len(spans) {
		return "", fmt.Errorf("rule index %d is out of range (%d rules)", i, len(spans))
	}
	indent := aclEntryIndent(maskHuJSONComments(raw), open, closeIdx)
	entry, err := formatRule(rule, len(indent))
	if err != nil {
		return "", err
	}
	s, e := spans[i][0], spans[i][1]
	return raw[:s] + entry + raw[e:], nil
}

// ---------------------------------------------------------------------------
// groups / tagOwners
// ---------------------------------------------------------------------------

// entryOps handles POST /policy/groups and POST /policy/tags. Both mutate a
// single key of a JSON object under a top-level key (groups / tagOwners) and
// differ only in the prefix their names must carry and the form field holding
// the member list.
//
// Form fields: op=create|edit|delete, name=<key>, new_name=<key> (edit only),
// members=<comma separated> (create; optional on edit — absent keeps the list).

func topMapEntries(raw, topKey string) (map[string][]string, error) {
	out := map[string][]string{}
	masked := strings.TrimSpace(maskHuJSONComments(raw))
	if masked == "" {
		return out, nil
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal([]byte(masked), &root); err != nil {
		return nil, fmt.Errorf("policy is not valid HuJSON")
	}
	blob, ok := root[topKey]
	if !ok || len(blob) == 0 || string(blob) == "null" {
		return out, nil
	}
	if err := json.Unmarshal(blob, &out); err != nil {
		return nil, fmt.Errorf("the %q section of the policy is malformed", topKey)
	}
	if out == nil {
		out = map[string][]string{}
	}
	return out, nil
}

// marshalEntries renders a groups/tagOwners map. encoding/json sorts map keys,
// so the output is deterministic; empty lists become [] rather than null.
func marshalEntries(m map[string][]string) []byte {
	clean := make(map[string][]string, len(m))
	for k, v := range m {
		if v == nil {
			v = []string{}
		}
		clean[k] = v
	}
	raw, err := json.MarshalIndent(clean, "  ", "  ")
	if err != nil {
		return []byte("{}")
	}
	return raw
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9._@-]+$`)

// qualifyName makes sure the operator-supplied name carries the policy prefix
// ("group:" / "tag:") Headscale's ACL grammar requires.
func qualifyName(raw, prefix string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", fmt.Errorf("Name is required.")
	}
	if !strings.HasPrefix(name, prefix) {
		name = prefix + name
	}
	if !nameRe.MatchString(strings.TrimPrefix(name, prefix)) {
		return "", fmt.Errorf("Invalid name %q: use letters, digits, -, _, . or @.", name)
	}
	return name, nil
}

// sanitizeMembers turns the submitted free-form member list into Headscale's
// "user@" form. Commas, semicolons and whitespace all separate entries;
// duplicates collapse and the result is sorted for a stable diff.
func sanitizeMembers(values []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, raw := range values {
		for _, part := range strings.FieldsFunc(raw, isListSep) {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			part = strings.TrimSuffix(part, "@")
			if part == "" || !nameRe.MatchString(part) {
				continue
			}
			part += "@"
			if seen[part] {
				continue
			}
			seen[part] = true
			out = append(out, part)
		}
	}
	sort.Strings(out)
	return out
}

func isListSep(r rune) bool {
	switch r {
	case ',', ';', ' ', '	', '\n', '\r':
		return true
	}
	return false
}

// isEntrySep is the stricter separator set used for ACL heads and members:
// whitespace no longer splits an entry, so a stray space is reported as an
// invalid name instead of silently producing two entries.
func isEntrySep(r rune) bool {
	switch r {
	case ',', ';', '\n', '\r':
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// acls
// ---------------------------------------------------------------------------

// ruleOps handles POST /policy/rules for the Access Rules card.
//
// Form fields:
//
//	op     create | edit | delete
//	index  (edit/delete) zero-based rule row
//	src    (create/edit) sources: groups, tags, users, IPs, "*"
//	dst    (create/edit) destinations as "<head>:<ports>"
//	action always coerced to accept — see normalizeAction

func sanitizeDst(values []string) ([]string, error) {
	seen := map[string]bool{}
	out := []string{}
	for _, raw := range values {
		for _, part := range strings.FieldsFunc(raw, isListSep) {
			entry := strings.TrimSpace(part)
			if entry == "" {
				continue
			}
			if isPortList(entry) {
				if len(out) == 0 {
					return nil, fmt.Errorf("port list %q has no host to attach to", entry)
				}
				host, ports := splitDst(out[len(out)-1])
				merged := ports + "," + entry
				if !portsRe.MatchString(merged) {
					return nil, fmt.Errorf("invalid ports %q", merged)
				}
				out[len(out)-1] = host + ":" + merged
				continue
			}
			head, ports := splitDst(entry)
			if !headRe.MatchString(head) {
				return nil, fmt.Errorf("invalid destination head %q", head)
			}
			if ports == "" {
				ports = "*"
			}
			if !portsRe.MatchString(ports) {
				return nil, fmt.Errorf("invalid ports %q", ports)
			}
			full := head + ":" + ports
			if seen[full] {
				continue
			}
			seen[full] = true
			out = append(out, full)
		}
	}
	return out, nil
}

// isPortList reports whether s is purely a port spec — digits, "*", ranges and
// commas, with at least one digit so the bare "*" wildcard stays a head.
func isPortList(s string) bool {
	if !portsRe.MatchString(s) {
		return false
	}
	return strings.ContainsAny(s, "0123456789")
}

// splitDst separates "<head>:<ports>". A colon only counts as the port
// separator when what follows is a valid port list — otherwise the colon
// belongs to the address itself (ip:2001:db8::1) and the entry is all head.
func splitDst(entry string) (string, string) {
	idx := strings.LastIndex(entry, ":")
	if idx <= 0 {
		return entry, ""
	}
	tail := entry[idx+1:]
	if tail == "" || !portsRe.MatchString(tail) {
		return entry, ""
	}
	return entry[:idx], tail
}
