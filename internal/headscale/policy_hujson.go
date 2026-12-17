package headscale

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// This file holds the HuJSON text utilities the cards editor splices against:
// the policy document model, a comment-aware scanner and the append helper.
// Nothing here renders anything — see policy.go for the cards and
// policy_store.go for the read-modify-write handlers.

var (
	// headRe constrains a source/destination head to the forms Headscale's
	// ACL grammar understands: "*", a group, a tag, an IP/CIDR, or a bare user.
	headRe = regexp.MustCompile(`^(\*|group:[A-Za-z0-9._@-]+|tag:[A-Za-z0-9._@-]+|ip:[0-9A-Fa-f:./]+|[0-9A-Fa-f.:/]+|[A-Za-z0-9._@-]+)$`)
	// portsRe keeps the port field to what the grammar allows: digits, "*",
	// ranges and comma lists.
	portsRe = regexp.MustCompile(`^[0-9*,\-]+$`)
)

// aclRule mirrors one entry of the policy's acls array.
type aclRule struct {
	Action string   `json:"action"`
	Src    []string `json:"src"`
	Dst    []string `json:"dst"`
}

// policyBody is the subset of the HuJSON document the editor needs. Documents
// are written back as text (see setTopKey / appendACLRule) so comments and key
// order survive — this struct only feeds the cards and the form options.
type policyBody struct {
	Groups    map[string][]string `json:"groups"`
	TagOwners map[string][]string `json:"tagOwners"`
	ACLs      []aclRule           `json:"acls"`
}

// parsePolicyBody decodes the HuJSON policy. Comments are blanked first (see
// maskHuJSONComments) because plain encoding/json rejects them.
func parsePolicyBody(raw string) *policyBody {
	masked := strings.TrimSpace(maskHuJSONComments(raw))
	if masked == "" {
		masked = "{}"
	}
	var p policyBody
	if err := json.Unmarshal([]byte(masked), &p); err != nil {
		return nil
	}
	return &p
}

// sortedKeys returns a map's keys in lexical order, which is the order the
// cards and the dialog dropdowns show them in.
func sortedKeys(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// collectUsers is the union of every username in groups and tagOwners, with
// the trailing "@" dropped — Headscale ACL rules reference users bare.
func collectUsers(p *policyBody) []string {
	seen := map[string]bool{}
	var out []string
	add := func(list []string) {
		for _, u := range list {
			u = strings.TrimSpace(u)
			u = strings.TrimSuffix(u, "@")
			if u == "" || seen[u] {
				continue
			}
			seen[u] = true
			out = append(out, u)
		}
	}
	for _, g := range sortedKeys(p.Groups) {
		add(p.Groups[g])
	}
	for _, t := range sortedKeys(p.TagOwners) {
		add(p.TagOwners[t])
	}
	sort.Strings(out)
	return out
}

// buildHeads is every option a rule src/dst field needs: the declared groups,
// tags and users, any literal IP already used in an ACL, plus the "*" wildcard
// (which always leads the list).
func buildHeads(groups, tags, users []string, acls []aclRule) []string {
	seen := map[string]bool{"*": true}
	out := []string{"*"}
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	for _, list := range [][]string{groups, tags, users} {
		for _, v := range list {
			add(v)
		}
	}
	var ips []string
	for _, a := range acls {
		for _, d := range a.Dst {
			head := d
			if idx := strings.LastIndex(d, ":"); idx > 0 && isIPish(head[:idx]) {
				head = head[:idx]
			}
			if isIPish(head) {
				ips = append(ips, head)
			}
		}
	}
	sort.Strings(ips)
	for _, ip := range ips {
		add(ip)
	}
	return out
}

// isIPish reports whether s looks like an IP literal or CIDR block.
func isIPish(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	s = strings.TrimPrefix(s, "ip:")
	if s == "" || !strings.ContainsAny(s, ".:") {
		return false
	}
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'f':
		case r >= 'A' && r <= 'F':
		case r == '.' || r == ':' || r == '/':
		default:
			return false
		}
	}
	return true
}

// sanitizeHeads validates and de-duplicates the submitted source list. Values
// may be repeated or comma-separated; each is checked against the ACL grammar.
// Only commas and semicolons separate entries — an embedded space is an error,
// not a silent split, so "group:bad name" is rejected rather than quietly
// becoming two heads.
func sanitizeHeads(values []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, raw := range values {
		for _, part := range strings.FieldsFunc(raw, isEntrySep) {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if !headRe.MatchString(part) {
				return nil, fmt.Errorf("%q is not a valid group, tag, user or IP", part)
			}
			if seen[part] {
				continue
			}
			seen[part] = true
			out = append(out, part)
		}
	}
	return out, nil
}

// appendACLRule inserts rule at the end of the document's acls array while
// leaving the rest of the HuJSON text — comments, formatting, key order —
// byte-for-byte intact.
func appendACLRule(raw string, rule aclRule) (string, error) {
	if strings.TrimSpace(raw) == "" {
		raw = "{\n  \"acls\": []\n}\n"
	}
	masked := maskHuJSONComments(raw)

	open, closeIdx, ok := findAclsArray(masked)
	if !ok {
		return appendACLKey(raw, masked, rule)
	}

	entryIndent := aclEntryIndent(masked, open, closeIdx)
	closeIndent := indentOf(raw, open)
	entry, err := formatRule(rule, len(entryIndent))
	if err != nil {
		return "", err
	}

	// Empty array: [ ] or [ /* comment */ ] after masking.
	if strings.TrimSpace(masked[open+1:closeIdx]) == "" {
		return raw[:open+1] + "\n" + entry + "\n" + closeIndent + raw[closeIdx:], nil
	}

	head := strings.TrimRight(raw[:closeIdx], " \t\r\n")
	return head + ",\n" + entry + "\n" + closeIndent + raw[closeIdx:], nil
}

// formatRule renders one ACL rule the way the hand-written policy does: the
// object spread over four lines, with src/dst compact on one line each. Lines
// after the first carry indent so the rule drops straight into an already
// indented acls array.
func formatRule(rule aclRule, indent int) (string, error) {
	action, err := json.Marshal(rule.Action)
	if err != nil {
		return "", err
	}
	src, err := json.Marshal(rule.Src)
	if err != nil {
		return "", err
	}
	dst, err := json.Marshal(rule.Dst)
	if err != nil {
		return "", err
	}

	pad := strings.Repeat(" ", indent)
	var b strings.Builder
	b.WriteString("{\n")
	b.WriteString(pad + "  \"action\": " + string(action) + ",\n")
	b.WriteString(pad + "  \"src\": " + string(src) + ",\n")
	b.WriteString(pad + "  \"dst\": " + string(dst) + "\n")
	b.WriteString(pad + "}")
	return b.String(), nil
}

// appendACLKey adds a missing "acls" key to the root object. Offsets come from
// the masked copy but every slice is taken from raw, so comments survive.
func appendACLKey(raw, masked string, rule aclRule) (string, error) {
	closeIdx := strings.LastIndexByte(masked, '}')
	if closeIdx < 0 {
		return "", errors.New("root JSON object not found")
	}
	closeIndent := indentOf(raw, closeIdx)
	body := strings.TrimRight(raw[:closeIdx], " \t\r\n")
	indent := closeIndent + "  "
	entry, err := formatRule(rule, len(indent)+2)
	if err != nil {
		return "", err
	}

	entries := indent + `"acls": [` + "\n" + entry + "\n" + indent + "]"
	if !strings.HasSuffix(body, "{") {
		entries = ",\n" + entries
	} else {
		body += "\n"
	}
	return body + entries + "\n" + closeIndent + "}" + raw[closeIdx+1:], nil
}

// findAclsArray locates the acls array inside the masked document, returning
// the offsets of its '[' and matching ']'.
func findAclsArray(m string) (int, int, bool) {
	depth := 0
	inStr, esc := false, false
	for i := 0; i < len(m); {
		c := m[i]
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
		switch c {
		case '"':
			if depth == 1 {
				if key, end, ok := jsonStringAt(m, i); ok {
					k := skipSpace(m, end+1)
					if key == "acls" && k < len(m) && m[k] == ':' {
						k = skipSpace(m, k+1)
						if k < len(m) && m[k] == '[' {
							if closeIdx := matchBracket(m, k); closeIdx > 0 {
								return k, closeIdx, true
							}
						}
					}
				}
			}
			inStr = true
			i++
		case '{', '[':
			depth++
			i++
		case '}', ']':
			depth--
			i++
		default:
			i++
		}
	}
	return 0, 0, false
}

// jsonStringAt reads the JSON string literal starting at s[start] (which must
// be the opening quote) and returns its unescaped-raw contents plus the offset
// of the closing quote.
func jsonStringAt(s string, start int) (string, int, bool) {
	for j := start + 1; j < len(s); {
		switch s[j] {
		case '\\':
			j += 2
			continue
		case '"':
			return s[start+1 : j], j, true
		}
		j++
	}
	return "", start, false
}

func skipSpace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n') {
		i++
	}
	return i
}

// matchBracket returns the offset of the bracket closing the one at s[open].
func matchBracket(s string, open int) int {
	depth := 0
	inStr, esc := false, false
	for i := open; i < len(s); i++ {
		c := s[i]
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '[', '{':
			depth++
		case ']', '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func lineStart(s string, idx int) int {
	if idx <= 0 {
		return 0
	}
	i := strings.LastIndexByte(s[:idx], '\n')
	if i < 0 {
		return 0
	}
	return i + 1
}

func indentOf(s string, idx int) string {
	ls := lineStart(s, idx)
	i := ls
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return s[ls:i]
}

// aclEntryIndent copies the indentation of the array's existing entries so an
// appended or replaced rule lines up with the rest of the document.
func aclEntryIndent(masked string, open, closeIdx int) string {
	for i := open + 1; i < closeIdx; i++ {
		if masked[i] == '\n' {
			ind := indentOf(masked, i+1)
			if ind != "" {
				return ind
			}
		}
	}
	return indentOf(masked, open) + "  "
}

// maskHuJSONComments blanks out HuJSON comments (//, # and /* */) while
// keeping the string the exact same length, so offsets found in the masked
// copy are valid in the original.
func maskHuJSONComments(s string) string {
	buf := []byte(s)
	blank := func(i, j int) {
		for k := i; k < j && k < len(buf); k++ {
			if buf[k] != '\n' {
				buf[k] = ' '
			}
		}
	}
	inStr, esc := false, false
	for i := 0; i < len(buf); {
		c := buf[i]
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
			inStr = true
			i++
		case c == '#':
			j := i
			for j < len(buf) && buf[j] != '\n' {
				j++
			}
			blank(i, j)
			i = j
		case c == '/' && i+1 < len(buf) && buf[i+1] == '/':
			j := i
			for j < len(buf) && buf[j] != '\n' {
				j++
			}
			blank(i, j)
			i = j
		case c == '/' && i+1 < len(buf) && buf[i+1] == '*':
			j := i + 2
			for j+1 < len(buf) && !(buf[j] == '*' && buf[j+1] == '/') {
				j++
			}
			end := j + 2
			if end > len(buf) {
				end = len(buf)
			}
			blank(i, end)
			i = end
		default:
			i++
		}
	}
	return string(buf)
}

// normalizeAction maps a form-supplied action to the value Headscale v0.29+
// accepts. The cards UI only ever sends "accept" (it is a hidden field), but
// older pages, hand-rolled curl calls and stale browsers can still POST "deny"
// or the empty string — we coerce those to "accept" rather than 400-ing,
// because the operator already has no way to pick deny in the live UI, so an
// error here would just clobber the form for no behavioural gain.
func normalizeAction(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "accept":
		return "accept"
	case "deny":
		// Headscale v0.29+ only supports accept; deny would error at PUT time
		// with `action="deny" is not supported: invalid ACL action`.
		return "accept"
	default:
		return "accept"
	}
}

func itoa(n int) string { return strconv.Itoa(n) }
