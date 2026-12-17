package headscale

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// PolicyRule is one entry of the policy acls array.
type PolicyRule struct {
	Action string   `json:"action"`
	Src    []string `json:"src"`
	Dst    []string `json:"dst"`
}

// PolicyGroup is one group entry.
type PolicyGroup struct {
	Name    string   `json:"name"`
	Members []string `json:"members"`
}

// PolicyTag is one tagOwners entry.
type PolicyTag struct {
	Name   string   `json:"name"`
	Owners []string `json:"owners"`
}

// PolicyView is the structured ACL policy returned to the panel.
type PolicyView struct {
	UpdatedAt string        `json:"updatedAt,omitempty"`
	Groups    []PolicyGroup `json:"groups"`
	Tags      []PolicyTag   `json:"tags"`
	Rules     []PolicyRule  `json:"rules"`
	Heads     []string      `json:"heads"`
}

// PolicyEntryRequest describes a group or tag mutation.
type PolicyEntryRequest struct {
	Op      string   `json:"op"`
	Name    string   `json:"name"`
	NewName string   `json:"newName"`
	Members []string `json:"members"`
}

// PolicyRuleRequest describes an access rule mutation.
type PolicyRuleRequest struct {
	Op     string   `json:"op"`
	Index  int      `json:"index"`
	Action string   `json:"action"`
	Src    []string `json:"src"`
	Dst    []string `json:"dst"`
}

type policySnapshot struct {
	raw    string
	etag   string
	doc    policyDocument
	parsed *policyBody
}

func policyHeads(p *policyBody) []string {
	return buildHeads(sortedKeys(p.Groups), sortedKeys(p.TagOwners), collectUsers(p), p.ACLs)
}

func buildPolicyView(snap *policySnapshot) PolicyView {
	view := PolicyView{
		UpdatedAt: snap.doc.UpdatedAt,
		Groups:    make([]PolicyGroup, 0, len(snap.parsed.Groups)),
		Tags:      make([]PolicyTag, 0, len(snap.parsed.TagOwners)),
		Rules:     make([]PolicyRule, 0, len(snap.parsed.ACLs)),
		Heads:     policyHeads(snap.parsed),
	}
	for _, name := range sortedKeys(snap.parsed.Groups) {
		members := append([]string{}, snap.parsed.Groups[name]...)
		sort.Strings(members)
		view.Groups = append(view.Groups, PolicyGroup{Name: name, Members: members})
	}
	for _, name := range sortedKeys(snap.parsed.TagOwners) {
		owners := append([]string{}, snap.parsed.TagOwners[name]...)
		sort.Strings(owners)
		view.Tags = append(view.Tags, PolicyTag{Name: name, Owners: owners})
	}
	for _, rule := range snap.parsed.ACLs {
		view.Rules = append(view.Rules, PolicyRule{
			Action: rule.Action,
			Src:    nonNilStrings(rule.Src),
			Dst:    nonNilStrings(rule.Dst),
		})
	}
	return view
}

func (s *Service) loadPolicy(ctx context.Context) (*policySnapshot, error) {
	client, _, err := s.requireClient(ctx)
	if err != nil {
		return nil, err
	}
	doc, etag, err := client.GetPolicy(ctx)
	if err != nil {
		return nil, err
	}
	parsed := parsePolicyBody(doc.Policy)
	if parsed == nil {
		return nil, validationErrorf("policy returned by Headscale is not valid HuJSON")
	}
	return &policySnapshot{raw: doc.Policy, etag: etag, doc: doc, parsed: parsed}, nil
}

func (s *Service) putPolicy(ctx context.Context, snap *policySnapshot, mutated string) (PolicyView, error) {
	client, _, err := s.requireClient(ctx)
	if err != nil {
		return PolicyView{}, err
	}
	if err := client.PutPolicy(ctx, mutated, snap.etag); err != nil {
		return PolicyView{}, err
	}
	refreshed, err := s.loadPolicy(ctx)
	if err != nil {
		return PolicyView{}, err
	}
	return buildPolicyView(refreshed), nil
}

// Policy returns the structured ACL policy.
func (s *Service) Policy(ctx context.Context) (PolicyView, error) {
	snap, err := s.loadPolicy(ctx)
	if err != nil {
		return PolicyView{}, err
	}
	return buildPolicyView(snap), nil
}

func (s *Service) mutatePolicyEntry(ctx context.Context, topKey, prefix string, request PolicyEntryRequest) (PolicyView, error) {
	snap, err := s.loadPolicy(ctx)
	if err != nil {
		return PolicyView{}, err
	}
	entries, err := topMapEntries(snap.raw, topKey)
	if err != nil {
		return PolicyView{}, validationErrorf("%s", err.Error())
	}
	op := strings.ToLower(strings.TrimSpace(request.Op))
	name := strings.TrimSpace(request.Name)
	switch op {
	case "create":
		key, err := qualifyName(name, prefix)
		if err != nil {
			return PolicyView{}, validationErrorf("%s", err.Error())
		}
		if _, exists := entries[key]; exists {
			return PolicyView{}, validationErrorf("%s already exists", key)
		}
		entries[key] = sanitizeMembers(request.Members)
	case "edit":
		key, err := qualifyName(name, prefix)
		if err != nil {
			return PolicyView{}, validationErrorf("%s", err.Error())
		}
		if _, exists := entries[key]; !exists {
			return PolicyView{}, validationErrorf("%s does not exist", key)
		}
		newKey := key
		if raw := strings.TrimSpace(request.NewName); raw != "" {
			newKey, err = qualifyName(raw, prefix)
			if err != nil {
				return PolicyView{}, validationErrorf("%s", err.Error())
			}
			if _, clash := entries[newKey]; clash && newKey != key {
				return PolicyView{}, validationErrorf("%s already exists", newKey)
			}
		}
		members := sanitizeMembers(request.Members)
		next := make(map[string][]string, len(entries))
		for k, v := range entries {
			if k == key {
				next[newKey] = members
				continue
			}
			if k == newKey {
				continue
			}
			next[k] = v
		}
		entries = next
	case "delete":
		key, err := qualifyName(name, prefix)
		if err != nil {
			return PolicyView{}, validationErrorf("%s", err.Error())
		}
		if _, exists := entries[key]; !exists {
			return PolicyView{}, validationErrorf("%s does not exist", key)
		}
		delete(entries, key)
	default:
		return PolicyView{}, validationErrorf("unknown operation %q", request.Op)
	}
	out, err := setTopKey(snap.raw, topKey, marshalEntries(entries))
	if err != nil {
		return PolicyView{}, fmt.Errorf("update policy: %w", err)
	}
	return s.putPolicy(ctx, snap, out)
}

// MutatePolicyGroup adds, edits or deletes a group.
func (s *Service) MutatePolicyGroup(ctx context.Context, request PolicyEntryRequest) (PolicyView, error) {
	return s.mutatePolicyEntry(ctx, "groups", "group:", request)
}

// MutatePolicyTag adds, edits or deletes a tag owner entry.
func (s *Service) MutatePolicyTag(ctx context.Context, request PolicyEntryRequest) (PolicyView, error) {
	return s.mutatePolicyEntry(ctx, "tagOwners", "tag:", request)
}

// MutatePolicyRule adds, edits or deletes an access rule.
func (s *Service) MutatePolicyRule(ctx context.Context, request PolicyRuleRequest) (PolicyView, error) {
	snap, err := s.loadPolicy(ctx)
	if err != nil {
		return PolicyView{}, err
	}
	op := strings.ToLower(strings.TrimSpace(request.Op))
	switch op {
	case "create", "edit":
		rule, err := buildPolicyRule(request)
		if err != nil {
			return PolicyView{}, err
		}
		var mutated string
		if op == "create" {
			mutated, err = appendACLRule(snap.raw, rule)
		} else {
			mutated, err = replaceACLRaw(snap.raw, request.Index, rule)
		}
		if err != nil {
			return PolicyView{}, validationErrorf("%s", err.Error())
		}
		return s.putPolicy(ctx, snap, mutated)
	case "delete":
		mutated, err := deleteACLRaw(snap.raw, request.Index)
		if err != nil {
			return PolicyView{}, validationErrorf("%s", err.Error())
		}
		return s.putPolicy(ctx, snap, mutated)
	default:
		return PolicyView{}, validationErrorf("unknown operation %q", request.Op)
	}
}

func buildPolicyRule(request PolicyRuleRequest) (aclRule, error) {
	src, err := sanitizeHeads(request.Src)
	if err != nil {
		return aclRule{}, validationErrorf("%s", err.Error())
	}
	if len(src) == 0 {
		return aclRule{}, validationErrorf("rule source is required")
	}
	dst, err := sanitizeDst(request.Dst)
	if err != nil {
		return aclRule{}, validationErrorf("%s", err.Error())
	}
	if len(dst) == 0 {
		return aclRule{}, validationErrorf("rule destination is required")
	}
	return aclRule{Action: normalizeAction(request.Action), Src: src, Dst: dst}, nil
}

// EnsureSubnetRule appends an accept rule for a subnet route when the policy
// does not already allow the given source heads to reach the CIDR. It returns
// the refreshed policy and whether a new rule was added.
func (s *Service) EnsureSubnetRule(ctx context.Context, source []string, cidr string) (PolicyView, bool, error) {
	src, err := sanitizeHeads(source)
	if err != nil {
		return PolicyView{}, false, validationErrorf("%s", err.Error())
	}
	if len(src) == 0 {
		return PolicyView{}, false, validationErrorf("at least one source head is required")
	}
	cidr = strings.TrimSpace(cidr)
	if !strings.Contains(cidr, "/") {
		return PolicyView{}, false, validationErrorf("route %q must be a CIDR", cidr)
	}
	destination := cidr + ":*"
	snap, err := s.loadPolicy(ctx)
	if err != nil {
		return PolicyView{}, false, err
	}
	srcSet := map[string]bool{}
	for _, head := range src {
		srcSet[head] = true
	}
	for _, rule := range snap.parsed.ACLs {
		if divideRuleAllows(rule, srcSet, destination) {
			return buildPolicyView(snap), false, nil
		}
	}
	mutated, err := appendACLRule(snap.raw, aclRule{Action: "accept", Src: src, Dst: []string{destination}})
	if err != nil {
		return PolicyView{}, false, validationErrorf("%s", err.Error())
	}
	view, err := s.putPolicy(ctx, snap, mutated)
	if err != nil {
		return PolicyView{}, false, err
	}
	return view, true, nil
}

// divideRuleAllows reports whether an existing rule already covers src ->
// destination for a matching source head.
func divideRuleAllows(rule aclRule, sources map[string]bool, destination string) bool {
	if normalizeAction(rule.Action) != "accept" {
		return false
	}
	srcMatch := false
	for _, head := range rule.Src {
		if sources[head] || head == "*" {
			srcMatch = true
			break
		}
	}
	if !srcMatch {
		return false
	}
	for _, dst := range rule.Dst {
		if dst == destination || dst == "*:*" || dst == "*" {
			return true
		}
		head, _ := splitDst(dst)
		if head == "*" {
			return true
		}
	}
	return false
}
