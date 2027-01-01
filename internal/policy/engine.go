// Package policy decides what happens to tools/call requests before they reach
// the downstream server: allow, block, or ask the user. It holds the rule
// engine, the built-in defaults, and the native approval dialog.
package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Action is what a rule does with a matching call.
type Action string

const (
	Allow Action = "allow" // forward the call
	Block Action = "block" // refuse the call without asking
	Ask   Action = "ask"   // hold the call until the user approves or denies
)

// Spec is the policy section of airlock.yaml.
type Spec struct {
	// Default applies when no rule matches: allow, ask, or block. Empty means allow.
	Default string `yaml:"default"`
	// IncludeDefaults appends the built-in rules after Rules. Nil means true.
	// User rules are checked first, so a user "allow" can override a default.
	IncludeDefaults *bool      `yaml:"include_defaults"`
	Rules           []RuleSpec `yaml:"rules"`
}

// RuleSpec is one rule as written in the config. All of its conditions must
// match for the rule to apply. A rule with no conditions matches every call.
type RuleSpec struct {
	Name      string    `yaml:"name"`
	Tool      string    `yaml:"tool"`       // glob over the tool name, e.g. "db_*"
	ToolRegex string    `yaml:"tool_regex"` // regex over the tool name
	Args      []ArgSpec `yaml:"args"`       // every argument condition must match
	Action    string    `yaml:"action"`     // allow, block, or ask
	Reason    string    `yaml:"reason"`     // shown to the user and the model
}

// ArgSpec matches one argument. Path is a dotted path under "arguments", such as
// "query" or "options.sql". "*" matches any string value at any depth.
// Non-string values are matched on their JSON text. Regex is RE2 syntax.
type ArgSpec struct {
	Path  string `yaml:"path"`
	Regex string `yaml:"regex"`
}

type argCond struct {
	anywhere bool
	path     []string
	re       *regexp.Regexp
}

type rule struct {
	name   string
	reason string
	action Action
	tool   string // glob, may be empty
	toolRe *regexp.Regexp
	args   []argCond
}

// Engine evaluates tool calls against an ordered list of rules. It is safe for
// concurrent use after Compile.
type Engine struct {
	rules []rule
	def   Action
}

// Decision is the outcome of evaluating one request.
type Decision struct {
	Action  Action
	Rule    string // empty when the default action applied
	Reason  string
	Tool    string
	Preview string // the matched argument text, truncated, for the approval prompt
}

// Compile validates the spec and builds an Engine. Every regex, glob, action,
// and path is checked here, so a bad config fails at startup, not on a call.
func Compile(spec Spec) (*Engine, error) {
	def, err := parseAction(spec.Default, Allow)
	if err != nil {
		return nil, fmt.Errorf("policy.default: %w", err)
	}

	specs := append([]RuleSpec{}, spec.Rules...)
	if spec.IncludeDefaults == nil || *spec.IncludeDefaults {
		specs = append(specs, DefaultRules()...)
	}

	e := &Engine{def: def}
	for i, rs := range specs {
		r, err := compileRule(rs)
		if err != nil {
			label := rs.Name
			if label == "" {
				label = fmt.Sprintf("#%d", i+1)
			}
			return nil, fmt.Errorf("policy rule %s: %w", label, err)
		}
		e.rules = append(e.rules, r)
	}
	return e, nil
}

func compileRule(rs RuleSpec) (rule, error) {
	act, err := parseAction(rs.Action, "")
	if err != nil {
		return rule{}, err
	}
	r := rule{name: rs.Name, reason: rs.Reason, action: act}
	if rs.Tool != "" {
		// Every glob is valid for globMatch, so there is nothing to check here.
		r.tool = rs.Tool
	}
	if rs.ToolRegex != "" {
		re, err := regexp.Compile(rs.ToolRegex)
		if err != nil {
			return rule{}, fmt.Errorf("tool_regex: %w", err)
		}
		r.toolRe = re
	}
	for _, a := range rs.Args {
		if a.Path == "" {
			return rule{}, fmt.Errorf("args entry needs a path")
		}
		re, err := regexp.Compile(a.Regex)
		if err != nil {
			return rule{}, fmt.Errorf("args %q regex: %w", a.Path, err)
		}
		c := argCond{re: re}
		if a.Path == "*" {
			c.anywhere = true
		} else {
			c.path = strings.Split(a.Path, ".")
		}
		r.args = append(r.args, c)
	}
	return r, nil
}

// parseAction returns the action for s, or def when s is empty.
func parseAction(s string, def Action) (Action, error) {
	switch Action(s) {
	case "":
		if def == "" {
			return "", fmt.Errorf("action is required")
		}
		return def, nil
	case Allow, Block, Ask:
		return Action(s), nil
	default:
		return "", fmt.Errorf("unknown action %q (want allow, block, or ask)", s)
	}
}

// Evaluate decides what happens to one request. Only tools/call is inspected;
// other methods are allowed. Malformed tools/call params are blocked, so the
// engine fails closed.
func (e *Engine) Evaluate(method string, params []byte) Decision {
	if method != "tools/call" {
		return Decision{Action: Allow, Reason: "not a tool call"}
	}

	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return Decision{Action: Block, Reason: "malformed tools/call params"}
	}
	var args any
	if len(p.Arguments) > 0 {
		dec := json.NewDecoder(bytes.NewReader(p.Arguments))
		dec.UseNumber()
		if err := dec.Decode(&args); err != nil {
			return Decision{Action: Block, Tool: p.Name, Reason: "malformed tool arguments"}
		}
	}

	for _, r := range e.rules {
		preview, ok := r.matches(p.Name, args)
		if !ok {
			continue
		}
		return Decision{
			Action:  r.action,
			Rule:    r.name,
			Reason:  r.reason,
			Tool:    p.Name,
			Preview: truncate(preview, 160),
		}
	}
	return Decision{Action: e.def, Tool: p.Name}
}

// matches reports whether the rule applies to the call, and the first argument
// text that matched (for display).
func (r rule) matches(tool string, args any) (string, bool) {
	if r.tool != "" && !globMatch(r.tool, tool) {
		return "", false
	}
	if r.toolRe != nil && !r.toolRe.MatchString(tool) {
		return "", false
	}
	preview := ""
	for i, c := range r.args {
		v, ok := c.match(args)
		if !ok {
			return "", false
		}
		if i == 0 {
			preview = v
		}
	}
	return preview, true
}

// match returns the first candidate value of the argument that the regex matches.
func (c argCond) match(args any) (string, bool) {
	for _, v := range c.candidates(args) {
		if c.re.MatchString(v) {
			return v, true
		}
	}
	return "", false
}

func (c argCond) candidates(args any) []string {
	if c.anywhere {
		var out []string
		collectLeaves(args, &out)
		return out
	}
	cur := args
	for _, seg := range c.path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		next, ok := m[seg]
		if !ok {
			return nil
		}
		cur = next
	}
	switch v := cur.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, el := range v {
			out = append(out, scalarText(el))
		}
		return out
	default:
		return []string{scalarText(v)}
	}
}

// collectLeaves appends every leaf value under v as text, in a stable order.
func collectLeaves(v any, out *[]string) {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			collectLeaves(t[k], out)
		}
	case []any:
		for _, el := range t {
			collectLeaves(el, out)
		}
	default:
		*out = append(*out, scalarText(v))
	}
}

func scalarText(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

// globMatch reports whether name matches pattern. In a pattern '*' matches any
// run of characters, including '/', and '?' matches exactly one character.
// Everything else matches itself. path.Match is not used because it treats '/'
// as a separator, so "*" would miss namespaced MCP tools such as "github/search"
// and a rule written that way would silently never apply.
func globMatch(pattern, name string) bool {
	p, s := []rune(pattern), []rune(name)
	pi, si := 0, 0
	star, mark := -1, 0 // last '*' seen in the pattern, and the name position it was tried at
	for si < len(s) {
		switch {
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case pi < len(p) && (p[pi] == '?' || p[pi] == s[si]):
			pi++
			si++
		case star >= 0:
			// Mismatch after a '*': let that '*' absorb one more character and retry.
			mark++
			pi, si = star+1, mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func truncate(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	return string(runes[:max]) + "…"
}
