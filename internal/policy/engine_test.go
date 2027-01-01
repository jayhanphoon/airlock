package policy

import (
	"strings"
	"testing"
)

func call(name, args string) []byte {
	return []byte(`{"name":"` + name + `","arguments":` + args + `}`)
}

func mustCompile(t *testing.T, spec Spec) *Engine {
	t.Helper()
	e, err := Compile(spec)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return e
}

func boolp(b bool) *bool { return &b }

func TestDefaultAllowWithoutRules(t *testing.T) {
	e := mustCompile(t, Spec{IncludeDefaults: boolp(false)})
	d := e.Evaluate("tools/call", call("read_file", `{"path":"/etc/hosts"}`))
	if d.Action != Allow || d.Rule != "" {
		t.Errorf("decision = %+v, want allow with no rule", d)
	}
}

func TestNonToolCallMethodsAreAllowed(t *testing.T) {
	e := mustCompile(t, Spec{})
	for _, m := range []string{"initialize", "tools/list", "resources/read", "notifications/initialized"} {
		if d := e.Evaluate(m, []byte(`{"command":"rm -rf /"}`)); d.Action != Allow {
			t.Errorf("%s: action = %s, want allow", m, d.Action)
		}
	}
}

func TestBlockAndAllowRulesByToolGlob(t *testing.T) {
	e := mustCompile(t, Spec{
		IncludeDefaults: boolp(false),
		Rules: []RuleSpec{
			{Name: "no-db-writes", Tool: "db_*", Action: "block", Reason: "read-only"},
			{Name: "allow-reads", Tool: "read_*", Action: "allow"},
		},
	})
	if d := e.Evaluate("tools/call", call("db_query", `{}`)); d.Action != Block || d.Rule != "no-db-writes" || d.Reason != "read-only" {
		t.Errorf("db_query = %+v, want block by no-db-writes", d)
	}
	if d := e.Evaluate("tools/call", call("read_file", `{}`)); d.Action != Allow || d.Rule != "allow-reads" {
		t.Errorf("read_file = %+v, want allow by allow-reads", d)
	}
	if d := e.Evaluate("tools/call", call("shell", `{}`)); d.Action != Allow || d.Rule != "" {
		t.Errorf("unmatched tool = %+v, want default allow", d)
	}
}

func TestGlobMatch(t *testing.T) {
	tests := []struct {
		pattern, name string
		want          bool
	}{
		{"*", "github/search", true}, // '*' crosses '/'
		{"*", "search", true},
		{"*", "", true},
		{"github/*", "github/search", true},
		{"github/*", "github/issues/create", true},
		{"github/*", "gitlab/search", false},
		{"github/*", "github", false},
		{"*/search", "github/search", true},
		{"*/search", "github/search/deep", false},
		{"db_*", "db_query", true},
		{"db_*", "mydb_query", false},
		{"db_?", "db_x", true},
		{"db_?", "db_xy", false},
		{"db_?", "db_", false},
		{"shell", "shell", true},
		{"shell", "shell2", false},
		{"a*b*c", "aXXbYYc", true},
		{"a*b*c", "aXXbYY", false},
		{"*a*", "banana", true},
		{"**", "x/y", true},
		{"", "", true},
		{"db_[", "db_[", true}, // no character classes: "[" is literal, so every pattern compiles
		{"", "x", false},
	}
	for _, tc := range tests {
		if got := globMatch(tc.pattern, tc.name); got != tc.want {
			t.Errorf("globMatch(%q, %q) = %v, want %v", tc.pattern, tc.name, got, tc.want)
		}
	}
}

// A namespaced MCP tool name must not escape a rule that is meant to cover it.
// With path.Match, "*" and "github/*" failed to match "github/search", so a
// block rule silently did nothing.
func TestToolGlobMatchesSlashNamespacedTools(t *testing.T) {
	e := mustCompile(t, Spec{
		IncludeDefaults: boolp(false),
		Rules: []RuleSpec{
			{Name: "block-github", Tool: "github/*", Action: "block"},
			{Name: "ask-everything-else", Tool: "*", Action: "ask"},
		},
	})
	if d := e.Evaluate("tools/call", call("github/search", `{}`)); d.Action != Block || d.Rule != "block-github" {
		t.Errorf("github/search = %+v, want block by block-github", d)
	}
	if d := e.Evaluate("tools/call", call("gitlab/search", `{}`)); d.Action != Ask || d.Rule != "ask-everything-else" {
		t.Errorf("gitlab/search = %+v, want ask by ask-everything-else", d)
	}
	e2 := mustCompile(t, Spec{
		IncludeDefaults: boolp(false),
		Rules:           []RuleSpec{{Name: "all-tools", Tool: "*", Action: "block"}},
	})
	if d := e2.Evaluate("tools/call", call("github/search", `{}`)); d.Action != Block {
		t.Errorf("tool \"*\" did not match github/search: %+v", d)
	}
}

func TestToolRegex(t *testing.T) {
	e := mustCompile(t, Spec{IncludeDefaults: boolp(false), Rules: []RuleSpec{
		{Name: "r", ToolRegex: `^(delete|remove)_`, Action: "ask"},
	}})
	if d := e.Evaluate("tools/call", call("remove_user", `{}`)); d.Action != Ask {
		t.Errorf("remove_user = %+v, want ask", d)
	}
	if d := e.Evaluate("tools/call", call("list_users", `{}`)); d.Action != Allow {
		t.Errorf("list_users = %+v, want allow", d)
	}
}

func TestArgumentPathAndRegex(t *testing.T) {
	e := mustCompile(t, Spec{IncludeDefaults: boolp(false), Rules: []RuleSpec{
		{Name: "prod", Action: "block", Args: []ArgSpec{
			{Path: "environment", Regex: `^prod`},
		}},
	}})
	if d := e.Evaluate("tools/call", call("deploy", `{"environment":"prod-eu"}`)); d.Action != Block {
		t.Errorf("prod-eu = %+v, want block", d)
	}
	if d := e.Evaluate("tools/call", call("deploy", `{"environment":"staging"}`)); d.Action != Allow {
		t.Errorf("staging = %+v, want allow", d)
	}
	// The path must exist exactly; a similar key elsewhere does not match.
	if d := e.Evaluate("tools/call", call("deploy", `{"note":"prod"}`)); d.Action != Allow {
		t.Errorf("unrelated key = %+v, want allow", d)
	}
}

func TestNestedPathAndNonStringValues(t *testing.T) {
	e := mustCompile(t, Spec{IncludeDefaults: boolp(false), Rules: []RuleSpec{
		{Name: "big", Action: "ask", Args: []ArgSpec{{Path: "options.limit", Regex: `^[0-9]{6,}$`}}},
		{Name: "dry", Action: "block", Args: []ArgSpec{{Path: "dry_run", Regex: `^false$`}}},
	}})
	if d := e.Evaluate("tools/call", call("export", `{"options":{"limit":1000000}}`)); d.Action != Ask {
		t.Errorf("nested number = %+v, want ask", d)
	}
	if d := e.Evaluate("tools/call", call("export", `{"options":{"limit":10}}`)); d.Action != Allow {
		t.Errorf("small number = %+v, want allow", d)
	}
	if d := e.Evaluate("tools/call", call("export", `{"dry_run":false}`)); d.Action != Block {
		t.Errorf("boolean false = %+v, want block", d)
	}
}

func TestWildcardPathSearchesAllStringLeaves(t *testing.T) {
	e := mustCompile(t, Spec{IncludeDefaults: boolp(false), Rules: []RuleSpec{
		{Name: "secret-word", Action: "block", Args: []ArgSpec{{Path: "*", Regex: `forbidden`}}},
	}})
	deep := `{"a":{"b":[{"c":"ok"},{"d":"this is forbidden text"}]}}`
	if d := e.Evaluate("tools/call", call("anything", deep)); d.Action != Block {
		t.Errorf("deep leaf = %+v, want block", d)
	}
	if d := e.Evaluate("tools/call", call("anything", `{"a":"fine"}`)); d.Action != Allow {
		t.Errorf("clean args = %+v, want allow", d)
	}
}

func TestAllConditionsMustMatch(t *testing.T) {
	e := mustCompile(t, Spec{IncludeDefaults: boolp(false), Rules: []RuleSpec{
		{Name: "both", Tool: "exec", Action: "ask", Args: []ArgSpec{{Path: "cmd", Regex: `^rm`}}},
	}})
	if d := e.Evaluate("tools/call", call("exec", `{"cmd":"rm x"}`)); d.Action != Ask {
		t.Errorf("both match = %+v, want ask", d)
	}
	if d := e.Evaluate("tools/call", call("exec", `{"cmd":"ls"}`)); d.Action != Allow {
		t.Errorf("arg mismatch = %+v, want allow", d)
	}
	if d := e.Evaluate("tools/call", call("other", `{"cmd":"rm x"}`)); d.Action != Allow {
		t.Errorf("tool mismatch = %+v, want allow", d)
	}
}

func TestFirstMatchWinsAndUserRulesPrecedeDefaults(t *testing.T) {
	// A user allow for sudo overrides the built-in ask, because user rules come first.
	e := mustCompile(t, Spec{Rules: []RuleSpec{
		{Name: "trusted-sudo", Tool: "ops_*", Action: "allow", Args: []ArgSpec{{Path: "*", Regex: `sudo`}}},
	}})
	if d := e.Evaluate("tools/call", call("ops_restart", `{"cmd":"sudo systemctl restart app"}`)); d.Action != Allow || d.Rule != "trusted-sudo" {
		t.Errorf("user override = %+v, want allow by trusted-sudo", d)
	}
	if d := e.Evaluate("tools/call", call("shell", `{"cmd":"sudo rm x"}`)); d.Action != Ask {
		t.Errorf("other tool = %+v, want default ask", d)
	}
}

func TestDefaultActionApplies(t *testing.T) {
	e := mustCompile(t, Spec{Default: "ask", IncludeDefaults: boolp(false)})
	d := e.Evaluate("tools/call", call("anything", `{}`))
	if d.Action != Ask || d.Rule != "" {
		t.Errorf("default = %+v, want ask with no rule", d)
	}
}

func TestMalformedToolCallIsBlocked(t *testing.T) {
	e := mustCompile(t, Spec{})
	if d := e.Evaluate("tools/call", []byte(`not json`)); d.Action != Block {
		t.Errorf("malformed params = %+v, want block", d)
	}
	if d := e.Evaluate("tools/call", []byte(`{"name":"x","arguments":[`)); d.Action != Block {
		t.Errorf("truncated arguments = %+v, want block", d)
	}
}

func TestPreviewIsSetAndTruncated(t *testing.T) {
	e := mustCompile(t, Spec{IncludeDefaults: boolp(false), Rules: []RuleSpec{
		{Name: "r", Action: "ask", Args: []ArgSpec{{Path: "q", Regex: `DROP`}}},
	}})
	long := strings.Repeat("x", 400) + " DROP TABLE users"
	d := e.Evaluate("tools/call", call("sql", `{"q":"`+long+`"}`))
	if d.Preview == "" || len([]rune(d.Preview)) > 161 {
		t.Errorf("preview length = %d, want truncated to <= 161 runes", len([]rune(d.Preview)))
	}
}

// Default rules: one row per destructive pattern, with commands that must ask
// and benign look-alikes that must not.
func TestDefaultRules(t *testing.T) {
	e := mustCompile(t, Spec{})
	tests := []struct {
		name   string
		args   string
		action Action
		rule   string
	}{
		// destructive shell -> ask
		{"rm -rf build dir", `{"command":"rm -rf ./build"}`, Ask, "ask-destructive-shell"},
		{"rm -fr variant", `{"command":"rm -fr node_modules"}`, Ask, "ask-destructive-shell"},
		{"rm --recursive", `{"command":"rm --recursive out"}`, Ask, "ask-destructive-shell"},
		{"sudo", `{"command":"sudo apt install x"}`, Ask, "ask-destructive-shell"},
		{"chmod 777", `{"command":"chmod -R 777 /var/www"}`, Ask, "ask-destructive-shell"},
		{"chown", `{"command":"chown root:root file"}`, Ask, "ask-destructive-shell"},
		{"mkfs", `{"command":"mkfs.ext4 /dev/sdb1"}`, Ask, "ask-destructive-shell"},
		{"dd", `{"command":"dd if=/dev/zero of=disk.img"}`, Ask, "ask-destructive-shell"},

		// root / home recursive delete -> block (checked before the ask)
		{"rm -rf /", `{"command":"rm -rf /"}`, Block, "block-recursive-root-delete"},
		{"rm -rf ~", `{"command":"rm -rf ~"}`, Block, "block-recursive-root-delete"},
		{"rm -rf ~/", `{"command":"rm -rf ~/"}`, Block, "block-recursive-root-delete"},
		{"rm -fr $HOME", `{"command":"rm -fr $HOME"}`, Block, "block-recursive-root-delete"},
		{"rm -r -f /*", `{"command":"rm -r -f /*"}`, Block, "block-recursive-root-delete"},
		{"rm -rf /tmp/x is not root", `{"command":"rm -rf /tmp/x"}`, Ask, "ask-destructive-shell"},
		{"rm -rf double-quoted /", `{"command":"rm -rf \"/\""}`, Block, "block-recursive-root-delete"},
		{"rm -rf single-quoted ~", `{"command":"rm -rf '~'"}`, Block, "block-recursive-root-delete"},
		{"rm -rf quoted $HOME", `{"command":"rm -rf \"$HOME\""}`, Block, "block-recursive-root-delete"},
		{"rm -rf --no-preserve-root /", `{"command":"rm -rf --no-preserve-root /"}`, Block, "block-recursive-root-delete"},
		{"rm -rf quoted /tmp is not root", `{"command":"rm -rf \"/tmp/x\""}`, Ask, "ask-destructive-shell"},

		// destructive SQL -> ask
		{"DROP TABLE", `{"sql":"DROP TABLE users;"}`, Ask, "ask-destructive-sql"},
		{"drop lower-case database", `{"sql":"drop database prod"}`, Ask, "ask-destructive-sql"},
		{"TRUNCATE", `{"sql":"TRUNCATE orders"}`, Ask, "ask-destructive-sql"},
		{"TRUNCATE TABLE", `{"sql":"truncate table logs"}`, Ask, "ask-destructive-sql"},
		{"DELETE FROM", `{"sql":"DELETE FROM sessions WHERE id = 3"}`, Ask, "ask-destructive-sql"},

		// git force push -> ask
		{"git push --force", `{"command":"git push --force origin main"}`, Ask, "ask-git-force-push"},
		{"git push -f", `{"command":"git push -f"}`, Ask, "ask-git-force-push"},
		{"force-with-lease", `{"command":"git push origin feat --force-with-lease"}`, Ask, "ask-git-force-push"},

		// benign look-alikes -> allow
		{"plain ls", `{"command":"ls -la"}`, Allow, ""},
		{"rm single file", `{"command":"rm notes.txt"}`, Allow, ""},
		{"git push normal", `{"command":"git push origin main"}`, Allow, ""},
		{"git push then force word elsewhere", `{"command":"git push origin main && echo force"}`, Allow, ""},
		{"select with delete column", `{"sql":"SELECT id FROM users WHERE status = 'delete'"}`, Allow, ""},
		{"prose delete", `{"text":"please delete the draft file"}`, Allow, ""},
		{"drop-down UI text", `{"text":"open the drop-down menu"}`, Allow, ""},
		{"sudoku", `{"text":"sudoku puzzle"}`, Allow, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := e.Evaluate("tools/call", call("shell", tt.args))
			if d.Action != tt.action || d.Rule != tt.rule {
				t.Errorf("decision = %s by %q, want %s by %q", d.Action, d.Rule, tt.action, tt.rule)
			}
		})
	}
}

func TestCompileErrors(t *testing.T) {
	tests := []struct {
		name string
		spec Spec
		want string
	}{
		{"bad default", Spec{Default: "maybe"}, "policy.default"},
		{"bad action", Spec{IncludeDefaults: boolp(false), Rules: []RuleSpec{{Name: "x", Action: "deny"}}}, `rule x`},
		{"missing action", Spec{IncludeDefaults: boolp(false), Rules: []RuleSpec{{Name: "x"}}}, "action is required"},
		{"bad regex", Spec{IncludeDefaults: boolp(false), Rules: []RuleSpec{{Name: "x", Action: "ask", Args: []ArgSpec{{Path: "a", Regex: "("}}}}}, "regex"},
		{"bad tool regex", Spec{IncludeDefaults: boolp(false), Rules: []RuleSpec{{Name: "x", Action: "ask", ToolRegex: "["}}}, "tool_regex"},
		{"arg without path", Spec{IncludeDefaults: boolp(false), Rules: []RuleSpec{{Name: "x", Action: "ask", Args: []ArgSpec{{Regex: "a"}}}}}, "needs a path"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Compile(tt.spec)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want containing %q", err, tt.want)
			}
		})
	}
}
