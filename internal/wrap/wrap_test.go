package wrap

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jayhanphoon/airlock/internal/config"
)

const exe = "/Applications/airlock/airlock"

var fixedNow = time.Date(2026, 12, 30, 13, 0, 0, 0, time.UTC)

// Realistic mock client configs. Tokens are placeholders.
const claudeDesktopJSON = `{
  "preferences": {
    "sidebarMode": "chat",
    "quickEntryShortcut": "off"
  },
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "REPLACE_ME"}
    },
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/demo/projects"]
    },
    "remote-notes": {
      "url": "https://notes.example.com/mcp"
    }
  }
}
`

const cursorJSON = `{
  "mcpServers": {
    "sqlite": {
      "command": "uvx",
      "args": ["mcp-server-sqlite", "--db-path", "/Users/demo/app.db"]
    },
    "github": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "ghcr.io/github/github-mcp-server"]
    }
  }
}
`

const claudeCodeJSON = `{
  "numStartups": 12,
  "mcpServers": {
    "memory": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-memory"]
    }
  },
  "projects": {
    "/Users/demo/app": {
      "allowedTools": [],
      "mcpServers": {
        "postgres": {
          "command": "npx",
          "args": ["-y", "mcp-server-postgres", "postgresql://localhost/app"]
        }
      }
    }
  }
}
`

type fixture struct {
	opts       Options
	claudeDesk string
	cursor     string
	claudeCode string
	cfgPath    string
	stdout     *bytes.Buffer
}

// newFixture builds a temporary home with a macOS Claude Desktop config and a
// Cursor config, plus an airlock.yaml location.
func newFixture(t *testing.T, claudeDesktop, cursor string) fixture {
	t.Helper()
	home := t.TempDir()
	cfgDir := t.TempDir()
	f := fixture{
		claudeDesk: filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
		cursor:     filepath.Join(home, ".cursor", "mcp.json"),
		claudeCode: filepath.Join(home, ".claude.json"),
		cfgPath:    filepath.Join(cfgDir, "airlock", "airlock.yaml"),
		stdout:     &bytes.Buffer{},
	}
	if claudeDesktop != "" {
		writeFile(t, f.claudeDesk, claudeDesktop)
	}
	if cursor != "" {
		writeFile(t, f.cursor, cursor)
	}
	f.opts = Options{
		GOOS:       "darwin",
		Home:       home,
		Cwd:        t.TempDir(),
		Executable: exe,
		ConfigPath: f.cfgPath,
		Stdout:     f.stdout,
		Now:        func() time.Time { return fixedNow },
	}
	return f
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decode(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	doc, err := decodeJSON(raw)
	if err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, raw)
	}
	return doc
}

func servers(doc map[string]any) map[string]any {
	m, _ := doc["mcpServers"].(map[string]any)
	return m
}

func entry(t *testing.T, doc map[string]any, name string) map[string]any {
	t.Helper()
	e, ok := servers(doc)[name].(map[string]any)
	if !ok {
		t.Fatalf("server %q missing", name)
	}
	return e
}

func backups(t *testing.T, path string) []string {
	t.Helper()
	b, err := listBackups(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func wantArgs(cfg, name string) []any {
	return []any{"--config", cfg, "--server", name}
}

func TestAutoWrapRewritesEntriesKeepsNamesAndOtherFields(t *testing.T) {
	f := newFixture(t, claudeDesktopJSON, "")
	if err := AutoWrap(f.opts); err != nil {
		t.Fatalf("AutoWrap: %v", err)
	}
	doc := decode(t, readFile(t, f.claudeDesk))

	gh := entry(t, doc, "github")
	if gh["command"] != exe {
		t.Errorf("github command = %v, want %s", gh["command"], exe)
	}
	if !reflect.DeepEqual(gh["args"], wantArgs(f.cfgPath, "github")) {
		t.Errorf("github args = %v", gh["args"])
	}
	env, _ := gh["env"].(map[string]any)
	if env["GITHUB_PERSONAL_ACCESS_TOKEN"] != "REPLACE_ME" {
		t.Errorf("env not preserved in client entry: %v", gh["env"])
	}

	fs := entry(t, doc, "filesystem")
	if fs["command"] != exe || !reflect.DeepEqual(fs["args"], wantArgs(f.cfgPath, "filesystem")) {
		t.Errorf("filesystem = %v", fs)
	}

	remote := entry(t, doc, "remote-notes")
	if _, has := remote["command"]; has || remote["url"] != "https://notes.example.com/mcp" {
		t.Errorf("remote server must be untouched: %v", remote)
	}

	prefs, _ := doc["preferences"].(map[string]any)
	if prefs["sidebarMode"] != "chat" {
		t.Errorf("unrelated preferences were altered: %v", doc["preferences"])
	}
}

func TestAutoWrapImportsServersWithoutEnvSecrets(t *testing.T) {
	f := newFixture(t, claudeDesktopJSON, cursorJSON)
	if err := AutoWrap(f.opts); err != nil {
		t.Fatalf("AutoWrap: %v", err)
	}
	cfg, err := config.Load(f.cfgPath)
	if err != nil {
		t.Fatalf("written airlock.yaml does not load: %v", err)
	}
	gh, err := cfg.Server("github")
	if err != nil {
		t.Fatal(err)
	}
	if gh.Command != "npx" || !reflect.DeepEqual(gh.Args, []string{"-y", "@modelcontextprotocol/server-github"}) {
		t.Errorf("imported github = %+v", gh)
	}
	if len(gh.Env) != 0 {
		t.Errorf("env was copied into airlock.yaml: %v", gh.Env)
	}
	if strings.Contains(readFileString(t, f.cfgPath), "REPLACE_ME") {
		t.Error("client env secret was copied into airlock.yaml")
	}
	if _, err := cfg.Server("remote-notes"); err == nil {
		t.Error("remote (url-only) server was imported")
	}
	if !strings.Contains(readFileString(t, f.cfgPath), "# airlock configuration") {
		t.Error("template header missing from created airlock.yaml")
	}
}

func readFileString(t *testing.T, p string) string { return string(readFile(t, p)) }

func TestAutoWrapCreatesTimestampedBackupsWithOriginalBytes(t *testing.T) {
	f := newFixture(t, claudeDesktopJSON, cursorJSON)
	if err := AutoWrap(f.opts); err != nil {
		t.Fatal(err)
	}
	for _, orig := range []struct{ path, content string }{
		{f.claudeDesk, claudeDesktopJSON},
		{f.cursor, cursorJSON},
	} {
		bs := backups(t, orig.path)
		if len(bs) != 1 {
			t.Fatalf("%s: backups = %v, want 1", orig.path, bs)
		}
		want := filepath.Base(orig.path) + ".airlock-20261230-130000-00.bak"
		if filepath.Base(bs[0]) != want {
			t.Errorf("backup name = %s, want %s", filepath.Base(bs[0]), want)
		}
		if got := readFileString(t, bs[0]); got != orig.content {
			t.Errorf("backup is not the original bytes:\n%s", got)
		}
	}
}

func TestAutoWrapIsIdempotent(t *testing.T) {
	f := newFixture(t, claudeDesktopJSON, cursorJSON)
	if err := AutoWrap(f.opts); err != nil {
		t.Fatal(err)
	}
	clientAfterFirst := readFile(t, f.claudeDesk)
	cursorAfterFirst := readFile(t, f.cursor)
	cfgAfterFirst := readFile(t, f.cfgPath)
	backupsAfterFirst := len(backups(t, f.claudeDesk)) + len(backups(t, f.cursor))

	f.stdout.Reset()
	if err := AutoWrap(f.opts); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(clientAfterFirst, readFile(t, f.claudeDesk)) {
		t.Error("second run changed the Claude Desktop config")
	}
	if !bytes.Equal(cursorAfterFirst, readFile(t, f.cursor)) {
		t.Error("second run changed the Cursor config")
	}
	if !bytes.Equal(cfgAfterFirst, readFile(t, f.cfgPath)) {
		t.Error("second run changed airlock.yaml")
	}
	if got := len(backups(t, f.claudeDesk)) + len(backups(t, f.cursor)); got != backupsAfterFirst {
		t.Errorf("second run created backups: %d -> %d", backupsAfterFirst, got)
	}
	if !strings.Contains(f.stdout.String(), "already") || !strings.Contains(f.stdout.String(), "Nothing to wrap") {
		t.Errorf("report should say nothing changed:\n%s", f.stdout.String())
	}
}

func TestAutoWrapSkipsAlreadyWrappedEntries(t *testing.T) {
	pre := `{"mcpServers": {
  "github": {"command": "` + exe + `", "args": ["--config", "CFG", "--server", "github"]},
  "filesystem": {"command": "npx", "args": ["-y", "fs-server", "/tmp"]}
}}`
	f := newFixture(t, strings.ReplaceAll(pre, "CFG", "PLACEHOLDER"), "")
	// Point the pre-wrapped entry at the real config path.
	writeFile(t, f.claudeDesk, strings.ReplaceAll(pre, "CFG", f.cfgPath))
	if err := AutoWrap(f.opts); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ReadServers(f.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg["github"]; ok {
		t.Error("already-wrapped github was re-imported")
	}
	if _, ok := cfg["filesystem"]; !ok {
		t.Error("unwrapped filesystem was not imported")
	}
	doc := decode(t, readFile(t, f.claudeDesk))
	if !reflect.DeepEqual(entry(t, doc, "github")["args"], wantArgs(f.cfgPath, "github")) {
		t.Errorf("wrapped entry changed: %v", entry(t, doc, "github"))
	}
}

func TestAutoWrapRefreshesEntryWhenBinaryMoved(t *testing.T) {
	old := `{"mcpServers": {"github": {"command": "/old/place/airlock", "args": ["--config", "CFG", "--server", "github"]}}}`
	f := newFixture(t, "", "")
	writeFile(t, f.cursor, strings.ReplaceAll(old, "CFG", f.cfgPath))
	// central config already knows github, so it is a wrapped entry, not an import
	writeFile(t, f.cfgPath, "servers:\n  github:\n    command: npx\n")
	if err := AutoWrap(f.opts); err != nil {
		t.Fatal(err)
	}
	if entry(t, decode(t, readFile(t, f.cursor)), "github")["command"] != exe {
		t.Error("wrapped entry was not refreshed to the current binary")
	}
}

func TestAutoWrapConflictsAreNotOverwritten(t *testing.T) {
	// Cursor's github (docker) conflicts with Claude Desktop's github (npx).
	f := newFixture(t, claudeDesktopJSON, cursorJSON)
	if err := AutoWrap(f.opts); err != nil {
		t.Fatal(err)
	}
	cfg, _ := config.ReadServers(f.cfgPath)
	if cfg["github"].Command != "npx" {
		t.Errorf("central github = %+v, want the first client's definition", cfg["github"])
	}
	cur := entry(t, decode(t, readFile(t, f.cursor)), "github")
	if cur["command"] != "docker" {
		t.Errorf("conflicting Cursor entry was rewritten: %v", cur)
	}
	if !strings.Contains(f.stdout.String(), "conflict") {
		t.Errorf("report should mention the conflict:\n%s", f.stdout.String())
	}
	// Non-conflicting Cursor server still wraps.
	if entry(t, decode(t, readFile(t, f.cursor)), "sqlite")["command"] != exe {
		t.Error("non-conflicting sqlite was not wrapped")
	}
}

func TestAutoWrapExistingConfigDifferentDefinitionIsConflict(t *testing.T) {
	f := newFixture(t, claudeDesktopJSON, "")
	writeFile(t, f.cfgPath, "# my notes\nservers:\n  github:\n    command: uvx\n    args: [gh]\n")
	if err := AutoWrap(f.opts); err != nil {
		t.Fatal(err)
	}
	if entry(t, decode(t, readFile(t, f.claudeDesk)), "github")["command"] == exe {
		t.Error("entry wrapped although airlock.yaml defines a different server")
	}
	if !strings.Contains(readFileString(t, f.cfgPath), "# my notes") {
		t.Error("existing comment in airlock.yaml was lost")
	}
}

func TestAutoWrapSameServerInTwoClientsImportedOnce(t *testing.T) {
	shared := `{"mcpServers": {"memory": {"command": "npx", "args": ["-y", "mem"]}}}`
	f := newFixture(t, shared, shared)
	if err := AutoWrap(f.opts); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(readFileString(t, f.cfgPath), "memory:"); got != 1 {
		t.Errorf("memory imported %d times, want 1", got)
	}
	if entry(t, decode(t, readFile(t, f.cursor)), "memory")["command"] != exe {
		t.Error("cursor memory not wrapped")
	}
}

func TestAutoWrapClaudeCodeTopLevelAndProjects(t *testing.T) {
	f := newFixture(t, "", "")
	writeFile(t, f.claudeCode, claudeCodeJSON)
	if err := AutoWrap(f.opts); err != nil {
		t.Fatal(err)
	}
	doc := decode(t, readFile(t, f.claudeCode))
	if entry(t, doc, "memory")["command"] != exe {
		t.Error("top-level memory not wrapped")
	}
	projects := doc["projects"].(map[string]any)
	proj := projects["/Users/demo/app"].(map[string]any)
	pg := proj["mcpServers"].(map[string]any)["postgres"].(map[string]any)
	if pg["command"] != exe {
		t.Error("project-scoped postgres not wrapped")
	}
	if doc["numStartups"] != json.Number("12") {
		t.Errorf("unrelated numeric field changed: %v (%T)", doc["numStartups"], doc["numStartups"])
	}
	cfg, _ := config.ReadServers(f.cfgPath)
	if !reflect.DeepEqual(cfg["postgres"].Args, []string{"-y", "mcp-server-postgres", "postgresql://localhost/app"}) {
		t.Errorf("imported postgres args = %v", cfg["postgres"].Args)
	}
}

func TestInvalidClientJSONIsSkippedOthersStillWrap(t *testing.T) {
	f := newFixture(t, claudeDesktopJSON, `{"mcpServers": {`)
	if err := AutoWrap(f.opts); err != nil {
		t.Fatal(err)
	}
	if entry(t, decode(t, readFile(t, f.claudeDesk)), "github")["command"] != exe {
		t.Error("valid file not wrapped because another file was broken")
	}
	if !strings.Contains(f.stdout.String(), "skipped") {
		t.Errorf("report should say the broken file was skipped:\n%s", f.stdout.String())
	}
	if string(readFile(t, f.cursor)) != `{"mcpServers": {` {
		t.Error("broken file was modified")
	}
}

func TestUnwrapRestoresOriginalBytesExactly(t *testing.T) {
	f := newFixture(t, claudeDesktopJSON, cursorJSON)
	if err := AutoWrap(f.opts); err != nil {
		t.Fatal(err)
	}
	if err := Unwrap(f.opts); err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if got := readFileString(t, f.claudeDesk); got != claudeDesktopJSON {
		t.Errorf("Claude Desktop not restored exactly:\n%s", got)
	}
	if got := readFileString(t, f.cursor); got != cursorJSON {
		t.Errorf("Cursor not restored exactly:\n%s", got)
	}
	// Backups are kept: the original and the state we replaced.
	if len(backups(t, f.claudeDesk)) < 2 {
		t.Errorf("expected original and pre-unwrap backups, got %v", backups(t, f.claudeDesk))
	}
}

func TestUnwrapKeepsChangesMadeAfterWrap(t *testing.T) {
	f := newFixture(t, claudeDesktopJSON, "")
	if err := AutoWrap(f.opts); err != nil {
		t.Fatal(err)
	}
	// The user adds a server by hand after wrapping.
	doc := decode(t, readFile(t, f.claudeDesk))
	servers(doc)["notes"] = map[string]any{"command": "node", "args": []any{"notes.js"}}
	raw, err := encodeJSON(doc)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, f.claudeDesk, string(raw))

	if err := Unwrap(f.opts); err != nil {
		t.Fatal(err)
	}
	after := decode(t, readFile(t, f.claudeDesk))
	if entry(t, after, "github")["command"] != "npx" || !reflect.DeepEqual(entry(t, after, "github")["args"], []any{"-y", "@modelcontextprotocol/server-github"}) {
		t.Errorf("github not restored: %v", entry(t, after, "github"))
	}
	if entry(t, after, "notes")["command"] != "node" {
		t.Error("server added after wrapping was lost")
	}
	if !strings.Contains(f.stdout.String(), "changes made after auto-wrap are kept") {
		t.Errorf("report should say later changes were kept:\n%s", f.stdout.String())
	}
}

func TestUnwrapWithoutBackupsRestoresFromAirlockConfig(t *testing.T) {
	f := newFixture(t, claudeDesktopJSON, "")
	if err := AutoWrap(f.opts); err != nil {
		t.Fatal(err)
	}
	for _, b := range backups(t, f.claudeDesk) {
		os.Remove(b)
	}
	if err := Unwrap(f.opts); err != nil {
		t.Fatal(err)
	}
	orig := decode(t, []byte(claudeDesktopJSON))
	got := decode(t, readFile(t, f.claudeDesk))
	if !reflect.DeepEqual(orig, got) {
		t.Errorf("semantic restore differs from original:\n got: %v\nwant: %v", got, orig)
	}
	if _, has := entry(t, got, "filesystem")["url"]; has {
		t.Error("filesystem gained a url")
	}
}

func TestUnwrapReportsEntriesMissingFromConfig(t *testing.T) {
	f := newFixture(t, claudeDesktopJSON, "")
	if err := AutoWrap(f.opts); err != nil {
		t.Fatal(err)
	}
	writeFile(t, f.cfgPath, "servers: {}\n") // user deleted the imported servers
	if err := Unwrap(f.opts); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.stdout.String(), `cannot restore github`) {
		t.Errorf("report should name the entry it could not restore:\n%s", f.stdout.String())
	}
	if entry(t, decode(t, readFile(t, f.claudeDesk)), "github")["command"] != exe {
		t.Error("entry that could not be restored was changed anyway")
	}
}

func TestUnwrapOnUnwrappedFileDoesNothing(t *testing.T) {
	f := newFixture(t, claudeDesktopJSON, "")
	before := readFile(t, f.claudeDesk)
	if err := Unwrap(f.opts); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, readFile(t, f.claudeDesk)) {
		t.Error("unwrap changed a file that was never wrapped")
	}
	if len(backups(t, f.claudeDesk)) != 0 {
		t.Error("unwrap created a backup for a file it did not change")
	}
	if !strings.Contains(f.stdout.String(), "Nothing to restore") {
		t.Errorf("report:\n%s", f.stdout.String())
	}
}

func TestWrapThenUnwrapThenWrapAgain(t *testing.T) {
	f := newFixture(t, claudeDesktopJSON, "")
	for i := 0; i < 2; i++ {
		if err := AutoWrap(f.opts); err != nil {
			t.Fatal(err)
		}
		if err := Unwrap(f.opts); err != nil {
			t.Fatal(err)
		}
	}
	if got := readFileString(t, f.claudeDesk); got != claudeDesktopJSON {
		t.Errorf("file not restored after repeated cycles:\n%s", got)
	}
}

func TestTargetsPerOS(t *testing.T) {
	cases := map[string]string{
		"darwin":  filepath.Join("Library", "Application Support", "Claude", "claude_desktop_config.json"),
		"linux":   filepath.Join(".config", "Claude", "claude_desktop_config.json"),
		"windows": filepath.Join("AppData", "Roaming", "Claude", "claude_desktop_config.json"),
	}
	for goos, rel := range cases {
		t.Run(goos, func(t *testing.T) {
			home := t.TempDir()
			writeFile(t, filepath.Join(home, rel), "{}")
			writeFile(t, filepath.Join(home, ".cursor", "mcp.json"), "{}")
			targets := Targets(Options{GOOS: goos, Home: home})
			found := map[string]bool{}
			for _, tg := range targets {
				found[tg.Client] = true
			}
			if !found["Claude Desktop"] || !found["Cursor"] {
				t.Errorf("targets = %+v", targets)
			}
			if found["Claude Code"] {
				t.Error("missing ~/.claude.json reported as a target")
			}
		})
	}
}

func TestTargetsIncludesProjectMCPJSON(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(cwd, ".mcp.json"), "{}")
	writeFile(t, filepath.Join(home, ".claude.json"), "{}")
	targets := Targets(Options{GOOS: "linux", Home: home, Cwd: cwd})
	var names []string
	for _, tg := range targets {
		names = append(names, tg.Client)
	}
	if !reflect.DeepEqual(names, []string{"Claude Code", "Claude Code (project)"}) {
		t.Errorf("targets = %v", names)
	}
}

func TestIsAirlockCommand(t *testing.T) {
	yes := []string{"airlock", "/usr/local/bin/airlock", `C:\Program Files\airlock\airlock.exe`, "airlock.exe"}
	no := []string{"npx", "/usr/bin/airlocked", "my-airlock-wrapper", ""}
	for _, c := range yes {
		if !isAirlockCommand(c) {
			t.Errorf("%q should be airlock", c)
		}
	}
	for _, c := range no {
		if isAirlockCommand(c) {
			t.Errorf("%q should not be airlock", c)
		}
	}
}

func TestAutoWrapNeedsPaths(t *testing.T) {
	if err := AutoWrap(Options{GOOS: "linux", Home: t.TempDir()}); err == nil {
		t.Error("expected an error without the binary and config paths")
	}
}

func TestUnwrapExactRestoreWhenOriginalHadEmptyArgs(t *testing.T) {
	orig := `{"mcpServers": {"fake": {"command": "cat", "args": []}}}`
	f := newFixture(t, orig, "")
	if err := AutoWrap(f.opts); err != nil {
		t.Fatal(err)
	}
	if err := Unwrap(f.opts); err != nil {
		t.Fatal(err)
	}
	if got := readFileString(t, f.claudeDesk); got != orig {
		t.Errorf("empty args case not restored byte-for-byte:\n%s", got)
	}
}
