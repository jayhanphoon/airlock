// Package wrap installs airlock in front of the MCP servers configured in the
// user's MCP clients (Claude Desktop, Claude Code, Cursor).
//
// Auto-wrap moves each stdio server's command and args into airlock.yaml and
// rewrites the client entry to run "airlock --config <file> --server <name>".
// Everything else in the entry (env, type, disabled, ...) is kept as it was.
// Unwrap reverses that exactly.
//
// Every client file is backed up before it is changed, as
// <file>.airlock-<YYYYMMDD-HHMMSS>.bak. Backups are never deleted.
package wrap

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/jayhanphoon/airlock/internal/config"
)

// Options selects the platform, the locations to search, and the airlock binary
// and config to write into clients. Tests set these to temporary directories.
type Options struct {
	GOOS       string    // runtime.GOOS
	Home       string    // user home directory
	Cwd        string    // working directory; its .mcp.json is a candidate
	Executable string    // absolute path of the airlock binary, written into clients
	ConfigPath string    // airlock.yaml holding the imported servers
	Stdout     io.Writer // progress report; nil discards it
	Now        func() time.Time
}

func (o Options) withDefaults() Options {
	if o.Stdout == nil {
		o.Stdout = io.Discard
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return o
}

// Target is one client config file that exists on this machine.
type Target struct {
	Client string
	Path   string
}

// Targets returns the client config files that exist. Missing files are skipped.
func Targets(o Options) []Target {
	var candidates []Target
	switch o.GOOS {
	case "darwin":
		candidates = append(candidates, Target{"Claude Desktop",
			filepath.Join(o.Home, "Library", "Application Support", "Claude", "claude_desktop_config.json")})
	case "windows":
		candidates = append(candidates, Target{"Claude Desktop",
			filepath.Join(o.Home, "AppData", "Roaming", "Claude", "claude_desktop_config.json")})
	default:
		candidates = append(candidates, Target{"Claude Desktop",
			filepath.Join(o.Home, ".config", "Claude", "claude_desktop_config.json")})
	}
	candidates = append(candidates, Target{"Claude Code", filepath.Join(o.Home, ".claude.json")})
	if o.Cwd != "" {
		candidates = append(candidates, Target{"Claude Code (project)", filepath.Join(o.Cwd, ".mcp.json")})
	}
	candidates = append(candidates, Target{"Cursor", filepath.Join(o.Home, ".cursor", "mcp.json")})

	var out []Target
	for _, c := range candidates {
		if info, err := os.Stat(c.Path); err == nil && info.Mode().IsRegular() {
			out = append(out, c)
		}
	}
	return out
}

// clientFile is a parsed client config.
type clientFile struct {
	target Target
	raw    []byte
	perm   fs.FileMode
	doc    map[string]any
}

// loadClient reads and parses one client file. Numbers are kept as json.Number
// so that re-encoding does not change them.
func loadClient(t Target) (*clientFile, error) {
	raw, err := os.ReadFile(t.Path)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(t.Path)
	if err != nil {
		return nil, err
	}
	doc, err := decodeJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("not valid JSON: %w", err)
	}
	return &clientFile{target: t, raw: raw, perm: info.Mode().Perm(), doc: doc}, nil
}

func decodeJSON(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	if doc == nil {
		return nil, errors.New("top level is not a JSON object")
	}
	return doc, nil
}

func encodeJSON(doc map[string]any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// serverMaps returns every mcpServers object in doc. That is the top-level one,
// plus each projects[*].mcpServers used by Claude Code's ~/.claude.json.
func serverMaps(doc map[string]any) []map[string]any {
	var out []map[string]any
	if m, ok := doc["mcpServers"].(map[string]any); ok {
		out = append(out, m)
	}
	if projects, ok := doc["projects"].(map[string]any); ok {
		for _, k := range sortedKeys(projects) {
			p, ok := projects[k].(map[string]any)
			if !ok {
				continue
			}
			if m, ok := p["mcpServers"].(map[string]any); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

// wrapArgs are the args a wrapped entry runs with.
func wrapArgs(configPath, name string) []any {
	return []any{"--config", configPath, "--server", name}
}

// isAirlockCommand reports whether cmd names an airlock binary, whichever
// platform separator and extension it uses.
func isAirlockCommand(cmd string) bool {
	base := cmd
	if i := strings.LastIndexAny(cmd, `/\`); i >= 0 {
		base = cmd[i+1:]
	}
	return base == "airlock" || base == "airlock.exe"
}

// wrappedName reports whether entry already runs through airlock, and the
// server name it uses.
func wrappedName(entry map[string]any) (string, bool) {
	cmd, _ := entry["command"].(string)
	if !isAirlockCommand(cmd) {
		return "", false
	}
	args := stringList(entry["args"])
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "--server" {
			return args[i+1], true
		}
	}
	return "", false
}

// isCurrentlyWrapped reports whether entry runs exactly the airlock binary and
// config the caller asked for. An entry that is wrapped but points elsewhere
// (for example after airlock was moved) is refreshed.
func isCurrentlyWrapped(entry map[string]any, o Options, name string) bool {
	cmd, _ := entry["command"].(string)
	return cmd == o.Executable && reflect.DeepEqual(stringList(entry["args"]), stringList(wrapArgs(o.ConfigPath, name)))
}

func stringList(v any) []string {
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, el := range list {
		if s, ok := el.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func sameDef(a, b config.Downstream) bool {
	return a.Command == b.Command && reflect.DeepEqual(nilIfEmpty(a.Args), nilIfEmpty(b.Args))
}

func nilIfEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// backupName returns a backup path for path that does not exist yet. The
// counter is always two digits, so names sort in creation order (a plain
// "-2" suffix would sort before ".bak" and break "earliest backup").
func backupName(path string, now time.Time) (string, error) {
	base := path + ".airlock-" + now.Format("20060102-150405")
	for i := 0; i < 100; i++ {
		name := fmt.Sprintf("%s-%02d.bak", base, i)
		if _, err := os.Stat(name); errors.Is(err, fs.ErrNotExist) {
			return name, nil
		}
	}
	return "", fmt.Errorf("no free backup name for %s", path)
}

// writeBackup copies the original bytes of f to a new backup file. It returns
// the backup path.
func writeBackup(f *clientFile, now time.Time) (string, error) {
	name, err := backupName(f.target.Path, now)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(name, f.raw, f.perm); err != nil {
		return "", err
	}
	return name, nil
}

// listBackups returns the backups of path, oldest first. Names sort by time.
func listBackups(path string) ([]string, error) {
	dir, base := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	prefix := base + ".airlock-"
	var out []string
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, prefix) && strings.HasSuffix(n, ".bak") {
			out = append(out, filepath.Join(dir, n))
		}
	}
	sort.Strings(out)
	return out, nil
}

// AutoWrap wraps every stdio MCP server found in the client configs and imports
// the servers into airlock.yaml. Running it again changes nothing.
func AutoWrap(o Options) error {
	o = o.withDefaults()
	if o.Executable == "" || o.ConfigPath == "" {
		return errors.New("auto-wrap needs the airlock binary path and the config path")
	}
	central, err := config.ReadServers(o.ConfigPath)
	if err != nil {
		return err
	}

	type job struct {
		file  *clientFile
		entry map[string]any
		name  string
		def   config.Downstream
	}
	var jobs []job
	wanted := map[string]config.Downstream{}
	files := map[string]*clientFile{}
	var order []string
	out := o.Stdout

	for _, t := range Targets(o) {
		f, err := loadClient(t)
		if err != nil {
			fmt.Fprintf(out, "%s: skipped, %v\n", t.Path, err)
			continue
		}
		files[t.Path] = f
		order = append(order, t.Path)
		fmt.Fprintf(out, "%s (%s)\n", t.Path, t.Client)

		for _, m := range serverMaps(f.doc) {
			for _, name := range sortedKeys(m) {
				entry, ok := m[name].(map[string]any)
				if !ok {
					continue
				}
				if wname, ok := wrappedName(entry); ok {
					if _, present := central[wname]; !present {
						fmt.Fprintf(out, "  warning  %s is wrapped but airlock.yaml has no server %q\n", name, wname)
						continue
					}
					if isCurrentlyWrapped(entry, o, wname) {
						fmt.Fprintf(out, "  wrapped  %s (already)\n", name)
						continue
					}
					jobs = append(jobs, job{file: f, entry: entry, name: wname})
					fmt.Fprintf(out, "  refresh  %s (airlock binary or config path changed)\n", name)
					continue
				}

				cmd, _ := entry["command"].(string)
				if cmd == "" {
					fmt.Fprintf(out, "  skipped  %s (not a stdio server: no command)\n", name)
					continue
				}
				def := config.Downstream{Command: cmd, Args: stringList(entry["args"])}
				if prev, ok := central[name]; ok && !sameDef(prev, def) {
					fmt.Fprintf(out, "  conflict %s (airlock.yaml already defines it differently; left unchanged)\n", name)
					continue
				}
				if prev, ok := wanted[name]; ok && !sameDef(prev, def) {
					fmt.Fprintf(out, "  conflict %s (another client defines it differently; left unchanged)\n", name)
					continue
				}
				wanted[name] = def
				jobs = append(jobs, job{file: f, entry: entry, name: name, def: def})
				fmt.Fprintf(out, "  wrap     %s\n", name)
			}
		}
	}

	added, err := config.AddServers(o.ConfigPath, wanted)
	if err != nil {
		return fmt.Errorf("update %s: %w", o.ConfigPath, err)
	}
	if len(added) > 0 {
		fmt.Fprintf(out, "\nImported into %s: %s\n", o.ConfigPath, strings.Join(added, ", "))
	}

	// Rewrite each file that has changes: back it up, then write.
	changed := map[string]bool{}
	for _, j := range jobs {
		j.entry["command"] = o.Executable
		j.entry["args"] = wrapArgs(o.ConfigPath, j.name)
		changed[j.file.target.Path] = true
	}
	for _, path := range order {
		if !changed[path] {
			continue
		}
		f := files[path]
		bak, err := writeBackup(f, o.Now())
		if err != nil {
			return fmt.Errorf("back up %s: %w", path, err)
		}
		data, err := encodeJSON(f.doc)
		if err != nil {
			return err
		}
		if err := config.WriteFileAtomic(path, data, f.perm); err != nil {
			return fmt.Errorf("write %s: %w", path, err)
		}
		fmt.Fprintf(out, "\nUpdated %s\n  backup: %s\n", path, bak)
	}

	if len(jobs) == 0 && len(added) == 0 {
		fmt.Fprintln(out, "\nNothing to wrap: every stdio server is already behind airlock.")
	}
	return nil
}

// Unwrap restores each client entry that auto-wrap changed. A file that still
// matches its earliest backup, apart from the wrap, is restored byte for byte from
// that backup. A file changed since then keeps those changes, with only the
// wrapped entries put back. Before each write the current file is backed up too.
func Unwrap(o Options) error {
	o = o.withDefaults()
	central, err := config.ReadServers(o.ConfigPath)
	if err != nil {
		return err
	}
	out := o.Stdout
	restoredAny := false

	for _, t := range Targets(o) {
		f, err := loadClient(t)
		if err != nil {
			fmt.Fprintf(out, "%s: skipped, %v\n", t.Path, err)
			continue
		}
		fmt.Fprintf(out, "%s (%s)\n", t.Path, t.Client)

		wrapped := 0
		for _, m := range serverMaps(f.doc) {
			for _, name := range sortedKeys(m) {
				entry, ok := m[name].(map[string]any)
				if !ok {
					continue
				}
				wname, ok := wrappedName(entry)
				if !ok {
					continue
				}
				def, ok := central[wname]
				if !ok {
					fmt.Fprintf(out, "  cannot restore %s (airlock.yaml has no server %q)\n", name, wname)
					continue
				}
				entry["command"] = def.Command
				if len(def.Args) > 0 {
					entry["args"] = toAny(def.Args)
				} else {
					delete(entry, "args")
				}
				wrapped++
				fmt.Fprintf(out, "  restored %s\n", name)
			}
		}
		if wrapped == 0 {
			fmt.Fprintln(out, "  nothing to unwrap")
			continue
		}

		data, err := encodeJSON(f.doc)
		if err != nil {
			return err
		}

		// Byte-exact restore when the reversed file equals the earliest backup.
		backups, err := listBackups(t.Path)
		if err != nil {
			return err
		}
		restoreFrom := ""
		if len(backups) > 0 {
			if orig, err := os.ReadFile(backups[0]); err == nil {
				if origDoc, err := decodeJSON(orig); err == nil && reflect.DeepEqual(normalized(origDoc), normalized(f.doc)) {
					restoreFrom = backups[0]
					data = orig
				}
			}
		}

		bak, err := writeBackup(f, o.Now())
		if err != nil {
			return fmt.Errorf("back up %s: %w", t.Path, err)
		}
		if err := config.WriteFileAtomic(t.Path, data, f.perm); err != nil {
			return fmt.Errorf("write %s: %w", t.Path, err)
		}
		restoredAny = true
		if restoreFrom != "" {
			fmt.Fprintf(out, "  byte-exact restore from %s\n", restoreFrom)
		} else {
			fmt.Fprintf(out, "  restored in place (changes made after auto-wrap are kept)\n")
		}
		fmt.Fprintf(out, "  backup of wrapped state: %s\n", bak)
	}

	if !restoredAny {
		fmt.Fprintln(out, "\nNothing to restore.")
	}
	return nil
}

// normalized returns doc with every server entry's args set to an explicit
// list. Unwrap deletes an empty args key, so a missing key and an empty list
// must compare equal.
func normalized(doc map[string]any) map[string]any {
	out, _ := normalize(doc).(map[string]any)
	return out
}

func normalize(v any) any {
	switch t := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, val := range t {
			m[k] = normalize(val)
		}
		if _, isServer := m["command"]; isServer {
			if _, has := m["args"]; !has {
				m["args"] = []any{}
			}
		}
		return m
	case []any:
		l := make([]any, len(t))
		for i, el := range t {
			l[i] = normalize(el)
		}
		return l
	default:
		return v
	}
}

func toAny(list []string) []any {
	out := make([]any, len(list))
	for i, s := range list {
		out[i] = s
	}
	return out
}
