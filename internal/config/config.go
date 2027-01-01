// Package config loads airlock.yaml: the central list of downstream MCP servers,
// the policy, and the traffic log settings.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/jayhanphoon/airlock/internal/policy"
)

// DefaultLogFile is used when log_file is omitted. A relative path is resolved
// against the config file's directory, not the working directory, because
// clients launch airlock from arbitrary directories.
const DefaultLogFile = "airlock.log"

// DefaultAskTimeout is how long an approval dialog waits before denying.
const DefaultAskTimeout = 30 * time.Second

// ConfigFileName is the config file name inside the user config directory.
const ConfigFileName = "airlock.yaml"

// Template is written when airlock creates a config file for the first time.
const Template = `# airlock configuration. Created by "airlock --auto-wrap".
# Servers below are the downstream MCP servers that airlock proxies.

ask_timeout: 30s

policy:
  default: allow
  include_defaults: true

servers:
`

// Config is the top-level airlock.yaml document.
type Config struct {
	// LogFile receives one JSON line per intercepted JSON-RPC message.
	// It is never stdout: stdout belongs to the MCP protocol.
	LogFile string `yaml:"log_file"`
	// AskTimeout is how long an approval dialog waits. No answer means Deny.
	AskTimeout time.Duration `yaml:"ask_timeout"`
	// Policy holds the allow/block/ask rules.
	Policy policy.Spec `yaml:"policy"`
	// Servers maps a server name to the stdio command that airlock spawns for it.
	// Clients refer to a server by this name with --server.
	Servers map[string]Downstream `yaml:"servers"`
	// Downstream is the single-server form from earlier versions. It is used
	// only when Servers is empty.
	Downstream *Downstream `yaml:"downstream"`
}

// Downstream describes a stdio MCP server that airlock spawns.
type Downstream struct {
	Command string            `yaml:"command"`
	Args    []string          `yaml:"args,omitempty"`
	Env     map[string]string `yaml:"env,omitempty"`
	Dir     string            `yaml:"dir,omitempty"`
}

// Load reads and validates the config file at path. A relative log_file is
// resolved against the config file's directory.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	cfg, err := Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if !filepath.IsAbs(cfg.LogFile) {
		cfg.LogFile = filepath.Join(filepath.Dir(path), cfg.LogFile)
	}
	return cfg, nil
}

// Parse decodes and validates YAML config bytes. Unknown keys are rejected
// so that typos (for example "comand") fail loudly instead of being ignored.
func Parse(raw []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)

	var cfg Config
	// An empty file is a valid config with no servers, so io.EOF is not an error.
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.LogFile == "" {
		cfg.LogFile = DefaultLogFile
	}
	if cfg.AskTimeout == 0 {
		cfg.AskTimeout = DefaultAskTimeout
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks the config. Servers are checked here, so a config with no
// servers is valid: the auto-wrap command writes one before any server is added.
func (c *Config) Validate() error {
	if c.Downstream != nil && c.Downstream.Command == "" {
		return errors.New("config: downstream.command is required")
	}
	for name, s := range c.Servers {
		if s.Command == "" {
			return fmt.Errorf("config: servers.%s.command is required", name)
		}
	}
	if c.AskTimeout <= 0 {
		return errors.New("config: ask_timeout must be positive")
	}
	if _, err := policy.Compile(c.Policy); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return nil
}

// Server returns the downstream server to run. An empty name selects the only
// server in the file; it is an error when there are several.
func (c *Config) Server(name string) (Downstream, error) {
	if name == "" {
		if len(c.Servers) == 0 && c.Downstream != nil {
			return *c.Downstream, nil
		}
		switch len(c.Servers) {
		case 0:
			return Downstream{}, errors.New("no servers configured; add one under servers: or pass --server")
		case 1:
			for _, s := range c.Servers {
				return s, nil
			}
		}
		return Downstream{}, fmt.Errorf("several servers configured; pass --server with one of: %s", strings.Join(c.ServerNames(), ", "))
	}
	s, ok := c.Servers[name]
	if !ok {
		return Downstream{}, fmt.Errorf("no server named %q; configured: %s", name, strings.Join(c.ServerNames(), ", "))
	}
	return s, nil
}

// ServerNames returns the configured server names in sorted order.
func (c *Config) ServerNames() []string {
	names := make([]string, 0, len(c.Servers))
	for n := range c.Servers {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// ReadServers returns the servers section of the file at path. A missing file
// is an empty set, not an error. It does not validate the rest of the file, so
// a partly-edited config can still be read for importing.
func ReadServers(path string) (map[string]Downstream, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]Downstream{}, nil
	}
	if err != nil {
		return nil, err
	}
	var doc struct {
		Servers map[string]Downstream `yaml:"servers"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if doc.Servers == nil {
		doc.Servers = map[string]Downstream{}
	}
	return doc.Servers, nil
}

// AddServers adds the named servers to the file at path, creating the file from
// Template if it does not exist. Servers whose names are already present are
// left alone, and the names of the servers added are returned. The YAML is edited
// as a node tree, so comments and the order of existing keys survive.
func AddServers(path string, add map[string]Downstream) ([]string, error) {
	raw, err := os.ReadFile(path)
	created := false
	switch {
	case errors.Is(err, fs.ErrNotExist):
		raw, created = []byte(Template), true
	case err != nil:
		return nil, err
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if doc.Kind == 0 {
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: top level must be a mapping", path)
	}
	root := doc.Content[0]
	servers := mappingValue(root, "servers")

	present := map[string]bool{}
	for i := 0; i+1 < len(servers.Content); i += 2 {
		present[servers.Content[i].Value] = true
	}

	names := make([]string, 0, len(add))
	for n := range add {
		if !present[n] {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	if len(names) == 0 && !created {
		return nil, nil
	}
	for _, n := range names {
		var val yaml.Node
		if err := val.Encode(serverEntry{Command: add[n].Command, Args: add[n].Args}); err != nil {
			return nil, err
		}
		servers.Content = append(servers.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: n},
			&val)
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	if err := WriteFileAtomic(path, buf.Bytes(), 0o600); err != nil {
		return nil, err
	}
	return names, nil
}

type serverEntry struct {
	Command string   `yaml:"command"`
	Args    []string `yaml:"args,omitempty"`
}

// mappingValue returns the value node for key in mapping m, creating an empty
// block mapping if the key is absent or null.
func mappingValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			v := m.Content[i+1]
			if v.Kind != yaml.MappingNode {
				v.Kind, v.Tag, v.Value, v.Style = yaml.MappingNode, "!!map", "", 0
				v.Content = nil
			}
			return v
		}
	}
	v := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		v)
	return v
}

// WriteFileAtomic writes data to a temporary file in the same directory and
// renames it over path, so a crash never leaves a half-written config. The
// directory is created if needed.
func WriteFileAtomic(path string, data []byte, perm fs.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".airlock-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once renamed
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	// Flush to disk before the rename. Otherwise a crash can leave the new name
	// pointing at an empty file on some filesystems.
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// DefaultConfigPath returns the per-user location of airlock.yaml:
// <user config dir>/airlock/airlock.yaml.
func DefaultConfigPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("locate user config directory: %w", err)
	}
	return filepath.Join(dir, "airlock", ConfigFileName), nil
}
