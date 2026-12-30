// Package config loads mcp-guard.yaml.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"mcp-guard/internal/policy"
)

// DefaultLogFile is used when log_file is omitted from the config.
const DefaultLogFile = "mcp-guard.log"

// DefaultAskTimeout is how long an approval dialog waits before denying.
const DefaultAskTimeout = 30 * time.Second

// Config is the top-level mcp-guard.yaml document.
type Config struct {
	// LogFile receives one JSON line per intercepted JSON-RPC message.
	// It is never stdout: stdout belongs to the MCP protocol.
	LogFile string `yaml:"log_file"`
	// AskTimeout is how long an approval dialog waits. No answer means Deny.
	AskTimeout time.Duration `yaml:"ask_timeout"`
	// Policy holds the allow/block/ask rules.
	Policy     policy.Spec `yaml:"policy"`
	Downstream Downstream  `yaml:"downstream"`
}

// Downstream describes the single stdio MCP server that mcp-guard spawns.
type Downstream struct {
	Command string            `yaml:"command"`
	Args    []string          `yaml:"args"`
	Env     map[string]string `yaml:"env"`
	Dir     string            `yaml:"dir"`
}

// Load reads and validates the config file at path.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return Parse(raw)
}

// Parse decodes and validates YAML config bytes. Unknown keys are rejected
// so that typos (for example "comand") fail loudly instead of being ignored.
func Parse(raw []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)

	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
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

// Validate checks that the config describes a runnable downstream server.
func (c *Config) Validate() error {
	if c.Downstream.Command == "" {
		return errors.New("config: downstream.command is required")
	}
	if c.AskTimeout <= 0 {
		return errors.New("config: ask_timeout must be positive")
	}
	if _, err := policy.Compile(c.Policy); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return nil
}
