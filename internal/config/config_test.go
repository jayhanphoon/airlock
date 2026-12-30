package config

import (
	"strings"
	"testing"
)

func TestParseValid(t *testing.T) {
	cfg, err := Parse([]byte(`
log_file: /tmp/guard.log
downstream:
  command: npx
  args: ["-y", "some-server"]
  env:
    FOO: bar
  dir: /work
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.LogFile != "/tmp/guard.log" {
		t.Errorf("LogFile = %q", cfg.LogFile)
	}
	if cfg.Downstream.Command != "npx" || len(cfg.Downstream.Args) != 2 {
		t.Errorf("Downstream = %+v", cfg.Downstream)
	}
	if cfg.Downstream.Env["FOO"] != "bar" {
		t.Errorf("Env = %+v", cfg.Downstream.Env)
	}
	if cfg.Downstream.Dir != "/work" {
		t.Errorf("Dir = %q", cfg.Downstream.Dir)
	}
}

func TestParseDefaultsLogFile(t *testing.T) {
	cfg, err := Parse([]byte("downstream:\n  command: server\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.LogFile != DefaultLogFile {
		t.Errorf("LogFile = %q, want %q", cfg.LogFile, DefaultLogFile)
	}
}

func TestParseRequiresCommand(t *testing.T) {
	_, err := Parse([]byte("downstream:\n  args: [x]\n"))
	if err == nil || !strings.Contains(err.Error(), "downstream.command") {
		t.Fatalf("err = %v, want downstream.command error", err)
	}
}

func TestParseRejectsUnknownKeys(t *testing.T) {
	_, err := Parse([]byte("downstream:\n  comand: server\n"))
	if err == nil {
		t.Fatal("expected error for misspelled key")
	}
}

func TestParsePolicyAndAskTimeout(t *testing.T) {
	cfg, err := Parse([]byte(`
ask_timeout: 45s
policy:
  default: ask
  include_defaults: false
  rules:
    - name: no-prod
      tool: "deploy*"
      args:
        - path: env
          regex: "^prod"
      action: block
      reason: frozen
downstream:
  command: server
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.AskTimeout.Seconds() != 45 {
		t.Errorf("AskTimeout = %v, want 45s", cfg.AskTimeout)
	}
	if cfg.Policy.Default != "ask" || len(cfg.Policy.Rules) != 1 || cfg.Policy.Rules[0].Action != "block" {
		t.Errorf("Policy = %+v", cfg.Policy)
	}
}

func TestParseDefaultsAskTimeout(t *testing.T) {
	cfg, err := Parse([]byte("downstream:\n  command: server\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AskTimeout != DefaultAskTimeout {
		t.Errorf("AskTimeout = %v, want %v", cfg.AskTimeout, DefaultAskTimeout)
	}
}

func TestParseRejectsBadPolicy(t *testing.T) {
	_, err := Parse([]byte(`
policy:
  rules:
    - name: broken
      action: ask
      args:
        - path: cmd
          regex: "("
downstream:
  command: server
`))
	if err == nil || !strings.Contains(err.Error(), "broken") {
		t.Fatalf("err = %v, want error naming the broken rule", err)
	}
}

func TestParseRejectsNonPositiveAskTimeout(t *testing.T) {
	_, err := Parse([]byte("ask_timeout: -1s\ndownstream:\n  command: server\n"))
	if err == nil {
		t.Fatal("negative ask_timeout accepted")
	}
}
