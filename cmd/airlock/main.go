// Command airlock is a local stdio proxy between an MCP client and downstream
// MCP servers. Server responses are scrubbed of secrets (dlp) before they reach
// the client, client tool calls pass the policy firewall, and every message is
// logged to a file.
//
// Modes:
//
//	airlock --server NAME              proxy one configured server (what clients run)
//	airlock --auto-wrap                wrap the servers in local MCP client configs
//	airlock --unwrap                   restore the client configs from before auto-wrap
//
// stdout is reserved for the protocol in proxy mode. All diagnostics go to
// stderr or the log file.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"

	"airlock/internal/config"
	"airlock/internal/dlp"
	"airlock/internal/policy"
	"airlock/internal/proxy"
	"airlock/internal/wrap"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "airlock: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	configFlag := flag.String("config", "", "path to airlock.yaml (default: the per-user config directory)")
	serverFlag := flag.String("server", "", "name of the configured server to proxy")
	autoWrap := flag.Bool("auto-wrap", false, "wrap the MCP servers in local client configs (Claude Desktop, Claude Code, Cursor)")
	unwrap := flag.Bool("unwrap", false, "restore client configs changed by --auto-wrap")
	flag.Parse()

	if *autoWrap && *unwrap {
		return fmt.Errorf("--auto-wrap and --unwrap cannot be used together")
	}
	if (*autoWrap || *unwrap) && *serverFlag != "" {
		return fmt.Errorf("--server is for proxy mode and cannot be combined with --auto-wrap or --unwrap")
	}

	cfgPath := *configFlag
	if cfgPath == "" {
		p, err := config.DefaultConfigPath()
		if err != nil {
			return err
		}
		cfgPath = p
	}
	absCfg, err := filepath.Abs(cfgPath)
	if err != nil {
		return err
	}

	if *autoWrap || *unwrap {
		return setup(absCfg, *autoWrap)
	}
	return proxyMode(absCfg, *serverFlag)
}

// setup runs --auto-wrap or --unwrap and prints the report to the terminal.
func setup(cfgPath string, wrapMode bool) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate airlock binary: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	opts := wrap.Options{
		GOOS:       runtime.GOOS,
		Home:       home,
		Cwd:        cwd,
		Executable: exe,
		ConfigPath: cfgPath,
		Stdout:     os.Stdout,
	}
	if wrapMode {
		return wrap.AutoWrap(opts)
	}
	return wrap.Unwrap(opts)
}

// proxyMode runs one configured server, speaking MCP on stdin and stdout.
func proxyMode(cfgPath, serverName string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	ds, err := cfg.Server(serverName)
	if err != nil {
		return err
	}

	logFile, err := openLog(cfg.LogFile)
	if err != nil {
		return err
	}
	defer logFile.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	engine, err := policy.Compile(cfg.Policy)
	if err != nil {
		return err
	}

	spec := proxy.Spec{
		Command: ds.Command,
		Args:    ds.Args,
		Env:     ds.Env,
		Dir:     ds.Dir,
		Stderr:  os.Stderr,
		Filter:  dlp.New().Filter,
		Gate:    policy.NewGate(engine, policy.NativeApprover{}, cfg.AskTimeout),
	}
	return proxy.Run(ctx, spec, os.Stdin, os.Stdout, proxy.NewLogger(logFile))
}

// openLog opens the traffic log in append mode. The file is private to the
// user because it contains raw protocol traffic.
func openLog(path string) (*os.File, error) {
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create log dir: %w", err)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open log file: %w", err)
	}
	return f, nil
}
