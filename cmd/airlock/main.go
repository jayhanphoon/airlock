// Command airlock is a local stdio proxy between an MCP client and one
// downstream MCP server. Server responses are scrubbed of secrets (dlp) before
// they reach the client, and every message is logged to a file.
//
// stdout is reserved for the protocol. All diagnostics go to stderr or the log file.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"airlock/internal/config"
	"airlock/internal/dlp"
	"airlock/internal/policy"
	"airlock/internal/proxy"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "airlock: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	configPath := flag.String("config", "airlock.yaml", "path to the airlock config file")
	flag.Parse()

	cfg, err := config.Load(*configPath)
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
		Command: cfg.Downstream.Command,
		Args:    cfg.Downstream.Args,
		Env:     cfg.Downstream.Env,
		Dir:     cfg.Downstream.Dir,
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
