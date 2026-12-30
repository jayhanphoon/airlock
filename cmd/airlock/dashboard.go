package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/jayhanphoon/airlock/internal/config"
	"github.com/jayhanphoon/airlock/internal/policy"
	"github.com/jayhanphoon/airlock/internal/server"
	"github.com/jayhanphoon/airlock/web"
)

// dashboard is how this process reaches the local hub: either hosting it, or
// connected to a hub some other process hosts.
type dashboard struct {
	sink     server.Dashboard
	approver policy.Approver
	url      string
	hosted   bool
	close    func()
}

// connectDashboard hosts the dashboard on addr if the port is free. If another
// airlock already hosts it, this process connects as a client. Any other
// listener on the port is an error.
func connectDashboard(addr string, defaults []server.RuleInfo) (*dashboard, error) {
	if err := checkLoopback(addr); err != nil {
		return nil, err
	}
	url := "http://" + addr
	tokenPath, err := uiTokenPath()
	if err != nil {
		return nil, err
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		if !errors.Is(err, syscall.EADDRINUSE) {
			return nil, fmt.Errorf("dashboard listen on %s: %w", addr, err)
		}
		if pingErr := server.Ping(context.Background(), url); pingErr != nil {
			return nil, fmt.Errorf("%s is in use by another program: %w", addr, pingErr)
		}
		token, err := server.ReadToken(tokenPath)
		if err != nil {
			return nil, err
		}
		client := server.NewClient(url, token)
		return &dashboard{
			sink:     client,
			approver: client,
			url:      url,
			close: func() {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_ = client.Close(ctx)
			},
		}, nil
	}

	token, err := server.LoadOrCreateToken(tokenPath)
	if err != nil {
		ln.Close()
		return nil, err
	}
	assets, err := web.Assets()
	if err != nil {
		ln.Close()
		return nil, err
	}
	hub := server.NewHub(defaults)
	srv := &http.Server{
		Handler:           server.NewHandler(hub, addr, token, assets),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "airlock: dashboard stopped: %v\n", err)
		}
	}()
	return &dashboard{
		sink:     hub,
		approver: hub,
		url:      url,
		hosted:   true,
		close: func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		},
	}, nil
}

// checkLoopback rejects any address that is not loopback. The dashboard must
// never be reachable from the network.
func checkLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("dashboard address %q: %w", addr, err)
	}
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("dashboard address %q must be loopback (127.0.0.1 or localhost)", addr)
}

// uiTokenPath is the shared secret that proxies use to reach the hub. It is in
// the user config directory, not beside a --config file, so every airlock
// process finds the same one.
func uiTokenPath() (string, error) {
	p, err := config.DefaultConfigPath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(p), "ui.token"), nil
}

// defaultRuleInfo returns the built-in default rules for the status view.
func defaultRuleInfo() []server.RuleInfo {
	return server.RulesFrom(policy.DefaultRules())
}

// uiCommand implements `airlock ui`: host the dashboard and open the browser.
func uiCommand(args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	addr := fs.String("addr", server.DefaultAddr, "dashboard address (loopback only)")
	noOpen := fs.Bool("no-open", false, "do not open the browser")
	if err := fs.Parse(args); err != nil {
		return err
	}

	d, err := connectDashboard(*addr, defaultRuleInfo())
	if err != nil {
		return err
	}
	defer d.close()

	if !web.Built {
		fmt.Fprintln(os.Stderr, "airlock: the dashboard was built without -tags ui; the page is a placeholder")
	}
	if d.hosted {
		fmt.Fprintf(os.Stderr, "airlock: dashboard at %s (ctrl-c to stop)\n", d.url)
	} else {
		fmt.Fprintf(os.Stderr, "airlock: dashboard already running at %s\n", d.url)
		if !*noOpen {
			return openBrowser(d.url)
		}
		return nil
	}
	if !*noOpen {
		if err := openBrowser(d.url); err != nil {
			fmt.Fprintf(os.Stderr, "airlock: could not open a browser (%v); open %s by hand\n", err, d.url)
		}
	}
	// Hosting blocks until interrupted. Its proxies, if any, are separate processes.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	return nil
}

// openBrowser opens url in the user's default browser.
func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("open browser: %w", err)
	}
	// Reap the process so it does not linger as a zombie.
	go func() { _ = cmd.Wait() }()
	return nil
}
