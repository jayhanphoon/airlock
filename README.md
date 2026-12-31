# Airlock

**A local-first security firewall, secret scrubber, and permission gateway for MCP (Model Context Protocol).**

Airlock sits between your AI client (Claude Desktop, Claude Code, Cursor) and the MCP servers it
talks to. It scrubs secrets from tool results before the model sees them, asks you before
destructive tool calls run, and shows everything on a live local dashboard. Nothing leaves your
machine: no cloud component, no telemetry.

![Airlock Demo](./docs/demo.gif)

> The demo GIF is a placeholder. Record it with the dashboard's **Simulate** pills and save it as `docs/demo.gif`.

## Key features

- **Automatic secret redaction.** Named patterns (OpenAI, Anthropic, AWS, GitHub, Stripe, Slack,
  Google, private keys, bearer tokens, URL passwords, `*_KEY=` / `*_TOKEN=` assignments) plus a
  Shannon-entropy scanner for random-looking tokens. Secrets in tool and resource responses are
  replaced with `[REDACTED_BY_AIRLOCK]` before they reach the client. The JSON-RPC framing stays valid.
- **Human-in-the-loop approvals.** Destructive calls are held until you decide. The native OS dialog
  (macOS, Linux, Windows) and the web dashboard race, so whichever you use first answers. Defaults ask
  before `rm -rf`, `sudo`, `chmod`, `DROP` / `TRUNCATE` / `DELETE FROM`, and `git push --force`.
  Recursive deletes of `/` or your home directory are blocked outright. Timeouts and dialog failures deny.
- **One-command setup.** `airlock --auto-wrap` finds your Claude Desktop, Claude Code, and Cursor MCP
  configs, moves each server into Airlock's config, and keeps a timestamped backup of every file it
  changes. `airlock --unwrap` restores them byte for byte. Running it twice changes nothing.
- **Live dashboard.** `airlock ui` opens a local page with the traffic feed, metrics, approval prompts,
  and the connected servers. It is loopback-only and checks the `Host` and `Origin` headers.

## Quickstart

Install the latest release (macOS or Linux, amd64 or arm64). The script checks the download against
the release checksums before it installs:

```bash
curl -fsSL https://raw.githubusercontent.com/jayhanphoon/airlock/main/install.sh | sh
```

Then wrap your MCP servers and open the dashboard:

```bash
airlock --auto-wrap
airlock ui
```

To build from a clone instead:

```bash
# Build with the dashboard embedded (needs Go and Node, for the web build)
npm --prefix web ci && npm --prefix web run build
go build -tags ui -o airlock ./cmd/airlock

# Wrap the MCP servers your clients already use (keeps backups; idempotent)
./airlock --auto-wrap

# Open the dashboard
./airlock ui

# Undo everything
./airlock --unwrap
```

Or install it straight from source once the module is published:

```bash
go install github.com/jayhanphoon/airlock/cmd/airlock@latest
```

Pre-built binaries for macOS, Linux, and Windows are attached to each GitHub release. They include the dashboard.

Quit your MCP clients before running `--auto-wrap` or `--unwrap`. Client config files are
rewritten, and an open client may overwrite a change.

## How it works

```
 AI client  <--->  Airlock  (DLP + policy + dashboard)  <--->  MCP servers
 (Claude,          |                                           (filesystem,
  Cursor, ...)     +--> airlock.yaml   (servers, rules)         GitHub, databases, ...)
                   +--> airlock.log    (traffic, 0600)
                   +--> 127.0.0.1:7432 (dashboard, approvals)
```

Each wrapped server entry in your client config now launches `airlock --server <name>`. Airlock
starts the real server as a child process and forwards newline-delimited JSON-RPC on stdin and
stdout. Responses are scrubbed. `tools/call` requests are checked against the rules. Stdout carries
only protocol messages, and all diagnostics go to stderr or the log.

## Configuration

Airlock reads `airlock.yaml` from your user config directory (for example
`~/Library/Application Support/airlock/` on macOS). Use `--config PATH` to override it.
`examples/airlock.yaml` has a complete annotated example. A minimal file:

```yaml
ask_timeout: 30s
servers:
  github:
    command: npx
    args: ["-y", "@modelcontextprotocol/server-github"]
policy:
  rules:
    - name: no-prod-deploys
      tool: "deploy_*"
      args:
        - path: environment
          regex: "^prod"
      action: block
      reason: "production deploys are frozen"
```

Rules match on tool name and argument values. The first match wins, and your rules run before the
built-in defaults.

## Security model

- **Local only.** The dashboard binds to `127.0.0.1`. Proxy-to-dashboard calls use a shared token
  in your config directory, mode 0600. Browser requests must come from the local page.
- **Fail closed.** Malformed `tools/call` parameters are blocked. An approval that times out or
  whose dialog fails is a denial. Unparseable responses are scrubbed as raw text.
- **Your traffic log is sensitive.** `airlock.log` holds raw protocol traffic, including what you
  sent. It is created with mode 0600. Do not share it. The dashboard and the decision log never
  hold matched argument text.

## Known limits

- Redaction covers tool and resource responses. Requests from the client and server-initiated
  messages are not scrubbed yet. Client requests are written to the log as sent.
- Policy checks the arguments the client sends. It does not see what a tool actually does, so treat
  rules as guardrails, not a sandbox.
- The entropy scanner can flag long random identifiers. Named patterns are the reliable path.
- Auto-wrap has been run end to end on macOS only. Linux and Windows paths are covered by unit tests.
- Approval dialogs for Linux (zenity/kdialog) and Windows (PowerShell) are covered by fake-runner
  tests, not live runs.

## Development

```bash
go test -race -count=1 ./...
go vet ./...
npm --prefix web run typecheck
```

`CLAUDE.md` has the architecture, the stdio rules, and the roadmap.

## License

MIT. See [LICENSE](./LICENSE).
