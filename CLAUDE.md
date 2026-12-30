# CLAUDE.md

Guidance for Claude Code (and other AI agents) working in this repository.

## Project overview

**airlock** is an open-source, local-first security gateway and permission firewall for the
Model Context Protocol (MCP). It sits between an MCP client (Claude Code, Cursor, ...) and one or
more downstream MCP servers, and:

1. **Proxies** JSON-RPC traffic (stdio now; SSE later).
2. **Scrubs secrets** from tool responses before they reach the LLM (DLP).
3. **Enforces policy** on `tools/call` requests: Allow, Block, or Ask the user.
4. **Shows live state** in a terminal dashboard.

Everything runs locally. There is no cloud component and no telemetry.

## Status / roadmap

| Stage | Package | Status |
|---|---|---|
| 1 | `internal/proxy` (stdio passthrough + traffic log) | **Done** |
| 1 | `internal/config` (`airlock.yaml`), `internal/jsonrpc` (classification) | **Done** |
| 2 | `internal/dlp` (named-pattern + Shannon entropy redaction, wired into the proxy) | **Done** |
| 3 | `internal/policy` (allow/block/ask rules, defaults, native approval dialog, gate) | **Done** |
| 4 | `internal/wrap` (`--auto-wrap` / `--unwrap` for Claude Desktop, Claude Code, Cursor) | **Done** |
| 5 | `internal/server` + `web/` (local dashboard: live SSE feed, approvals, status, simulation) | **Done** (web UI; the planned Bubbletea TUI was dropped) |
| later | SSE transport in `internal/proxy` | Not started |

Only implement the current stage unless the user asks otherwise. Placeholder packages exist so the
layout is fixed; do not fill them in early.

## Repository layout

```
cmd/airlock/          main: flags, config load, signal handling, wiring. No protocol logic.
internal/config/        airlock.yaml parsing, validation, server selection, AddServers (node-preserving edit)
internal/wrap/          --auto-wrap / --unwrap: client config discovery, rewrite, backups, restore
internal/jsonrpc/       JSON-RPC 2.0 message classification (read-only; never rewrites bytes)
internal/proxy/         downstream process lifecycle, forwarding, request/response correlation,
                        Filter hook, traffic logger
internal/dlp/           secret scrubbing of server -> client responses (patterns, entropy, Filter)
internal/policy/        allow/block/ask engine, default rules, approval dialog, proxy gate
internal/event/          Event record and Sink shared by proxy, policy and dashboard (no deps)
internal/server/         dashboard hub: events, metrics, approval waiters, SSE, HTTP, proxy client
web/                    Vite + React + TypeScript dashboard; embedded with -tags ui (embed_ui.go)
examples/               sample airlock.yaml
```

Dependency direction: `cmd` -> `proxy`, `config`. `proxy` -> `jsonrpc`. `dlp` and `policy` will sit
on the `proxy` message path through an interface the proxy calls. Do not make `jsonrpc` depend on
any other internal package.

## Configuration: `airlock.yaml`

Location: `airlock --config PATH`, or by default `<user config dir>/airlock/airlock.yaml`
(`~/Library/Application Support/airlock/` on macOS, `~/.config/airlock/` on Linux,
`%AppData%\airlock\` on Windows). Clients launch airlock from arbitrary working directories, so the
default is absolute and never relative to the cwd.

```yaml
log_file: airlock.log          # relative paths resolve against this file's directory
ask_timeout: 30s
policy: { ... }                # see Policy firewall
servers:                       # imported by --auto-wrap; clients select one with --server NAME
  github:
    command: npx
    args: ["-y", "@modelcontextprotocol/server-github"]
    # env and dir are optional. Client-side env stays in the client entry, not here.
```

`downstream:` (single server) still works, but only when `servers:` is empty.

`config.Parse` uses `yaml.v3` with `KnownFields(true)`. A misspelled key must fail, not be ignored.
An empty file is a valid config with no servers. `Server(name)` picks the one server when
`--server` is omitted, and errors when there are several.

## Auto-wrap / unwrap (`internal/wrap`)

- `airlock --auto-wrap` searches Claude Desktop (`claude_desktop_config.json`, per OS), Claude Code
  (`~/.claude.json`, top-level and `projects[*].mcpServers`, plus `./.mcp.json`), and Cursor
  (`~/.cursor/mcp.json`). Missing files are skipped.
- Each stdio server's `command`/`args` move into `airlock.yaml` under `servers:`. The client entry
  becomes `{command: <absolute airlock>, args: [--config <abs path>, --server <name>]}`, and all
  other keys (`env`, `type`, ...) stay as they were.
- **Idempotent:** an entry that is already wrapped is left alone. An entry wrapped with an old
  binary path is refreshed. A second run writes nothing and creates no backups.
- **Conflicts are never overwritten.** When `airlock.yaml` or an earlier client already defines the
  name with a different command, the entry stays unwrapped and the report says so.
- **Remote servers** (`url`, no `command`) are reported and skipped. Only stdio is proxied.
- **Backups:** before a client file changes, its original bytes go to
  `<file>.airlock-<YYYYMMDD-HHMMSS>-NN.bak`. Two-digit counters keep backups sorted in creation
  order, which the restore logic relies on. Backups are never deleted.
- **Writes are atomic** (temp file, then rename) and keep the original file mode. Client files are
  re-encoded with 2-space indent and sorted keys. Values are unchanged.
- **Unwrap** reverses the wrap entry by entry, from the `airlock.yaml` definitions. Edits made since
  auto-wrap are kept. If the reversed file equals the earliest backup, that backup is copied byte
  for byte. Before each write, the current file is backed up too.
- If a wrapped entry's name is missing from `airlock.yaml`, unwrap leaves it and reports it.

## Dashboard (`internal/server`, `web/`)

- `airlock ui` hosts the dashboard at `127.0.0.1:7432` and opens the browser. `--no-open` skips it.
- `airlock --server NAME --ui` makes a proxy publish events and approvals. If the port is free, the
  proxy hosts the hub. If another airlock already hosts it, the proxy connects as a client.
  Without `--ui`, a proxy never touches the dashboard.
- Only loopback addresses are accepted (`checkLoopback`). Non-loopback addresses are refused.
- Events: `ALLOWED` (with latency), `BLOCKED`, `ASKED` (opens a prompt, then a second `ASKED`
  with an outcome closes it), `REDACTED` (count only, never the secret). Events from the gate and
  the proxy go through one `event.Sink`.
- Approvals: `policy.Race(NativeApprover, dashboard)`. The first definitive answer wins. An
  approver that fails is ignored unless all fail. A timeout or cancel is a denial. The losing
  dialog is cancelled.
- Browser endpoints (`GET /api/events` SSE, `GET /api/status`, `POST /api/approve/{id}`,
  `POST /api/simulate`) require a loopback `Host` and `Origin`. POSTs also require
  `X-Airlock-UI: 1`, which a cross-site page cannot send without a preflight the server never
  grants. Proxy endpoints (`POST /api/ingest`, `POST /api/ask`) require `X-Airlock-Token`, which is
  compared in constant time. The token is `ui.token` in the user config directory, mode 0600.
- Simulation emits fake `REDACTED` and `BLOCKED` events marked `simulated`. It never touches a
  real call or a real prompt.
- The dashboard may show `preview` (the matched argument text), since the approver needs it. The
  traffic log never does: `Logger.Decision` strips it.
- The web build is optional. Without `-tags ui` the binary serves a placeholder page, so
  `go test ./...` never needs Node. Build it with
  `npm --prefix web install && npm --prefix web run build && go build -tags ui ./cmd/airlock`.
  `web/dist` and `web/node_modules` are git-ignored.

## MCP stdio transport rules (critical)

These are protocol requirements. Violating them breaks every MCP client.

1. **Framing:** stdio MCP is newline-delimited JSON. One JSON-RPC message per line, `\n`
   terminated. A message must not contain a raw newline.
2. **stdout is sacred.** The proxy's stdout carries only downstream stdout, byte for byte. Never
   `fmt.Println`, `log.Print` (default logger writes to stderr, which is also not allowed to go to
   stdout), debug prints, or banners to stdout. Diagnostics go to the log file or stderr.
3. **stderr is separate.** Downstream stderr is forwarded to the proxy's stderr (`Spec.Stderr`). It
   must never be merged into the protocol stream. MCP clients capture stderr as logs.
4. **Read with `ReadBytes('\n')`, not `bufio.Scanner`.** Scanner's default 64 KiB limit silently
   truncates or errors on large tool results. Real MCP payloads exceed that.
5. **Forward bytes unchanged in stage 1.** Invalid JSON is forwarded, not dropped or repaired. The
   proxy is transparent until DLP or policy is explicitly added. Classification
   (`internal/jsonrpc`) is for logs and future decisions only.
6. **Single writer per output stream.** Only the server-to-client goroutine writes to the client's
   stdout. Once policy can answer requests itself, all writes to the client must go through one
   mutex or one writer goroutine. Two goroutines writing interleaved lines corrupts the stream.
7. **Final line without `\n`:** forward it as-is, then close.
8. **Shutdown:** when the client closes stdin, close the downstream's stdin so it can exit. Wait for
   the downstream to exit and propagate its exit status.
9. **Signals:** SIGINT/SIGTERM cancel the context, which kills the downstream via
   `exec.CommandContext`.

### JSON-RPC 2.0 classification (`internal/jsonrpc`)

- request: `method` + non-null `id`
- notification: `method`, no `id`
- response: `id` (may be `null` for error responses) + `result` or `error`
- invalid: anything else, including wrong or missing `"jsonrpc":"2.0"`

Batch arrays (`[...]`) are not supported by MCP 2025-06-18 and are currently classified as invalid.
Do not treat that as a reason to drop them. Handle them explicitly when they matter.

### MCP-specific methods to know

- `initialize` / `notifications/initialized`: handshake; must pass through first.
- `tools/list` (response carries tool definitions; DLP may inspect), `tools/call` (request; the
  policy engine will gate it).
- Notifications have no `id` and get no response. Never block waiting for one.

## Policy firewall (`internal/policy`)

Wired in `cmd/airlock` as `proxy.Spec.Gate = policy.NewGate(engine, policy.NativeApprover{}, cfg.AskTimeout)`.

**Config** (`airlock.yaml`): `ask_timeout` (default `30s`) and `policy:` with `default`,
`include_defaults` (default true) and `rules`. Each rule has `name`, `tool` (glob) or `tool_regex`,
`args` (each `path` + RE2 `regex`), `action` (`allow`|`block`|`ask`) and `reason`. A rule applies
only when every condition matches. Rules are checked in order and the first match wins. User rules
come before the built-in defaults, so a user `allow` overrides a default. `path` is a dotted path
under `arguments`, or `*` for any string value at any depth. Non-string values match on their JSON
text. `config.Parse` compiles the policy, so a bad regex or unknown action fails at startup.

**Defaults** (`defaults.go`): `block-recursive-root-delete` (`rm -rf /`, `~`, `$HOME`) comes first, then
`ask-destructive-shell`, `ask-destructive-sql` (DROP, TRUNCATE, DELETE FROM) and `ask-git-force-push`.
Each has near-miss tests in `TestDefaultRules`. Add a default with a test for both sides.

**Scope:** only `tools/call` requests are evaluated. Other methods are allowed. A `tools/call` with
malformed params is blocked.

**Gate behaviour** (`gate.go`):
- `allow`: forwarded.
- `block`: never forwarded and never prompts.
- `ask`: the client stream pauses while the approval dialog runs. Only an explicit approval forwards.
  Deny, dialog error, and timeout all deny. The timeout is enforced by the context, and the dialog
  process is killed when it expires.
- A denied `tools/call` gets a **tool result** with `isError: true` and the text
  `Blocked by airlock: ...`, not a JSON-RPC protocol error. Notifications get no reply.
- Each decision is written to the traffic log as an `event: "policy"` line with `outcome`
  (`allowed`, `blocked`, `approved`, `denied`, `timeout`, `error`). Arguments are not included,
  apart from the matched preview shown in the dialog.

**Dialogs** (`approve.go`), with no Go dependencies:
- macOS: `osascript`. The text and timeout go in as argv, never spliced into the script. The
  default button is Deny and `giving up after` enforces the timeout. `gave up:true` is a denial.
- Linux: `zenity`, then `kdialog`. No display, or no dialog tool, is a denial with an error.
- Windows: PowerShell `MessageBox`, Yes = Approve, No = Deny. The text goes in environment
  variables. MessageBox has no timeout, so the context kills the process.
- The dialog gets no stdin, so it cannot read the protocol stream.
- There is no terminal fallback. Stdin is the protocol, so a prompt on stdin is not possible.

**Verified live on macOS:** `osascript` with `giving up after`, and the full binary with an `ask`
call that timed out and a `block` call. Not verified live: approve clicks (no UI automation), zenity,
kdialog, and PowerShell. Those paths are covered by fake-runner tests only.

## Secret scrubbing (`internal/dlp`)

Wired in `cmd/airlock` as `proxy.Spec.Filter = dlp.New().Filter`. Always on for now.

**What is scrubbed**
- `result` and `error` of responses to `tools/call` and `resources/read`.
- Responses whose request is unknown (fail closed).
- Lines that are not valid JSON-RPC, scrubbed as raw text (fail closed).
- Not yet scanned: requests and notifications from the server (for example
  `sampling/createMessage`, `notifications/message`), and responses to other methods such as
  `tools/list`, `prompts/get`. Widening scope is a deliberate decision, not a default.

**How**
- Named patterns in `patterns.go` (OpenAI, Anthropic, AWS, GitHub, Stripe, Slack, Google, private
  keys, bearer tokens, URL passwords, and `SECRET|TOKEN|PASSWORD|API_KEY=` assignments). Assignment
  rules redact only the value, so the key name stays readable.
- Entropy scanner in `entropy.go`: tokens of 20+ chars with both letters and digits and Shannon
  entropy >= 4.0 bits/char, or hex-only tokens of 32+ chars with entropy >= 3.0. Exempt: UUIDs,
  40- and 64-char hex (git SHA-1 and SHA-256 digests).
- Binary fields (`data` on `image`/`audio` content, `blob` on resources) get named patterns only,
  because base64 looks random.
- Replacement is `dlp.Marker` = `[REDACTED_BY_AIRLOCK]`. Markers are never redacted again.

**Message handling**
- The message is parsed, and only string values change. A message with no redaction is forwarded
  byte for byte. A redacted message is re-encoded, which alphabetises its keys and keeps the
  trailing newline. Values and structure are unchanged.
- The traffic log records the redacted version, so secrets are not copied into the log.

**Correlation:** the proxy records `id -> method` for client requests and passes the method to the
filter with each server response. Entries are removed when the response arrives. Entries for
requests that never get a response stay in memory. A cap is a known TODO.

**Adding a rule:** add it to `rules` in `patterns.go` with a unit test in `scrubber_test.go`, and
run the false-positive table (`TestNoFalsePositives`). Keep the more specific rule above the
generic one.

## Traffic log

- Format: JSON Lines, one object per message per direction:
  `{"ts","dir","kind","method","id","bytes","raw"}`. `dir` is `client->server` or `server->client`.
- Each message appears twice: once as it enters the proxy and once as it leaves the other side.
- The file is created with mode `0600`. **It contains raw protocol traffic, which can include
  secrets, file contents, and credentials.** Do not add log upload or sharing features. When DLP
  lands, redact before logging, not after.
- Logging errors are reported to stderr and never stop forwarding.

## Coding standards

- Go 1.27. Format with `gofmt`. Keep `go vet ./...` clean.
- Standard library first. The only third-party dependency now is `gopkg.in/yaml.v3`. Ask before
  adding another. Bubbletea is approved for stage 4 only.
- Errors: wrap with `%w` and lowercase, no trailing punctuation. Return errors; don't `log.Fatal`
  outside `main`.
- Packages: `internal/` only. Exported names need doc comments. Keep public surface minimal.
- No global mutable state. Pass dependencies (writers, loggers, specs) explicitly so tests can
  inject buffers.
- Concurrency: every goroutine has a clear owner and exit condition. Run tests with `-race`.
- No mock or fake data in production code. Test helpers are fine.
- Comments explain *why* (protocol constraints, ordering), not what the code does.

## Running and testing

```bash
# Build
go build -o airlock ./cmd/airlock

# Install: wrap the servers in local client configs (idempotent; keeps backups)
./airlock --auto-wrap
# Undo it
./airlock --unwrap

# Run one configured server as a proxy (what wrapped client entries run)
./airlock --config airlock.yaml --server github

# Local dashboard (with the web build embedded); --ui on a proxy publishes to it
npm --prefix web install && npm --prefix web run build
go build -tags ui -o airlock ./cmd/airlock
./airlock ui

# All tests, race detector on (required before any change is called done)
go test -race -count=1 ./...

# Vet and format check
go vet ./...
gofmt -l .
```

Tests spawn the test binary itself as a fake downstream server (`TestMain`, env
`MCP_GUARD_TEST_HELPER`). They do not need `npx` or network access. Keep it that way: tests must be
deterministic and offline.

Manual smoke test with `cat` as a passthrough server:

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
  | ./airlock -config <(printf 'downstream:\n  command: cat\n')
```

Stdout must equal the input, and stderr must be empty.

## Testing requirements

- Every change to `internal/proxy` must keep the byte-exact, stderr-separation, large-message, and
  exit-status tests passing.
- New protocol behaviour gets a test that proves stdout is unchanged. Use a fake downstream helper
  for this.
- Table-driven tests for parsing and classification.

## Known limitations

Stage 4 (auto-wrap):
- Server `args` are copied into `airlock.yaml`. A secret passed on the command line (for example a
  `--token` argument or a connection string with a password) therefore ends up in that file. Env
  values are not copied. Move secrets to `env` in the client entry when you can.
- Client files are read, changed, and written back. If a running client rewrites the same file in
  between (Claude Code updates `~/.claude.json` often), its change can be lost. Run `--auto-wrap`
  and `--unwrap` with the clients quit.
- Re-encoding sorts JSON keys. The values are unchanged, but the bytes differ until `--unwrap`
  restores the backup.
- If `airlock.yaml` is deleted, `--unwrap` cannot restore entries from the config. It reports them.
  The backups still hold the originals, so restore them by hand.
- Only Claude Desktop on macOS has been run end to end (HOME sandboxed). The Linux and Windows
  paths are unit-tested only.

Stage 5 (dashboard):
- A proxy that hosts the hub (the first `--ui` process to bind the port) takes the dashboard down
  when it exits, and the other proxies lose it. Run `airlock ui` for a dashboard that outlives them.
- Events are kept in memory only (last 500), so a page reload shows the recent window, not history.
  The traffic log has the full record.
- Events from a proxy are sent asynchronously and dropped when the queue is full (256). The traffic
  log still has them.
- A proxy without `--ui` only asks through the native dialog. Its prompts are not on the dashboard.
- The dashboard is not tested against a live browser approve click (no UI automation). The
  endpoints, guards and the SSE stream are tested with `httptest`, and the frontend is typechecked
  and built. The real page was only checked as served HTML.
- The approval modal shows the matched argument text, which can contain whatever the user sent.
  Only loopback can reach it, but anyone at the screen can read it.

Stage 1:

- If the client closes stdin but the downstream ignores EOF and never exits, `Run` blocks. A grace
  timeout plus kill is planned.
- The goroutine reading the client stays blocked until the client closes its stream after the
  downstream exits. This is harmless for the CLI but should be revisited for SSE or embedding.
- Client -> server messages are logged raw. DLP covers only server -> client responses, so a
  secret the user pastes into a tool argument is still written to the log. Redact inbound
  messages before logging next.
- Requests and notifications from the server are not scanned (see Secret scrubbing).
- The entropy scanner can false-positive on long random-looking identifiers. The named-pattern
  rules are the preferred path for known formats.
- The correlation table is unbounded if the server never answers a request.
- Policy inspects only `tools/call`. It does not gate `resources/read`, `prompts/get`, or
  server-initiated `sampling/createMessage`.
- Policy matches the arguments the client sent, not what the tool actually does. A tool that builds
  a destructive command from safe-looking arguments will not match. Treat rules as guardrails, not
  a sandbox.
- Windows MessageBox labels are Yes/No, so the dialog reads "Yes" for Approve.
- The module path is `github.com/jayhanphoon/airlock`. Use that path in every import.

## Git workflow

Per the user's global instructions:

1. Never commit or push to `main`.
2. Create a branch first: `git checkout -b feat/...` or `fix/...`.
3. Commit, then `git push -u origin <branch>`, then `gh pr create`.
4. Commit or push only when the user asks.

The repository is not initialised yet. Run `git init` only when the user asks for it.

## Working agreements

- Before adding a file, check whether an existing package can take the code. Stage 1 added only the
  packages the spec names, plus `internal/config` and `internal/jsonrpc`. Each of those is needed by
  the spec and shared with later stages.
- Keep changes scoped to the current roadmap stage. Ask before starting the next stage.
- When unsure about MCP protocol details, check the current spec (modelcontextprotocol.io) instead of
  relying on memory. Protocol versions change.
