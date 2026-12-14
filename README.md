# whose

Two coding agents start dev servers in different worktrees. One gets port 3000. Which one?

Run `whose :3000` to see the process, Git branch, worktree and launcher. Preview cleanup with `whose kill :3000 --dry-run` before stopping anything. On Linux, Whose reads kernel socket statistics without root or packet capture.

[Try the interactive preview](https://0atxl.github.io/whose/) · [Download the beta](https://github.com/0atxl/whose/releases/tag/v0.1.0-beta.1)

![Whose web dashboard showing a port 3000 listener and its worktree using sample data](site/whose-desktop-3000.png)

## Install

Prebuilt binaries for Linux (`x86_64` static musl / gnu, `aarch64` static musl) and macOS (`arm64`, `x86_64`) are published on [GitHub Releases](https://github.com/0atxl/whose/releases).

Or install from source:

```bash
cargo install --git https://github.com/0atxl/whose --tag v0.1.0-beta.1 --locked
# or from a local checkout
cargo install --path . --locked
```

Rust 1.88 or newer. The primary path is Linux. On macOS the same binary builds and shells out to `lsof` or `netstat`; it will not have `tcp_info`.

## Usage

```bash
whose :3000                 # who is listening, with ancestry and worktree
whose 3000                  # same
whose 3000-3010             # inclusive range
whose                       # listening sockets grouped by worktree
whose ls
whose ls --idle 30m         # listeners idle >= 30m (or no clients, up >= 30m)
whose outbound              # ESTABLISHED, SYN_SENT, CLOSE_WAIT, TIME_WAIT
whose outbound --pid 4242
whose outbound --proc node
whose kill :3000 --dry-run  # preview all listeners and descendants on this number
whose kill :3000            # stop the matching listener subtrees
whose free :3000 --yes      # alias of kill; --yes confirms shared daemons
whose run -- claude         # session ledger: spawned procs, ports, remotes, leftovers
whose run --proxy -- claude # opt-in loopback CONNECT proxy for exact hostnames (no TLS MITM)
whose session               # list recorded sessions
whose session latest --json # inspect a recorded session as JSON
whose sweep                 # dry-run leftover sweep (ended sessions + orphaned idle servers)
whose sweep --apply         # free leftover candidates using the kill safety policy
whose watch                 # live TUI (alias: whose tui)
whose serve --port 7070     # 127.0.0.1 dashboard
whose mcp                   # stdio MCP server
whose :3000 --json
```

`whose kill :3000` targets **all matching TCP and UDP listeners** on that number. Run `whose kill :3000 --dry-run` first to see the PIDs and any refusals. Each invocation checks the current listeners. The default scope (`--tree`) includes the listener and its descendants. Whose only signals a process group when its leader is in that subtree and the group matches the full set of targets.

After `SIGTERM`, Whose polls every 50 ms for up to 2000 ms (`--grace-ms`). On Linux it checks the original socket and process again before escalating to `SIGKILL`. A replacement socket on the same port does not trigger escalation. Only surviving members of the original subtree are eligible.

It will not signal pid 1, its own process, an ancestor, its own process group, or the session leader process itself. Background servers spawned in a non-interactive shell that share the shell's process group or session ID are still freed safely by signaling only their subtree PIDs. Another user's process, and anything supervised by systemd, pm2, or `docker-proxy`, is reported with the clean stop command instead of a kill. Pass `--force` to signal those anyway (if a supervisor respawns the listener, `whose` reports the respawn). Databases and other shared daemons (`postgres`, `redis-server`, `sshd`, …) need `--yes`, or an interactive confirmation when stdin is a terminal.

Environment values shown next to a process are limited to `PORT`, `HOST`, `NODE_ENV`, `VIRTUAL_ENV`, `VITE_*`, `NEXT_*`, and `DATABASE_URL`. Secret-shaped keys (`_KEY`, `_SECRET`, `_TOKEN`, `_PASSWORD`, `_PASSWD`, `_PWD`, `_CREDENTIALS`, `_AUTH`, `_DSN`, `_BEARER`, `_JWT`, `_COOKIE`, plus `DATABASE_URL`), URL userinfo (`user:pass@`), command-line secret flags/assignments, and token-shaped arguments (`sk-`, `ghp_`, `xoxb-`, `AKIA`, JWTs, `Authorization: Bearer …`) are replaced with `<redacted>` across CLI, `--json`, kill reports, TUI, dashboard, and MCP unless `--show-secrets` is set.

### Experimental native desktop (Linux)

Run `cargo run --locked --manifest-path desktop/Cargo.toml` to open the optional GPUI dashboard. Press **1–4** for ports, outbound connections, sessions and Sweep, **/** to search and **Enter** to toggle the inspector. See the [desktop guide](desktop/README.md) for build requirements and listener confirmation.

### TUI keys

`whose watch` opens **Ports**. Switch to **Outbound** for connections or **Sessions** for the local `whose run` ledger. Selection follows the socket or session through refreshes. At 112 columns or wider a worktree sidebar appears alongside the socket table. Use `--no-color` or set `NO_COLOR` for monochrome output.

Press `/` and type `:3000` for an exact port match. Combine terms to narrow the results, for example `repo:storefront proc:node launcher:codex`. Ports also accepts `port:3000`. Both socket views accept `pid:1234`, `repo:` and `proc:`. Try `state:established` on Outbound or `status:running` on Sessions.

Whose checks sockets about once a second and reloads sessions every five seconds while live. When space and kernel counters permit, the inspector charts up to 60 seconds of receive and send rates, plus round-trip time for outbound connections. Gaps indicate missing samples or counter resets. A replacement socket starts a new history.

| Key | Action |
| --- | --- |
| `Ctrl+P` or `?` | Search actions, then use `↑` / `↓` and `Enter` to choose |
| `1` / `2` / `3` | Open Ports, Outbound or Sessions |
| `Tab` / `Shift+Tab` | Cycle views forward or backward |
| `o` | Toggle between Ports and Outbound |
| `j` / `↓`, `u` / `↑` | Move down or up |
| `Home` / `End` | Jump to the first or last row |
| `/` | Filter as you type. `Ctrl+U` clears the input and `Enter` applies it |
| `w` or `←` / `→` | Search worktrees or cycle through them |
| `Space` | Fold or expand a worktree when the filter is clear |
| `Enter` | Expand or shrink the inspector, or open a folded worktree |
| `PgUp` / `PgDn` | Scroll expanded details |
| `Esc` | Dismiss a menu or clear the current filter, worktree selection or expanded view |
| `p` / `r` | Pause or resume live updates / refresh once |
| `k` | Preview the selected listener and its descendants on Ports |
| `↑` / `↓` during preview | Scroll the PID list |
| `y` / `n` or `Esc` during preview | Confirm / cancel |
| `q` or `Ctrl+C` | Quit. `Ctrl+C` works from any view |

Opening a menu or cleanup preview temporarily freezes updates. Preview requires live mode and a single identifiable listener, even if a filter hides other owners. Confirmation checks the socket, process start time, descendants and policy again. If they change, review the updated listener before retrying.

### Session ledger (`whose run`)

`whose run -- <cmd...>` runs `<cmd>` as a child subreaper (`PR_SET_CHILD_SUBREAPER`), exports `WHOSE_SESSION=<id>`, forwards `SIGINT`/`SIGTERM`/`SIGHUP` and the child's exit code, and records a redacted JSONL session file (`0600` permissions) under `$XDG_STATE_HOME/whose/sessions/` (auto-pruned after 100 sessions or 30 days).

- By default, `whose run` does not inject proxy environment variables: it polls the session's own `/proc` subtree and `NETLINK_SOCK_DIAG` at ~30 ms to attribute open sockets (`cookie → pid`) and joins `SKNLGRP_INET*_DESTROY` multicast broadcasts by 64-bit socket cookie to capture exact final `tcp_info` byte counters.
- Pass `--proxy` to opt into a loopback HTTP/CONNECT proxy (`HTTP_PROXY`/`HTTPS_PROXY`, `NO_PROXY=localhost,127.0.0.1,::1`) for exact hostnames without TLS interception. Flows that ignore proxy env vars are still recorded via sock_diag and marked `bypassed_proxy: true`. (Tools like `egress-tap` and `Kilobat` take proxy-first or macOS-native approaches; `whose run` combines unprivileged Linux sock_diag telemetry with an opt-in CONNECT proxy.)
- On exit, `whose run` lists surviving descendants, ports still held, their idle time and a `whose kill :PORT --dry-run` command. Leftovers keep running.

### Cleanup (`whose sweep`)

`whose sweep` previews candidates across **all** ended sessions and orphaned idle servers. `whose sweep --apply` checks each candidate again by PID, start time, protocol, address and socket inode. It skips shared port numbers, including a TCP listener and a UDP listener on the same number. It also skips changed or unverifiable listeners. The existing supervisor and shared-daemon checks apply.

### Dashboard

Run `whose serve` and open [127.0.0.1:7070](http://127.0.0.1:7070). The read-only dashboard binds to **127.0.0.1 only**. The binary includes the HTML, CSS, JavaScript and icons. Appearance follows the system by default. The sidebar theme control remembers Light or Graphite for that origin.

The process icon identifies the app or runtime. The launcher icon identifies the agent that started it. For example, Vite launched by Claude Code shows both icons. Unrecognized processes keep a generic symbol, and a lock indicates unavailable ownership information.

On Linux, Whose checks known desktop entries at startup for installed PNG icons in the configured GTK icon theme, `hicolor` and `pixmaps`. If a supported app has no usable PNG, Whose uses its bundled artwork. The dashboard needs no external icon service. See [icon sources and licenses](src/web/icons/NOTICE.txt), also available at `/icons/NOTICE.txt` while serving.

- **Ports** groups listeners by worktree. Press `/` to search and enter `:3000` for an exact port match. You can also search by process or branch and filter by launcher.
- **Inspector** shows ownership, command, traffic and related connections. Use the arrow keys to navigate, `Enter` to inspect and `i` to toggle details. On narrow screens, select a row to open details and press `Esc` to return.
- **Traffic** shows up to 60 seconds of received (RX) and sent (TX) bytes per second for a TCP listener with connected clients. Whose samples counters about once per second. The numbers show the latest rates while the curves animate through the measured interval. A pause, a missed update or a counter reset leaves a gap. Reduced motion switches to sample-by-sample updates.

  Hover or drag across the graph to see the nearest recorded timestamp and rates. With the graph focused, press `←` or `→` to step through samples, `Home` or `End` to jump to the first or last sample, and `Esc` to return to the live readout.
- **Outbound** shows the filtered and total connection counts. Enable `Show TIME_WAIT` in Filter to include those sockets.
- **Sessions** links recorded runs to matching live cleanup candidates. **Sweep** explains why a listener was flagged. The browser can copy preview commands. It cannot signal processes. Pausing or losing the connection hides cleanup previews until a fresh sample arrives.

The dashboard polls `GET /api/overview` once a second. Each response includes the topology, warnings, triage items, sessions and dry-run sweep candidates. Listener details and candidates share one socket snapshot. `GET /api/topology`, `GET /api/ports` and `GET /api/outbound` remain available. JSON process and owner records include `start_ticks`, listener summaries include `inode`, and sweep candidates include both plus a `shared` flag. Treat the process lifetime and socket binding together as the identity when comparing samples.

### MCP

`whose mcp` speaks JSON-RPC 2.0 on stdio (single requests and batches, newline and `Content-Length` framing). It supports both the stateless `2026-07-28` flow (`server/discover` plus per-request `_meta["io.modelcontextprotocol/protocolVersion"]`, no `initialize` required) and the legacy `initialize` handshake (`2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`). Every tool publishes MCP `annotations` (`readOnlyHint`/`destructiveHint`/`idempotentHint`), typed `inputSchema`/`outputSchema`, and returns both `content` and `structuredContent`. Tools:

| Tool | What it does |
| --- | --- |
| `whose_port` | Inspect one port or a range. `port` is a number or string. |
| `whose_list_ports` | Listening sockets grouped by worktree. |
| `whose_outbound_sockets` | Outbound sockets. Optional `pid`, `process`, `include_inbound`. |
| `whose_free_port` | Same subtree policy as `whose kill`. Returns a dry-run plan unless `yes` is true. Optional `dry_run`, `grace_ms`. Supervised/other-UID targets are refused unless `WHOSE_MCP_ALLOW_FORCE=1` is set on the server; secrets stay redacted unless `WHOSE_MCP_ALLOW_SECRETS=1` is set. |
| `whose_session` | List recorded `whose run` sessions or inspect one by `id` (or `"latest"`). |

```json
{ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": { "name": "example", "version": "0" } } }
{ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "whose_port", "arguments": { "port": 3000 } } }
```

## Privilege model

No root, no raw sockets, no packet capture, no setuid helper.

On Linux the socket table comes from `NETLINK_SOCK_DIAG` (`SOCK_DIAG_BY_FAMILY` for `AF_INET` and `AF_INET6`, TCP and UDP). Requesting `INET_DIAG_INFO` returns `struct tcp_info`, including `tcpi_rtt`, `tcpi_total_retrans`, `tcpi_bytes_acked`, `tcpi_bytes_received`, `tcpi_bytes_sent`, and `tcpi_last_data_sent`/`tcpi_last_data_recv` idle timestamps, for sockets in the caller's network namespace. An unprivileged user can read those counters; `ss -i` uses the same interface. Per-listener `idle_ms` is the minimum of `tcpi_last_data_sent` and `tcpi_last_data_recv` across accepted `ESTABLISHED`/`CLOSE_WAIT` sockets; listeners with zero clients report `no_clients` plus uptime rather than a fabricated idle time.

Ownership is a join on the socket inode. One pass over `/proc/<pid>/fd` builds `inode → pids` from `socket:[inode]` links. Command line, cwd, exe, start time, RSS, cgroup, and environ come from the same `/proc` tree. `/proc` entries we cannot read are skipped; the socket is still shown, with the uid from sock_diag and `owner_status` `unknown (no /proc access)`. Command lines and URL userinfo are redacted unless `--show-secrets`.

Git context walks up from the process cwd. A `.git` directory is the main worktree. A `.git` file (`gitdir: …`) is a linked worktree; the branch is read from that gitdir's `HEAD`, and the repo name comes from the common git directory (`commondir`).

Nothing in this tool shells out to `lsof` or `ss` on Linux unless sock_diag itself fails. The fallback parser exists so the crate builds on macOS and other targets.

## How this is positioned

| Tool | Unprivileged per-socket `tcp_info` (RTT / bytes / idle) | Repo & worktree | Safe free & cleanup | Session / outbound visibility |
| --- | --- | --- | --- | --- |
| **whose** | Yes, in-process via Linux `sock_diag` `INET_DIAG_INFO` (including other users' sockets) | Yes, from cwd (`.git` + `commondir`) | Listener subtree, `--dry-run`, supervisor/DB guards, `whose sweep` | `whose outbound` + `whose run` session ledger (opt-in `--proxy` CONNECT hostnames) |
| `ss` / `lsof` | `ss -i` has the counters; no project context | No | No | Raw socket dump |
| [Sonar](https://github.com/raskrebs/sonar) | No (shells out to `ss`/`lsof`; other users' ports need `sudo sonar list`) | Yes (`repo@worktree`, `sonar start --`) | Yes (`--tree`, `--dry-run`, 10 MCP tools) | No outbound host view |
| [portless](https://github.com/vercel-labs/portless) | Proxy router; does not inspect arbitrary ports | Named `.localhost` per worktree | `portless prune` for its own launched groups; MCP `2026-07-28` | Proxy routing |
| [ports](https://github.com/pyjeebz/ports) / [Porthaven](https://github.com/KirtiJha/porthaven) / [killport](https://github.com/jorka/killport) | No `tcp_info` (Porthaven infers idle via connections + CPU) | Yes, project/session grouping | Guarded stop/kill + MCP tools | No outbound sock_diag flow ledger |
| [egress-tap](https://github.com/canerinali/egress-tap) | No (proxy-based) | No | No | Local CONNECT proxy host:port + bytes per session |
| [Little Snitch for Linux](https://github.com/obdev/littlesnitch-linux) / [RustNet](https://github.com/domcyrus/rustnet) | Privileged (root eBPF daemon / packet capture capabilities) | No / limited | No | Full DPI / firewall / packet-level monitoring |

`whose` does not try to be a firewall or a routing proxy. Its lane is a single unprivileged Linux binary that joins kernel socket telemetry (`tcp_info` RTT, bytes, idle time) with worktree ownership, agent-safe cleanup, and per-session ledgers.

## Layout

```
src/netlink/    SOCK_DIAG_BY_FAMILY, destroy multicast, tcp_info parse, lsof/ss/netstat fallback
src/proc/       /proc stat, status, fd, cmdline, cwd, environ, cgroup, subtree scan
src/context/    ancestry, git worktree, cgroup/compose/pm2/systemd, env & argv redaction
src/kill/       listener-subtree SIGTERM → poll → SIGKILL, refusals, two-tier sweep
src/session/    whose run subreaper ledger, opt-in loopback CONNECT proxy, JSONL store
src/outbound/   outbound sockets, CLOSE_WAIT and wildcard warnings
src/tui/        ratatui dashboard
src/web/        axum loopback page
site/           standalone landing page
src/mcp.rs      stdio JSON-RPC 2.0 (2026-07-28 stateless + legacy initialize)
src/cli.rs      clap
```

To preview the [landing page](site/index.html), open `site/index.html` or run `python3 -m http.server 4173 --bind 127.0.0.1 --directory site` and visit [127.0.0.1:4173](http://127.0.0.1:4173/).

## Limitations

- **Other uids.** `tcp_info` is collected for every socket sock_diag returns. Mapping that socket to a pid needs `/proc/<pid>/fd`, which is often hidden for other users (`hidepid`, Yama ptrace scope). You still see the socket and the uid.
- **UDP diag is optional.** TCP always comes from sock_diag (`CONFIG_INET_TCP_DIAG`). UDP uses the same request, and when the kernel was built without `CONFIG_INET_UDP_DIAG` the UDP rows are filled from `/proc/net/udp` and `/proc/net/udp6` (address, state, uid, inode). UDP has no `tcp_info`.
- **Other network namespaces.** Containers with their own netns are invisible. On the host you usually see `docker-proxy`; `whose` reports that and the `docker stop` path instead of killing the proxy (it would respawn).
- **`idiag_inode` is 32-bit.** Inodes that do not fit are not representable in the classic inet_diag header.
- **`IPV6_V6ONLY` does not fit in the `u8` extension bitmask** (`INET_DIAG_SKV6ONLY` is bit 10). If the kernel includes the attribute we honor it. Otherwise a socket that appears in both the IPv4 and IPv6 dumps under one inode is treated as dual-stack.
- **Full `/proc` walk.** The sock_diag dump itself is the fast part (the target is a few milliseconds). Walking every process fd table is what dominates on a machine with a huge process list, and the 50 ms kill poll uses sock_diag only so it does not repeat that walk.
- **Listener subtree kill.** `SIGTERM` goes to the listener and its descendants (children-first), never to ancestors that happen to share its process group. `killpg` is used only when the group leader is inside that subtree and every member of the group is too.
- **Same-cgroup containers.** Compose / docker attribution is shown even when `whose` is inside the same container. Kill is allowed there, because the process will not be respawned by the runtime just because it shares a cgroup. systemd, pm2, and `docker-proxy` still block without `--force`.
- **macOS.** No `tcp_info`. Addresses and pids come from `lsof -F` or `netstat`.

## Tests

```bash
cargo fmt --check
cargo test
cargo clippy --all-targets -- -D warnings
```

For the optional browser checks, make the Playwright package available to Node and install its Chromium browser or set `CHROMIUM_PATH` to an existing Chromium executable.

```bash
cargo build
node tests/dashboard.cjs
```

On Linux the checks first inspect the dashboard's own ephemeral listener and verify the CLI dry run. Interaction tests use synthetic data. Set `WHOSE_SCREENSHOTS` to an existing directory to save the fixture screenshots.

Integration tests on Linux cover ephemeral TCP and UDP listeners (pid, cmdline, cwd, inode), linked worktrees and cross-surface secret redaction (CLI, JSON, kill reports, dashboard, MCP), established socket `tcp_info` (`bytes_sent` and kernel `idle_ms` / `no_clients`), listener-subtree kills including non-interactive agent shells and session-leader refusal, `whose run` 100 ms connections + `--proxy` + subreaper leftovers, two-tier `whose sweep`, MCP `2026-07-28` and legacy stdio round trips, TUI `TestBackend` snapshots, and the loopback dashboard.
