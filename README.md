# whose

Whose port or socket is this? (`whose :3000`)

`whose` is a fast, unprivileged, Linux-first CLI for the case where several coding agents, in separate git worktrees, are all fighting over `:3000`. It tells you who owns a localhost port (repo, worktree, branch, process ancestry, supervisor or container, uptime, memory, TCP stats), lists outbound sockets with the same stats, and frees a port without blindly `SIGKILL`ing one child.

## Install

Prebuilt binaries for Linux (`x86_64` static musl / gnu, `aarch64` static musl) and macOS (`arm64`, `x86_64`) are published on [GitHub Releases](https://github.com/0atxl/whose/releases).

Or install from source:

```bash
cargo install --git https://github.com/0atxl/whose
# or from a local checkout
cargo install --path .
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
whose kill :3000            # SIGTERM the listener subtree, then SIGKILL if needed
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

`whose kill` signals the listener and its descendants, not the process group that launched it. It uses `killpg` only when the group leader is the listener or one of its descendants and every member of that group is inside that subtree. Ancestors (a shell or agent that shares the listener's process group) are never signaled. `--dry-run` prints the exact pids and changes nothing. `--tree` names that subtree scope; it is the default.

It polls sock_diag every 50 ms and escalates to `SIGKILL` only if the port is still in `LISTEN` after the grace period (default 2000 ms, `--grace-ms`).

It will not signal pid 1, its own process, an ancestor, its own process group, or the session leader process itself. Background servers spawned in a non-interactive shell that share the shell's process group or session ID are still freed safely by signaling only their subtree PIDs. Another user's process, and anything supervised by systemd, pm2, or `docker-proxy`, is reported with the clean stop command instead of a kill. Pass `--force` to signal those anyway (if a supervisor respawns the listener, `whose` reports the respawn). Databases and other shared daemons (`postgres`, `redis-server`, `sshd`, …) need `--yes`, or an interactive confirmation when stdin is a terminal.

Environment values shown next to a process are limited to `PORT`, `HOST`, `NODE_ENV`, `VIRTUAL_ENV`, `VITE_*`, `NEXT_*`, and `DATABASE_URL`. Secret-shaped keys (`_KEY`, `_SECRET`, `_TOKEN`, `_PASSWORD`, `_PASSWD`, `_PWD`, `_CREDENTIALS`, `_AUTH`, `_DSN`, `_BEARER`, `_JWT`, `_COOKIE`, plus `DATABASE_URL`), URL userinfo (`user:pass@`), command-line secret flags/assignments, and token-shaped arguments (`sk-`, `ghp_`, `xoxb-`, `AKIA`, JWTs, `Authorization: Bearer …`) are replaced with `<redacted>` across CLI, `--json`, kill reports, TUI, dashboard, and MCP unless `--show-secrets` is set.

### TUI keys

| Key | Action |
| --- | --- |
| `j` / `↓` | next row |
| `u` / `↑` | previous row |
| `/` | filter, `Esc` clears, `Enter` applies |
| `Enter` | toggle the detail pane |
| `o` | toggle outbound sockets |
| `k` then `y` | preview and SIGTERM the selected listener's subtree |
| `q` | quit |

### Session ledger (`whose run`)

`whose run -- <cmd...>` runs `<cmd>` as a child subreaper (`PR_SET_CHILD_SUBREAPER`), exports `WHOSE_SESSION=<id>`, forwards `SIGINT`/`SIGTERM`/`SIGHUP` and the child's exit code, and records a redacted JSONL session file (`0600` permissions) under `$XDG_STATE_HOME/whose/sessions/` (auto-pruned after 100 sessions or 30 days).

- By default, `whose run` does not inject proxy environment variables: it polls the session's own `/proc` subtree and `NETLINK_SOCK_DIAG` at ~30 ms to attribute open sockets (`cookie → pid`) and joins `SKNLGRP_INET*_DESTROY` multicast broadcasts by 64-bit socket cookie to capture exact final `tcp_info` byte counters.
- Pass `--proxy` to opt into a loopback HTTP/CONNECT proxy (`HTTP_PROXY`/`HTTPS_PROXY`, `NO_PROXY=localhost,127.0.0.1,::1`) for exact hostnames without TLS interception. Flows that ignore proxy env vars are still recorded via sock_diag and marked `bypassed_proxy: true`. (Tools like `egress-tap` and `Kilobat` take proxy-first or macOS-native approaches; `whose run` combines unprivileged Linux sock_diag telemetry with an opt-in CONNECT proxy.)
- On exit, `whose run` prints any surviving descendants, ports still held, their idle time, and the exact `whose kill` command — it never kills leftovers automatically.

### Dashboard

`whose serve` binds **127.0.0.1 only** and serves a single HTML page that polls `/api/topology`. Also available: `/api/ports`, `/api/outbound`.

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
src/mcp.rs      stdio JSON-RPC 2.0 (2026-07-28 stateless + legacy initialize)
src/cli.rs      clap
```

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
cargo test
cargo clippy --all-targets -- -D warnings
```

Integration tests on Linux cover ephemeral TCP and UDP listeners (pid, cmdline, cwd, inode), linked worktrees and cross-surface secret redaction (CLI, JSON, kill reports, dashboard, MCP), established socket `tcp_info` (`bytes_sent` and kernel `idle_ms` / `no_clients`), listener-subtree kills including non-interactive agent shells and session-leader refusal, `whose run` 100 ms connections + `--proxy` + subreaper leftovers, two-tier `whose sweep`, MCP `2026-07-28` and legacy stdio round trips, TUI `TestBackend` snapshots, and the loopback dashboard.
