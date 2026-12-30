<p align="center">
  <img src="assets/loomline-logo.svg" alt="loomline" width="128" height="128">
</p>

# loom-sandbox

[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](LICENSE)

English | [简体中文](README.zh-CN.md)

A standalone, fail-closed sandboxing suite for
[`loom-harness`](https://github.com/loomline/loom-harness). `loom-sandbox` is a
separate Rust workspace that plugs execution backends into `loom-harness` below
`Tool::execute`: sandboxed shell/task execution, sandboxed filesystem and search
backends, a local filtering network proxy with dynamic domain approval and
on-the-fly credential injection, and a thin CLI (`loom-sandbox`) wrapping
`loom-coding-agent`.

All isolation lives in this repository. `loom-policy` rule matching,
`allow_always` scoping, and the `loom-core` permission / TOCTOU contracts are
left untouched. Every failure path is fail-closed: an unavailable driver reports
`SandboxError::Unavailable` instead of silently falling back to unsandboxed host
execution.

## Repository layout

| Path | What it is |
| --- | --- |
| `crates/loom-sandbox-core` | `SandboxPolicy` (`SandboxMode`, `WorkspaceMountMode`, `NetworkPolicy`, `EnvPolicy`, `ResourceLimits`), the `SandboxDriver` trait, `SandboxHandle`, structured `SandboxError` (`[sandbox-denied:<kind>]`), per-session `AuditLog` (`<state_dir>/sandbox/<session_id>/audit.jsonl`), orphan-resource cleanup, and an in-memory mock driver |
| `crates/loom-sandbox-proxy` | Local HTTP/CONNECT + SOCKS5 filtering proxy bound to a session, `NetworkApprovalBroker` with `AllowOnce` / `AllowSession` / `Deny`, session-scoped CA (TLS MITM) and `CredentialStore` that swaps placeholder tokens for real credentials only for allowlisted hosts |
| `crates/loom-sandbox-os` | Native OS drivers: macOS Seatbelt (`sandbox-exec`, generated SBPL profile), Linux `bubblewrap` (`bwrap` with unshared pid/ipc/uts/net and a synthetic mount target registry with `flock`-guarded leases), and a fail-closed Windows stub |
| `crates/loom-sandbox-container` | `DockerDriver` (one container per session, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, read-only rootfs) and `OpenSandboxDriver` (interface-complete, currently reports `Unavailable`), `BindMount` / `IsolatedCopy` (APFS `clonefile` on macOS) / `Overlay` (Linux only) workspaces with 3-way `diff`/`apply`, plus `pause`/`resume` |
| `crates/loom-sandbox-loom` | `loom-harness` adapters: `SandboxShellBackend`, `SandboxTaskBackend`, `SandboxFsBackend`, `SandboxSearchBackend`, `DriverFsBackend`, `SandboxPermissionOverlay`, `SandboxApprovalRecorder`, `SandboxContributor` (`ExecutionContributor`), `/sandbox` command, and the TUI footer `UiDescriptor` |
| `crates/loom-sandbox-cli` | The `loom-sandbox` binary: `--sandbox-*` flag/config/env parsing, fail-closed driver resolution, single-command execution, and delegation to `loom-coding-agent` frontend with the sandbox contributor attached |
| `docs/design.md` | Full design and staged implementation record (Chinese) |
| `.github/workflows/ci.yml` | fmt / clippy / workspace tests on Linux and macOS |

## Platform support

| Driver | Platform | Status |
| --- | --- | --- |
| `seatbelt` | macOS | Implemented; generated SBPL profile, network denied unless routed through the session proxy |
| `bwrap` (`bubblewrap`) | Linux | Implemented; requires the `bwrap` binary, otherwise fail-closed |
| `docker` | macOS, Linux | Implemented; requires a working Docker daemon |
| `opensandbox` | all | Interface-complete placeholder; always returns `Unavailable` |
| Windows | Windows | Not implemented; every driver reports `Unavailable` |

`--sandbox-driver auto` probes in the order `seatbelt → bwrap → docker →
opensandbox` and fails closed with the collected reasons when none is usable. An
explicitly named driver is probed only; there is no fall-through.

## Quick start

```sh
# Build and test (needs a sibling loom-harness checkout, see Development)
cargo build
cargo test --workspace

# Health check (no arguments, stdin not a terminal): print the resolved
# driver/mode/mount/network/workspace instead of starting the agent
cargo run -p loom-sandbox-cli < /dev/null

# Run one command inside the sandbox (workspace-write, network denied)
cargo run -p loom-sandbox-cli -- ls -la .
cargo run -p loom-sandbox-cli --sandbox-mode ro -- cat README.md

# Allowlist one host and ask interactively about unknown hosts
cargo run -p loom-sandbox-cli \
  --sandbox-network allowlist \
  --sandbox-allow-domain api.example.com \
  --sandbox-dynamic-approval \
  -- curl https://api.example.com/

# Run the full coding agent with sandboxed tools attached
cargo run -p loom-sandbox-cli -- -p "Summarize the repository"
cargo run -p loom-sandbox-cli --sandbox-mode ro -- --app-server

# Explicit single-command unsandboxed escalation (never allow_always)
cargo run -p loom-sandbox-cli --sandbox-escalate --sandbox-confirm -- <cmd>
```

Invocation has two shapes:

- `loom-sandbox [--sandbox-* flags] [--] <command...>` — every argument after
  `--` (or all non-`--sandbox-*` arguments when `--` is absent) runs as one
  command through `SandboxShellBackend`.
- `loom-sandbox [--sandbox-* flags] <loom-coding-agent args...>` — any other
  invocation (TUI, REPL, `-p`, `--app-server`, `--help`, `--version`) is
  forwarded verbatim to `loom_coding_agent::frontend::cli::run_with` with the
  sandbox `ExecutionContributor` attached, so `/shell`, background tasks, file
  tools, and search all run inside the sandbox.

Exit codes: `0` on success, `1` for driver/execution failures, `2` for invalid
sandbox usage or configuration.

## CLI flags

| Flag | Meaning |
| --- | --- |
| `--sandbox-config <path>` | TOML config file (defaults to `./.loom-sandbox.toml` when present) |
| `--sandbox-driver <name>` | `auto` (default), `seatbelt`, `bwrap`, `docker`, `opensandbox` |
| `--sandbox-mode <mode>` | `ro` / `read-only`, `ws` / `workspace-write` (default), `off` / `danger-full-access` |
| `--sandbox-mount <mode>` | `bind` (default), `copy` / `isolated_copy`, `overlay` |
| `--sandbox-workspace <dir>` | Workspace root (defaults to the current directory) |
| `--sandbox-state-dir <dir>` | State directory for sessions, proxies, and audit logs (defaults to `$LOOM_STATE_DIR`, else `~/.loom/state`) |
| `--sandbox-network <mode>` | `deny` (default), `allow`, `allowlist` |
| `--sandbox-allow-domain <host>` | Repeatable static allowlist entry |
| `--sandbox-dynamic-approval [bool]` | Ask about unknown hosts instead of denying outright |
| `--sandbox-strict-permissions [bool]` | Use per-tool `default` approvals instead of the permissive `SandboxPermissionOverlay` |
| `--sandbox-escalate`, `--escalate` | Single-command unsandboxed escalation; requires `--confirm` |
| `--sandbox-confirm`, `--confirm` | Confirm `off`/`DangerFullAccess` or escalation |

Priority is CLI flag > config file > environment variable > default. Supported
environment variables: `SANDBOX_DRIVER`, `SANDBOX_MODE`, `SANDBOX_MOUNT`,
`SANDBOX_WORKSPACE`, `SANDBOX_STATE_DIR`, `SANDBOX_NETWORK`,
`SANDBOX_ALLOW_DOMAINS` (comma-separated), `SANDBOX_DYNAMIC_APPROVAL`,
`SANDBOX_STRICT_PERMISSIONS`, and `LOOM_STATE_DIR`.

`--sandbox-config` accepts an otherwise unknown-field-rejecting TOML file with a
single `[sandbox]` section:

```toml
[sandbox]
driver = "auto"
mode = "workspace-write"
mount_mode = "bind"
workspace = "."
state_dir = ".loom-state"
network = "allowlist"
allow_domains = ["api.example.com"]
dynamic_approval = true
strict_permissions = false

[[sandbox.credentials]]
env_var = "OPENAI_API_KEY"
placeholder = "loom_vault_placeholder_openai"
allowed_hosts = ["api.openai.com"]
```

`[[sandbox.credentials]]` bindings are loaded by the host proxy only; the
sandboxed process sees the placeholder token, never the real value.

## Security model

- **Fail-closed everywhere.** Missing kernel primitives, a missing `bwrap` or
  Docker daemon, an unconfigured driver, a denied path, a proxy approval timeout,
  or a missing `PermissionBroker` all return explicit errors. Nothing degrades to
  host execution.
- **Anchored at the tool boundary.** Isolation is applied inside the execution
  backends (`ShellBackend`, `FsBackend`, `SearchBackend`, `TaskBackend`), so
  `loom-policy` matching, dangerous-command heuristics, `allow_always` rules, and
  `loom-core` TOCTOU digest checks behave exactly as in `loom-harness`.
- **Filesystem.** `SandboxPolicy::workspace_default` denies reads of
  `/etc/shadow`, `/etc/sudoers`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`,
  `~/.loom/credentials.toml`, `~/.netrc`, `~/.git-credentials`, and denies writes
  to `<workspace>/.git`, `<workspace>/.loom`, `<workspace>/.env*`, and the host
  agent directories. `SandboxFsBackend` walks paths component by component with
  `openat(..., O_DIRECTORY | O_NOFOLLOW)` so symlinks cannot escape, and
  `SandboxSearchBackend` filters denied paths before traversal.
- **Environment and credentials.** Sandbox processes get a minimal allowlist
  (`PATH`, `HOME`, `LANG`, `TERM`, …). Variables matching `*_API_KEY`, `*_TOKEN`,
  `*_SECRET`, `*_PASSWORD`, `*_CREDENTIALS`, `AWS_*`, `GH_TOKEN`,
  `GITHUB_TOKEN`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, … are stripped. Real
  credentials stay in the host proxy and are substituted at request time.
- **Network.** Default is `deny`. With `allowlist`, unknown hosts are either
  denied or (with `dynamic_approval`) held pending a decision from
  `NetworkApprovalBroker`; non-interactive paths deny and record the decision.
  Responses that echo a real credential are redacted.
- **Structured denials.** Every policy denial renders as
  `[sandbox-denied:<kind>] <target>: <hint>` so the model and tests can
  distinguish a sandbox denial from a generic tool failure.
- **Escalation is single-use.** Unsandboxed escalation requires an explicit
  `--escalate --confirm` (or an approval prompt labeled `UNSANDBOXED`), and
  `SandboxApprovalRecorder` refuses to persist `allow_always` for it.
- **Auditing.** Every session writes `<state_dir>/sandbox/<session_id>/audit.jsonl`
  with secrets redacted before persistence; `/sandbox audit` reads only the
  current session. Orphaned temp directories, proxies, and containers left by a
  crashed process are reclaimed at startup.

## Using it from a loom-harness host

```rust
use std::sync::Arc;
use loom_sandbox_core::{NetworkPolicy, SandboxPolicy};
use loom_sandbox_loom::SandboxContributor;
use loom_sandbox_os::SeatbeltDriver;

let policy = SandboxPolicy::workspace_default("/path/to/workspace")
    .with_network(NetworkPolicy::Deny);
let contributor = Arc::new(SandboxContributor::new(
    Arc::new(SeatbeltDriver::new()),
    policy,
));
```

`SandboxContributor` (constructed from a live `SandboxDriver`, or with
`with_driver_factory` when one driver must be created per session) implements
the `loom-harness` session/execution contributor contracts: it installs the
sandboxed shell/task backends, the sandboxed filesystem and search backends, the
permission overlay, the `/sandbox` command, and the footer status descriptor for
the attached session. Hosts embed it through `CodingHostOptions` /
`EmbeddingBuilder` just like any other contributor. `SandboxSession` and its
`base_tools_config()` expose the same wiring for hosts that build their own tool
configuration.

`/sandbox` subcommands:

| Command | Effect |
| --- | --- |
| `/sandbox status` | Driver, mount mode, read/write paths, network policy, session domains, credential proxy state |
| `/sandbox mode <ro\|ws\|off>` | Switch mode for the session (requires confirmation, never `allow_always`) |
| `/sandbox net allow <domain>` / `revoke <domain>` / `list` | Manage the session-scoped domain allowlist |
| `/sandbox audit` | Show blocked paths, domains, and escalations for this session |
| `/sandbox diff` / `/sandbox apply` | Inspect and write back workspace changes in `IsolatedCopy` / `Overlay` mode |

The TUI footer renders `[sandbox: <driver> | <mode> | net:<policy> | blocked: <n>]`.

## Development

`loom-sandbox` depends on `loom-harness` crates. During development the
workspace resolves them from a sibling checkout (`../loom-harness/crates/...`).
CI checks out both repositories side by side:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Sandbox-specific tests are opt-in through environment variables:
`LOOM_SANDBOX_REQUIRE_BWRAP=1` (Linux, needs `bwrap`) and
`LOOM_SANDBOX_REQUIRE_DOCKER=1` (needs a running Docker daemon and a pulled
`debian:bookworm-slim` image). Without them the corresponding tests skip rather
than fail.

The workspace uses Rust edition 2024, resolver 3, and version `0.1.0`.

## License

MIT + No Capture License (MITNC-1.1), see [LICENSE](LICENSE). This is a
source-available license, not an OSI-approved open-source license.
