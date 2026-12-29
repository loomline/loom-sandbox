# loom-sandbox

Standalone sandboxing suite for `loom-harness`.

## Workspace Layout

- `crates/loom-sandbox-core`: `SandboxPolicy`, `SandboxDriver` trait, fail-closed errors, and audit records.
- `crates/loom-sandbox-proxy`: local HTTP/CONNECT + SOCKS5 filtering proxy, dynamic domain approval, and Credential Injection Proxy.
- `crates/loom-sandbox-os`: native OS drivers (macOS Seatbelt, Linux `bubblewrap`/Landlock, Windows AppContainer).
- `crates/loom-sandbox-container`: Docker and OpenSandbox (Docker/K8s/Firecracker) drivers with `BindMount` and `IsolatedCopy`/`Overlay` support.
- `crates/loom-sandbox-loom`: `loom-tools` / `loom-tasks` / `loom-runtime` adapters (`ShellBackend`, `FsBackend`, `SearchBackend`, `TaskBackend`, `SandboxPermissionOverlay`, `/sandbox` command, TUI `UiDescriptor`).
- `crates/loom-sandbox-cli`: thin CLI wrapper over `loom-coding-agent`.

See [docs/design.md](docs/design.md) for the complete architecture and staged implementation plan.
