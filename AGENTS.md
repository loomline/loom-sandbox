# loom-sandbox

External sandbox workspace for `loom-harness`. Provides composable execution
backends (`ShellBackend`, `FsBackend`, `SearchBackend`, `TaskBackend`), native
OS and container/micro-VM drivers, local network/credential filtering proxies,
and a thin CLI wrapper around `loom-coding-agent`.

## Architecture Rules

- Keep all sandbox logic strictly in this repository; never patch `loom-harness`
  with platform sandbox or container assumptions.
- All isolation happens below `Tool::execute` (via `loom-tools` / `loom-tasks`
  backends) so `loom-policy` matching, `allow_always` scoping, and `loom-core`
  TOCTOU digest checks remain untouched.
- Fail closed everywhere: driver initialization failure, unsupported platform
  primitives, proxy approval timeout, or missing `PermissionBroker` must return
  an explicit error and never fall back to unsandboxed host execution.
- See `docs/design.md` for the full architecture and implementation roadmap.

## Commands

```sh
cargo check --workspace
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```
