<p align="center">
  <img src="assets/loomline-logo.svg" alt="loomline" width="128" height="128">
</p>

# loom-sandbox

[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](LICENSE)

[English](README.md) | 简体中文

面向 [`loom-harness`](https://github.com/loomline/loom-harness) 的独立、全链路
fail-closed 沙箱套件。`loom-sandbox` 是一个独立的 Rust workspace，把执行后端挂载到
`loom-harness` 中 `Tool::execute` 之下的位置：沙箱化的命令/任务执行、沙箱化的文件
与搜索后端、带动态域名审批与实时凭据注入的本地过滤代理，以及包装
`loom-coding-agent` 的薄 CLI（`loom-sandbox`）。

所有隔离逻辑都留在这个仓库里。`loom-policy` 的规则匹配、`allow_always` 作用域、
以及 `loom-core` 的权限与 TOCTOU 契约保持不变。任何失败路径都 fail-closed：驱动
不可用时返回 `SandboxError::Unavailable`，绝不静默降级为宿主机裸跑。

## 仓库结构

| 路径 | 内容 |
| --- | --- |
| `crates/loom-sandbox-core` | `SandboxPolicy`（`SandboxMode`、`WorkspaceMountMode`、`NetworkPolicy`、`EnvPolicy`、`ResourceLimits`）、`SandboxDriver` trait、`SandboxHandle`、结构化 `SandboxError`（`[sandbox-denied:<kind>]`）、按会话持久化的 `AuditLog`（`<state_dir>/sandbox/<session_id>/audit.jsonl`）、孤儿资源清理，以及内存 Mock 驱动 |
| `crates/loom-sandbox-proxy` | 绑定到会话的本地 HTTP/CONNECT + SOCKS5 过滤代理、`NetworkApprovalBroker`（`AllowOnce` / `AllowSession` / `Deny`）、会话级 CA（TLS MITM）与 `CredentialStore`（仅对白名单主机把占位符替换为真实凭据） |
| `crates/loom-sandbox-os` | 本机 OS 驱动：macOS Seatbelt（`sandbox-exec` + 动态生成 SBPL profile）、Linux `bubblewrap`（`bwrap` 隔离 pid/ipc/uts/net，并带 `flock` 保护的合成挂载目标注册表）、以及 fail-closed 的 Windows 桩 |
| `crates/loom-sandbox-container` | `DockerDriver`（每会话一个容器，`--cap-drop=ALL`、`--security-opt=no-new-privileges`、只读根文件系统）与 `OpenSandboxDriver`（接口完整，当前一律返回 `Unavailable`）、`BindMount` / `IsolatedCopy`（macOS 走 APFS `clonefile`）/ `Overlay`（仅 Linux）工作区模式，带 3-way `diff`/`apply` 以及 `pause`/`resume` |
| `crates/loom-sandbox-loom` | `loom-harness` 适配层：`SandboxShellBackend`、`SandboxTaskBackend`、`SandboxFsBackend`、`SandboxSearchBackend`、`DriverFsBackend`、`SandboxPermissionOverlay`、`SandboxApprovalRecorder`、`SandboxContributor`（`ExecutionContributor`）、`/sandbox` 命令与 TUI footer 的 `UiDescriptor` |
| `crates/loom-sandbox-cli` | `loom-sandbox` 二进制：`--sandbox-*` 参数/配置/环境变量解析、fail-closed 驱动解析、单命令执行，以及挂载沙箱 contributor 后委托给 `loom-coding-agent` 前端 |
| `docs/design.md` | 完整设计方案与分阶段实施记录 |
| `.github/workflows/ci.yml` | Linux 与 macOS 上的 fmt / clippy / workspace 测试 |

## 平台支持

| 驱动 | 平台 | 状态 |
| --- | --- | --- |
| `seatbelt` | macOS | 已实现：动态生成 SBPL profile，未走会话代理时网络一律拒绝 |
| `bwrap`（`bubblewrap`） | Linux | 已实现：需要 `bwrap` 可执行文件，否则 fail-closed |
| `docker` | macOS、Linux | 已实现：需要可用的 Docker daemon |
| `opensandbox` | 全平台 | 接口完整、暂为占位实现：总是返回 `Unavailable` |
| Windows | Windows | 未实现：所有驱动都返回 `Unavailable` |

`--sandbox-driver auto` 按 `seatbelt → bwrap → docker → opensandbox` 顺序探测，
全部不可用时把各个失败原因汇总后 fail-closed。显式指定驱动时只探测该驱动，不做
顺延。

## 快速开始

```sh
# 构建与测试（需要同级的 loom-harness 检出，见"开发"）
cargo build
cargo test --workspace

# 健康检查（无参数且 stdin 不是终端）：打印解析出的驱动/模式/挂载/网络/工作区，
# 而不是启动 agent
cargo run -p loom-sandbox-cli < /dev/null

# 在沙箱里跑一条命令（工作区可写、拒绝网络）
cargo run -p loom-sandbox-cli -- ls -la .
cargo run -p loom-sandbox-cli --sandbox-mode ro -- cat README.md

# 白名单放行一个主机，并对未知主机交互式审批
cargo run -p loom-sandbox-cli \
  --sandbox-network allowlist \
  --sandbox-allow-domain api.example.com \
  --sandbox-dynamic-approval \
  -- curl https://api.example.com/

# 带着沙箱工具跑完整的 coding agent
cargo run -p loom-sandbox-cli -- -p "总结一下这个仓库"
cargo run -p loom-sandbox-cli --sandbox-mode ro -- --app-server

# 显式单命令提权到宿主机（绝不支持 allow_always）
cargo run -p loom-sandbox-cli --sandbox-escalate --sandbox-confirm -- <cmd>
```

两种调用形态：

- `loom-sandbox [--sandbox-* flags] [--] <command...>`：`--` 之后的全部参数（或未
  出现 `--` 时所有非 `--sandbox-*` 参数）作为一条命令经 `SandboxShellBackend`
  执行。
- `loom-sandbox [--sandbox-* flags] <loom-coding-agent args...>`：其他调用（TUI、
  REPL、`-p`、`--app-server`、`--help`、`--version`）原样转发给
  `loom_coding_agent::frontend::cli::run_with`，并挂载沙箱
  `ExecutionContributor`，因此 `/shell`、后台任务、文件工具与搜索都在沙箱内运行。

退出码：成功 `0`；驱动/执行失败 `1`；沙箱用法或配置非法 `2`。

## 命令行参数

| 参数 | 含义 |
| --- | --- |
| `--sandbox-config <path>` | TOML 配置文件（默认在存在时读取 `./.loom-sandbox.toml`） |
| `--sandbox-driver <name>` | `auto`（默认）、`seatbelt`、`bwrap`、`docker`、`opensandbox` |
| `--sandbox-mode <mode>` | `ro` / `read-only`、`ws` / `workspace-write`（默认）、`off` / `danger-full-access` |
| `--sandbox-mount <mode>` | `bind`（默认）、`copy` / `isolated_copy`、`overlay` |
| `--sandbox-workspace <dir>` | 工作区根目录（默认当前目录） |
| `--sandbox-state-dir <dir>` | 会话、代理与审计日志的状态目录（默认 `$LOOM_STATE_DIR`，否则 `~/.loom/state`） |
| `--sandbox-network <mode>` | `deny`（默认）、`allow`、`allowlist` |
| `--sandbox-allow-domain <host>` | 可重复的静态白名单条目 |
| `--sandbox-dynamic-approval [bool]` | 对未知主机发起审批，而不是直接拒绝 |
| `--sandbox-strict-permissions [bool]` | 使用逐工具 `default` 审批，而非宽松的 `SandboxPermissionOverlay` |
| `--sandbox-escalate`、`--escalate` | 单命令提权到宿主机；必须搭配 `--confirm` |
| `--sandbox-confirm`、`--confirm` | 确认 `off`/`DangerFullAccess` 或提权 |

优先级：命令行参数 > 配置文件 > 环境变量 > 默认值。支持的环境变量：
`SANDBOX_DRIVER`、`SANDBOX_MODE`、`SANDBOX_MOUNT`、`SANDBOX_WORKSPACE`、
`SANDBOX_STATE_DIR`、`SANDBOX_NETWORK`、`SANDBOX_ALLOW_DOMAINS`（逗号分隔）、
`SANDBOX_DYNAMIC_APPROVAL`、`SANDBOX_STRICT_PERMISSIONS`、`LOOM_STATE_DIR`。

`--sandbox-config` 接受只含一个 `[sandbox]` 段、且拒绝未知字段的 TOML 文件：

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

`[[sandbox.credentials]]` 绑定只由宿主代理加载；沙箱内进程看到的始终是占位符，而
不是真实凭据。

## 安全模型

- **全链路 fail-closed。** 内核特性缺失、缺少 `bwrap` 或 Docker daemon、驱动未配置、
  路径被拒、代理审批超时、缺少 `PermissionBroker`，都会返回明确错误，不会降级为宿主
  机执行。
- **锚定在工具边界。** 隔离发生在执行后端内部（`ShellBackend`、`FsBackend`、
  `SearchBackend`、`TaskBackend`），因此 `loom-policy` 规则匹配、危险命令启发式、
  `allow_always` 规则与 `loom-core` 的 TOCTOU 摘要校验与 `loom-harness` 完全一致。
- **文件系统。** `SandboxPolicy::workspace_default` 拒绝读取 `/etc/shadow`、
  `/etc/sudoers`、`~/.ssh`、`~/.aws`、`~/.gnupg`、`~/.config/gh`、
  `~/.loom/credentials.toml`、`~/.netrc`、`~/.git-credentials`，拒绝写入
  `<workspace>/.git`、`<workspace>/.loom`、`<workspace>/.env*` 以及宿主 agent 目录。
  `SandboxFsBackend` 以 `openat(..., O_DIRECTORY | O_NOFOLLOW)` 逐段解析路径，杜
  绝符号链接外逃；`SandboxSearchBackend` 在遍历前过滤被拒路径。
- **环境变量与凭据。** 沙箱子进程只拿到最小白名单（`PATH`、`HOME`、`LANG`、
  `TERM` 等）。匹配 `*_API_KEY`、`*_TOKEN`、`*_SECRET`、`*_PASSWORD`、
  `*_CREDENTIALS`、`AWS_*`、`GH_TOKEN`、`GITHUB_TOKEN`、`ANTHROPIC_API_KEY`、
  `OPENAI_API_KEY` 等的变量一律剥离。真实凭据只保存在宿主代理里，在请求时替换。
- **网络。** 默认 `deny`。在 `allowlist` 下，未知主机要么直接拒绝，要么（开启
  `dynamic_approval` 时）挂起等待 `NetworkApprovalBroker` 决策；非交互路径直接拒
  绝并记录。若响应体回显真实凭据，会被自动脱敏。
- **结构化拒绝。** 每次策略拒绝都以 `[sandbox-denied:<kind>] <target>: <hint>`
  呈现，便于模型与测试区分沙箱拒绝和普通工具失败。
- **提权一次性。** 提权必须显式 `--escalate --confirm`（或带 `UNSANDBOXED` 标注的
  审批弹窗），且 `SandboxApprovalRecorder` 拒绝对其持久化 `allow_always`。
- **审计。** 每个会话都会写 `<state_dir>/sandbox/<session_id>/audit.jsonl`，落盘前
  完成脱敏；`/sandbox audit` 只读取当前会话。进程异常退出残留的临时目录、代理与容
  器会在启动时回收。

## 从 loom-harness 宿主接入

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

`SandboxContributor`（可用一个现成的 `SandboxDriver` 构造，或在需要按会话创建驱动时
使用 `with_driver_factory`）实现 `loom-harness` 的会话/执行 contributor 契约：为被
挂载的会话安装沙箱化的 shell/任务后端、沙箱化的文件与搜索后端、权限 overlay、
`/sandbox` 命令以及 footer 状态描述符。宿主通过 `CodingHostOptions` /
`EmbeddingBuilder` 像挂载其他 contributor 一样挂载它。自建工具配置的宿主可以直接用
`SandboxSession` 及其 `base_tools_config()`。

`/sandbox` 子命令：

| 命令 | 作用 |
| --- | --- |
| `/sandbox status` | 驱动、挂载模式、读写路径、网络策略、会话域名、凭据代理状态 |
| `/sandbox mode <ro\|ws\|off>` | 会话内切换模式（需要确认，绝不支持 `allow_always`） |
| `/sandbox net allow <domain>` / `revoke <domain>` / `list` | 管理会话级域名白名单 |
| `/sandbox audit` | 查看本会话被拦截的路径、域名与提权记录 |
| `/sandbox diff` / `/sandbox apply` | 在 `IsolatedCopy` / `Overlay` 模式下查看并回写工作区变更 |

TUI footer 渲染为 `[sandbox: <driver> | <mode> | net:<policy> | blocked: <n>]`。

## 开发

`loom-sandbox` 依赖 `loom-harness` 的 crate。开发期从同级检出解析
（`../loom-harness/crates/...`）。CI 会把两个仓库并排检出一并构建：

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

部分测试通过环境变量开启：`LOOM_SANDBOX_REQUIRE_BWRAP=1`（Linux，需要 `bwrap`）与
`LOOM_SANDBOX_REQUIRE_DOCKER=1`（需要可用的 Docker daemon 与已拉取的
`debian:bookworm-slim` 镜像）。未设置时这些测试会跳过而不是失败。

工作区使用 Rust edition 2024、resolver 3，版本 `0.1.0`。

## 许可

MIT + No Capture License（MITNC-1.1），见 [LICENSE](LICENSE)。这是源码可见许可，
不是 OSI 认可的开源许可。
