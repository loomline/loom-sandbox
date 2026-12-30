# 方案二完整设计方案：仓库外沙箱（`loom-sandbox`）

## 1. 架构定位与独立性

- **仓库形态**：独立 Rust workspace（`loom-sandbox`），位于 `loom-harness` 仓库之外，按需通过路径或 git 依赖引用 `loom-core`、`loom-tools`、`loom-tasks`、`loom-runtime`、`loom-ui-contract`、`loom-policy`、`loom-embed`、`loom-coding-agent`（暂不预引入未使用的 `loom-protocol` / `loom-session`）。开发期使用 `path = "../loom-harness/crates/..."` 联调，发布/合入前锁定 `git + rev`；与 `loom-harness` 保持一致，不单独强制 `rust-toolchain.toml` 版本分叉。
- **核心输出**：
  1. **可复用库 crate**：对外暴露 `SandboxSession` 及 `ShellBackend`、`FsBackend`、`SearchBackend`、`TaskBackend`、`PermissionOverlay`、`RuntimeCommandHandler` 与 `UiDescriptor` 提供者，供 `loom-coding-agent`、`loom-embed` 和未来 `loom-node` 远程 daemon 直接复用。
  2. **薄 CLI（`loom-sandbox`）**：包装 `loom-coding-agent`，默认注入沙箱后端、权限 overlay 与 `/sandbox` 控制命令，开箱即用。
- **不破坏 `loom-core` 权限与 TOCTOU 契约**：所有隔离均发生在 `Tool::execute` 之下的执行后端层，不通过 `before_tool_call` 改写 `command` 字符串，因此 `loom-policy` 规则匹配、危险命令启发式、`allow_always` 授权以及工具本身的 schema/diff/截断/超时渲染 100% 保持原样。**不修改 `loom-core::PermissionBroker` / `PermissionDecision`**；非工具类域名审批由 `loom-sandbox-proxy` 独立定义 `NetworkApprovalBroker` 并复用 harness 现有交互通道（`UserInputBroker` / `UiDocument`）。
- **与 `loom-harness` 的配合边界（面向所有衍生应用，不限于 `loom-coding-agent`）**：
  - 方案一前置能力（`FsBackend`/`ShellBackend`/`SearchBackend`/`TaskBackend`、`BaseToolsConfig`、`CodingHostOptions::with_tools_config/with_task_backend`、`/shell` 走 `shell_backend`、`PermissionOverlay`、`UiSlot::Footer`）已在 `loom-harness` 落地，可直接对接。
  - 面向所有 `loom-harness` 衍生应用（`loom-embed` 嵌入式应用、`loom-node` / `app-server` / ACP 宿主、以及 `loom-coding-agent` 薄 CLI）的通用可组合挂载契约在 `loom-sandbox` 完成仓库内闭环后由 `loom-harness` 侧补齐，包含两层：
    - **Layer 3a（`loom-runtime`，不依赖 `loom-tools`）**：可叠加 `RuntimeHooks`（顺序 `PermissionOverlay` 管道 + `Deny` 短路、合并 `HostUiDescriptorsProvider`、追加 `CommandSpec`、逆序 `AsyncShutdownHook` + `Drop` 兜底）、`ApprovalRecorderWrapper` 装饰链、异步 `SessionContributor::attach(&SessionAttachContext { workspace, state_dir, session_id, parent_session_id, interactive, user_input_slot })`（含子会话/subagent 默认继承与 fail-closed）。
    - **Layer 3b（`loom-embed`）& Layer 4（`loom-coding-agent`）**：在 `EmbeddingBuilder` 与 `CodingHostOptions` / `frontend::cli::run_with` / `LocalWorkspace` 暴露 `SessionContributor` 与执行后端装饰器（`&mut BaseToolsConfig`、`TaskBackend` 包装），使 `loom-sandbox-loom` 一次实现即可无缝接入所有衍生宿主。

---

## 2. Workspace Crate 拓扑

```text
loom-sandbox/
  crates/
    loom-sandbox-core/       # SandboxPolicy, SandboxDriver trait, AuditLog, fail-closed 错误类型
    loom-sandbox-proxy/      # 本地 HTTP/CONNECT + SOCKS5 过滤代理、动态域名审批、Credential Injection Proxy
    loom-sandbox-os/         # 本机 OS 驱动：macOS Seatbelt (SBPL)、Linux bwrap / Landlock+seccomp、Windows AppContainer
    loom-sandbox-container/  # 容器/微虚拟机驱动：Docker 驱动、OpenSandbox 驱动（Docker/K8s/Firecracker）、BindMount & IsolatedCopy/Overlay
    loom-sandbox-loom/       # loom-tools / loom-tasks / loom-runtime 适配层（4 大 Backend、PermissionOverlay、/sandbox 命令、UiDescriptor）
    loom-sandbox-cli/        # 薄 CLI 二进制（包装 loom-coding-agent，解析 --sandbox-* 参数与配置）
```

---

## 3. 核心策略模型与 `SandboxDriver` 抽象（`loom-sandbox-core`）

### 3.1 `SandboxPolicy`
```rust
pub struct SandboxPolicy {
    pub mode: SandboxMode,                  // ReadOnly | WorkspaceWrite | DangerFullAccess
    pub workspace_root: PathBuf,
    pub mount_mode: WorkspaceMountMode,     // BindMount | IsolatedCopy | Overlay
    pub extra_read_paths: Vec<PathBuf>,
    pub extra_write_paths: Vec<PathBuf>,
    pub deny_read_paths: Vec<PathBuf>,      // 默认含 ~/.ssh, ~/.aws, ~/.gnupg, ~/.config/gh, ~/.loom/credentials.toml
    pub deny_write_paths: Vec<PathBuf>,     // 默认含 <workspace>/.git, <workspace>/.loom, .env*
    pub network: NetworkPolicy,             // Deny | Allow | Allowlist { domains, dynamic_approval: bool }
    pub env: EnvPolicy,                     // 最小白名单 + 敏感 key 剥离 + CredentialBinding 列表
    pub limits: ResourceLimits,             // CPU / 内存 / 最大进程数 / 单命令输出与超时上限
}
```

### 3.2 `SandboxDriver` Trait、错误处理与生命周期（全链路 Fail-Closed）
- **强制 fail-closed**：驱动探测失败、内核特性缺失、Seatbelt/bwrap/Docker/OpenSandbox 不可用时，一律返回 `SandboxError::Unavailable`，**绝不静默降级回宿主机裸跑**。
- **`DangerFullAccess` 与 `/sandbox mode off` 语义**：`off` / `DangerFullAccess` 明确定义为宿主机直跑，但必须由用户显式声明并经确认（不允许 `allow_always`），全程写入审计日志；与“驱动不可用绝不静默降级”语义正交。
- **结构化拒绝错误**：`SandboxError::Denied { kind, path_or_host, hint }`，工具输出统一带固定前缀 `[sandbox-denied:<kind>]`，便于 LLM 识别与测试断言。
- **`SandboxHandle` 与驱动状态**：`SandboxHandle` 保持轻量不透明值类型（`session_id`、`driver_name`），驱动内部会话状态（临时目录、代理端口、容器 ID、进程组等）由各驱动按 `session_id` 内部维护。
- **生命周期接口**（按 `session_id` 独立隔离）：
  - `prepare_session(session_id, &SandboxPolicy) -> Result<SandboxHandle>`（由上游生成 `session_id` 后调用；`--resume` 旧会话时一律重建沙箱实例）
  - `exec(&SandboxHandle, ExecSpec, cancel, on_output) -> Result<ExecOutcome>`
  - `spawn_task(&SandboxHandle, TaskSpec) -> Result<TaskHandle>`
  - `fs_read / fs_write_atomic / fs_metadata / fs_search`
  - `pause(&SandboxHandle)` / `resume(&SandboxHandle)`（容器/Firecracker 支持内存与磁盘快照挂起恢复）
  - `diff_workspace(&SandboxHandle)` / `apply_workspace_diff(&SandboxHandle, filter)`（用于 `IsolatedCopy` / `Overlay` 模式显式回写宿主）
  - `destroy(&SandboxHandle)`（清理临时目录、进程组、容器/VM、本地代理端口与会话密钥）
  - **孤儿资源清理**：启动时按统一会话标记扫描并清理上次异常退出残留的孤儿临时目录、代理或容器资源。
- **`AuditLog` 持久化**：写入宿主注入的 `<state_dir>/sandbox/<session_id>/audit.jsonl`（库 crate 内不硬编码 `.loom`），落盘前完成敏感凭据脱敏；`/sandbox audit` 仅读取当前会话记录。

---

## 4. 双类驱动实现

### 4.1 本机 OS 驱动（`loom-sandbox-os`）
- **macOS Seatbelt**：
  - 动态生成 SBPL profile 并通过 `sandbox-exec -f <profile>` 启动命令与后台任务进程组。
  - 默认 `(deny default)`，仅开放系统只读库、workspace 读/写（按 `SandboxMode`）、显式排除 `.git`/`.loom` 写权限与敏感目录读权限；网络默认 `(deny network*)`，开启代理时仅允许 `(allow network-outbound (remote ip "localhost:<proxy_port>"))`。
- **Linux `bubblewrap` (`bwrap`) + Landlock / seccomp**：
  - 使用 `bwrap --unshare-pid --unshare-ipc --unshare-uts --die-with-parent`，网络隔离走 `--unshare-net`（开启代理时经 Unix domain socket 桥接至宿主过滤代理）。
  - 敏感路径（`~/.ssh` 等）以 `--tmpfs <dir> --remount-ro <dir>` 遮罩不可见且只读；`.git` 与 `.loom` 以 `--ro-bind` 挂载防写逃逸。
  - **Synthetic Mount Target 生命周期（`WorkspaceWrite` 下缺失路径的无残留保护）**：
    - 规划与执行分离：`plan_bwrap(policy, &registry_root)` 产出 `args` 与 `Vec<SyntheticMountTarget>`（定位首个不存在的路径组件，并校验所有可写祖先禁止 symlink）。`.git`、`.loom` 与所有缺失中间祖先目录按 `EmptyDirectory`（`--perms 555 --tmpfs <dest> --remount-ro <dest>`），其余缺失叶子路径按 `EmptyFile`（`--ro-bind /dev/null <dest>`）；`ReadOnly` 模式不生成 synthetic target。
    - 全局注册表与并发锁（`crates/loom-sandbox-os/src/mount_registry.rs`，Linux syscall 层 `#[cfg(target_os = "linux")]`，规划层跨平台可编译）：根目录 `<canonical(/tmp)>/loom-sandbox-bwrap-targets-<euid>/`（校验 `0700`、`uid == euid`、非 symlink），由 `lock` 文件 `flock` 保护获取与释放；采用路径 marker 目录（`<fnv1a64(path)>/<pid>-<unique_id>`）+ 对象 marker 目录（`object-<pdev>-<pino>-<dev>-<ino>/{name, <pid>-<unique_id>}`），使用 `<pid>-<unique_id>` 避免同宿主进程并发 `exec` 冲突，每个活跃租约持有 `File::lock()` 与 `parent_fd`/`leaf_fd`。
    - 共同持有与最后退出清理：并发借用者发现 `object_dir` 有活跃租约时同样记 **`owned = true`（共同持有）**，由**最后一个释放租约的 owner** 经 `pinned parent_fd` 校验 `(dev, ino)` 仍为空对象后 `unlinkat`；仅当路径是沙箱启动前宿主已存在的真实空对象（`preserves_pre_existing`）时才记 `owned = false` 且永不删除。崩溃残留通过死 PID / `try_lock()` 识别 stale 接管清理；失败时预留 `rollback_fd` 逆序回滚。
    - 进程退出后清理与注册表保护：`MountCleanupGuard` 挂在 `process.rs` 的子进程退出路径（先 `kill_group` + `wait()` 后清理，附 `Drop` 幂等兜底）；当 `registry_root` 位于 `workspace_root` 或 `extra_write_paths` 之下（如 `/tmp`）时，在可写 bind 之后追加只读遮罩防止沙箱内篡改 marker。
  - 无 `bwrap` 环境回退到 Landlock LSM + seccomp-bpf（同样 fail-closed，不支持则报错）。
- **Windows**：
  - 优先支持 AppContainer / Restricted Token + Job Object；当策略要求完整文件系统遮罩或域名代理而本机不满足时，fail-closed 并提示切换 Docker / OpenSandbox 驱动。
- **文件侧与搜索侧防绕过（`SandboxFsBackend` + `SandboxSearchBackend`）**：
  - 彻底杜绝早期 pi srt“只沙箱 bash、不管 read/write”的绕过漏洞。
  - 本地 `SandboxFsBackend` 在宿主进程内按目录 fd + `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` 逐段解析路径，严格执行与进程沙箱一致的 `deny_read_paths`、`deny_write_paths`（`.git`/`.loom`）与 `workspace_root` 禁闭；`SandboxSearchBackend` 在遍历前过滤所有被拒路径并拒绝跨边界 symlink。

### 4.2 容器 / 微虚拟机驱动（`loom-sandbox-container`）
- **Docker 驱动**：按 `session_id` 创建独立容器，drop all capabilities（`--cap-drop=ALL`）、`--security-opt=no-new-privileges`、只读根文件系统 + 受控 `/tmp` tmpfs；支持 `--network=none` 或经受控代理网络出口。
- **OpenSandbox 驱动**（对接 `OpenSandbox` API）：
  - 支持 Docker / Kubernetes / Firecracker micro-VM（毫秒级冷启 + pause/resume）。
  - 直接复用 OpenSandbox 原生 **Egress 出口策略**、**Credential Vault** 与文件/命令执行 API，通过 `SandboxDriver` 映射到 `ShellBackend` / `FsBackend` / `SearchBackend` / `TaskBackend`。
- **双模式工作区挂载与路径映射**：
  - **文件操作路径分工**：OS 驱动采用宿主侧 `SandboxFsBackend` + OS 进程沙箱双重防护；容器/VM 驱动的 `fs_*` 与 `fs_search` 全部经由 driver 执行，并采用统一的宿主路径 ↔ `/workspace` 映射规则。
  - `BindMount`（默认）：宿主 workspace 实时挂载至 `/workspace`，`.git` 与 `.loom` 叠加只读 bind-mount 遮罩。
  - `IsolatedCopy` / `Overlay`：macOS 无 `overlayfs`，统一采用 `IsolatedCopy`（优先 APFS `clonefile`）；`Overlay` 仅在 Linux 容器驱动声明支持，其余平台直接返回 `SandboxError::Unavailable`。
  - **`diff` / `apply` 语义**：`apply` 前必须执行 3-way base 比对，检测到宿主并发改动冲突即拒绝（不做强制合并）；回写走完整权限审批链且禁止 `allow_always`；`.git` 与 `.loom` 永不回写。

---

## 5. 网络过滤代理、动态审批与 Credential Injection Proxy（`loom-sandbox-proxy`）

1. **网络过滤代理**：
   - 本机 OS 驱动启动按 session 绑定的本地 HTTP/CONNECT + SOCKS5 代理（监听随机环回端口或 Unix socket），注入 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`。
   - 在 `loom-sandbox-proxy` 定义独立的 `NetworkApprovalBroker` trait（**不修改 `loom-core::PermissionBroker`**），返回三态结果：`AllowOnce` / `AllowSession` / `Deny`。接入 `loom-harness` 时复用 `UserInputBroker::request_user_input_with_options`（经 `CodingHostOptions::user_input_slot`）或 `UiDocument` 呈现审批界面。
   - 请求解析目标 `host:port`（拒绝直接 IP 绕过或按策略校验 DNS/SNI）：
     - 命中静态白名单或本会话已批准域名 → 放行；
     - 命中黑名单或 `NetworkPolicy::Deny` → 立即拒绝并记入审计日志；
     - 开启 `dynamic_approval` 且为未知域名 → **挂起代理连接**，向 `NetworkApprovalBroker` 提交结构化审批请求（携带目标域名、端口、发起命令上下文），支持 `AllowOnce`（仅本次连接）、`AllowSession`（加入本会话域名白名单）、`Deny`（拒绝连接）；
     - 审批超时、取消，或处于**非交互路径**（headless、ACP、无交互客户端的 app-server）时，一律 **fail-closed 拒绝并记入审计日志**，不提供默认放行。
2. **Credential Injection Proxy（零密钥入沙箱）**：
   - 子进程默认采用最小环境变量白名单（`PATH`/`HOME`/`LANG`/`TERM` 等），主动剥离 `*_API_KEY`、`*_TOKEN`、`*_SECRET`、`AWS_*`、`GH_TOKEN` 等敏感变量。
   - **真实凭据来源（与 `deny_read_paths` 不冲突）**：`deny_read_paths` 限制的是**沙箱内子进程**读取 `~/.loom/credentials.toml` 等文件；真实凭据仅由**宿主进程**按显式配置（如 `[sandbox.credentials]` 绑定指定的宿主 env 变量名或独立凭据文件，不默认透传全部宿主 env）加载到代理内存。
   - **HTTPS MITM 与会话级 CA**：在 CONNECT 隧道内替换认证 header 必须经过 TLS MITM。S3 实现**会话级临时 CA 生成与注入**（向沙箱注入 `SSL_CERT_FILE`、`NODE_EXTRA_CA_CERTS`、`CURL_CA_BUNDLE` 等变量）；对不信任会话 CA 的客户端工具直接 fail-closed 报错，不做静默降级。
   - 当沙箱内工具访问白名单匹配的认证服务时，代理将随机占位符 token（如 `loom_vault_placeholder_<rand>`）替换为真实凭据（header/Bearer/Basic），响应体中若意外回显真实凭据则自动脱敏。OpenSandbox 驱动下直接委托 OpenSandbox Credential Vault。

---

## 6. 与 `loom-policy` 协同、提权（Escalation）与宿主控制面（`loom-sandbox-loom`）

1. **分层协同（`SandboxPermissionOverlay`）**：
   - 沙箱与 `loom-policy` 保持解耦，但提供开箱即用的 `SandboxPermissionOverlay`：
     - 在 `WorkspaceWrite` + 非开放网络沙箱下，自动放行沙箱内常规读写与命令，避免高频弹窗干扰；
     - 仍保留对危险命令启发式、受保护路径及用户自定义 `deny`/`ask` 规则的拦截；
     - 用户可随时通过 CLI 参数或 `/sandbox` 切回严格 `default` 逐条审批模式。
2. **显式提权审批（Unsandboxed Escalation）**：
   - 命令在沙箱内因权限/只读/网络受限失败（如 `EPERM`/`EROFS`/代理拒绝）时，强制 fail-closed 返回带 `[sandbox-denied:<kind>]` 前缀的结构化拒绝信息，**绝不静默重试**。
   - 提权通过显式 `--escalate` 或受控提权入口发起（不破坏内置工具 schema）。`SandboxPermissionOverlay` 对提权请求强制返回 `Ask`，**并配合 `ApprovalRecorder::always_allow_unavailable_reason` 禁止持久化 `allow_always`**（完全绕过 scoped-rule 生成，仅允许单次批准），经宿主 `PermissionBroker` 弹出明确标注 `UNSANDBOXED` 的高危审批（展示完整命令、workdir 与原因）。
3. **宿主控制面、配置优先级与可观测性**：
   - **CLI 参数与配置优先级**：命令行参数（`--sandbox-*`）> 配置文件 `[sandbox]` > 环境变量。`--sandbox-driver auto` 按 `seatbelt → bwrap → docker → opensandbox` 顺序探测，全部不可用时 fail-closed；显式指定驱动不可用时直接 fail-closed，不顺延探测。
   - **TUI 状态栏描述符（`UiDescriptor`）**：footer 实时展示 `[sandbox: seatbelt | ws-write | net:deny | blocked: 2 (r:1 w:0 net:1)]`（合计与 `r/w/net` 分项计数）。
   - **`/sandbox` 斜杠命令**：通过 `loom_runtime::CommandRegistry` 与 `RuntimeCommandHandler` 注册；破坏性操作（`mode` / `apply` / `off`）必须经过 `UserInputBroker` 交互确认（或显式 `--confirm`），非交互路径 fail-closed：
     - `/sandbox status`：展示当前驱动、挂载模式、读写路径、网络策略、已放行域名、凭据代理状态。
     - `/sandbox mode <ro|ws|off>`：会话内切换只读/工作区可写/宿主直跑模式（需确认，禁 `allow_always`）。
     - `/sandbox net allow <domain>` / `revoke <domain>` / `list`：管理会话级域名白名单。
     - `/sandbox audit`：查看本次会话被拦截的路径、域名与提权记录。
     - `/sandbox diff` / `/sandbox apply`：`IsolatedCopy`/`Overlay` 模式下查看并回写工作区变更。

---

## 7. 实施拆分与安全验收矩阵

| 阶段 | 模块 | 核心交付 | 必过验收测试 |
|---|---|---|---|
| S1 | `loom-sandbox-core` + `loom-sandbox-loom` | `SandboxPolicy`、`SandboxDriver`、`SandboxFsBackend`（`openat` + `O_NOFOLLOW`）、`SandboxSearchBackend`、内存/Mock 驱动、与 `loom-embed` 集成 | symlink 逃逸拦截、`.git`/`.loom` 写阻断、`~/.ssh` 读阻断、fail-closed 不可用驱动拒绝 |
| S2 | `loom-sandbox-os` | macOS Seatbelt 驱动 + Linux `bwrap`/Landlock 驱动 + 进程组清理 + env 密钥剥离 | 实机验证 bash 无法读 `~/.ssh`、无法写 `.git/hooks`、无法读取宿主 `ANTHROPIC_API_KEY`、断网时无法外连 |
| S3 | `loom-sandbox-proxy` | 本地 HTTP/SOCKS 过滤代理、`NetworkApprovalBroker` 动态域名审批（接入 `UserInputBroker`/`UiDocument`）、TLS MITM + 会话 CA 注入的 Credential Injection Proxy | 静态白名单放行/拦截、未知域名挂起审批（一次/会话/拒绝/超时/非交互 fail-closed）、占位符替换且真实密钥不进沙箱 env |
| S4 | `loom-sandbox-container` | Docker 驱动 + OpenSandbox 驱动、`BindMount`（`.git`/`.loom` 只读遮罩）+ `IsolatedCopy`（macOS `clonefile`）/`Overlay`（Linux）3-way diff/apply、`session_id` 独立生命周期与 pause/resume | 容器内逃逸/能力降权验证、`IsolatedCopy` 修改不污染宿主且 `apply` 冲突拒绝与准确回写、OpenSandbox Egress 与 pause/resume 验证 |
| S5 | `loom-sandbox-cli` + 控制面 | `SandboxPermissionOverlay`、显式提权审批（含 `ApprovalRecorder` 禁 `allow_always`）、`/sandbox` 命令、TUI footer 状态描述符、薄 CLI 包装（`loom-harness` 补齐通用注入入口后对接 `loom-coding-agent`） | `/shell` (`!`) 与后台任务同走沙箱、`loom-policy` 规则匹配不受污染、提权审批不支持 `allow_always` |

### 7.1 平台优先级、验收方式与基线
- **平台优先级**：S2 本机实机验收 macOS Seatbelt，同步产出 Linux `bwrap` 代码并按 `#[cfg(target_os)]` 编写平台测试；Windows AppContainer 暂保留 fail-closed 桩，推迟至后续阶段。
- **CI 与实机矩阵**：新增 GitHub Actions CI（`cargo fmt --check`、`cargo clippy --all-targets -- -D warnings`、`cargo test --workspace`，覆盖 macOS + Linux 双矩阵）；需要真实 Docker / Linux 环境的测试按 `#[cfg(target_os)]` + 环境探测脚本组织，由本机或 CI 执行。
- **分阶段基线**：实施前先补齐各 crate 最小 smoke 测试使 `cargo test --workspace` 全绿，按 S1/S2 → S3 → S4 → S5 分阶段验收合并。
