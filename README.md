# AgentGuard

跨平台（Windows / macOS / Linux）的 **AI Agent 运行时安全守护进程**。以用户态 daemon 的形态，在**不改造任何 AI IDE / Agent** 的前提下，统一为它们提供运行时防护：进程发现、LLM 流量拦截、授权、内容护栏（DLP）、审计与沙箱。

对标云端 AgentKit 的安全面，但**本地自托管**、单二进制交付。除可逆脱敏所用的纯 Go SQLite（`modernc.org/sqlite`，**无 cgo / gcc 依赖**）外，其余能力均基于 Go 标准库实现。

## 设计定位（分层现实）

- 采用**用户态进程发现 + 本地拦截代理**，这是既通用又能真正跑起来的跨平台形态。
- 内核级 EDR（Windows minifilter / Linux eBPF / macOS EndpointSecurity）需要签名与特权、无法在此便携实现，**不在本项目范围**——本项目定位为"Agent 运行时内部"安全，与端侧 EDR/DLP（如飞连 / 思睿嘉得）在 OS 层的能力是**互补叠加**关系。

## 安全能力（六大模块）

| 模块 | 包 | 能力 |
|------|-----|------|
| 进程发现 | `internal/discovery` | 跨平台识别 Cursor / Trae / VS Code / Claude Code / Ollama 等 AI IDE / Agent 进程 |
| 拦截代理 | `internal/proxy` | 本地 HTTP 转发 + HTTPS TLS-MITM（本地 CA 动态签发叶证书），拦截去往 LLM 端点的**请求与响应双向**流量；SSE 流式响应透传，非流式响应缓冲后检测；端口→PID 归因带 3s TTL 缓存 |
| 内容护栏 | `internal/guardrails` | PII / 密钥 DLP + 提示注入（中英双语）检测，支持脱敏 / 阻断；**请求方向与响应方向均执行** |
| 文件/图片检查 | `internal/fileinspect` `internal/llm` | 识别上传附件类型：文本直接扫描；图片经**本地可选** `tesseract` OCR 提取文字；无法识别的二进制文档在**配置了外部转换器**时先渲染成 PNG 再 OCR。提取出的文字回灌内容护栏，命中敏感信息即**阻断**（图片内敏感信息无法脱敏，故只阻断）。附件字节始终**不出本机**；无法检查的内容按 `on_uninspectable` **默认阻断**（fail-closed）。覆盖 base64-in-JSON、multipart/form-data、原始 image/octet-stream 三类请求体 |
| 可逆脱敏 | `internal/vault` | **出站脱敏 + 入站还原**：请求中的敏感值替换为稳定令牌 `AGV_<16hex>`（源自 SHA-256），令牌↔原值映射持久化在本地 SQLite（`vault.db`）；当 LLM 响应回显该令牌时自动还原为原值交给可信 Agent。由 `guardrails.reversible` 开关控制（默认开），关闭时退化为不可逆占位符 `[REDACTED:类别]` |
| 授权引擎 | `internal/policy` | User→Agent→Tool 规则（glob 匹配，allow/deny，默认策略）；**工具调用授权**：从 LLM 响应中解析 tool_calls 后逐一鉴权 |
| LLM 解析 | `internal/llm` | 尽力解析 OpenAI / Anthropic 报文，提取 assistant 即将发起的工具调用与请求声明的可用工具（best-effort，解析失败即视为不透明字节） |
| 沙箱隔离 | `internal/sandbox` | 工具/代码执行隔离接口 + 进程级 runner（命令白名单 / 目录 jail / 环境清洗 / 超时）；经 `agentguard sandbox` 子命令暴露为工具执行入口。**工具调用闸门**：代理从 LLM 响应解析出命令执行类工具调用（`run_shell`/`bash` 等）后，按沙箱白名单校验其命令，白名单外的命令**在 Agent 被授权执行前即被阻断**（诚实边界：被动代理无法替 Agent 执行命令，故此处为"策略闸门"而非"代执行"，命令仍由 Agent 自身运行）|
| 进程级劫持 | `internal/hijack` | **按进程维度**将单个 AI IDE/Agent 拉起并注入代理环境变量（`HTTP(S)_PROXY`/`ALL_PROXY`）+ 各运行时 CA 信任变量（Node/Electron、Python、curl、git），仅该进程树走代理，不改机器全局设置；经 `agentguard hijack` 子命令暴露 |
| 客户端控制 | `cmd/agentguard` | `agentguard control list/kill`：列出并终止受管 AI 客户端进程；kill 仅限当前受管 PID（直接匹配、不沿父链上溯），避免误杀任意进程 |
| 审计可观测 | `internal/audit` | 结构化 JSON 事件（OTel-friendly），文件 / stderr sink；工具鉴权产生 `tool.allowed` / `tool.blocked` 事件 |

处理链路：`discovery` 标记受管进程（按父子进程链归因到受管 IDE）→ 其 LLM 流量经 `proxy` →
- **请求方向**：`policy`(是否放行) → `guardrails`(扫描/脱敏，可逆时经 `vault` 令牌化) → `fileinspect`(识别上传附件、必要时 OCR/转换后回灌护栏，命中敏感或不可检查即阻断) → `audit`；
- **响应方向**：`llm` 解析 tool_calls → `policy.CheckTools`(工具鉴权) → `sandbox.Check`(命令执行类工具调用的白名单闸门) → `guardrails`(响应体扫描/脱敏/阻断) → `vault` 还原回显令牌 → `audit`。

## 构建

Go 1.26+，纯 Go（除 `modernc.org/sqlite` 外无第三方依赖），**无需 cgo / gcc**。

```
go build -o agentguard ./cmd/agentguard      # 当前平台
go test ./...                                # 运行测试
```

跨平台：`GOOS=linux|darwin|windows go build ./cmd/agentguard`

## 一键部署

`scripts/` 下提供成对的部署脚本（Linux/macOS 用 `.sh`，Windows 用 `.ps1`），覆盖**更新服务端**与**客户端 endpoint** 两侧。

### 部署更新服务端（构建+签名+manifest）

交叉编译全平台二进制、复用/生成 Ed25519 签名密钥、逐个签名并生成 `manifest.json`，产物默认写入 `./dist/`，可直接托管到 HTTPS 服务器。

```
# Linux / macOS
scripts/deploy-server.sh -u https://updates.example.com -c configs/agentguard.json

# Windows (PowerShell)
scripts\deploy-server.ps1 -BaseUrl https://updates.example.com -Config configs\agentguard.json

# 本地联调：构建后就地起一个 HTTP 服务（仅测试用，生产必须 HTTPS）
scripts/deploy-server.sh -s 8080
scripts\deploy-server.ps1 -Serve -Port 8080
```

脚本会打印客户端应填入 `update.public_key` 的公钥值与 manifest URL。**私钥 `dist/agentguard-update.key` 只留在服务端，切勿提交或公开**（已被 `.gitignore` 排除）。复用已存在的密钥对可保证公钥稳定——重新生成会使所有已部署客户端验签失败。

### 部署客户端 endpoint（构建+配置+CA+启动）

构建 daemon 到 `bin/`，写入配置（可选启用签名自动更新）、导出本地 CA 并给出对应系统的信任命令，最后可选直接启动。

```
# Linux / macOS —— 启用自动更新并前台启动
scripts/deploy-client.sh -u https://updates.example.com/manifest.json -k dist/agentguard-update.pub -r

# Windows (PowerShell)
scripts\deploy-client.ps1 -ManifestUrl https://updates.example.com/manifest.json -PublicKey dist\agentguard-update.pub -Run

# 不启用自动更新，仅部署守护进程 + 代理
scripts/deploy-client.sh
scripts\deploy-client.ps1
```

`-k` / `-PublicKey` 既接受 `.pub` 文件路径，也接受 base64 公钥字符串。配置与 CA 默认写入 `~/.agentguard`（`-d` / `-DataDir` 可改）。

## 使用

```
agentguard run     [-config <file>] [-data <dir>]   启动守护进程（发现 + 代理）
agentguard server  [-config <file>] [-data <dir>] [-listen <addr>]  启动集中管理控制台 + API
agentguard scan    [-config <file>] [file]          对文件/stdin 运行内容护栏（离线测试）
agentguard sandbox [-config <file>] -- <cmd> ...     在沙箱中执行命令（白名单 + 目录 jail + 超时）
agentguard hijack  [-config <f>] [-data <d>] [-detach] -- <cmd> ...  按进程维度拉起客户端并注入代理劫持
agentguard control list                              列出受管的 AI 客户端进程
agentguard control kill <pid>                        终止受管的 AI 客户端进程（仅限受管 PID）
agentguard demo                                      本地端到端流水线演示（无需任何配置/CA 信任）
agentguard ps                                        列出当前受管的 AI 进程
agentguard ca      [-data <dir>] [-out ca.pem]      导出本地 CA 证书（用于信任以拦截 HTTPS）
agentguard config                                    打印默认配置（JSON）
agentguard update  [-config <file>] [-data <dir>]    立即执行一次签名更新检查（下载+校验+应用）
agentguard update-keygen [-out <prefix>]             生成更新服务端签名用 Ed25519 密钥对
agentguard update-sign  -key <privfile> <file>       打印某个 manifest 制品的 sha256 + 签名
agentguard version
```

### 快速体验

```
# 0. 零配置端到端演示：内置 upstream + 真实代理，展示请求/响应双向的放行、脱敏、阻断
agentguard demo

# 1. 看看本机哪些 AI IDE/Agent 会被纳管
agentguard ps

# 2. 离线测试内容护栏
agentguard scan testdata/sample.txt

# 3. 启动守护进程（默认代理 127.0.0.1:8899）
agentguard run -config configs/agentguard.json

# 4. 把不受信任的工具/代码执行路由进沙箱
agentguard sandbox -config configs/agentguard.json -- python script.py

# 5. 按进程维度劫持：只让被拉起的这个客户端走代理，其余进程不受影响
agentguard hijack -- aider              # CLI Agent：继承 stdio 并等待，透传退出码
agentguard hijack -detach -- cursor     # GUI IDE：后台拉起并返回 PID

# 6. 控制受管客户端
agentguard control list                 # 列出当前受管进程
agentguard control kill 12345           # 终止某个受管进程（非受管 PID 会被拒绝）
```

> `hijack` 会在拉起进程前确保本地 CA 就绪，并向该进程注入 `HTTP(S)_PROXY` 与各运行时 CA 信任变量，
> 使**仅该进程树**的 HTTPS LLM 流量可被 `agentguard run` 的代理解密检测——无需改动机器全局代理设置。

### 拦截 HTTPS LLM 流量

真实 LLM API 走 HTTPS，需要让代理做 TLS-MITM：

1. `agentguard ca -out agentguard-ca.pem` 导出本地 CA；
2. 将该 CA 加入系统/浏览器信任库；
3. 让目标 IDE/Agent 走代理（设置 `HTTPS_PROXY=http://127.0.0.1:8899` 或系统代理）；
4. `agentguard run` 即可对每次请求执行授权 + 护栏 + 审计。

> 未信任 CA 时，仅能对明文 HTTP 做完整检测，对 HTTPS 做主机级授权与审计。

## 配置要点（`configs/agentguard.json`）

- `guardrails.on_secret|on_pii|on_injection`：命中后的动作 `allow|redact|block`。
- `guardrails.reversible`：`redact` 是否采用可逆令牌化（默认 `true`）。开启时敏感值替换为 `AGV_` 令牌并在响应回显时还原，映射存于数据目录下的 `vault.db`（纯 Go SQLite）；关闭时用不可逆占位符 `[REDACTED:类别]`。
- `sandbox.enabled` / `sandbox.allowed_cmds`：命令执行类工具调用的白名单闸门。启用后，白名单外命令的工具调用会被阻断；**白名单为空即默认拒绝所有命令**。
- `guardrails.scan_files`：是否在请求方向检查上传的文件/图片附件（默认 `true`）。开启后代理会额外缓冲 multipart/form-data、image/* 与 octet-stream 请求体以便检查。
- `guardrails.ocr_command`：本地 OCR 命令（默认 `tesseract`）。以 `<cmd> <图片文件> stdout` 方式调用、30s 超时；命令不存在时对图片**优雅降级**为不可检查（不影响核心纯 Go 单二进制）。留空即禁用 OCR。
- `guardrails.file_converter`：将无法识别的二进制文档渲染成 PNG 的外部命令（默认空=不转换）。约定：输入文件路径作为**最后一个参数**追加，命令须把 PNG 写到 **stdout**（如 `pdftoppm -png -r 150 -singlefile`）。转换得到的 PNG 再走 OCR。
- `guardrails.on_file_sensitive`：附件提取出的文字命中敏感信息时的动作 `allow|redact|block`（默认 `block`）。**注意**：图片内敏感信息无法在原字节上脱敏，`redact` 等同 `block`。
- `guardrails.on_uninspectable`：附件无法被检查（无 OCR、无转换器、或解析失败）时的动作 `allow|redact|block`（默认 `block`，即 fail-closed 阻断）。
- `policy.rules`：自上而下匹配，首个命中生效；`process/endpoint/tool` 支持 `*` 通配；`default_effect` 兜底。
- `fail_open`：护栏出错时放行(true)还是阻断(false)。
- `max_inspect_bytes`：单个请求/响应体用于内容检测的缓冲上限（默认 10MB，0=用默认）。超过此上限或二进制 `Content-Type`（下载、镜像、压缩包等）直接流式透传、不缓冲，避免多 Agent 并发大传输时占满内存。
- `update.*`：签名自动更新（默认关闭）。见下节「自动更新」。
- `server.*` / `control.*`：集中管理平面（默认关闭）。前者是管理服务端，后者是客户端回连通道。见下节「集中管理平台」。

## 集中管理平台（控制平面，默认关闭）

除单机自托管外，AgentGuard 还提供一个**可选的集中管理平面**：管理员通过**企业 SSO 登录** Web 控制台，集中纳管、下发配置给各客户端 endpoint。服务端与客户端均为**纯 Go 标准库 + `modernc.org/sqlite`**（无 cgo/gcc），默认关闭——普通单机部署完全不需要它。

### 架构（客户端主动拉取）

```
管理员 ──SSO登录──▶ 控制台(Web) ──▶ 管理服务端 ◀──enroll/heartbeat/pull── 客户端 daemon
                    (agentguard server)   │ SQLite: admins/sessions/clients/policies
                                          └─ 用 Ed25519 私钥对下发配置签名
```

- 客户端多在 NAT 之后，故采用**客户端主动拉取（pull）**：注册（enroll）→ 心跳（heartbeat）→ 拉取签名配置（pull），服务端不主动连客户端。
- 下发的配置由服务端用 **Ed25519 私钥签名**（对 `SHA-256(configJSON)` 签名），客户端用内置公钥验签，验签失败**拒绝落盘**——与自动更新同一套签名分发模型。

### 启动管理服务端

```
# 配置里 server.enabled=true 时直接读配置启动
agentguard server -config configs/agentguard.json

# 或用 -listen 覆盖监听地址：即使 server.enabled=false 也能起（便于快速联调）
agentguard server -listen 0.0.0.0:9000
```

服务端提供：
- **Web 控制台**（会话鉴权）：`/` 仪表盘、`/clients` 客户端列表与策略分配、`/policies` 策略的增查改；`/login` `/logout` 登录登出。
- **SSO 登录**：`/auth/{provider}/start` 与 `/auth/{provider}/callback`，`{provider}` ∈ `feishu|dingtalk|feilian`（飞书 / 钉钉 / 飞连）。均为 OAuth2/OIDC 授权码流，带 CSRF state cookie 防护。
- **客户端控制 API**（客户端令牌鉴权，非管理员会话）：`POST /api/v1/enroll`、`POST /api/v1/heartbeat`、`GET /api/v1/config`。
- **健康检查**：`/healthz`。

> **命名区分**：CLI 子命令 `agentguard control list/kill` 管理的是**本机 AI 进程**；而这里的**管理平面**与客户端 `control.*` 配置指的是客户端**回连管理服务端**的通道，二者是不同概念。

### 客户端接入管理平面

在客户端 `configs/agentguard.json` 里启用 `control`，daemon 运行（`agentguard run`）时便会按 `interval_sec` 周期回连注册、心跳，并在服务端分配了新版本策略时拉取、验签、原子写入本地配置文件：

```json
"control": {
  "enabled": true,
  "server_url": "https://mgmt.example.com",
  "enroll_token": "<与服务端 server.enroll_token 相同的共享密钥>",
  "public_key": "<服务端签名私钥对应的 base64 Ed25519 公钥>",
  "interval_sec": 60,
  "config_path": "configs/agentguard.json"
}
```

客户端身份（client_id/token）注册后持久化在数据目录的 `control.json`，重启复用而不重复注册。

### 配置字段（`server` — 管理服务端侧）

| 字段 | 说明 |
|------|------|
| `enabled` | 管理服务端总开关，默认 `false` |
| `listen_addr` | 控制台/API 监听地址，默认 `0.0.0.0:9000`（可被 `-listen` 覆盖） |
| `base_url` | 控制台对外可达的基础 URL，用于拼接 SSO 回调地址（如 `https://mgmt.example.com`）；启用 SSO 时必填。为 HTTPS 时会话 cookie 自动置 `Secure` |
| `db_path` | admins/sessions/clients/policies 的 SQLite 文件路径；留空=`<数据目录>/server.db` |
| `session_ttl_hours` | 管理员登录会话有效期（小时），默认 12（0=用默认） |
| `signing_key` | 用于对下发配置签名的 Ed25519 私钥文件路径（格式同 `update-keygen` 产物）；留空则下发配置不带签名 |
| `enroll_token` | 客户端注册时须出示的共享密钥；留空=禁止新注册（已注册客户端仍可心跳/拉取） |
| `sso.feishu\|dingtalk\|feilian` | 各企业 SSO 提供方，见下表 |

每个 SSO 提供方（`sso.<provider>`）字段：

| 字段 | 说明 |
|------|------|
| `enabled` | 是否启用该提供方 |
| `client_id` / `client_secret` | OAuth 应用凭据；`enabled` 时二者必填 |
| `auth_url` / `token_url` / `userinfo_url` | 授权/令牌/用户信息端点。飞书、钉钉留空可用内置默认；**飞连（OIDC）必须显式填写** |

### 配置字段（`control` — 客户端侧）

| 字段 | 说明 |
|------|------|
| `enabled` | 回连管理服务端的开关，默认 `false` |
| `server_url` | 管理服务端基础 URL（如 `https://mgmt.example.com`）；`enabled` 时必填 |
| `enroll_token` | 首次注册向服务端出示的令牌，须与服务端 `server.enroll_token` 一致 |
| `public_key` | 验证服务端下发配置签名的 base64 Ed25519 公钥（与自动更新同一分发模型） |
| `interval_sec` | 心跳/拉取周期（秒），默认 60（0=用默认） |
| `config_path` | 服务端下发配置要覆盖写入的本地配置文件路径 |

### 诚实边界

- 与自动更新一致：无法防御**签名私钥泄露**的攻击者，也无法察觉服务端**故意扣留**配置下发；`enroll_token` 是共享密钥，务必经安全渠道分发。
- **不含** Windows 域 / LDAP 集成——身份仅走飞书 / 钉钉 / 飞连三种企业 SSO。

## 自动更新（签名校验，默认关闭）

daemon 可周期性从服务端拉取 JSON manifest，下载并校验后**自动应用**更新——支持**自更新二进制**与**更新客户端配置文件**两类制品。默认关闭，因为自动替换正在运行的二进制影响面大，需显式开启。

### 安全模型（含诚实边界）

- manifest 经 HTTPS 拉取；每个下载制品都必须同时满足：**SHA-256 哈希匹配** + 对该哈希摘要的 **Ed25519 签名**校验通过（用客户端内 `update.public_key` 验签）。即使 manifest 主机被攻破、返回被篡改的制品，也会因验签失败而被拒。
- **防降级**：仅当 manifest 版本严格高于当前运行版本时才应用，拒绝回滚到旧版本。
- **边界**：无法防御**签名私钥泄露**的攻击者；也无法察觉服务端**故意扣留**更新（不推送新版本）。这是尽力而为的分发防护，不做绝对安全承诺。

### 配置字段（`update`）

| 字段 | 说明 |
|------|------|
| `enabled` | 总开关，默认 `false` |
| `manifest_url` | 返回 JSON manifest 的 HTTPS URL |
| `public_key` | base64 编码的 Ed25519 公钥（32 字节），用 `agentguard update-keygen` 生成 |
| `interval_hours` | 检查间隔（小时），默认 24（0=用默认） |
| `apply_binary` | 是否自更新二进制（默认 `true`）。**需重启**新二进制才生效 |
| `apply_config` | 是否覆盖 `config_path` 指向的配置文件（默认 `true`） |
| `config_path` | `apply_config` 时要覆盖的配置文件路径；留空则不更新配置 |

### 服务端流程

```
# 1. 生成签名密钥对（公钥填进客户端 update.public_key，私钥留在服务端）
agentguard update-keygen -out agentguard-update

# 2. 为每个制品计算 sha256 + 签名，填入 manifest
agentguard update-sign -key agentguard-update.key agentguard-linux-amd64
agentguard update-sign -key agentguard-update.key client-config.json

# 3. 把 manifest 与制品托管在 HTTPS 服务器上
```

manifest 格式：

```json
{
  "version": "0.2.0",
  "binaries": {
    "linux/amd64":   {"url": "https://.../agentguard-linux-amd64",   "sha256": "<hex>", "signature": "<base64>"},
    "darwin/arm64":  {"url": "https://.../agentguard-darwin-arm64",  "sha256": "<hex>", "signature": "<base64>"},
    "windows/amd64": {"url": "https://.../agentguard-windows-amd64.exe", "sha256": "<hex>", "signature": "<base64>"}
  },
  "config": {"url": "https://.../client-config.json", "sha256": "<hex>", "signature": "<base64>"}
}
```

`binaries` 键为 `GOOS/GOARCH`；`config` 可选。客户端只下载与自身平台匹配的二进制。

### 客户端应用

- daemon 启动时清理上一轮遗留的 `<exe>.old`（Windows 下运行中的旧镜像无法立即删除，故延迟到下次启动清理），随后按 `interval_hours` 周期检查。
- 二进制更新采用**改名替换**（`exe`→`.old`，新文件→`exe`），跨平台安全（尤其 Windows 无法覆盖运行中的 exe）；**不自动重启**，避免崩溃循环——日志会提示需手动重启。
- 也可用 `agentguard update -config <file>` 立即执行一次检查+应用，便于验证配置而无需等待周期到达。

## 状态与后续

**已跑通（MVP）**：discovery（父子进程链归因）/ proxy（HTTP+HTTPS MITM，请求与响应双向检测、SSE 透传、大/二进制体流式透传、连接与隧道超时防护、归因缓存、provider 端点识别）/ guardrails（双向）/ fileinspect（上传文件/图片检查：文件类型识别、可选 tesseract OCR、可选文档转 PNG、敏感即阻断、不可检查 fail-closed，覆盖 base64/multipart/原始体）/ vault（可逆脱敏令牌化，SQLite 持久化，出站脱敏+入站还原）/ policy（含工具调用授权）/ llm 报文解析（含命令执行类工具调用与附件提取）/ sandbox（子命令 + 工具调用白名单闸门）/ hijack（进程级代理劫持）/ control（受管客户端列出与终止）/ audit / config 校验，全平台构建（linux/darwin/windows）+ 单元与集成测试通过（`go test ./...`）。**集中管理平面**（`agentguard server`：SSO 登录的 Web 控制台 + 客户端 enroll/heartbeat/pull 签名配置 + SQLite 持久化，客户端 `control` 回连通道）已跑通并含端到端测试。

**连接归因**：Windows 用 `netstat`，Linux 优先读 `/proc/net/tcp{,6}` + `/proc/*/fd`（无需 lsof，适配精简容器），macOS/其它 Unix 用 `lsof`；整表快照 + 单次探测 + TTL 缓存，多 Agent 并发下每 TTL 至多一次系统探测。

**沙箱**为接口 + 进程级基础实现；后续可接入更强隔离后端（gVisor / Firecracker microVM / WASM）。

**路线图**：OTel exporter 直连、策略引擎对接 Cedar/OPA、更多 LLM 报文形态覆盖、TEE（依赖硬件）。
