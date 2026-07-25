# AgentGuard 使用手册

AgentGuard 是一个跨平台（Windows / macOS / Linux）的**用户态守护进程**，在**不修改** AI IDE / Agent 运行时的前提下，于运行时保护它们：发现受管进程、拦截其 LLM 流量，施加**授权控制、内容护栏（DLP）、可逆脱敏、工具调用授权与审计**。除可逆脱敏所用的纯 Go SQLite（`modernc.org/sqlite`，无 cgo / gcc 依赖）外，其余能力均基于 Go 标准库实现。

> 定位是**分层、尽力而为**的防护，不做绝对安全承诺。它拦截经由本机代理的明文/可 MITM 的 HTTPS LLM 流量；对刻意绕过代理、使用证书绑定或非 HTTP 协议的通道无法覆盖。

---

## 1. 构建

```
# 本机构建
go build -o agentguard ./cmd/agentguard        # Linux/macOS
go build -o agentguard.exe ./cmd/agentguard    # Windows

# 交叉编译
set GOOS=linux&&   set GOARCH=amd64&& go build ./cmd/agentguard
set GOOS=darwin&&  set GOARCH=arm64&& go build ./cmd/agentguard
set GOOS=windows&& set GOARCH=amd64&& go build ./cmd/agentguard
```

无需 cgo / gcc。测试：`go test ./...`。

---

## 2. 命令总览

| 命令 | 作用 |
|------|------|
| `agentguard run [-config <f>] [-data <d>]` | 启动守护进程（进程发现 + 拦截代理） |
| `agentguard server [-config <f>] [-data <d>] [-listen <addr>]` | 启动集中管理控制台 + API（SSO 登录、客户端纳管，见 §12） |
| `agentguard hijack [-config <f>] [-data <d>] [-detach] -- <cmd> ...` | 按**进程维度**启动某个客户端并注入代理劫持 |
| `agentguard control list` | 列出当前受管的 AI 客户端 |
| `agentguard control kill <pid>` | 终止**受管** AI 客户端（仅限受管 PID） |
| `agentguard ps` | 列出当前受管的 AI 进程 |
| `agentguard scan [-config <f>] [file]` | 对文件或 stdin 跑一遍内容护栏 |
| `agentguard sandbox [-config <f>] -- <cmd> ...` | 在沙箱内执行命令（允许列表 + 目录隔离 + 超时） |
| `agentguard ca [-data <d>] [-out <file>]` | 打印/导出本地 CA 证书（用于信任） |
| `agentguard config` | 打印默认配置（JSON） |
| `agentguard update [-config <f>] [-data <d>]` | 立即执行一次签名更新检查（下载+校验+应用，见 §11） |
| `agentguard update-keygen [-out <prefix>]` | 生成更新服务端签名用 Ed25519 密钥对 |
| `agentguard update-sign -key <privfile> <file>` | 打印某个 manifest 制品的 sha256 + 签名 |
| `agentguard demo` | 本地端到端流水线演示（零配置、免 CA 信任） |
| `agentguard version` | 版本号 |

---

## 3. 快速开始

### 3.1 零配置体验
```
agentguard demo
```
内置 upstream + 真实代理，演示请求/响应双向的放行、脱敏、阻断，无需信任 CA。

### 3.2 启动服务端（守护进程）
```
agentguard run -config configs/agentguard.json
```
默认监听 `127.0.0.1:8899`。它会周期性发现受管 AI 进程，并作为本地拦截代理运行。`Ctrl+C` / `SIGTERM` 优雅退出。

### 3.3 信任 CA（拦截 HTTPS 所必需）
```
agentguard ca -out agentguard-ca.pem
```
将导出的证书加入受信任根：
- **Windows**：`certutil -addstore -f Root agentguard-ca.pem`（当前用户可用 `-user`）
- **macOS**：钥匙串访问导入并信任，或 `security add-trusted-cert`
- **Linux**：拷贝到 `/usr/local/share/ca-certificates/` 后 `update-ca-certificates`

> 只有信任 CA 后，代理才能对 HTTPS LLM 流量做 MITM 检测；否则 HTTPS 会握手失败，明文 HTTP 仍可拦截。

---

## 4. 客户端接入（三种部署形态）

### 形态 A：按进程劫持（推荐，最小侵入）
只让被启动的进程及其子进程继承代理与 CA 信任环境变量，不改动系统级设置。

```
# CLI 型 Agent：继承 stdio 并等待，透传退出码
agentguard hijack -config configs/agentguard.json -- my-agent --task build

# GUI 型 IDE：后台启动并返回 PID
agentguard hijack -detach -- "C:\Path\To\Editor.exe"
```

### 形态 B：机器/会话级代理
将客户端或 shell 的 `HTTP_PROXY` / `HTTPS_PROXY` 指向 `http://127.0.0.1:8899`，并信任 CA。适合无法用 `hijack` 包装启动的客户端。

### 形态 C：容器 / Linux 精简镜像
- 在容器内或宿主运行 `agentguard run`，通过环境变量把 Agent 指向代理。
- 连接归因在 Linux 上优先读 `/proc/net/tcp{,6}` + `/proc/*/fd`，**无需容器内安装 lsof**。

---

## 5. 服务端能力（六大模块）

- **discovery**：识别受管 AI IDE/Agent 进程，按父子进程链归因。
- **proxy**：本地拦截代理，HTTP 转发 + HTTPS MITM，请求/响应双向检测。
- **guardrails**：秘钥 / PII / 提示注入检测，动作 `allow|redact|block`。
- **fileinspect（文件/图片检查）**：识别请求方向上传的附件类型——文本直接扫描，图片经可选本地 `tesseract` OCR 提取文字，无法识别的二进制文档在配置了外部转换器时先渲染为 PNG 再 OCR；提取文字回灌 guardrails，命中敏感即阻断，无法检查按 `on_uninspectable` 默认阻断（见 §10）。
- **vault（可逆脱敏）**：`redact` 动作可采用可逆令牌化——出站请求中的敏感值替换为稳定令牌 `AGV_<16hex>`，令牌↔原值映射持久化在数据目录下的 SQLite `vault.db`；当 LLM 响应回显该令牌时自动还原为原值。由 `guardrails.reversible` 开关控制（默认开）。
- **policy**：自上而下规则匹配的授权，含 LLM 响应里的**工具调用授权**。
- **sandbox**：工具/代码执行隔离（允许列表 + 目录 + 超时）；并对 LLM 响应中的命令执行类工具调用做**白名单闸门**（见 §9）。
- **audit**：结构化事件日志。

---

## 6. 配置要点（`configs/agentguard.json`）

| 字段 | 说明 |
|------|------|
| `proxy_addr` | 代理监听地址，默认 `127.0.0.1:8899` |
| `discovery_interval` | 进程发现扫描间隔（秒），默认 5 |
| `fail_open` | 护栏出错时放行(true)/阻断(false) |
| `max_inspect_bytes` | 单个请求/响应体用于检测的缓冲上限，默认 10MB（0=用默认）。超上限或二进制 `Content-Type` 直接流式透传、不缓冲 |
| `guardrails.on_secret\|on_pii\|on_injection` | 命中动作 `allow\|redact\|block` |
| `guardrails.reversible` | `redact` 是否用可逆令牌化，默认 `true`。开启时敏感值替换为 `AGV_` 令牌并在响应回显时还原（映射存于数据目录 `vault.db`）；关闭时用不可逆占位符 `[REDACTED:类别]` |
| `guardrails.scan_files` | 是否在请求方向检查上传的文件/图片附件，默认 `true`。开启后代理额外缓冲 multipart/form-data、image/*、octet-stream 请求体以便检查（见 §10） |
| `guardrails.ocr_command` | 本地 OCR 命令，默认 `tesseract`。以 `<cmd> <图片文件> stdout` 调用、30s 超时；命令不存在则对图片**优雅降级**为不可检查。留空=禁用 OCR |
| `guardrails.file_converter` | 把无法识别的二进制文档渲染成 PNG 的外部命令，默认空=不转换。约定：输入文件路径作为**最后一个参数**追加，PNG 写到 **stdout**（如 `pdftoppm -png -r 150 -singlefile`），转换结果再走 OCR |
| `guardrails.on_file_sensitive` | 附件提取文字命中敏感信息时的动作 `allow\|redact\|block`，默认 `block`。图片内敏感信息无法脱敏，`redact` 等同 `block` |
| `guardrails.on_uninspectable` | 附件无法检查（无 OCR / 无转换器 / 解析失败）时的动作 `allow\|redact\|block`，默认 `block`（fail-closed） |
| `sandbox.enabled` / `sandbox.allowed_cmds` | 命令执行类工具调用的白名单闸门；启用后白名单外命令被阻断，**空白名单=默认拒绝所有命令** |
| `policy.rules` | 自上而下匹配，首个命中生效；`process/endpoint/tool` 支持 `*`；`default_effect` 兜底 |
| `providers` | host 后缀 → 供应商标签映射（端点识别） |
| `update.enabled` 等 | 签名自动更新配置（默认关闭），详见 §11 |
| `server.*` | 集中管理服务端配置（默认关闭），详见 §12 |
| `control.*` | 客户端回连管理服务端的通道配置（默认关闭），详见 §12 |

用 `agentguard config` 打印完整默认值作为起点。

---

## 7. 本轮稳定性/性能优化（面向多 Agent 并发）

针对真实部署可能遇到的情况做了确定性加固：

1. **内存边界**：请求/响应体按 `max_inspect_bytes` 限量缓冲；超限或二进制内容（下载、镜像、压缩包）**流式透传**、不整块读入内存 → 多 Agent 并发大传输不再 OOM。
2. **连接超时**：出站 transport 增加拨号 / 响应头 / 空闲连接超时；服务端设 `ReadHeaderTimeout` → 上游卡死不再堆积连接与 goroutine。（**刻意不设** WriteTimeout，避免打断长 SSE 流。）
3. **隧道防泄漏**：HTTPS MITM 隧道每轮设 idle 读超时 → 半开/空闲客户端不再泄漏 goroutine。
4. **容器归因**：Linux 无 lsof 时用 `/proc` 直接归因，lsof 降级为兜底。
5. **归因低开销**：整表快照 + 单飞探测 + TTL 缓存 → 高并发下每 TTL 至多一次系统探测。

**已知限制（后续）**：上游若强制 gzip 响应，明文护栏可能扫不到；审计当前为同步写。

---

## 8. 常见问题

- **HTTPS 全部失败**：多半是 CA 未被客户端信任，或客户端做了证书绑定（无法 MITM）。
- **归因显示 unknown**：非本用户进程、连接已关闭，或该连接未经本代理。
- **`control kill` 报 not managed**：出于安全，只允许终止 AgentGuard 当前受管的 PID，不是通用杀进程工具。
- **大文件传输很慢/不检测**：设计如此——超 `max_inspect_bytes` 或二进制内容走透传，保护内存。
- **上传图片/文档被 403 阻断**：默认 `on_uninspectable=block`（fail-closed）。若未安装 `tesseract`、或该文档类型没配 `file_converter`，附件无法检查即被阻断；装好 OCR/转换器，或按需将 `on_uninspectable` 调为 `allow`。
- **超大附件仍可能漏检**：附件随请求体一并受 `max_inspect_bytes` 上限约束，超上限的请求体流式透传、不缓冲，因而不做文件检查（内存保护优先）。

---

## 9. 可逆脱敏与沙箱工具闸门

### 9.1 可逆脱敏（tokenization vault）

当 `guardrails.reversible=true`（默认）时，`redact` 动作不再用不可逆占位符，而是**可逆令牌化**：

1. **出站脱敏**：请求经过时，命中的敏感值（如邮箱、密钥等按护栏策略脱敏的片段）被替换成稳定令牌 `AGV_<16hex>`（源自该值的 SHA-256，同一值恒得同一令牌）。真实值**不发往 LLM**。
2. **持久化**：令牌↔原值映射写入数据目录下的纯 Go SQLite 数据库 `vault.db`（`modernc.org/sqlite`，无 cgo）。
3. **入站还原**：LLM 响应若回显了这些令牌，代理在把响应交给可信 Agent 前自动将令牌还原为原值——Agent 侧看到的仍是真实数据，而云端只见令牌。

数据目录默认取 `os.UserConfigDir()/agentguard`（可用 `agentguard run -data <dir>` 覆盖），`vault.db` 即位于其中。仅在 `guardrails.enabled && guardrails.reversible` 时才打开该库；关闭时零存储开销、退化为 `[REDACTED:类别]` 占位符。

> 边界：还原依赖 LLM **原样回显**令牌串。若模型改写、截断或翻译了令牌，则无法还原（该片段保持为令牌）。

### 9.2 沙箱工具调用闸门

当 `sandbox.enabled=true` 时，代理会从 LLM 响应里解析**命令执行类工具调用**（OpenAI `tool_calls` / Anthropic `tool_use`，识别 `command`/`cmd`/`script`/`shell`/`code` 等参数），取其命令名对照 `sandbox.allowed_cmds` 白名单：

- 命令在白名单内 → 放行，审计 `tool.allowed`；
- 命令在白名单外 → **阻断该响应**（返回 403），审计 `tool.blocked`；
- **白名单为空 → 默认拒绝所有命令**（deny-by-default）。

**诚实边界**：AgentGuard 是**被动拦截代理**，无法替 Agent 执行命令，也无法把执行结果注入回 Agent。因此这里是**策略闸门**——在 Agent 被授权运行某命令之前拦下白名单外的调用，而非"代 Agent 在沙箱里跑命令"。若要真正隔离执行，用 `agentguard sandbox -- <cmd>` 子命令把该命令显式路由进进程级沙箱。

---

## 10. 上传文件 / 图片检查（DLP 扩展）

当 `guardrails.enabled && guardrails.scan_files=true`（默认）时，AgentGuard 会在**请求方向**检查客户端上传给 LLM 的附件，防止图片/文档里的敏感信息被外发。

### 10.1 覆盖的附件形态

代理按优先级识别三类载荷：

1. **base64-in-JSON（主）**：OpenAI `messages[].content[].image_url` 的 `data:` URI、Anthropic `content[].source{type:base64,media_type,data}`，以及顶层 `content` 数组。JSON 本身可检查，无需额外缓冲。
2. **multipart/form-data（次）**：表单文件部分逐个提取为附件，纯文本字段忽略。
3. **原始 image/* 或 application/octet-stream 请求体（末）**：整个请求体作为单个附件。

后两类为二进制 `Content-Type`，默认会被流式透传；只有在 `scan_files=true` 时代理才额外缓冲它们以供检查（受 `max_inspect_bytes` 上限约束，见 §10.4）。

### 10.2 三级检查流水线

对每个附件：

1. **文本类**（`text/*`、JSON 等）：直接把内容交给内容护栏扫描。
2. **图片类**：调用本地 `ocr_command`（默认 `tesseract`，`<cmd> <临时图片> stdout`、30s 超时）提取文字，再交护栏扫描。
3. **无法识别的二进制文档**（PDF、Office 等）：仅当配置了 `file_converter` 时，先把文档渲染成 PNG（约定：输入路径追加为最后一个参数、PNG 写 stdout），再走图片 OCR。

提取出的文字命中敏感信息 → 按 `on_file_sensitive`（默认 `block`）处理；无法提取出可检查文字 → 按 `on_uninspectable`（默认 `block`）处理。审计事件：`file.blocked` / `file.allowed`。

### 10.3 诚实边界

- **OCR 与文档转换都是可选的外部子进程**：核心仍是**纯 Go 单二进制**（仅依赖 `modernc.org/sqlite`，无 cgo）。未安装 `tesseract` 或未配 `file_converter` 时对应附件降级为不可检查，而非崩溃。
- **附件字节不出本机**：OCR/转换都在本地子进程完成，图片/文档不会被上传到任何第三方服务。
- **只能阻断、不能脱敏**：敏感信息在图片像素里，OCR 得到的文字偏移无法映射回原始字节，故命中只能整体阻断（`redact` 在此等同 `block`），不做"抹掉图里的字再放行"。
- **fail-closed 兜底**：无法检查的附件默认阻断，宁可挡住也不放过——可按需将 `on_uninspectable` 调为 `allow` 换取可用性。
- **依赖上游 OCR 质量**：低分辨率、手写、复杂排版可能漏识，属于尽力而为的防护，不做绝对拦截承诺。

### 10.4 与内存边界的关系

附件检查同样受 `max_inspect_bytes`（默认 10MB）约束：超过上限的请求体走流式透传、不整块缓冲，因而**不做文件检查**（优先保护多 Agent 并发下的内存）。需要检查更大的附件时，可上调 `max_inspect_bytes`，但要权衡内存占用。

---

## 11. 自动更新（签名校验，默认关闭）

daemon 可周期性从服务端拉取 JSON manifest，下载校验后**自动应用**更新，支持两类制品：**自更新二进制**与**更新客户端配置文件**。默认关闭——自动替换运行中的二进制影响面大，需在配置里显式开启。

### 11.1 安全模型与诚实边界

- manifest 经 HTTPS 拉取；每个下载制品必须同时通过：**SHA-256 哈希匹配** + 对该哈希摘要的 **Ed25519 签名**校验（用客户端内嵌的 `update.public_key` 验签）。即使 manifest 主机被攻破、返回被篡改的制品，也会因验签失败被拒。
- **防降级**：仅当 manifest `version` 严格高于当前运行版本时才应用，拒绝回滚旧版本。
- **边界**：无法防御持有**签名私钥**的攻击者；也无法察觉服务端**故意扣留**更新（不推新版本）。属尽力而为的分发防护，不做绝对安全承诺。私钥务必只留在服务端（`update-keygen -out` 写出的 `.key` 权限为 0600）。

### 11.2 配置字段（`update`）

| 字段 | 说明 |
|------|------|
| `enabled` | 总开关，默认 `false` |
| `manifest_url` | 返回 JSON manifest 的 HTTPS URL |
| `public_key` | base64 编码的 Ed25519 公钥（32 字节），由 `update-keygen` 生成 |
| `interval_hours` | 检查间隔（小时），默认 24（0=用默认） |
| `apply_binary` | 是否自更新二进制（默认 `true`）；**需重启**新二进制才生效 |
| `apply_config` | 是否覆盖 `config_path` 指向的配置文件（默认 `true`） |
| `config_path` | `apply_config` 时要覆盖的配置文件路径；留空即不更新配置 |

### 11.3 服务端：生成密钥、签名、托管

```
# 1. 生成签名密钥对：<prefix>.pub 填进客户端 update.public_key，<prefix>.key 留在服务端保密
agentguard update-keygen -out agentguard-update

# 2. 为每个制品打印 sha256 + 签名，填入 manifest 的对应字段
agentguard update-sign -key agentguard-update.key agentguard-linux-amd64
agentguard update-sign -key agentguard-update.key client-config.json

# 3. 将 manifest 与制品托管在 HTTPS 服务器
```

manifest（`binaries` 键为 `GOOS/GOARCH`，`config` 可选）：

```json
{
  "version": "0.2.0",
  "binaries": {
    "linux/amd64":   {"url": "https://.../agentguard-linux-amd64",       "sha256": "<hex>", "signature": "<base64>"},
    "darwin/arm64":  {"url": "https://.../agentguard-darwin-arm64",      "sha256": "<hex>", "signature": "<base64>"},
    "windows/amd64": {"url": "https://.../agentguard-windows-amd64.exe", "sha256": "<hex>", "signature": "<base64>"}
  },
  "config": {"url": "https://.../client-config.json", "sha256": "<hex>", "signature": "<base64>"}
}
```

### 11.4 客户端：如何应用

- daemon 启动时先清理上一轮遗留的 `<exe>.old`（Windows 下运行中的旧镜像无法立即删除，延迟到下次启动清理），随后按 `interval_hours` 周期检查。
- 二进制更新用**改名替换**（`exe`→`.old`，新文件→`exe`），跨平台安全（尤其 Windows 无法覆盖运行中的 exe）；替换失败会自动回滚。**不自动重启**，避免崩溃循环——日志与 `update` 输出会提示需手动重启。
- 配置更新会先按完整 schema **解析并校验**下载到的配置，通过后才原子写入 `config_path`；非法配置被拒且不落盘。
- `agentguard update -config <file>` 可立即跑一次检查+应用（`config_path` 留空时默认取 `-config` 文件），便于验证而无需等周期到达。
- 审计事件：`update.available` / `update.config` / `update.binary` / `update.uptodate` / `update.error`。

---

## 12. 集中管理平台（控制平面，默认关闭）

除单机自托管外，AgentGuard 提供一个**可选的集中管理平面**：管理员通过**企业 SSO 登录** Web 控制台，集中纳管并向客户端 endpoint 下发签名配置。服务端与客户端均为**纯 Go 标准库 + `modernc.org/sqlite`**（无 cgo/gcc），默认关闭——普通单机部署无需开启。

> **命名区分**：CLI 子命令 `agentguard control list/kill`（§2）管理的是**本机 AI 进程**；本节的管理平面与客户端 `control.*` 配置指客户端**回连管理服务端**的通道，是两个不同概念。

### 12.1 架构（客户端主动拉取）

客户端多在 NAT 之后，故采用**客户端主动拉取（pull）**：

```
管理员 ──SSO登录──▶ 控制台(Web) ──▶ 管理服务端(agentguard server) ◀──enroll/heartbeat/pull── 客户端 daemon(agentguard run)
```

1. **注册（enroll）**：客户端出示 `enroll_token` 换取 client_id/token，服务端记入 SQLite。
2. **心跳（heartbeat）**：客户端周期上报，服务端回应当前应用的策略版本与是否有新配置可拉取。
3. **拉取（pull）**：有新版本时客户端下载配置、用内置公钥**验签**（对 `SHA-256(configJSON)` 的 Ed25519 签名），通过后按完整 schema 校验并**原子写入**本地配置文件；验签或校验失败**拒绝落盘**。

客户端身份注册后持久化在数据目录的 `control.json`，重启复用而不重复注册。

### 12.2 启动管理服务端

```
# 配置里 server.enabled=true 时直接读配置启动
agentguard server -config configs/agentguard.json

# 或用 -listen 覆盖监听地址：即使 server.enabled=false 也能起（便于快速联调）
agentguard server -listen 0.0.0.0:9000
```

服务端暴露：
- **Web 控制台**（会话鉴权）：`/` 仪表盘、`/clients` 客户端列表与策略分配、`/policies` 策略增查改、`/login` `/logout`。
- **SSO 登录**：`/auth/{provider}/start` 与 `/auth/{provider}/callback`，`{provider}` ∈ `feishu|dingtalk|feilian`（飞书 / 钉钉 / 飞连），OAuth2/OIDC 授权码流，带 CSRF state cookie。
- **客户端控制 API**（客户端令牌鉴权）：`POST /api/v1/enroll`、`POST /api/v1/heartbeat`、`GET /api/v1/config`。
- **健康检查**：`/healthz`。

### 12.3 配置字段（`server` — 服务端侧）

| 字段 | 说明 |
|------|------|
| `enabled` | 管理服务端总开关，默认 `false` |
| `listen_addr` | 控制台/API 监听地址，默认 `0.0.0.0:9000`（可被 `-listen` 覆盖） |
| `base_url` | 控制台对外可达基础 URL，用于拼接 SSO 回调地址；启用 SSO 时必填。为 HTTPS 时会话 cookie 自动置 `Secure` |
| `db_path` | admins/sessions/clients/policies 的 SQLite 文件路径；留空=`<数据目录>/server.db` |
| `session_ttl_hours` | 管理员会话有效期（小时），默认 12（0=用默认） |
| `signing_key` | 对下发配置签名的 Ed25519 私钥文件路径（格式同 `update-keygen` 产物）；留空则下发配置不带签名 |
| `enroll_token` | 客户端注册须出示的共享密钥；留空=禁止新注册（已注册客户端仍可心跳/拉取） |
| `sso.feishu\|dingtalk\|feilian` | 各企业 SSO 提供方，见下表 |

每个 SSO 提供方（`sso.<provider>`）：

| 字段 | 说明 |
|------|------|
| `enabled` | 是否启用该提供方 |
| `client_id` / `client_secret` | OAuth 应用凭据；`enabled` 时二者必填 |
| `auth_url` / `token_url` / `userinfo_url` | 授权/令牌/用户信息端点。飞书、钉钉留空可用内置默认；**飞连（OIDC）必须显式填写** |

### 12.4 配置字段（`control` — 客户端侧）

```json
"control": {
  "enabled": true,
  "server_url": "https://mgmt.example.com",
  "enroll_token": "<与服务端 server.enroll_token 相同>",
  "public_key": "<服务端签名私钥对应的 base64 Ed25519 公钥>",
  "interval_sec": 60,
  "config_path": "configs/agentguard.json"
}
```

| 字段 | 说明 |
|------|------|
| `enabled` | 回连管理服务端的开关，默认 `false` |
| `server_url` | 管理服务端基础 URL；`enabled` 时必填 |
| `enroll_token` | 首次注册出示的令牌，须与服务端 `server.enroll_token` 一致 |
| `public_key` | 验证下发配置签名的 base64 Ed25519 公钥（与自动更新同一分发模型） |
| `interval_sec` | 心跳/拉取周期（秒），默认 60（0=用默认） |
| `config_path` | 服务端下发配置要覆盖写入的本地配置文件路径 |

### 12.5 诚实边界

- 与自动更新一致：无法防御**签名私钥泄露**的攻击者，也无法察觉服务端**故意扣留**下发；`enroll_token` 为共享密钥，务必经安全渠道分发。
- **不含** Windows 域 / LDAP 集成——身份仅走飞书 / 钉钉 / 飞连三种企业 SSO。
- 客户端在 NAT 后由自身主动拉取，服务端不主动连客户端；下发生效有一个 `interval_sec` 量级的延迟。
