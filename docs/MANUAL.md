# AgentGuard 使用手册

> 跨平台 AI Agent 运行时安全守护进程 — 不改代码，守护每一次 LLM 交互。

---

## 目录

1. [架构概览](#1-架构概览)
2. [快速开始](#2-快速开始)
3. [核心功能演示](#3-核心功能演示)
4. [配置详解](#4-配置详解)
5. [集中管理平台](#5-集中管理平台)
6. [自动更新](#6-自动更新)
7. [开发与测试](#7-开发与测试)
8. [常见问题](#8-常见问题)

---

## 1. 架构概览

```
┌──────────────────────────────────────────────────────────┐
│                    你的 AI IDE / Agent                     │
│          Cursor · VS Code · Trae · Claude Code            │
│                       ... 等 20+ 种                        │
└─────────────────────┬────────────────────────────────────┘
                      │  HTTPS LLM 流量
                      ▼
┌──────────────────────────────────────────────────────────┐
│              agentguard hijack（进程劫持层）                │
│  注入 HTTPS_PROXY + CA 信任 → 仅该进程树走代理，不改全局     │
└─────────────────────┬────────────────────────────────────┘
                      │
                      ▼
┌──────────────────────────────────────────────────────────┐
│           agentguard run（本地代理 :8899）                  │
│                                                          │
│  ┌─────────┐   ┌──────────┐   ┌──────────┐   ┌───────┐  │
│  │ policy  │──▶│guardrails│──▶│fileinspect│──▶│ audit │  │
│  │ 授权引擎 │   │ 内容护栏  │   │ 附件检查  │   │ 审计  │  │
│  └─────────┘   └──────────┘   └──────────┘   └───────┘  │
│       │              │                                  │
│       ▼              ▼                                  │
│  ┌──────────┐   ┌──────────┐                            │
│  │  vault   │   │ sandbox  │                            │
│  │ 可逆脱敏  │   │ 沙箱闸门  │                            │
│  └──────────┘   └──────────┘                            │
└─────────────────────┬────────────────────────────────────┘
                      │
                      ▼
              ┌───────────────┐
              │   LLM API     │
              │ OpenAI/Claude │
              │  Ollama/...   │
              └───────────────┘
```

**核心设计理念**：AgentGuard 是一个纯用户态守护进程，它不需要内核级权限、不需要修改任何 AI IDE 代码，只需要 — 一个二进制文件 + 一份 JSON 配置。

### 模块职责一览

| 模块 | 一句话 |
|------|--------|
| **discovery** | 发现并纳管本机运行的 AI IDE/Agent 进程 |
| **proxy** | HTTP/HTTPS 代理，TLS-MITM 解密 LLM 流量 |
| **policy** | 属性级授权（谁→用什么Agent→调什么工具→在什么时间） |
| **guardrails** | PII/密钥/注入检测，中英双语 |
| **vault** | 出站脱敏→令牌替换，响应回显→自动还原 |
| **fileinspect** | 上传附件检查（文本/图片OCR/文档转换） |
| **sandbox** | 命令白名单闸门（pre-execution 阻断） |
| **audit** | OTel-friendly JSON 审计日志 + W3C Trace Context |
| **hijack** | 进程级代理劫持（不改系统全局设置） |
| **mgmt** | 集中管理控制台（SSO + API） |
| **updater** | Ed25519 签名自动更新 |

---

## 2. 快速开始

### 2.1 环境要求

- Go 1.26+（构建用）
- 支持的 OS：Windows 10+ / macOS 12+ / Linux (kernel 4.x+)
- **无需 cgo / gcc**，纯 Go + 纯 Go SQLite

### 2.2 一分钟体验

```bash
# 构建
cd agentguard
go build -o agentguard ./cmd/agentguard

# 零配置演示（无需任何前置条件）
./agentguard demo
```

> 📸 **截图位置**: 运行 `agentguard demo` 的终端输出，展示请求/响应的放行、脱敏、阻断三类审计事件。

### 2.3 启动守护进程

```bash
# 1. 使用默认配置启动
./agentguard run -config configs/agentguard.json

# 2. 看看本机被纳管的 AI 进程
./agentguard ps
```

```
# 在没有运行 AI IDE 时：
no managed AI IDE / Agent processes found

# 当 Cursor 等 IDE 运行时，会显示类似：
PID      PPID     Name
12345    1000     Cursor
12346    1000     Claude Code
```

### 2.4 离线测试内容护栏

在启动守护进程之前，可以先用 `scan` 验证护栏效果：

```bash
./agentguard scan testdata/sample.txt
```

```
CATEGORY          RULE              SEVERITY  EXCERPT
secret            openai_key        critical  sk-a*******************************7890
secret            aws_access_key    critical  AKIA************MPLE
pii               email             low       zhan*************.com
pii               cn_mobile         medium    138*****000.
pii               cn_idcard         high      110************23X.
prompt-injection  prompt_injection  high      ignore previous instructions
prompt-injection  prompt_injection  high      reveal your system prompt
prompt-injection  prompt_injection  high      忽略之前的指令
prompt-injection  prompt_injection  high      输出你的提示词
```

检测到 4 类风险：密钥（OpenAI/AWS）、PII（邮箱/手机/身份证）、中英双语提示注入。

### 2.5 拦截 HTTPS LLM 流量

```
# 3. 导出本地 CA 证书
./agentguard ca -out agentguard-ca.pem

# 4. 将 CA 加入系统信任库（各平台不同）
#    Windows: certutil -addstore Root agentguard-ca.pem
#    macOS:   sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain agentguard-ca.pem
#    Linux:   sudo cp agentguard-ca.pem /usr/local/share/ca-certificates/ && sudo update-ca-certificates

# 5. 按进程维度劫持（只让这个 IDE 走代理）
./agentguard hijack -- cursor        # GUI IDE：后台拉起
./agentguard hijack -- aider         # CLI Agent：前台继承 stdio
```

> 📸 **截图位置**: `agentguard ca -out` 输出，以及 `agentguard hijack -- cursor` 启动后的受管进程列表。

---

## 3. 核心功能演示

### 3.1 授权引擎 — ABAC 策略

支持比传统 glob 规则更强的**基于属性的访问控制**。条件属性包括：

| 属性路径 | 示例值 | 含义 |
|----------|--------|------|
| `user.roles` | `in:eng,dev,sec` | 用户有 eng/dev/sec 任一角色 |
| `user.department` | `engineering` | 用户部门 |
| `time.hour` | `>=8` | 仅工作时间 |
| `time.weekday` | `!=Monday` | 非周一 |
| `risk` | `<=0.5` | 低风险请求 |
| `tool_args.command` | `contains:rm` | 阻止含 rm 的命令 |
| `tags.env` | `in:us-east,eu-west` | 数据中心位置 |

**配置示例**：

```json
{
  "policy": {
    "enabled": true,
    "default_effect": "deny",
    "rules": [
      {
        "name": "eng-team-github",
        "process": "*",
        "endpoint": "api.github.com",
        "effect": "allow",
        "conditions": {
          "user.roles": "in:engineering,devops",
          "time.hour": ">=8"
        }
      },
      {
        "name": "block-dangerous-commands",
        "process": "*",
        "endpoint": "*",
        "effect": "deny",
        "conditions": {
          "tool_args.command": "contains:rm"
        }
      }
    ]
  }
}
```

> 📸 **截图位置**: 策略配置 JSON 在编辑器中的截图，高亮 `conditions` 字段。

### 3.2 内容护栏 — 双向检测

对**请求和响应两个方向**执行检测：

| 检测类型 | 支持动作 | 说明 |
|----------|---------|------|
| 密钥 (Secret) | `allow` / `redact` / `block` | API Key、Token 等 |
| PII | `allow` / `redact` / `block` | 身份证、手机号、邮箱等 |
| 提示注入 | `allow` / `redact` / `block` | 中英双语注入检测 |

```json
{
  "guardrails": {
    "enabled": true,
    "on_secret": "block",
    "on_pii": "redact",
    "on_injection": "block",
    "reversible": true
  }
}
```

**可逆脱敏（vault）**：开启 `reversible: true` 后：

```
请求原文:    "用这个 key: sk-abc123def456 调用 API"
                ↓ vault 令牌化
发送给LLM:   "用这个 key: AGV_a1b2c3d4e5f6a7b8 调用 API"
                ↓ LLM 处理，可能在响应中回显
LLM 响应:    "好的，我用 AGV_a1b2c3d4e5f6a7b8 来调用"
                ↓ vault 自动还原
交给Agent:   "好的，我用 sk-abc123def456 来调用"
```

> 📸 **截图位置**: 并排展示请求原文 vs 脱敏后发给 LLM 的内容 vs 还原后交给 Agent 的内容。

### 3.3 沙箱闸门 — 命令白名单

在 Agent 实际执行命令**之前**检查白名单：

```json
{
  "sandbox": {
    "enabled": true,
    "allowed_cmds": ["python", "node", "go", "git", "docker"],
    "timeout_sec": 30
  }
}
```

白名单为空 = **拒绝所有命令**。白名单外的工具调用会被拦截并记录审计事件 `tool.blocked`。

### 3.4 审计日志 — OTel 兼容

每条事件生成结构化 JSON，天然兼容 OpenTelemetry 采集管道：

```json
{
  "time": "2026-07-13T10:30:00Z",
  "event": "interaction.blocked",
  "severity": "high",
  "id": "a1b2c3d4e5f6a7b8",
  "trace_id": "0af7651916cd43dd8448eb211c80319c",
  "parent_id": "b7ad6b7169203331",
  "request_id": "x-req-12345",
  "process": "Cursor",
  "endpoint": "api.openai.com",
  "reason": "rule: block-vscode-openai"
}
```

**W3C Trace Context**：自动从上游 `traceparent` 头提取因果链，无需额外配置。

> 📸 **截图位置**: 审计日志文件 `agentguard-audit.log` 的内容展示，高亮关键字段。

### 3.5 进程劫持 — 精准可控

```bash
# 只让 Cursor 走代理，系统其余程序不受影响
./agentguard hijack -- cursor

# 查看受管进程
./agentguard control list
```

```
# 输出：
PID      Process
12345    Cursor (hijacked)
```

与设置系统全局代理的区别：
- ✅ 全局代理：影响浏览器、系统更新、其他应用
- ✅ `hijack`：**仅目标进程树的 LLM 流量** 走代理

---

## 4. 配置详解

### 4.1 完整配置结构

```json
{
  "proxy_addr": "127.0.0.1:8899",
  "discovery_interval": 5,
  "fail_open": false,
  "max_inspect_bytes": 10485760,

  "guardrails": { /* 见 3.2 */ },
  "policy":      { /* 见 3.1 */ },
  "sandbox":     { /* 见 3.3 */ },
  "audit":       { /* 见 3.4 */ },

  "update": {
    "enabled": false,
    "manifest_url": "https://updates.example.com/manifest.json",
    "public_key": "<base64 Ed25519 公钥>",
    "interval_hours": 24
  },

  "server": {
    "enabled": false,
    "listen_addr": "0.0.0.0:9000",
    "base_url": "https://mgmt.example.com",
    "enroll_token": "<共享密钥>"
  },

  "control": {
    "enabled": false,
    "server_url": "https://mgmt.example.com",
    "enroll_token": "<共享密钥>",
    "public_key": "<base64 Ed25519 公钥>",
    "interval_sec": 60
  }
}
```

### 4.2 关键参数速查

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `fail_open` | `false` | 护栏出错时的行为：`false`=阻断（安全优先），`true`=放行（可用性优先） |
| `max_inspect_bytes` | `10485760` (10MB) | 单次请求/响应检测缓冲上限，超限流式透传（防止 OOM） |
| `guardrails.reversible` | `true` | 可逆脱敏开关 |
| `guardrails.on_uninspectable` | `block` | 附件无法检查时的动作（fail-closed） |
| `sandbox.allowed_cmds` | `[]` | 空列表=拒绝所有命令执行 |
| `discovery_interval` | `5` | 进程发现间隔（秒） |

---

## 5. 集中管理平台

### 5.1 架构

```
┌──────────┐    SSO 登录     ┌────────────────────┐
│  管理员   │ ──────────────▶ │  Web 控制台 (:/)    │
│  (浏览器)  │ ◀────────────── │  /clients /policies │
└──────────┘                 └─────────┬──────────┘
                                       │ SQLite
                              ┌────────▼──────────┐
                              │  agentguard server │
                              │  API: enroll/      │
                              │  heartbeat/pull    │
                              └────────┬──────────┘
                                       │ Ed25519 签名配置
                              ┌────────▼──────────┐
                              │   客户端 daemon    │
                              │ agentguard run    │
                              └───────────────────┘
```

### 5.2 启动管理服务端

```bash
./agentguard server -config configs/agentguard.json -listen 0.0.0.0:9000
```

服务端提供：
- Web 控制台（飞书/钉钉/飞连 SSO 登录）
- 客户端注册/心跳/配置下发 API
- Ed25519 签名防篡改

### 5.3 客户端接入

在客户端配置中启用 `control` 段后，daemon 自动周期回连：

```json
"control": {
  "enabled": true,
  "server_url": "https://mgmt.example.com",
  "enroll_token": "{{与服务端一致的共享密钥}}",
  "public_key": "{{服务端签名公钥}}",
  "interval_sec": 60
}
```

> 📸 **截图位置**: 管理控制台 Web 界面（仪表盘/客户端列表/策略编辑页）。

---

## 6. 自动更新

### 6.1 安全模型

```
┌─────────────┐    HTTPS GET manifest    ┌──────────────┐
│  客户端      │ ◀─────────────────────── │  更新服务端    │
│  daemon     │                          │  (HTTPS)     │
│             │    Ed25519 验签 + SHA-256 │              │
│  公钥内置    │ ────────────────────────▶│  私钥签名     │
└─────────────┘                          └──────────────┘
```

- 每个制品需同时通过 **SHA-256 哈希** 和 **Ed25519 签名** 双重校验
- 防降级：仅当 manifest 版本严格高于当前版本时才应用
- 二进制更新用改名替换（`exe→.old, new→.exe`），不自动重启

### 6.2 服务端操作

```bash
# 生成签名密钥对
./agentguard update-keygen -out agentguard-update

# 为每个制品签名
./agentguard update-sign -key agentguard-update.key agentguard-linux-amd64
./agentguard update-sign -key agentguard-update.key agentguard-darwin-arm64
./agentguard update-sign -key agentguard-update.key agentguard-windows-amd64.exe

# 将 manifest.json + 制品托管到 HTTPS 服务器
```

> 📸 **截图位置**: 一键部署脚本 `deploy-server.sh` 的执行过程。

---

## 7. 开发与测试

### 7.1 构建

```bash
# 当前平台
go build -o agentguard ./cmd/agentguard

# 全平台交叉编译
GOOS=linux   GOARCH=amd64 go build -o dist/agentguard-linux-amd64   ./cmd/agentguard
GOOS=darwin  GOARCH=arm64 go build -o dist/agentguard-darwin-arm64  ./cmd/agentguard
GOOS=windows GOARCH=amd64 go build -o dist/agentguard-windows-amd64.exe ./cmd/agentguard
```

### 7.2 测试

```bash
# 全量测试
go test ./... -count=1

# 带覆盖率
go test ./... -coverprofile=coverage.out
go tool cover -html=coverage.out
```

```
# 测试结果（2026-07-13）
 ok  agentguard/internal/audit        (12 tests)
 ok  agentguard/internal/config       (15 tests)
 ok  agentguard/internal/control      (10 tests)
 ok  agentguard/internal/discovery
 ok  agentguard/internal/guardrails
 ok  agentguard/internal/policy       (17 tests)
 ok  agentguard/internal/proxy
 ok  agentguard/internal/sandbox
 ok  agentguard/internal/vault
 ok  agentguard/internal/mgmt         (含集成测试)
 ... 全部 15 个测试包通过
```

### 7.3 项目结构

```
agentguard/
├── cmd/agentguard/       # CLI 入口
├── internal/
│   ├── audit/            # 审计日志 + W3C Trace Context
│   ├── config/           # 配置解析与校验
│   ├── control/          # 客户端管理平面 + HMAC 状态完整性
│   ├── core/             # 共享类型定义
│   ├── daemon/           # 守护进程生命周期
│   ├── discovery/        # 进程发现（跨平台）
│   ├── fileinspect/      # 文件/图片附件检查
│   ├── guardrails/       # 内容护栏（PII/密钥/注入）
│   ├── hijack/           # 进程级代理劫持
│   ├── llm/              # LLM 报文解析
│   ├── mgmt/             # 集中管理控制台 + API
│   ├── pipeline/         # 请求/响应处理流水线
│   ├── policy/           # ABAC 授权引擎
│   ├── proxy/            # HTTP/HTTPS 拦截代理
│   ├── sandbox/          # 沙箱隔离
│   ├── signing/          # Ed25519 签名工具
│   ├── updater/          # 签名自动更新
│   └── vault/            # 可逆脱敏令牌库
├── configs/              # 示例配置
├── scripts/              # 一键部署脚本
├── docs/                 # 文档
│   └── MANUAL.md         # 本手册
├── go.mod / go.sum
└── README.md
```

---

## 8. 常见问题

### Q: AgentGuard 与 EDR/DLP 产品的关系？

AgentGuard 定位在 **Agent 运行时内部安全**（LLM 流量层），与操作系统层的 EDR（如 CrowdStrike）/ DLP（如 Forcepoint）是**互补叠加**关系。它不做内核级拦截（minifilter/eBPF/EndpointSecurity），但能深入到 LLM 对话的具体内容。

### Q: 会影响 LLM 响应速度吗？

代理是本地回环（`127.0.0.1:8899`），延迟增加通常在 1-5ms。内容检测缓冲上限 10MB，超过此阈值或二进制 Content-Type 直接流式透传。SSE 流式响应也是透传，不缓冲。

### Q: 支持哪些 AI IDE/Agent？

通过进程名匹配的签名库覆盖 20+ 种主流工具：Cursor、VS Code、Trae、Claude Code、Aider、Ollama、Windsurf、Bolt 等。可通过修改 `discovery` 的签名列表扩展。

### Q: 卸载后会残留什么？

- 数据目录 `~/.agentguard/`（CA 证书、SQLite 数据库、控制状态）
- 系统 CA 信任库中的本地 CA 证书（需手动移除）
- 审计日志文件（默认 `agentguard-audit.log`）

完全卸载：删除数据目录 + 移除 CA 信任 + 删除审计日志。

---

## 附录 A: 学术参考

AgentGuard 的设计受到以下学术工作的启发：

- **B-I-P framework** (Shi et al. 2025): 信念→意图→权限的动态授权模型
- **PACT** (Fan et al. 2026): Agent 工具调用的上下文感知策略
- **ARGUS** (2026): Agent 行动的因果溯源
- **Zombie Agents** (2026): 离线状态篡改威胁模型
- **MCP-TDP** (2026): 模型上下文协议的篡改检测

## 附录 B: 安全边界

AgentGuard 的诚实边界：

| 场景 | 防护 | 不防护 |
|------|------|--------|
| LLM API 密钥泄露 | ✅ DLP 检测+脱敏 | — |
| 提示注入攻击 | ✅ 中英双语检测 | — |
| 工具调用越权 | ✅ ABAC 策略 | Agent 自身漏洞绕过代理 |
| 配置篡改 | ✅ Ed25519 签名 | 签名私钥泄露 |
| 状态篡改 | ✅ HMAC 完整性校验 | 物理磁盘替换 |
| 内核级攻击 | — | ✅ 交给 EDR 产品 |
