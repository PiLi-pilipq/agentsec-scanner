# AgentSec Scanner

AgentSec Scanner 是一款**本地优先（Local-First）的 AI 智能体安全扫描与可回滚修复桌面客户端**。它能够自动发现本机安装的各类 AI 编程智能体、桌面宿主、CLI 工具、MCP 服务与共享 Skill 仓库，在纯本地离线隔离环境中执行 **21 项静态规则、关联分析与签名深度插件检查**，并支持 SARIF 2.1.0 报告导出与可回滚安全修复。

所有扫描与修复均在本机完成。Renderer 渲染层不拥有 Node.js 或文件系统权限，实际分析由独立 Sidecar Worker 进程及经 Ed25519 验签的深度分析插件子进程执行。

> 当前版本：`v0.2.1` · 支持 **Windows**、**macOS** 与 **Linux** 本地运行与打包。Windows 下文件权限自动修复（POSIX `chmod`）会如实标记为降级而不会误用 `mode` 代替 Windows ACL，其余智能体发现、静态扫描、深度 YARA/AST 分析、OSV 漏洞查询、Ollama 语义复核与 SARIF 导出均完整可用。

---

## 核心能力

### 1. 多平台智能体自动发现与全机体检
- **38+ 主流智能体一等适配器**：覆盖 OpenClaw、Claude Code（含伴随配置 `~/.claude.json`）、Claude Desktop、OpenAI Codex、Google Antigravity、Gemini CLI、Cursor、Windsurf、Trae / Trae CN、Qoder / Qoder CN、WorkBuddy、CodeBuddy、GitHub Copilot、VS Code Agent Host、Cline、Roo Code、Kilo Code、Continue、Kiro、OpenCode、Qwen Code、Goose、Aider、Cherry Studio、AnythingLLM、LM Studio、Ollama、Zed、Augment、通义灵码、MarsCode、文心快码、CodeMoss、`.agents` 共享 Skill 仓库、Skills Manager、CC Switch 等；
- **目录指纹启发式发现**：自动识别未列入清单的新兴智能体与自定义 MCP/Skill 目录，并自动过滤空壳与纯日志残留卸载目录；
- **一键全机批量体检**：支持单目标深度扫描或一键顺序巡检本机全部有效智能体。

### 2. 分层静态与深度分析引擎（21 项分析器）
- **多智能体配置与 TOML/JSONC 语义审计**：原生零依赖解析 Codex `config.toml`、Claude Code `settings.json` / `hooks`、OpenClaw `openclaw.json` / `exec-approvals.json` 及 IDE 宿主配置，检查网关暴露、沙箱关闭、`approval_policy = "never"`、`bypassPermissions`、宽泛 `Bash(*)` 白名单与全局自动审批；
- **全形态 MCP 静态安全审计**：兼容 `mcpServers`、`mcp_servers`、VS Code `servers` 对象/数组、`context_servers` 与项目级配置，检测危险启动命令、未锁版本动态包（`npx`/`uvx`/`bunx`）、明文环境变量与请求头凭据、无 TLS 远程连接、超时缺失及工具投毒；
- **SkillSpector 静态增强能力**：
  - **TP1–TP4 Unicode 隐写与视觉欺骗**：检测 Plane 14 Unicode Tag 隐形提示注入（ASCII Smuggling）、Trojan Source 双向控制符、零宽字符拆分混淆与西里尔同形异义字仿冒；
  - **LP1–LP4 最小权限偏差**：比对 `SKILL.md` Frontmatter / `metadata.json` 权限声明与脚本实际联网/子进程/凭据读取行为；
  - **SC8 / SC10 供应链静态检查**：识别无对应源码的 `.pyc`/`.pyo`/`.pyd`/`.wasm` 孤立字节码及未锁定 Commit SHA 的可变 Git 依赖；
- **Snyk `agent-scan` 关联分析能力**：
  - **Rug-Pull 基线钉扎与漂移告警**：首次扫描建立本地 SHA-256 指纹基线，后续扫描自动捕获 MCP 定义或 Skill 脚本的静默篡改；
  - **跨组件毒性攻击链（Toxic Flows）**：关联同一智能体上的“外部不可信输入源”与“免人工确认的高权限执行策略”；
- **源码污点数据流与无解压归档/记忆库检查**：支持 Bash、Python、JS/TS 与 PowerShell（`.ps1`）文件内污点追踪；免解压检测 ZIP/TAR/TGZ 路径穿越、符号链接与解压炸弹；只读扫描文本与 SQLite 记忆库（含 `memories_v2_1.sqlite` 等）；
- **Phase 2 签名深度静态插件（`agentsec.analyzer.v1`）**：构建期由内存态临时 Ed25519 密钥对自动签名绑定，无需安装 Python，在独立子进程中执行多条件 YARA 行为规则、Python/JS/TS 跨文件模块 `export -> import` 污点传播、反射混淆 AST 检查以及 7z/RAR/加密/嵌套归档识别；
- **合规标准与可选增强**：
  - 全量告警自动映射 **OWASP MCP Top 10** 与 **OWASP SKILL Top 10** 标准标签；
  - 支持一键导出 **OASIS SARIF 2.1.0** 标准报告（`.sarif.json`）；
  - 可选开启 **OSV.dev 依赖 CVE 批量联网查询**（默认离线关闭，带 24h 本地缓存）；
  - 可选开启 **本机 Ollama（仅限 `127.0.0.1:11434` 回环地址）脱敏语义复核**，辅助降低提示注入误报。

### 3. Cyber-Ops 双主题桌面研判控制台
- 支持 **深色安全控制台（默认）与浅色模式一键切换**；
- **Master-Detail 左右分栏研判台**：支持按规则聚合、按文件聚合与平铺三种视图，右侧常驻证据抽屉展示定位、OWASP 标签、处置建议与 Ollama 复核结论；
- **本地误报忽略持久化**：支持将确认可信的告警标记为忽略并随时恢复；
- **态势可视化**：内置安全健康评分环、各智能体风险堆叠条形图、OWASP Top 10 分布图以及 21 项分析引擎透明透视表。

---

## 架构概览

> 交互式可视化执行流程图（离线自包含 HTML，双击浏览器即可查看）：[docs/execution-flow.html](docs/execution-flow.html)

```text
Vue 3 Renderer（无 Node.js / 文件系统权限 · 双主题研判台）
  <-> Typed Preload Bridge（最小白名单 IPC）
  <-> Electron Main（窗口、来源校验、SARIF 保存对话框、Worker 生命周期）
  <-> JSON Lines over stdio（agentsec.worker.v1 + Zod Schema 校验）
  <-> Node.js Quick Scan & Remediation Worker（21 项分析器）
        └─> Ed25519 签名深度静态分析插件（agentsec.analyzer.v1：YARA + 跨文件 AST）
```

---

## 快速开始

### 环境要求
- Node.js `22.12.0` 或更高版本（依赖内置 `node:sqlite`）
- npm（随 Node.js 安装）

### 安装依赖并启动

```powershell
# 1. 安装依赖
npm ci

# 2. （国内网络首次下载 Electron 二进制时建议配置镜像）
$env:ELECTRON_MIRROR="https://npmmirror.com/mirrors/electron/"
node .\node_modules\electron\install.js

# 3. 构建 Worker + 签名深度插件并启动 Electron 桌面客户端
npm run start
```

仅在浏览器预览前端界面（使用内置演示数据，不读取本机文件）：

```powershell
npm run dev:web
```

可选环境变量（如自定义扫描目录 `AGENTSEC_SCAN_ROOT`、签名规则包清单、镜像地址等）参见 [.env.example](.env.example)。

---

## 校验、构建与打包

```powershell
# 完整校验：Vue/TS 类型检查 + 单元测试与检测质量基准 + Electron 安全审计 + Worker/深度插件签名构建 + 前端构建
npm run verify

# 单独运行正/负标注样例检测质量基准（输出 Precision / Recall / FPR / FNR / 证据完整度）
npm run benchmark:quality

# 生成当前系统的未签名免安装应用目录（输出至 out/）
npm run package

# 打包 Windows x64 安装器（输出至 out/make/squirrel.windows/x64/*Setup.exe）
npm run make:win

# 打包 macOS 分发压缩包（输出至 out/make/zip/darwin/）
npm run make:mac
```

---

## 目录结构

```text
src/
  main/             # Electron 主进程、IPC 校验与 Worker 进程管理
  preload/          # contextBridge 最小权限桥接
  shared/           # 跨进程类型契约与 Zod Schema
  worker/           # 智能体发现、静态扫描、TOML、OSV、Ollama、SARIF、规则包与修复引擎
  deep-analyzer/    # Phase 2 轻量签名深度静态插件（YARA + 跨文件 AST + 深层归档）
  renderer/         # Vue 3 双主题安全运维控制台界面
scripts/            # Electron 安全基线审计与 Worker/插件临时密钥签名构建脚本
tests/              # 单元测试、语义回归与开源集成测试套件
fixtures/           # 安全/高危测试夹具与语义一致性基线样例
specs/ & docs/      # 产品设计规格、迁移状态与 ADR 架构决策记录
```

---

## 开源致谢与参考文档

- 第三方开源规则与架构致谢详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
- [Worker 运行时架构决策](docs/adr/0001-worker-runtime.md)
- [安全扫描产品化设计](specs/security-scan-productization/design.md)
- [智能体发现入口设计](specs/agent-discovery-entry/design.md)
