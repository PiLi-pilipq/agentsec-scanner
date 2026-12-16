# Changelog

All notable changes to **AgentSec Scanner** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) and [Semantic Versioning](https://semver.org/lang/zh-CN/).

## [0.5.0] - 2026-12-16

### Added
- **内置开箱即用的离线 ONNX 模型权重与 SHA-256 交付门禁**：
  - 将 `testsavantai/prompt-injection-defender-small-v0-onnx` 离线动态量化为 INT8（QUInt8，**27.64 MiB**，压缩约 75%），直接随 Git 仓库交付，克隆即开箱启用，单次推理延迟降低约 36%，在 33 项标注检测基准上保持 **100.0% Precision / 100.0% Recall / 0.0% FPR**。
  - 新增 `models/prompt-injection-onnx/manifest.json` 完整性清单，在运行时加载器与 `build:worker` 打包流程中强制执行 SHA-256 校验；升级 `npm run download:model` 支持 SHA-256 校验、多源国内镜像自动回退及可选 `--fp32` 切换。
- **全平台跨宿主可逆修复增强（PR #4）**：
  - 新增保缩进、保注释的 JSON / JSONC 语法树原地补丁器（`src/worker/jsonc-patch.ts`），完整保留 Tab/空格缩进、行内/块注释与尾逗号。
  - 新增统一多配置根防越界路径解析器（`src/worker/target-paths.ts`），打通主目录、伴随配置（如 `~/.claude.json`）及 IDE 扩展配置根（`[user-config]/...`）的修复、隔离与指纹信任，并硬性保护核心宿主配置文件。
  - 新增 `redact-mcp-secrets` 修复配方，自动将 MCP 明文凭据替换为 `${env:VAR}` / `${VAR}` 环境变量引用，并在 Diff 预览中对旧密钥自动打码。
  - 扩充 `YARA_*` / `DEEP_*` / `DATAFLOW_*` / `SKILL-RUG-PULL-DETECTED` 等高危规则隔离覆盖，支持抗系统副产物（`__pycache__`、`.DS_Store`、`Thumbs.db`）干扰的目录级指纹信任。
- **无边框安全控制台与全功能设置中心**：
  - 全新无边框一体化原生窗口（Windows `titleBarOverlay` / macOS `hiddenInset`），支持「浅色 / 跟随系统 / 深色」三态主题同步与离线可变字体（Plus Jakarta Sans、Noto Sans SC、JetBrains Mono）。
  - 新增 5 分区设置中心：常规与外观、扫描预设（快速/标准/深度）与单文件体积上限、排除项白名单与规则目录管理、HTML / Markdown / SARIF / JSON 四格式脱敏报告导出、本机 Ollama 连通检测、缓存清理与引擎自检。
- **多核并行与增量扫描提速**：
  - 引入基于 Node 原生 `node:sqlite` WAL 的按文件哈希增量扫描缓存（`src/worker/scan-cache.ts`）与批量扫描多核自适应并发调度。
- **资产发现引擎正式接入「添加目录」流程（PR #2 生产集成）**：
  - 将 `src/worker/asset-discovery/` 有界目录遍历与特征识别引擎正式接入 Electron 主进程与 Worker（`register-directory` / `registerDirectoryTargets` / `registerManualSingleTarget`），支持自定义/便携目录自动定型与父目录多智能体实例批量发现，同时过滤示例、依赖包与缓存噪音并保护普通代码仓库不被误拆。
- **统一版本源管理**：
  - 新增 `src/shared/version.ts`，从 `package.json` 单点导出 `APP_VERSION`，覆盖设置中心、SARIF / HTML / JSON 报告导出与签名深度插件清单，消除多处硬编码。

### Changed
- 全面润色用户端界面文案，去除耗时、内部规则技术术语与底部冗余状态栏信息，提升消费级安全工具可读性。
- 修正彻底清理隔离后的事务状态为 `purged`（已彻底清理），实时同步左侧隔离角标，并拦截弹窗打开时的上下方向键穿透。

## [0.2.1] - 2026-12-15

### Added
- 引入多语言 Tree-sitter WASM AST 语义精校引擎（Python / JavaScript / TypeScript / TSX / Bash）与函数作用域污点分析，显著降低合法 API 客户端技能误报。
- 引入本地离线 ONNX 提示注入语义复核与中英双语防御性语境识别。
- 升级智能混合单视图研判台（Master-Detail）、批量可逆修复向导、本地隔离区与 SHA-256 防篡改指纹信任库（PR #3）。
- 内置 33 项正/负标注样例检测质量回归基准与 Electron 10 项安全基线静态审计。
