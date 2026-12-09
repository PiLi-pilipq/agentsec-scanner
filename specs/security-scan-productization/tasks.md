# 安全扫描 Consumer Desktop MVP：实施任务

> 更新日期：2026-08-11  
> 状态说明：`[x]` 已在当前仓库实现并通过本地验证；`[ ]` 为发布前或后续里程碑。

## M1.0 可运行产品闭环

- [x] 建立独立 Git 项目与 Electron Forge + Vue 3 + TypeScript 工程。
- [x] Renderer 开启 sandbox/context isolation，关闭 nodeIntegration，并限制导航与新窗口。
- [x] Preload 只暴露目标发现、扫描、修复、回滚和历史等显式接口。
- [x] Main 通过固定路径和无 shell 的 JSONL stdio 管理独立 Node Worker。
- [x] 自动发现默认 OpenClaw 目录，并支持由系统目录选择器添加通用 Agent 目录。
- [x] Renderer 不接收本地绝对路径；结果默认只展示大众语言，技术证据下沉到高级信息。
- [x] Quick Scan 覆盖配置暴露、沙箱关闭、MCP 过度授权、Skill 危险命令/提示注入、Memory 注入、明文凭据和敏感文件权限。
- [x] 跳过符号链接、超大文件和常见构建目录，并设置单文件与总文件数预算。
- [x] 实现扫描真实进度、风险摘要、高/中/低风险数量与安全可修复数量。
- [x] 实现 F1 文件权限收敛：计划、应用、持久化事务、自动复扫、回滚和内容冲突检查。
- [x] 提供浏览器演示 Bridge，用于不授予文件权限的 Renderer 视觉验证。
- [x] 完成 Docker Desktop 风格的桌面控制台改版：统一顶部命令栏、浅色侧栏、指标区、任务/问题表格和底部状态栏；采用系统字体与精简中文，颜色只辅助表达状态和操作。
- [x] 建立风险/安全黄金样例、扫描测试、修复/回滚测试和 Electron 静态安全审计。
- [x] 运行时与完整 npm 依赖审计均为 0 个已知漏洞；通过移除无修复的 DMG 链路和锁定已修复 `tar/tmp` 版本消除构建链告警。
- [x] 迁移并更新需求、产品技术设计与 Worker 运行时 ADR。

## M1.1 公开测试版前

- [x] 为 JSONL 合同增加 `schemaVersion`，并对 Worker 响应执行完整 schema 校验。
- [x] 增加取消扫描、Worker 强制终止、孤儿进程清理和超时状态的端到端测试。
- [x] 支持签名声明式 Overlay Rule Pack、版本、灰度、完整性校验和最近可信版本回退。
- [ ] 在正式签名流水线中把当前内置基线规则发布为独立 Rule Pack 制品，并完成在线更新控制面。
- [x] 引入 Agent Adapter 注册表，完成 OpenClaw 版本识别、OpenClaw/Claude/Cursor 候选路径和覆盖声明。
- [x] 补齐 `Coverage/Skipped/Degraded`，避免把未执行的深度分析解释为无风险。
- [ ] 扩展 F1 白名单；F2 停用 Skill/MCP、关闭公网监听等必须使用逐项影响确认。
- [ ] 建立相对路径、大小写、Windows ACL、符号链接逃逸和 TOCTOU 破坏性测试矩阵。
- [ ] 使用系统凭据库保护本地敏感状态，并对修复历史增加完整性校验。
- [ ] 完成 Windows/macOS 应用图标、安装器、代码签名、公证和干净机安装测试；DMG maker 在其 `image-size/appdmg` 链路修复已知 DoS 后再启用，当前 macOS 使用 ZIP/未签名 `.app` 验证。
- [ ] 接入签名自动更新、崩溃脱敏和本地诊断导出。
- [ ] 建立 1k/10k/100k 文件性能基准与 CPU、峰值内存、冷启动预算。
- [ ] 建立持续依赖审计，并完成许可证、Electron fuses 与 ASAR 完整性检查。

## M1.2 深度扫描插件

- [x] 定义 language-neutral Analyzer Plugin v1 合同、能力声明、签名/摘要校验、路径边界、资源预算和退出状态。
- [x] 将旧 MCP YARA 核心语义、旧 Bash 污点传播和 ZIP/TAR/TGZ 安全结构检查迁入无 Python 依赖的 Quick Worker。
- [ ] 将仍需原生 YARA、完整 AST/跨文件数据流、7z/RAR 和字节码的旧分析器构建为独立签名制品。
- [x] 插件缺失或失败时显示“部分区域未完成检查”，Quick Scan 仍可独立完成。
- [ ] 深度动态分析进入临时沙箱，不继承用户凭据和真实网络。
- [ ] 用黄金样例验证旧 Python 分析器与新统一 Finding 的规则一致性。
  - [x] 已将旧平台 Config、MCP Lite、Memory、高级 Skill/MCP 和 MCP YARA 语料固化为本地语义一致性测试。
  - [ ] 仍需在深度插件制品完成后，对原生 YARA、完整 AST/跨文件数据流、7z/RAR 和字节码结果执行双引擎快照对比。

## M2 企业受管与治理

- [ ] 端点身份、出站连接、任务租约、取消、进度和幂等结果上传。
- [ ] 控制面改为选择端点/资产，不再接收浏览器用户电脑的路径。
- [ ] 脱敏结果、证据分级、策略版本、例外到期、基线和差异。
- [ ] JSON/SARIF/HTML/Markdown 与 Agent BOM 报告。

## 当前验证命令

```bash
npm run verify
```

正式发版还必须完成 M1.1；当前仓库定位为可运行、可演示、可继续扩展的 Consumer Desktop MVP，而不是已经达到生产签名与企业合规要求的最终制品。
