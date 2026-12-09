# ADR-0001：Quick Scan 使用 Node.js 独立 Worker

- 状态：Accepted
- 日期：2026-08-11
- 决策范围：桌面客户端的快速扫描与 F1 安全修复

## 背景

原平台的扫描能力主要运行在 Python Web 后端中。这种实现既无法读取浏览器用户电脑上的 Agent 资产，也让 API 请求、扫描执行和数据库持久化耦合。新产品需要在用户设备上低干扰完成“发现—扫描—修复—复扫—回滚”，并尽量减少首期安装包、冷启动和跨运行时故障。

“Python 一定慢”不是本决策的依据。Quick Scan 的主要工作是受限目录遍历、小文件读取、正则/配置规则、权限和哈希检查，通常是 I/O 密集任务；性能更依赖遍历边界、并发、缓存和规则实现。技术栈决策应同时考虑分发、启动、可维护性和现有能力复用。

## 决策

1. Electron Main 与 Quick Scan/Remediation Worker 都使用 TypeScript/Node.js，但必须分进程运行。
2. Renderer 开启 sandbox 与 context isolation，关闭 nodeIntegration；Renderer 不获得绝对路径、`fs`、`shell`、`child_process` 或通用 IPC。
3. Main 通过 JSON Lines over stdio 启动固定 Worker 文件，不经过 shell，并只支持枚举操作。
4. Quick Worker 负责目标发现、受限遍历、快速规则、本地脱敏、稳定指纹和 F1 修复事务。
5. 高频声明式检测、旧 MCP YARA 核心语义和受限文件内数据流迁入 Node Quick Worker；仍需原生 YARA、完整 AST/跨文件数据流和字节码的能力作为可选、签名、按需启动的深度分析插件接入同一版本化合同。
6. Rust、Go 或 WASM 只有在基准证明 CPU、体积、系统服务稳定性或沙箱能力成为硬瓶颈时才引入。

## 结果

正面结果：

- Quick Scan 只依赖 Electron 自带 Node 运行时；
- Worker 崩溃与界面进程隔离，后续可独立替换；
- 首期不需要安装或打包 Python；
- 高级检测能力仍有清晰复用路径。

代价与约束：

- Node Worker 不是 Main 内线程，仍需维护请求、超时、退出和协议校验；
- NPM 依赖进入桌面供应链，必须锁定版本并持续审计；
- Node 与 Python 插件的 Finding、规则和严重度需要黄金样例做一致性测试；
- 当前 MVP 只实现 Quick Scan，不能把未运行深度分析器解释为绝对安全。

## 重新评估触发条件

- 10 万文件基准无法满足产品性能预算；
- Electron 安装体积或空闲内存成为首发客户阻断项；
- 企业端点服务要求长期低占用、系统级自更新或更强的进程隔离；
- Python 深度插件成为默认必选，导致双运行时成本重新进入所有用户链路。
