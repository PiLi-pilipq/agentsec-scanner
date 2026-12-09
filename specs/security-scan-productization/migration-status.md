# 扫描能力迁移状态

> 更新日期：2026-08-11  
> 客户端版本：v0.2.1  
> 原则：执行能力前移到资产所在端；是否使用 Node.js 重写与是否完成前移是两个不同问题。

## 已进入本地 Quick Worker

| 旧能力 | v0.2.1 本地实现 | 验证 |
| --- | --- | --- |
| OpenClaw 配置检查 | 结构化 JSON/JSONC 检查网关监听、认证、TLS、可信代理、速率限制、沙箱、工作区权限、高权限工具、日志脱敏、自动审批、渠道策略和会话隔离 | `scanner.test.ts` |
| `exec-approvals.json` | 自动放行、关闭询问和空 allowlist | `scanner.test.ts` |
| MCP Lite / YARA 语义 | 多种 MCP 配置形态、危险命令、硬编码凭据、非 TLS、超时、固定路径，以及旧 YARA 中的强制调用、代码/命令注入、凭据收集、数据外传、脚本/SQL 注入、系统操纵和工具投毒 | `scanner.test.ts`、`parity.test.ts` |
| Skill 基础/高级静态规则 | 提示注入、动态执行、下载即执行、反向 Shell、路径/SQL 注入、数据外传、混淆、资源滥用、供应链、元数据、通配权限和触发条件 | `scanner.test.ts`、`parity.test.ts` |
| 源码数据流 | 迁移旧 Bash 污点传播，并扩展到 Python/JavaScript/TypeScript 的受限文件内敏感来源、变量传播、网络外发和网络内容执行 | `source-dataflow.test.ts` |
| 归档与二进制结构 | ZIP、TAR/TGZ 路径穿越、符号/硬链接、资源耗尽、可执行条目；PE/ELF/Mach-O 魔数与伪装扩展名 | `archive-binary.test.ts` |
| Memory 专项 | 文本与 SQLite 中的提示注入、数据外传、提权、隐藏持久化、外部回调、编码块和控制字符 | `scanner.test.ts`、`parity.test.ts` |
| 凭据检查 | AWS、GitHub、Google、Slack、Stripe、私钥、连接串和通用明文凭据；证据不返回密钥内容 | `scanner.test.ts` |
| Whitzard IOC | 已知恶意文件哈希、C2 IP、域名和发布者 | Quick Worker 内置情报与哈希检查 |
| 文件权限 | macOS/Linux POSIX 权限检查、F1 收敛、复扫和回滚 | `remediation.test.ts` |
| Rule Pack 供应链 | Ed25519 签名、SHA-256 完整性、稳定/测试通道、确定性灰度、Overlay 更新和最近可信版本回退 | `rule-pack-loader.test.ts` |

## 已补齐的可信结果边界

- Worker 请求和响应使用 `agentsec.worker.v1`，Main 对完整响应执行 schema 校验；
- 结果记录规则包版本、发现/检查/跳过计数、每个分析器的 `completed/skipped/degraded` 和原因；
- 超大文件、未知类型、符号链接、读取失败、解析失败和文件上限不再静默；
- 取消或超时会终止 Worker，新任务会启动干净进程；
- 零发现只表述为“在本次已检查范围内未发现问题”。

## 仍属于深度插件的能力

以下能力没有被几条 Node 正则冒充为已迁移：

- 原生 YARA/YARA-X 执行（核心 MCP 规则语义已迁移）；
- 完整 Python/JavaScript AST 与跨文件数据流（受限文件内数据流已迁移）；
- 7z/RAR 安全解包、嵌套归档内容与深层规则扫描（ZIP/TAR/TGZ 结构检查已迁移）；
- 二进制字节码与源码一致性（文件魔数和伪装扩展名已进入 Quick Worker）；
- 完整跨 Skill 关联、动态行为和可选外部分析器。

v0.2.1 已实现 `agentsec.analyzer.v1` 本地插件合同。插件必须通过 Ed25519 签名、入口摘要、目录包含、输出 schema、大小和超时校验；当前仓库尚未分发带独立运行时的生产深度插件，因此这些分析器会被准确标记为 `skipped`。

## 下一退出条件

1. 将仍需原生 YARA、完整 AST/跨文件数据流、7z/RAR 和字节码的旧 Core 构建为 macOS/Windows 独立签名制品；
2. 用同一黄金目录同时运行旧引擎和新插件，比较规则语义、严重度、证据和跳过状态；
3. 补齐二进制、Windows ACL 和 1k/10k/100k 文件矩阵；
4. 在正式离线签名流水线中发布当前基线 Rule Pack，并接入更新控制面。
