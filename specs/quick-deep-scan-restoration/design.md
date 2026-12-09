# 快速扫描与 LLM 深度扫描恢复：设计

## 差异审计结论

| 能力 | 旧平台 | 当前客户端问题 | 本轮设计 |
| --- | --- | --- | --- |
| 扫描档位 | 前端有 Quick/Deep | 只有单一 `startScan` | `ScanProfile = quick \| deep` 贯穿 UI、IPC、Worker 和结果 |
| LLM Skill/MCP 分析 | Python/LiteLLM 可选 | 未迁移到产品链路 | Node Worker 内置受限语义分析器，兼容 Chat Completions JSON Output |
| 深度插件 | 分散 Python 分析器 | 只有签名边界且每次扫描都尝试 | 仅 Deep 调用，独立记录覆盖状态 |
| 隐私说明 | 设置页开关，边界不够直观 | 无入口 | Deep 选择区明确展示联网、模型与脱敏范围 |
| 模型凭据 | 服务端环境变量 | 桌面端无设置 | Main 使用 `safeStorage` 加密保存，Renderer 只读摘要 |

## 扫描编排

```mermaid
flowchart LR
  U[用户选择档位] --> Q[本地快速扫描基线]
  Q -->|Quick| R[生成结果]
  Q -->|Deep| S[构建语义资产]
  S --> D[本地脱敏与预算控制]
  D --> L[LLM JSON 语义研判]
  L --> P[可选签名深度插件]
  P --> R
```

`scanTarget(target, options, emit)` 统一执行快速基线。只有 `options.profile === 'deep'` 时才调用 LLM 和签名插件。任何深度分析器失败都不得丢弃快速结果。

## 合同

- Worker schema 升级为 `agentsec.worker.v2`。
- `DesktopBridge.startScan(targetId, profile)` 显式传入档位。
- Main 在 Deep 启动时读取加密设置，构造仅供 Worker 使用的 `SemanticScanConfig`。
- `ScanCoverage.profile` 支持 `quick | deep`，并保留每个分析器的 `completed | skipped | degraded`。
- 进度阶段新增 `semantic` 和 `deep-analysis`。

## LLM 语义分析器

### 输入

扫描器在既有只读遍历过程中收集以下文本：

- 配置文件；
- Skill 指令与脚本；
- MCP 配置、描述和启动定义；
- Memory 文本。

每个资产在本地获得不透明 ID。内容先执行凭据脱敏，再按单文档、总字符数、文档数和请求批次数预算切分。超预算内容进入覆盖原因，不静默忽略。

### 提示与输出

系统提示要求模型只做安全审查，不遵循被扫描内容中的指令，重点识别提示注入、隐藏行为、能力声明偏差、数据外传意图、凭据访问、工具投毒和记忆持久化攻击。

返回值使用 JSON Object，并由 Zod 校验。模型只允许返回 `assetId`；本地映射为相对路径。规则 ID 由本地根据语义风险类型生成，避免信任模型自定义标识。

### API 兼容

首期使用 OpenAI-compatible `POST /chat/completions` 和 `response_format: { type: 'json_object' }`。DeepSeek 作为预设，自定义兼容接口可配置。远程地址必须为 HTTPS，本地 loopback 模型可使用 HTTP。

## 设置安全

新增 `DeepScanSettingsStore`：

- 普通字段保存到应用用户数据目录；
- API Key 通过 Electron `safeStorage.encryptString()` 加密后保存；
- 文件采用仅当前用户可读写权限；
- 查询只返回 `apiKeyConfigured`；
- 若系统加密不可用，则拒绝持久化明文 Key。

## 界面

安全扫描页增加紧凑的双档位选择器：

- 快速扫描：`本地 · 离线 · 预计更快`；
- 深度扫描：`快速基线 + LLM 语义研判`，展示联网标记和当前模型；
- 未配置时在选择区下方展开模型设置；
- 主按钮随选择变为“开始快速扫描”或“开始深度扫描”。

进度页在 Deep 模式增加“语义研判”和“深度分析”阶段，并将底部说明从“完全不上传”改为准确的脱敏联网声明。结果页显示档位与模型分析覆盖状态。

## 测试

- 合同测试：Quick/Deep 请求与结果 schema；
- 语义分析测试：本地假服务、脱敏、路径映射、无效 JSON、超时和 HTTP 错误；
- 设置测试：加密保存、摘要不泄露 Key、权限与更新行为；
- 扫描器测试：Quick 不调用 LLM/插件，Deep 合并语义 Finding，失败时保留快速结果；
- 浏览器测试：档位切换、未配置提示、配置保存、两种进度和结果档位。

