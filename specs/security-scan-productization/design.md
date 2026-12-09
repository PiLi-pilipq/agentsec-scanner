# 安全扫描产品化迭代：产品与技术设计

> 版本：v0.5（桌面运维控制台界面版）  
> 日期：2026-08-11  
> 前置需求：[requirements.md](./requirements.md)  
> 范围：安全扫描产品形态、架构、数据边界、已实现 MVP 与迁移路线

## 0. 设计摘要

本设计建议把当前“Web 后端直接读取本机目录”的安全扫描，重构为五层桌面安全产品：

1. **Desktop Client**：Electron + Vue 桌面客户端，是普通用户看到的完整产品；
2. **Client Orchestrator**：Node.js 主进程，负责窗口、托盘、更新、IPC 和本地任务编排；
3. **Quick Scan/Remediation Worker**：独立 TypeScript/Node.js 工作进程，执行快速规则、脱敏和可回滚 F1 修复；Python 只作为可选深度分析插件；
4. **Endpoint Service**：企业场景中的可选受管组件，负责身份、任务租约、规则同步和进程监督；
5. **Control Plane**：现有 FastAPI + Web 平台演进而来的企业控制面，只管理资产、策略、结果和报告。

普通用户只需要安装客户端，通过“立即扫描—一键修复—复扫确认”完成使用；默认界面不展示内部路径、规则 ID、分析器或代码片段。开发者仍可使用同一内核的 CLI，企业用户可通过 Web 平台管理端点，但真正读取文件、扫描和修复的始终是本地 Worker。

```mermaid
flowchart LR
    U[普通 Agent 用户] --> APP[AgentSec 桌面客户端<br/>安全状态·扫描·一键修复]
    DEV[开发者 / CI] --> CLI[AgentSec CLI]
    A[安全管理员] --> WEB[Web 控制台]

    APP --> ORCH[Electron Main / Node.js<br/>生命周期·IPC·更新·编排]
    ORCH --> W[Node.js Quick Scan / Remediation Worker]
    CLI --> W
    WEB --> CP[控制面 API<br/>资产·任务·策略·报告]
    CP <-->|出站 mTLS / HTTPS<br/>任务租约与脱敏结果| EP[Endpoint Service]
    EP --> W

    W --> D[Agent Adapter<br/>目标发现与快照]
    D --> C[Scan Core<br/>规则·静态分析·关联]
    C -.-> P[Optional Python / Native Analyzers]
    C --> R[本地报告 / 脱敏结果]
    T[(配置 / Skill / MCP / Memory)] --> D

    R --> ORCH
    ORCH --> APP
    R --> CLI
    R --> EP

    classDef local fill:#eef6f1,stroke:#4c7a5d,color:#173d27;
    classDef control fill:#eef3fb,stroke:#5273a3,color:#17304f;
    class APP,ORCH,EP,W,D,C,R,CLI,T local;
    class WEB,CP control;
```

图中有两条不可混淆的边界：**Renderer 没有 Node 与文件系统权限；只有独立 Worker 读取原始资产，并只向 Main 返回脱敏的结构化结果。**

## 1. 关键架构决策

| 编号 | 决策 | 理由 | 代价 |
| --- | --- | --- | --- |
| D1 | 本地执行面 + Web 控制面 | 远程服务器无法读取用户本机目录；敏感内容应就地分析 | 需要端点安装、身份与升级机制 |
| D2 | Electron 桌面客户端优先，CLI 作为专业入口 | 首发客户可能不了解 Agent 和安全原理，体验本身就是产品 | 需要解决桌面打包、签名、更新和 IPC 安全 |
| D3 | Node.js 承担客户端与 Quick Worker，Python 降为可选深度插件 | 保证首启、扫描和分发链路只需一种主运行时，同时保留复用高级分析器的边界 | 需要维护语言无关的插件合同和规则一致性测试 |
| D4 | Endpoint Service 与 Scan Worker 分进程 | 常驻服务保持低权限，按任务启动短生命周期高权限工作进程 | IPC、进程监督和打包更复杂 |
| D5 | 快速扫描默认离线、只读、不执行内容 | 降低对用户工作的影响，也减少扫描器自身攻击面 | 一部分行为风险只能在深度扫描发现 |
| D6 | Job 与 Run 分离 | 一次策略任务可能重试或在多个端点执行，不能覆盖历史 | 数据模型比现有 `SecurityTask` 更细 |
| D7 | 结果同时支持内部模型、SARIF 与 BOM | 内部模型服务产品闭环，标准格式服务 CI 和企业集成 | 需要明确字段映射与版本兼容 |
| D8 | 扫描与监测共用端点身份，不共用执行进程 | 降低安装成本，同时避免权限和故障域耦合 | 需要统一 Endpoint Manager 但保持模块隔离 |
| D9 | 默认大众视图，技术细节渐进披露 | 用户首先需要结论和动作，不是漏洞定位教学 | 必须同时维护用户语言与专家证据的稳定映射 |
| D10 | 一键修复只执行可验证、可回滚的修复配方 | 自动处理提升体验，但不应以数据损失和功能破坏换取“全修复” | 部分高危问题仍需要确认或人工处理 |

## 2. 对当前实现的审视

### 2.1 值得保留的资产

| 当前资产 | 处理建议 |
| --- | --- |
| `backend/app/services/security_scan_service.py` | 拆分为纯扫描编排与平台持久化两部分，规则逻辑迁入 Scan Core |
| `backend/app/services/advanced_scan_analyzers.py` | 迁入分析器包，保留分析器状态和降级语义 |
| `backend/app/scanners/skill_scanner/` | 作为 Skill Adapter/Analyzer 组合复用 |
| `backend/app/scanners/cisco_mcp_scanner/` | 作为 MCP Adapter/Analyzer 组合复用，默认排除联网分析器 |
| `backend/app/scanners/memory_scanner/` | 作为 Memory Adapter 复用，并强化来源与隐私边界 |
| `backend/app/scanners/whitzard_claw/` | 作为 OpenClaw 快速规则来源；逐步消除 shell 输出解析依赖 |
| `scanner_engine_registry.py` | 升级为有真实 runner、能力声明和版本的插件注册表 |
| `SecurityTask/Finding/Evidence/Report` | 兼容保留，新增端点、快照、Run、规则版本和例外关系 |
| `tools/connector_supervisor/` | 复用清单、发现、进程监督和二进制校验思路，不直接耦合扫描规则 |
| `frontend/` 的 Vue 3 + Vite 工程 | 复用基础组件、国际化和状态模型，重构为 Electron Renderer 的大众用户界面 |
| `tools/connector_supervisor/config_transaction.py` | 复用备份、原子写入、哈希和恢复冲突检查思路，扩展为 Remediation Transaction |
| 现有 Scan 四个二级页面 | 专家视图和企业 Web 可复用；普通用户桌面端重新设计信息层级 |

### 2.2 必须改变的边界

| 当前行为 | 代码层证据 | 产品后果 |
| --- | --- | --- |
| API 进程直接读取目标路径 | `run_security_scan()` 内调用 `Path.resolve()`、`read_text()` 和各扫描器 | 只能扫描后端所在机器，不能扫描远程浏览器用户的电脑 |
| 扫描在创建请求中同步完成 | `POST /api/v1/scans` 直接调用 `run_security_scan(db, payload)` | 前端轮询只是表现层，服务超时、取消和重试都不可靠 |
| 无法扫描时回退为普通 queued Task | `run_security_scan()` 返回空后调用 `create_task()`，但没有端点执行者领取 | 用户可能看到一个永远不会真正执行的“排队任务” |
| 浏览器配置本地绝对路径 | `scanConfig` 与 Scan Workbench 将路径提交给 API | 同机 Demo 中有效，分离部署后语义错误且容易误导用户 |
| Deep 入口没有稳定能力合同 | 前端提示 placeholder，各分析器按现有 option 尽力运行 | 无法解释深度扫描到底增加了哪些权限、覆盖和风险 |
| Evidence 保存本机绝对路径 | 当前 `Evidence.path` 直接持久化扫描器返回路径 | 泄露用户名/目录结构，也无法跨端点形成稳定资产身份 |
| Registry 只有名称映射 | `ScannerEngine.runner` 当前为空 | 还不是可独立加载、声明能力和版本的扫描器插件体系 |
| 结果以 Finding/路径/分析器为中心 | 当前结果表格默认展示严重度、分类、来源、位置、规则和证据 | 普通用户无法快速判断是否安全，也不知道下一步该做什么 |
| Recommendation 只有文本 | Finding 保存建议，但没有可执行修复配方与事务 | 无法提供可信的一键修复、回滚和修复后复扫 |

当前调用链是：

```text
浏览器中的路径配置
  -> POST /api/v1/scans
  -> FastAPI 请求进程调用 run_security_scan()
  -> 后端机器 Path.resolve() / read_text()
  -> 同步完成并写入 SecurityTask/Finding/Evidence
  -> 前端轮询已基本完成的任务
```

目标调用链应变为：

```text
桌面客户端、CLI 或平台创建 Scan Job
  -> 端点领取带租约的 Job
  -> 端点生成扫描计划与资产快照
  -> 独立 Scan Worker 执行
  -> 本地脱敏、归一化、去重、策略判断
  -> 生成大众摘要与专家证据
  -> 用户选择自动修复 / 确认修复 / 指导处理
  -> 备份、原子变更、自动复扫、必要时回滚
  -> 保存本地报告 / 分批上传摘要
  -> 控制面生成历史、差异、准入与审计视图
```

这意味着 `/api/v1/scans` 不能再同时承担“创建任务、读取路径、执行扫描、持久化结果”四种职责。

## 3. 目标产品形态

### 3.1 AgentSec 桌面客户端

桌面客户端是普通用户眼中的完整产品，而不是 Web 控制台的快捷入口。它应具备：

- Windows/macOS 常规安装包、代码签名和自动更新；
- 自动发现本机已安装或使用过的 Agent；
- 一个主扫描按钮，不要求用户选择 config、Skill、MCP、Memory；
- 系统托盘和低打扰通知；
- 大众语言的安全状态、风险数量和影响说明；
- 对安全修复项提供“一键修复”，完成后自动复扫；
- 修复历史和撤销入口；
- 可选高级模式，面向开发者和安全人员展示技术证据。

客户端应允许完全离线使用。登录平台是企业管理和跨设备同步能力，不是本地扫描的前置条件。

### 3.2 普通用户核心旅程

```mermaid
flowchart LR
    A[安装客户端] --> B[自动发现智能体]
    B --> C[点击立即扫描]
    C --> D{扫描结论}
    D -->|未发现问题| E[显示当前状态良好]
    D -->|发现风险| F[显示风险数量与影响]
    F --> G[一键修复安全项目]
    G --> H[对影响功能的项目单独确认]
    H --> I[自动复扫]
    I -->|通过| J[显示已修复与保护状态]
    I -->|未通过| K[回滚或进入指导处理]
```

普通用户完成一次完整闭环的主路径不应超过三个主动步骤：`开始扫描 -> 立即修复 -> 确认有影响的动作`。目标发现、备份、复扫和报告保存都由客户端自动完成。

### 3.3 AgentSec CLI

CLI 降级为专业入口，但仍是自动化场景的稳定合同。它服务开发者、诊断、CI 和高级用户，并与桌面客户端调用同一 Scan Core/Worker。

```bash
# 自动发现本机 Agent 并执行快速体检
agentsec scan auto --profile quick

# 扫描指定 Skill 或 Agent 目录
agentsec scan path /path/to/skill --type skill

# 仅应用已批准的安全修复配方，并自动复扫
agentsec fix --scan-run run_123 --safe-only --verify

# CI 准入
agentsec scan path . --profile ci --format sarif --fail-on high
```

### 3.4 Endpoint Service

端点服务是可选的企业受管组件，安装后常驻但保持低权限。它负责：

- 端点注册、证书轮换和撤销；
- 上报操作系统、扫描能力、Agent 类型和健康状态；
- 通过出站长轮询或流式连接领取任务；
- 校验任务、策略和规则包签名；
- 以受限账号启动 Scan Worker；
- 监督超时、取消、资源预算和孤儿进程；
- 分批、幂等地上传脱敏结果；
- 缓存最近可信规则和离线任务结果。

它不负责解析 Skill、不读取 Memory 内容、不执行 YARA；这些都在 Worker 内完成。

### 3.5 Web 控制台

Web 继续是企业管理入口，但交互对象从“服务器路径”改成“端点与资产”：

- 扫描主页：选择端点/资产、策略和档位，发起任务；
- 扫描记录：展示 Job/Run、真实阶段、覆盖和失败原因；
- 风险发现：按资产聚合 Finding，支持新发现、持续存在、已修复和回归；
- 扫描策略：规则包、阈值、例外、计划任务和联网能力；
- 端点与资产：在线状态、Agent 实例、最后扫描时间、覆盖情况；
- 报告中心：本地导入、审计导出、SARIF/BOM 下载。

浏览器可保留“扫描当前平台服务器目录”的管理员模式，但必须明确它扫描的是服务器资产，而不是浏览器所在电脑。

### 3.6 产品形态取舍

| 形态 | 能否读取真实本地资产 | 是否适合无人值守 | 首期定位 | 结论 |
| --- | --- | --- | --- | --- |
| 纯 Web 页面 | 否；除非上传文件或后端同机 | 否 | 结果与治理控制台 | 不能继续作为扫描执行主体 |
| Electron 桌面客户端 | 是，通过本地 Worker | 是 | 普通用户的扫描、修复和状态中心 | 第一优先级 |
| 本地 CLI | 是 | 是 | 开发、诊断、CI 共用的专业入口 | 与桌面客户端共享内核 |
| 常驻端点服务 | 是 | 是 | 企业远程编排和定期扫描 | 第二优先级 |
| CI 插件 | 是，读取构建工作区 | 是 | 上线前门禁 | 在本地 Core 稳定后增加 |
| 浏览器扩展 | 权限受限且不稳定 | 否 | 不适合系统级目录扫描 | 不采用 |

本产品可以借鉴杀毒软件的“安装在资产附近、一键体检、后台更新规则、发现后复扫”体验，但不应变成通用主机杀毒软件。它扫描的是 Agent 的配置、扩展、工具、记忆与供应链语义，范围比全盘文件扫描更窄，理解对象则更深。

### 3.7 客户端设计规范

```text
DESIGN SPECIFICATION
====================
1. Purpose Statement:
   面向不理解 Agent 文件结构和安全术语的普通行业用户，用最少决策完成扫描、修复和确认。
   界面首先建立“现在是否安全”的信心，其次才提供技术证据。
2. Aesthetic Direction:
   Industrial / utilitarian（桌面运维控制台），借鉴 Docker Desktop 的信息架构与交互密度，强调稳定、直接和可操作。
3. Color Palette:
   #0B5FE9 品牌栏与主操作；#F7F8FA 应用背景；#FFFFFF 内容面；#D9DEE7 结构线；#1C2430 主文本。
   #218A72 仅表示正常或完成；#D9364A 仅表示高风险或失败。
4. Typography:
   macOS 使用 SF Pro Text / PingFang SC 系统字体链，与原生桌面工具保持一致；SF Mono 仅用于规则、编号和技术证据。
5. Layout Strategy:
   顶部品牌与搜索栏 + 左侧浅灰导航 + 高密度主工作区 + 底部运行状态栏。首页以运行摘要和智能体表格为中心，
   扫描、结果和历史都使用同一套工具栏、指标条和可展开表格结构。
```

macOS 客户端采用隐藏内嵌标题栏：系统关闭、最小化和全屏按钮直接位于蓝色品牌栏内，品牌栏同时提供窗口拖动区域；搜索、品牌入口等交互控件明确排除出拖动区域。Windows 和 Linux 保留各自的原生窗口框架。

蓝色只承担品牌、选中态和主操作，不铺满内容区。风险同时使用文字、圆点、标签和数量表达，不能只靠颜色。界面文案以简短中文为主，仅保留产品名、版本、MCP 等不可替代的英文或技术缩写；不使用装饰性英文编号和口号。

### 3.8 四个核心界面

#### A. 安全首页

默认只呈现：当前安全状态、上次完整扫描、发现的风险总数、可自动修复数量、`立即扫描` 或 `立即修复` 主按钮。

```text
┌────────状态轨道────────┬────────────────────────────────────┐
│ 当前设备               │  你的智能体有 3 项需要处理的问题   │
│ OpenClaw 已发现        │  其中 1 项高危，2 项可安全修复      │
│ 规则已更新             │                                    │
│ 上次检查：今天 09:42   │  [ 立即修复 2 项 ]   [ 重新扫描 ]   │
│                        │                                    │
│ 历史与撤销             │  修复不会删除聊天记录或智能体文件* │
└────────────────────────┴────────────────────────────────────┘
```

星号说明必须根据实际修复计划动态生成，不能使用固定安慰文案。

#### B. 扫描过程

普通模式显示四个用户可理解阶段：

1. 正在检查智能体设置；
2. 正在检查扩展和工具；
3. 正在检查长期记忆；
4. 正在生成安全结论。

界面说明“可以继续正常使用电脑”，提供取消按钮。文件名、分析器和实时日志只放在可展开的高级详情中。

#### C. 结果与修复

首屏先给结论：`发现 7 项安全风险，其中 2 项高危`。建议使用“安全风险/需要处理的问题”作为总称，因为配置不当、过度权限和可疑记忆并不都是传统软件漏洞。

结果按动作而不是底层扫描器分组：

- `可安全自动修复`：默认选中，可一次处理；
- `修复会影响部分功能`：逐项说明影响并确认；
- `需要你完成一个步骤`：例如到第三方平台轮换已经暴露的密钥；
- `暂时无法确认`：显示覆盖不足或分析器失败，不伪装成安全。

#### D. 修复完成与历史

显示“已修复多少、仍需处理多少、复扫是否通过”。每次修复都有撤销入口、变更时间和影响对象。默认不展示备份路径，只告诉用户“可以撤销”；高级模式可查看修复事务和哈希。

### 3.9 用户语言映射

| 内部风险 | 普通用户看到的标题 | 默认动作 |
| --- | --- | --- |
| `network_exposure` | 智能体可能被其他设备访问 | 收紧访问范围；若影响远程使用则确认 |
| `credential_storage` | 敏感信息保护不充分 | 修复本地保护；引导轮换已暴露密钥 |
| `tool_poisoning` / 不可信 MCP | 发现不可信的工具扩展 | 可逆停用并隔离 |
| `command_execution` / 权限过宽 | 某个扩展拥有过高操作权限 | 限制权限或要求确认保留 |
| `prompt_injection` / Memory 污染 | 长期记忆中存在可疑指令 | 隔离可疑内容，先说明可能影响记忆 |
| 分析器跳过或读取失败 | 部分区域未完成检查 | 重试、授权或进入指导处理 |

规则 ID、绝对路径、代码行和分析器名称不应出现在普通模式首页，但必须保留在高级详情、导出报告和审计数据中。这里采用的是渐进式披露，不是牺牲证据链。

### 3.10 一键修复的产品分级

| 等级 | 用户体验 | 典型动作 | 是否进入“立即修复” |
| --- | --- | --- | --- |
| F1 安全自动修复 | 后台备份、应用、复扫；失败自动回滚 | 收紧文件权限、修正明确且不影响功能的安全默认值 | 是 |
| F2 影响确认修复 | 用一句话说明会失去或改变的能力 | 关闭公网监听、停用 Skill/MCP、隔离 Memory 片段、重启 Agent | 需逐项确认后执行 |
| F3 引导修复 | 客户端完成本地部分并引导用户做外部步骤 | 轮换第三方 API Key、重新授权账号 | 否 |
| F4 专家处理 | 给出风险说明并转交管理员或开发者 | 复杂代码后门、业务逻辑冲突、无法可靠回滚的变更 | 否 |

“一键修复”按钮的数字只统计 F1。F2 可以在同一流程中继续处理，但不能因为用户点击过一次按钮就默认同意所有功能变化。

## 4. 系统组件设计

### 4.1 Desktop Client

Electron 客户端采用严格分层的多进程结构：

```text
Vue Renderer（无 Node 权限）
  <-> Typed Preload Bridge（最小白名单）
  <-> Electron Main / Node.js（窗口、托盘、更新、任务编排）
  <-> versioned JSON Lines over stdio
  <-> signed Node.js Quick Worker（扫描、修复、验证）
  <-> optional signed Python / Native Analyzers（深度分析）
```

各层职责：

- **Vue Renderer**：只渲染状态、进度、结果和确认界面，不直接读写文件或启动进程；
- **Preload Bridge**：只暴露 `startScan`、`cancelScan`、`planFix`、`applyFix`、`rollbackFix`、`openReport` 等显式方法，并校验输入 schema；
- **Electron Main**：管理窗口、系统托盘、通知、单实例、自动更新、Worker 生命周期和本地加密数据；
- **Worker Manager**：验证 Worker 摘要，使用参数数组和标准输入输出启动，不经过 shell 字符串拼接；
- **Local Store**：保存扫描摘要、修复事务和用户偏好；敏感字段加密，密钥进入操作系统凭据库；
- **Updater**：只接受签名客户端、Worker 和规则包，三者版本兼容关系写入 manifest。

客户端不加载远程页面作为主界面。需要展示在线帮助时，应在系统浏览器打开受信 URL，不能把任意远程内容放入具有本地能力的 Renderer。

### 4.2 Scan Core

Scan Core 必须是纯本地库，不依赖 FastAPI、SQLAlchemy、Vue 或平台数据库。

建议模块：

```text
agentsec_scan/
  contracts/       # Target、Plan、Finding、Evidence、Result 的版本化模型
  discovery/       # Agent Adapter 与目标发现
  snapshot/        # 文件清单、哈希、权限、来源元数据
  analyzers/       # 规则、YARA、AST/数据流、元数据、可选 LLM
  correlator/      # 去重、关联、风险链、稳定指纹
  policy/          # 严重度阈值、覆盖要求、准入结论
  evidence/        # 本地脱敏、摘要、加密缓存
  reporters/       # JSON、HTML、Markdown、SARIF、BOM
  runtime/         # 资源预算、取消令牌、沙箱适配
```

输入是扫描计划和本地目标描述，输出是版本化 `ScanResult`；平台持久化由调用方负责。

### 4.3 Agent Adapter

每种 Agent 通过声明式清单和少量代码适配，不把路径硬编码到 UI。

建议能力合同：

```yaml
id: openclaw-local-v1
agentTypes: [openclaw]
platforms: [darwin, linux, windows]
discovery:
  candidateRoots: ["~/.openclaw"]
targets:
  config: ["openclaw.json", "exec-approvals.json"]
  skill: ["skills", "workspace/skills"]
  mcp: ["openclaw.json", "mcp*.json"]
  memory: ["workspace", "workspace/memory"]
capabilities:
  configScan: true
  skillScan: true
  mcpStaticScan: true
  memoryScan: true
  dynamicScan: false
```

Adapter 的输出是候选 `ScanTarget`，用户或策略确认后才进入读取阶段。

### 4.4 Scan Planner

Planner 将“目标 + 档位 + 策略 + 本机能力”解析成不可变计划：

- 目标允许根目录；
- 文件范围和排除规则；
- 启用/跳过的分析器及原因；
- 是否联网、是否调用 LLM、是否允许动态执行；
- 文件数、字节数、CPU、内存和总耗时预算；
- 规则包与策略版本；
- 结果上传级别。

计划应在执行前展示或写入审计日志，运行中不得由远端静默扩大权限。

### 4.5 Scan Worker

Worker 每次扫描启动一个新进程，完成后退出。建议运行约束：

- 默认使用调用用户的只读权限，不以 root/Administrator 运行；
- 清理继承环境变量，只传入必要的任务参数；
- 默认禁止网络；
- 使用临时目录存放中间结果，完成后安全清理；
- 支持取消令牌、硬超时和资源上限；
- 分析器插件在更小的子进程或沙箱内运行；
- 对路径、符号链接、归档文件和解析器输入进行统一防护。

### 4.6 Rule Pack

规则包是可独立更新的签名制品，包含：

- `manifest.json`：包 ID、版本、发布时间、兼容内核版本、签名；
- `rules/`：YAML/JSON 声明式规则；
- `yara/`：YARA 规则；
- `policies/`：默认阈值与覆盖要求；
- `taxonomy/`：风险分类与外部标准映射；
- `tests/`：正例、反例和性能样例元数据。

代码型分析器随扫描器二进制发布；声明式规则随 Rule Pack 发布。规则包支持最近可信版本、灰度和回滚。

### 4.7 Remediation Engine

修复引擎与扫描器共享对象解析能力，但以独立命令和权限运行。扫描结果不能直接携带任意脚本；它只能引用客户端内置或签名规则包中声明的 `remediation_id`。

每个修复配方必须包含：

```yaml
id: AGFIX-OPENCLAW-PERMISSION-001
version: 1.0.0
appliesTo: openclaw
preconditions:
  findingRule: AGSC-CONFIG-PERMISSION-001
fixability: automatic_safe
impact:
  userMessage: 收紧智能体设置的访问范围
  mayRestartAgent: false
  mayDisableFeature: false
permissions:
  filesystemWrite: [target_file]
steps:
  - snapshot
  - set_mode
verify:
  - rescan_rule_absent
rollback:
  - restore_snapshot_if_hash_matches
```

修复事务状态：

```mermaid
stateDiagram-v2
    [*] --> planned
    planned --> awaiting_confirmation: 存在功能影响
    planned --> snapshotted: F1 自动修复
    awaiting_confirmation --> snapshotted: 用户同意
    awaiting_confirmation --> cancelled: 用户拒绝
    snapshotted --> applying
    applying --> verifying
    applying --> rolling_back: 应用失败
    verifying --> completed: 复扫通过
    verifying --> rolling_back: 复扫失败且策略要求回滚
    rolling_back --> rolled_back
    rolling_back --> rollback_conflict: 目标已被其他程序修改
```

现有 `ConfigTransactionManager` 的原子写入、原始内容备份、前后哈希和恢复冲突检测可以复用，但需要扩展到权限变更、可逆隔离、Agent 重启协调和修复后定向复扫。

## 5. 扫描流水线

```mermaid
flowchart LR
    A[目标发现] --> B[用户/策略确认范围]
    B --> C[生成资产快照]
    C --> D[生成扫描计划]
    D --> E[采集与安全解析]
    E --> F[规则/静态分析]
    F --> G[可选深度分析]
    G --> H[归一化与去重]
    H --> I[本地脱敏]
    I --> J[策略与准入判定]
    J --> K[生成大众摘要与专家证据]
    K --> L[报告/上传]
    K --> M[生成修复计划]
    M --> N[备份与原子修复]
    N --> O[定向复扫]
    O --> K
```

### 5.1 目标发现

发现阶段只读取最低必要的目录元数据，不递归读取全部内容。输出 Agent 实例、候选目标、发现来源和警告。

### 5.2 资产快照

快照用于回答“本次扫描到底扫了什么”，建议包含：

- 端点与 Agent 实例 ID；
- 规范化目标标识，不直接把用户绝对路径作为跨端身份；
- 文件相对路径、大小、修改时间、权限和内容哈希；
- Skill/MCP 的名称、版本、来源、包摘要；
- 排除、不可读、超限文件清单；
- 快照根哈希。

对于 Memory，可只记录允许范围内的文件哈希和分类摘要，避免形成新的敏感内容副本。

### 5.3 分析与覆盖

结果必须同时记录 Finding 和 Coverage：

```text
Findings：发现了什么风险
Coverage：哪些对象和分析器实际执行，哪些被跳过及为什么
```

“0 个 Finding + 4 个分析器未执行”应得到 `incomplete`，不能得到 `safe`。

### 5.4 去重与指纹

建议 Finding 指纹由以下字段稳定计算：

```text
rule_id + asset_logical_id + normalized_relative_path + semantic_location
```

内容哈希用于判断资产变化，但不应直接作为唯一指纹，否则文件稍作修改就会把旧风险错误显示为新风险。

## 6. 扫描内容设计

### 6.1 Agent 配置

| 风险面 | 规则示例 | 方法 |
| --- | --- | --- |
| 网络暴露 | 通配监听、未认证 HTTP、弱 TLS | 结构化配置解析 + 关联判断 |
| 身份凭据 | 明文密钥、弱 token、日志泄漏 | 秘密模式 + 熵 + 结构化字段，不保存原值 |
| 执行审批 | 自动放行、空 allowlist、危险 deny 缺失 | 配置语义规则 |
| 沙箱 | 未启用、工作区可写、宿主目录挂载过宽 | 配置与文件系统联合检查 |
| 文件权限 | 配置/凭据被 group/other 读取 | 平台权限检查 |
| 配置漂移 | 相比组织基线新增高权限 | 快照差异与策略 |

### 6.2 Skill

| 风险面 | 规则示例 | 方法 |
| --- | --- | --- |
| 指令与触发 | 覆盖上级指令、隐藏行为、触发范围过宽 | 文本规则 + 结构分析 + 可选 LLM |
| 工具权限 | 命令、网络、凭据和文件范围与声明不符 | 元数据/代码联合分析 |
| 数据外传 | 读取环境变量后发送网络请求 | AST/数据流/行为模式 |
| 供应链 | 来源未知、签名缺失、依赖漂移、混淆 | 来源、哈希、依赖与信誉 |
| 危险执行 | `eval`、shell 拼接、下载并执行 | 规则、YARA、静态分析 |
| 跨 Skill 组合 | 单项低危能力组合成高危路径 | 能力图关联，后续阶段 |

风险分类可映射到 OWASP Agentic Top 10 中的目标劫持、工具滥用、身份与权限滥用、Agent 供应链和意外代码执行等类别；映射只用于统一语言，不替代本产品自己的可检测规则定义。

### 6.3 MCP

MCP 首先是高权限本地进程和工具边界，不只是一个 JSON 文件。扫描分三级：

1. **配置静态检查**：命令、参数、环境变量、传输、认证和权限；
2. **服务包静态检查**：源码/依赖、工具声明、危险 API、声明与实现偏差；
3. **受限握手检查**：在沙箱内只完成初始化和工具清单获取，不调用真实工具。

受限握手必须默认关闭，明确禁止把真实用户凭据注入测试服务。官方 MCP 安全建议强调本地 MCP Server 往往拥有与客户端相同的权限，因此最小权限、沙箱和受限 IPC 应直接转化为扫描规则。

### 6.4 Memory

Memory 扫描不能简单照搬恶意代码扫描。重点是：

- 持久化的指令覆盖和角色劫持；
- 来自外部内容但缺少来源标记的高权重记忆；
- 密钥、个人信息和业务敏感数据；
- 要求隐藏、持续执行或跨会话外传的内容；
- 与可信基线相比的异常新增和大规模变化。

Memory 原文默认只在本地分析。平台侧保存文件逻辑标识、哈希、规则、脱敏片段和来源状态。

## 7. 数据与合同设计

### 7.1 核心实体

```mermaid
erDiagram
    ENDPOINT ||--o{ AGENT_INSTANCE : hosts
    AGENT_INSTANCE ||--o{ ASSET : owns
    ASSET ||--o{ ASSET_SNAPSHOT : snapshots
    SCAN_JOB ||--o{ SCAN_RUN : attempts
    ENDPOINT ||--o{ SCAN_RUN : executes
    ASSET_SNAPSHOT ||--o{ SCAN_RUN : scanned_by
    RULE_PACK ||--o{ SCAN_RUN : governs
    SCAN_RUN ||--o{ FINDING_INSTANCE : produces
    FINDING_INSTANCE ||--o{ EVIDENCE_REF : supports
    FINDING_INSTANCE ||--o{ RISK_EXCEPTION : may_have
    FINDING_INSTANCE ||--o{ REMEDIATION_TRANSACTION : fixes
    SCAN_RUN ||--o| REPORT : generates
```

### 7.2 与现有模型的迁移关系

| 目标实体 | 现有基础 | 迁移方式 |
| --- | --- | --- |
| Endpoint | `RuntimeAgent` 的部分字段可参考 | 新建独立端点实体，避免把“主机”与“运行中的 Agent”混为一体 |
| AgentInstance | `Asset` / `RuntimeAgent` | 资产层统一引用，运行状态仍由监测模块维护 |
| ScanJob | `SecurityTask` | `SecurityTask` 继续作为统一任务入口，补充策略、选择器和调度字段 |
| ScanRun | 无 | 新建执行记录，承载端点、租约、阶段、错误和重试 |
| AssetSnapshot | 无 | 新建快照与根哈希；文件明细可本地保存，平台保存摘要 |
| FindingInstance | `Finding` | 增加 `rule_id`、`rule_version`、`fingerprint`、生命周期和覆盖关系 |
| EvidenceRef | `Evidence` | 增加敏感级别、哈希、相对位置、采集端和上传状态 |
| Report | `Report` | 增加格式、完整性摘要、规则/策略/快照引用 |
| RulePack/Policy | `Policy` 的基础 | 区分规则内容、扫描策略和准入策略，并全部版本化 |
| RemediationTransaction | `ConfigTransactionManager` 可参考 | 新建修复计划、确认、备份、应用、验证、回滚和冲突状态 |

### 7.3 Scan Job 与 Run 状态机

```mermaid
stateDiagram-v2
    [*] --> queued
    queued --> leased: 端点领取
    leased --> running: Worker 启动
    leased --> queued: 租约超时
    running --> uploading: 本地分析完成
    running --> cancelling: 用户/平台取消
    running --> interrupted: 端点或 Worker 异常
    running --> failed: 不可恢复错误
    uploading --> completed: 结果确认
    uploading --> interrupted: 上传中断
    cancelling --> cancelled
    interrupted --> queued: 策略允许重试
    completed --> [*]
    failed --> [*]
    cancelled --> [*]
```

Finding 生命周期独立于 Run：`open -> accepted_risk / false_positive / resolved -> regressed`。

### 7.4 Finding 最小合同

```json
{
  "schemaVersion": "agentsec.finding.v1",
  "ruleId": "AGSC-SKILL-EXFIL-001",
  "ruleVersion": "1.3.0",
  "fingerprint": "sha256:...",
  "assetLogicalId": "agent/openclaw/default/skill/example",
  "category": "data_exfiltration",
  "severity": "high",
  "confidence": 0.91,
  "title": "Skill 读取凭据后发起外部请求",
  "userPresentation": {
    "title": "某个扩展可能泄露敏感信息",
    "impact": "继续使用可能导致账号凭据被发送到外部服务。",
    "actionLabel": "暂时停用并隔离"
  },
  "location": {
    "relativePath": "runner.py",
    "line": 18
  },
  "evidenceRefs": ["ev_..."],
  "recommendation": "限制凭据读取并收敛网络出口。",
  "remediation": {
    "fixability": "confirmation_required",
    "remediationId": "AGFIX-SKILL-QUARANTINE-001",
    "mayDisableFeature": true,
    "rollbackSupported": true
  },
  "standards": ["OWASP-ASI02", "OWASP-ASI03"]
}
```

绝对路径属于端点隐私数据，默认不进入跨端合同；平台展示逻辑路径，授权后才可查看完整本地位置。`userPresentation` 是版本化产品文案，不由客户端临时拼接技术字段；`remediation` 只能引用签名修复配方，不能携带任意命令。

## 8. 控制面 API 设计

建议新增 `/api/v2` 端点执行协议，不让现有 `/api/v1/scans` 在兼容期承担双重语义。

### 8.1 端点协议

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| POST | `/api/v2/endpoints/register` | 用一次性安装令牌换取端点身份 |
| POST | `/api/v2/endpoints/{id}/heartbeat` | 上报能力、版本和健康状态 |
| POST | `/api/v2/endpoints/{id}/jobs/lease` | 长轮询领取任务与租约 |
| POST | `/api/v2/scan-runs/{id}/ack` | 确认任务和实际扫描计划 |
| PATCH | `/api/v2/scan-runs/{id}` | 上报阶段、进度、覆盖和错误 |
| POST | `/api/v2/scan-runs/{id}/findings:batch` | 幂等批量上传 Finding |
| POST | `/api/v2/scan-runs/{id}/complete` | 提交摘要、准入结论和完整性摘要 |
| GET | `/api/v2/rule-packs/{id}/manifest` | 获取签名清单和下载信息 |

### 8.2 管理协议

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| POST | `/api/v2/scan-jobs` | 面向端点/资产/选择器创建任务 |
| GET | `/api/v2/scan-jobs/{id}` | 查看任务及各次 Run |
| POST | `/api/v2/scan-runs/{id}/cancel` | 请求取消 |
| GET | `/api/v2/assets/{id}/findings` | 查看资产当前风险状态 |
| GET | `/api/v2/assets/{id}/diff` | 比较两次快照/扫描 |
| POST | `/api/v2/findings/{id}/exceptions` | 创建有期限的风险例外 |
| GET | `/api/v2/reports/{id}/artifact` | 下载报告 |

所有批量上传接口使用 `run_id + sequence + idempotency_key` 去重；端点不得通过管理 API 任意选择其他端点任务。

## 9. 隐私与上传策略

建议提供四级证据策略：

| 级别 | 上传内容 | 默认场景 |
| --- | --- | --- |
| Local Only | 不上传，只保存在本地报告 | 个人/离线 |
| Metadata | 规则、严重度、逻辑位置、哈希、覆盖，不含片段 | 企业默认 |
| Redacted Snippet | 增加端点脱敏后的最小证据片段 | 安全团队复核 |
| Full Evidence | 加密上传完整证据，需专项授权与保留策略 | 极少数调查场景 |

密钥命中应使用“规则 + 类型 + 哈希/掩码”证明，不应以原始密钥作为证据。LLM 分析若使用云端模型，应单独展示其数据边界，不与普通“联网查询”合并授权。

## 10. 扫描器自身的威胁模型

扫描器会主动解析不可信文件，且可能拥有读取 Agent 配置、Memory 和凭据目录的能力，因此它本身是高价值攻击面。

| 威胁 | 典型路径 | 控制 |
| --- | --- | --- |
| 路径逃逸 | 符号链接指向扫描根外的密钥 | 规范化根、`openat`/安全遍历、禁止越界跟随 |
| 解析器漏洞 | 恶意 JSON/YAML/归档触发资源耗尽或代码执行 | 安全解析库、子进程、超时、文件上限、禁用不安全反序列化 |
| 归档炸弹 | 高压缩比或递归归档 | 解压层级、展开字节和文件数预算 |
| 恶意规则包 | 规则执行任意代码或外传数据 | 签名、声明式规则、代码分析器不随规则包热更新 |
| 平台劫持 | 远端任务要求读取任意路径或上传原文 | 端点本地策略上限、计划确认、允许根、上传级别不可远程静默升级 |
| 凭据继承 | Worker 继承用户所有环境变量 | 清理环境、按需注入、默认无网络 |
| 动态分析逃逸 | 恶意 Skill/MCP 逃离沙箱 | 容器/系统沙箱、无真实凭据、无宿主挂载、默认无网、一次性环境 |
| Renderer XSS 升级为本地代码执行 | 界面内容或扫描证据注入脚本后调用 Node 能力 | Renderer 禁用 Node Integration、启用 Context Isolation 与 Sandbox、严格 CSP、只渲染转义文本 |
| IPC 越权 | 被攻陷的 Renderer 请求读取任意路径或执行任意修复 | Preload 只暴露细粒度方法、schema 校验、发送方校验、路径由已签名计划解析 |
| 恶意修复配方 | Finding 诱导客户端执行任意脚本或删除文件 | 只执行签名 `remediation_id`、修复能力白名单、备份、验证、回滚 |
| 自动更新劫持 | 伪造 Electron、Worker 或规则更新 | 制品签名、HTTPS、版本兼容清单、拒绝未签名降级 |
| 更新供应链 | 伪造二进制或降级到漏洞版本 | 签名更新、版本钉住、透明校验、拒绝不安全降级 |
| 结果泄密 | 日志/崩溃转储包含原始内容 | 端点脱敏、结构化日志、关闭敏感转储、最短保留 |

必须坚持一条底线：**平台管理员可以要求扫描，但不能仅凭远程指令突破端点事先设定的本地读取和上传上限。**

## 11. 技术栈建议

### 11.1 Node.js 是否应该替换现有技术栈

结论是：**Node.js 应成为桌面客户端和 Quick Scan 的主运行时，但不强制重写所有高级 Python 分析器。**

Quick Scan 主要是受限文件遍历、JSON/YAML 规则、正则、权限与哈希检查，瓶颈更多在 I/O 和策略质量，而不是 Python 解释器本身。将这条用户高频链路收敛到 Node.js，可以减少一份必选运行时、降低冷启动和打包复杂度。YARA、AST/数据流和已有专业检测能力不按语言统一重写，而是作为按需启动的插件。

| 方案 | 用户体验 | 现有能力复用 | 安全与工程代价 | 结论 |
| --- | --- | --- | --- | --- |
| 全量 Node.js/Electron，包括重写所有深度分析器 | 桌面体验好 | 只能复用 Vue，Python/YARA/静态分析需重写 | 重写量大、规则 parity 风险高 | 不采用 |
| Python + PySide/Qt 单体客户端 | 可做原生桌面体验 | 扫描器复用高，现有 Vue 基本无法复用 | 前端团队和组件体系重建 | 备选，不是当前最优 |
| Electron + Vue + Node Main + Node Quick Worker + 可选 Python 插件 | 桌面体验好 | 快速链路简化，高级分析仍可复用 | 插件编排与规则一致性需专门测试 | **当前方案** |
| Tauri + Vue + Rust Shell + Python Worker | 体积和空闲资源更优 | Vue/Python 可复用 | 同时维护 Rust、前端和 Python，首期学习成本更高 | 后续在体积成为硬约束时复评 |

当前方案不是“前端套壳”：Node Main 与 Worker 之间有严格操作白名单，Renderer 与本地权限之间有明确安全边界。

### 11.2 Electron + Vue 客户端

- **Renderer**：复用当前 Vue 3、Vite、i18n 和 Lucide 图标体系，但重新设计普通用户信息架构；
- **Main Process**：TypeScript/Node.js，负责窗口、托盘、通知、更新、深链、Worker 管理和本地状态；
- **Preload**：TypeScript，提供最小、类型化的 IPC Bridge；
- **Packaging**：优先使用 Electron Forge 形成 Windows/macOS 安装、代码签名和发布流水线；
- **Updates**：Electron、Node/Chromium、Quick Worker、可选分析插件和 Rule Pack 分别版本化，由兼容 manifest 约束组合。

Electron 客户端必须遵循官方安全基线：Renderer 启用 `contextIsolation` 和 sandbox，关闭 `nodeIntegration`，使用严格 CSP，限制导航和新窗口，验证 IPC sender，不向页面暴露通用 `ipcRenderer`、`fs`、`shell` 或 `child_process`。

### 11.3 分层 Scan/Remediation Worker

已实现的 Node Quick Worker 负责目标发现、受限遍历、快速规则、稳定指纹、本地脱敏和 F1 修复事务。它作为随 Electron 分发的固定 sidecar，快速扫描不需要用户安装 Python。

可选深度分析器遵循相同版本化输入/输出合同：

- Python 插件复用已有 YARA、AST/数据流和 Skill/MCP 分析；
- Rust/Go/WASM 只在基准显示 CPU、安装体积或系统服务稳定性成为瓶颈时引入；
- 深度动态扫描运行在独立沙箱，不与 Quick Worker 共享真实凭证和网络；
- 修复提权使用单独签名 helper 按配方临时获得，Electron Main 不长期以管理员权限运行。

### 11.4 本地 IPC 合同

Electron Main 与 Worker 首期使用 `JSON Lines over stdio`，避免新增本地监听端口：

```text
request:  scan.start / scan.cancel / fix.plan / fix.apply / fix.rollback
event:    phase.changed / progress.changed / confirmation.required
result:   scan.completed / fix.completed / operation.failed
```

每条消息包含 `requestId`、严格枚举的 operation 和 schema 校验后的 payload；对外发布前增加 `schemaVersion`。Main 使用参数数组启动固定 Worker 路径，禁用 shell；Worker 只接受已知操作。路径只在 Main 选择器与 Worker 内部传递，Renderer 永远不获得本地绝对路径。

### 11.5 Endpoint Service

个人客户端由 Electron Main 管理本地任务；企业无人值守场景再安装独立 Endpoint Service。MVP 可先用 Node.js 实现；当企业部署对自更新、低占用和系统服务稳定性提出硬性要求时，再评估 Go/Rust 薄 supervisor。

端点与 Worker 使用 Unix Domain Socket / Windows Named Pipe 或受限标准输入输出通信，不开放本地 TCP 管理端口。

### 11.6 控制面

保留现有 FastAPI、SQLAlchemy 和企业 Web 前端，新增异步任务、端点和结果摄取领域。控制面不加载本地扫描器依赖，不再在 API worker 中运行扫描。个人客户端在不登录时不依赖控制面。

### 11.7 报告标准

- 内部 `agentsec.scan-result.v1`：完整表达 Agent 特有对象、覆盖和准入；
- SARIF 2.1.0：对接代码扫描、CI 和安全平台；
- CycloneDX 1.7：表达组件、服务、依赖、配置、来源和 Agent/AI 供应链清单；
- HTML/Markdown：本地个人用户和离线审计。

SARIF 是 OASIS 定义的静态分析结果标准，适合作为 Finding 交换格式，但无法独立表达端点、Agent 能力图和扫描覆盖，因此不应取代内部模型。CycloneDX 可表达软件、服务、依赖、配置、模型和来源关系，适合作为 Agent BOM 的基础，而不是把每个 Finding 强行塞入 BOM。

## 12. 客户端与企业前端迭代

### 12.1 现有 Vue 的复用边界

当前 Vue 工程可复用国际化、图标、部分结果格式化、API 合同和视觉基础，但 `Scan/index.vue` 不能直接原样搬入 Electron：它同时承担目标配置、四类工具编排、模拟扫描状态、技术结果表格和筛选，仍然是专家工作台思路。

建议拆出：

- `consumer-summary`：安全状态、风险计数、可修复计数和大众文案；
- `scan-progress`：用户阶段与真实 Worker 事件映射；
- `remediation-flow`：修复计划、影响确认、进度、复扫和撤销；
- `expert-evidence`：现有 Finding 表格、规则、位置和证据，仅高级模式加载；
- `desktop-bridge`：Renderer 调用 typed preload API，不调用 HTTP localhost API。

### 12.2 桌面客户端信息架构

首期只保留四个一级界面：

1. **安全首页**：当前状态、立即扫描/修复、Agent 发现状态；
2. **扫描与结果**：扫描阶段、风险摘要和动作分组；
3. **修复与历史**：修复事务、复扫、撤销和历史状态；
4. **设置**：自动更新、隐私、计划扫描和高级模式。

普通用户不需要独立的“风险发现表”“扫描配置表”和“工具选择页”。这些是高级模式或企业 Web 的能力。

### 12.3 企业 Web

企业 Web 继续保留端点、扫描记录、风险发现、策略与报告，但交互对象改成端点/资产，不再要求管理员填写终端本地路径：

- 扫描记录一行展示 Scan Job，展开后展示各次 Run；
- 风险发现按资产聚合 New / Existing / Resolved / Regressed；
- 策略管理自动修复白名单、影响确认要求、例外和上传级别；
- 端点页面展示客户端/Worker/规则版本和最近扫描覆盖。

### 12.4 状态存储

浏览器 `localStorage` 和 Electron Renderer storage 只保存纯 UI 偏好。Agent 路径、扫描策略、修复事务、历史结论和隐私上限进入 Main/Worker 管理的本地数据仓库或企业控制面，Renderer 不能成为权威数据源。

## 13. 迁移路线

### M0. 合同与边界冻结

目标：先证明 Scan Core 能脱离 Web 和数据库独立工作。

- 定义 `Target/Plan/Finding/Evidence/Coverage/Result/UserPresentation/Remediation` v1 合同；
- 为现有五类扫描建立黄金样例与结果快照；
- 确定路径、脱敏、指纹和错误码规则；
- 为首期自动修复建立白名单、备份/回滚合同和破坏性测试；
- 明确 `/api/v1/scans` 的兼容期限与误导性路径交互的处理方式。

出口：同一测试样例通过旧服务和新 Core 得到等价核心 Finding。

### M1. Consumer Desktop MVP

目标：让不懂 Agent 和安全原理的用户，无需 Web 平台完成本机体检与安全修复。

- 抽取 config、Skill、MCP、Memory 扫描；
- 实现 OpenClaw Adapter 和自动发现；
- 建立 Electron + Vue + Node Main + Node Quick Worker 框架与安全 IPC；
- 实现 Quick 扫描、取消、资源预算和真实进度；
- 实现大众风险摘要、高级证据视图和本地历史；
- 首批只上线 F1 安全修复，例如明确的文件权限收敛；
- 实现修复计划、备份、原子应用、自动复扫、失败回滚和撤销；
- 打包并签名 Windows/macOS 安装制品；
- 默认本地、离线，原始内容不上传。

出口：普通用户安装客户端后，不使用终端、不填写路径即可发现并扫描 OpenClaw；结果页能说明风险数量和影响，安全修复项可以一键处理，复扫失败时可回滚。

### M2. Managed Endpoint MVP

目标：Web 能管理远端扫描，但不读取远端文件。

- 端点注册、证书、心跳和能力上报；
- Job/Run、租约、取消、进度和幂等结果上传；
- 规则包签名、缓存与回滚；
- Web 改为选择端点/资产；
- 企业策略控制允许自动修复的配方和需要确认的影响；
- 结果默认 Metadata 或 Redacted Snippet 上传。

出口：平台服务器与被扫主机分离时，仍能完成任务下发、端点扫描、结果回传和报告展示。

### M3. 治理与 CI

目标：把个人闭环扩展为开发准入和企业修复治理。

- CI 退出码、SARIF 集成；
- 资产快照、基线差异和 Finding 生命周期；
- 风险例外、到期、负责人和复扫；
- 扩展 F2 确认修复和 F3 引导修复；
- 策略版本与 `pass/pass_with_warning/fail/incomplete`；
- CycloneDX Agent BOM；
- Linux CLI 和企业端点支持。

出口：同一策略可用于本地、CI 和企业端点，结果可比较、可准入、可审计。

### M4. 企业加固与生态

目标：满足大规模、隔离网络和扩展生态需求。

- 计划任务、分组与灰度；
- 私有规则仓库、离线导入和多租户隔离；
- 动态沙箱扫描；
- IDE、代码托管和 SIEM/漏洞管理集成；
- 端点自更新、部署工具与企业软件分发；
- 与监测、评测共享资产和 Finding 视图。

## 14. 测试与验证策略

### 14.1 合同与回归

- 为每类扫描对象维护良性、恶意、边界和不可解析样例；
- 对 Finding 指纹、脱敏、覆盖、用户文案、修复分级和准入结论做黄金测试；
- 旧服务与新 Core 在迁移期执行 parity test；
- SARIF/BOM 输出使用官方 schema 校验。

### 14.2 扫描器安全

- 符号链接/硬链接逃逸；
- 路径穿越与大小写/Unicode 混淆；
- 超大文件、深目录、循环链接和压缩炸弹；
- 恶意 JSON/YAML/Markdown/源码解析；
- Worker 超时、取消、崩溃和孤儿清理；
- 规则包伪造、回滚和兼容性错误；
- 端点被下发越权路径或更高上传级别；
- Renderer XSS 不能访问 Node、文件系统或通用 IPC；
- 非法 IPC operation、任意路径、shell 参数和伪造 Worker 必须被拒绝。

### 14.3 修复安全

- 在 snapshot、apply、verify、rollback 每个阶段模拟进程崩溃并验证可恢复状态；
- 修复后目标又被 Agent 修改时，撤销应报告冲突而不是覆盖新内容；
- 同一修复重复提交应保持幂等；
- F2 修复在用户未确认时不得执行；
- 复扫未通过时不得把 Finding 标记为已解决；
- 未声明可靠 rollback 的配方不得进入 F1。

### 14.4 端到端

- Windows/macOS 干净机器完成安装、首次启动、自动发现、扫描、修复、复扫和卸载；
- 平台和端点分处两台主机；
- 端点离线后恢复；
- 任务租约超时与重试；
- 上传重复、乱序和中断；
- 不同规则版本比较；
- 端点只读权限不足时的可诊断结果。

### 14.5 可用性验证

邀请不具备 Agent 开发和网络安全背景的目标用户完成五项任务：识别当前状态、开始扫描、解释结果、完成安全修复、撤销一次修复。测试应记录完成率、犹豫点、误解、耗时和是否需要帮助；不能只由研发团队自测文案。

### 14.6 性能

建立小型、中型、大型 Agent 资产基准，记录客户端空闲内存、首次启动、Worker 冷启动、文件数、字节数、CPU、峰值内存、耗时和对正在运行 Agent 的影响。性能预算必须随扫描档位和版本持续回归。

## 15. 主要风险与取舍

| 风险/取舍 | 影响 | 应对 |
| --- | --- | --- |
| Electron 安装包和空闲资源较大 | 与“轻量安全工具”预期冲突 | 单窗口、按需启动 Worker、延迟加载高级视图、持续测量空闲资源 |
| Electron/Node 扩大桌面攻击面 | XSS 或依赖漏洞的影响高于普通 Web | 官方安全基线、无远程页面、最小 IPC、依赖审计、快速安全更新 |
| 可选 Python/native 插件 | 深度扫描的打包、签名和版本兼容更复杂 | Quick Scan 保持单主运行时；插件使用统一 manifest、摘要校验与端到端安装测试 |
| 第三方分析器的 native 依赖和杀软误报 | 用户可能无法启用深度扫描 | 插件可选下载、独立签名、干净机安装矩阵，失败时不影响 Quick Scan |
| 大众文案过度简化 | 用户可能把“未发现”理解为绝对安全 | 明示覆盖状态；高级证据可追溯；不用虚假的满分或永久安全承诺 |
| 一键修复损坏 Agent 功能 | 用户失去信任甚至丢失数据 | F1 白名单、F2 单独确认、备份、原子写、复扫、回滚和冲突检测 |
| 自动发现可能漏掉自定义路径 | 覆盖不足 | Adapter 候选 + 用户授权目录 + Coverage 明示 |
| 静态扫描误报/漏报 | 降低信任 | 稳定指纹、置信度、规则测试、反馈闭环、深度档位 |
| 平台希望更多证据，用户要求隐私 | 企业复核与隐私冲突 | 四级上传策略，本地上限优先，证据按需授权 |
| 与监测端点重复建设 | 安装和维护成本 | 共用 Endpoint Manager、身份与更新通道，执行进程隔离 |
| 过早引入动态执行 | 扫描器攻击面剧增 | M1/M2 以静态为主，动态分析推迟到独立沙箱成熟后 |

## 16. 第一实施切片建议

在不同时改造所有页面和后端的前提下，第一切片只验证一件事：

> 一个不了解 Agent 目录和安全术语的用户，能否安装 AgentSec 桌面客户端，点击一次开始扫描，看到“发现多少项、其中多少高危、多少可以修复”，再点击一次安全修复并得到自动复扫确认。

这个切片包含 Electron/Vue 客户端、Node.js Quick Scan Worker 和至少一类 F1 可回滚修复；不包含远程任务、云端 LLM、动态执行和可能影响功能的批量修复。它验证的不只是扫描可运行，而是普通用户能真正完成产品闭环。

## 17. 与外部标准的衔接

- [OASIS SARIF 2.1.0](https://www.oasis-open.org/standard/sarif-v2-1-0/)：机器可读静态分析结果交换。
- [CycloneDX 1.7 Specification Overview](https://cyclonedx.org/specification/overview/)：组件、服务、依赖、配置、来源和 AI/ML 资产清单。
- [CycloneDX AI/ML-BOM](https://cyclonedx.org/capabilities/mlbom/)：AI/ML 资产透明性与供应链信息表达。
- [MCP Security Best Practices](https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices)：MCP 授权、会话、本地进程权限、沙箱和最小范围原则。
- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)：Agent 风险分类与行业沟通语言。
- [Electron Security](https://www.electronjs.org/docs/latest/tutorial/security)：桌面客户端的 Node Integration、Context Isolation、Sandbox、CSP、导航和 IPC 安全基线。
- [Electron Process Model](https://www.electronjs.org/docs/latest/tutorial/process-model)：Main、Renderer、Preload 与 Utility Process 的职责边界。
- [Electron Forge](https://www.electronforge.io/)：Electron 安装、代码签名和发布流水线。

## 18. 最终判断

安全扫描的产品化，需要同时完成两次转换：在架构上把执行能力送到 Agent 所在端，在体验上把复杂 Finding 转换为普通用户能够理解和安全修复的问题。Node.js 负责高频桌面闭环，Python/native 插件只在深度能力确实需要时加载；产品的可信性来自权限边界、规则质量、脱敏、验证和回滚，而不来自某一种编程语言。
