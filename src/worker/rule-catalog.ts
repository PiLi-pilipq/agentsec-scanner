import type { RuleCatalogItem } from '../shared/contracts';
import { BUILTIN_RULE_PACK } from './quick-rule-pack';

const STRUCTURED_AND_DEEP_RULES: readonly RuleCatalogItem[] = [
  {
    id: 'CFG-CLAUDE-BYPASS-PERMISSIONS',
    title: '智能体默认跳过工具权限检查',
    category: 'configuration',
    severity: 'high',
    explanation: '配置开启了 bypassPermissions 等跳过审批策略，高风险命令可能在未确认情况下自动执行。',
    source: 'structured',
  },
  {
    id: 'CFG-CLAUDE-BROAD-TOOL-ALLOW',
    title: '智能体权限白名单放行了无限制命令',
    category: 'configuration',
    severity: 'high',
    explanation: '权限白名单包含 Bash(*) 等通配符规则，允许未经确认执行任意本机命令。',
    source: 'structured',
  },
  {
    id: 'CFG-SANDBOX-DISABLED',
    title: '智能体沙箱隔离保护未开启',
    category: 'configuration',
    severity: 'high',
    explanation: '配置文件显式关闭了沙箱限制或启用了完全不受限执行策略。',
    source: 'structured',
  },
  {
    id: 'MCP-DANGEROUS-COMMAND',
    title: 'MCP 服务包含高风险启动命令',
    category: 'mcp',
    severity: 'high',
    explanation: 'MCP 启动命令包含管道下载执行、动态求值或破坏性 Shell 操作。',
    source: 'structured',
  },
  {
    id: 'MCP-UNENCRYPTED-REMOTE',
    title: 'MCP 服务通过明文 HTTP 连接远程地址',
    category: 'mcp',
    severity: 'high',
    explanation: '非本机回环的远程 MCP 服务未使用 HTTPS/TLS 加密，凭据与上下文可能被窃听。',
    source: 'structured',
  },
  {
    id: 'MCP-TIMEOUT-MISSING',
    title: 'MCP 服务缺少超时保护',
    category: 'mcp',
    severity: 'medium',
    explanation: '未设置超时上限的 MCP 服务在异常挂起时可能长时间阻塞智能体。',
    source: 'structured',
  },
  {
    id: 'MCP-COMMAND-NOT-PINNED',
    title: 'MCP 启动程序未使用固定绝对路径',
    category: 'mcp',
    severity: 'low',
    explanation: '依赖 PATH 解析启动命令可能面临同名二进制劫持风险。',
    source: 'structured',
  },
  {
    id: 'MCP-RUG-PULL-DETECTED',
    title: '检测到 MCP 工具定义发生基线漂移（疑似 Rug-Pull）',
    category: 'mcp',
    severity: 'high',
    explanation: '已锚定的 MCP 工具描述或配置哈希较上次扫描发生变化，需核实是否为预期更新。',
    source: 'structured',
  },
  {
    id: 'SKILL-RUG-PULL-DETECTED',
    title: '检测到扩展 Skill 内容发生基线漂移（疑似篡改）',
    category: 'skill',
    severity: 'high',
    explanation: '扩展技能目录的 SHA-256 校验基线较上次扫描发生变动。',
    source: 'structured',
  },
  {
    id: 'SKILL-LP2-OVERDECLARED-WILDCARD',
    title: '技能声明请求了过宽的命令行工具权限',
    category: 'skill',
    severity: 'medium',
    explanation: 'SKILL.md 中申请了通配符级别的工具执行权限，超出最小权限原则。',
    source: 'structured',
  },
  {
    id: 'SUPPLY_CHAIN_UNPINNED_REMOTE_EXEC',
    title: '扩展直接执行未锁定版本的远程工具包',
    category: 'skill',
    severity: 'medium',
    explanation: '通过 npx / uvx / pipx 执行未固定版本号的远程包存在上游投毒风险。',
    source: 'structured',
  },
  {
    id: 'UNICODE_TAG_SMUGGLING',
    title: '检测到不可见 Unicode Tag 隐写指令',
    category: 'skill',
    severity: 'high',
    explanation: '文件包含肉眼不可见的 Plane 14 Unicode Tag 隐藏文本，常用于隐藏恶意提示注入。',
    source: 'structured',
  },
  {
    id: 'BINARY_FILE_DETECTED',
    title: '扩展 Skill 包含本机可执行文件',
    category: 'skill',
    severity: 'medium',
    explanation: '技能目录内附带二进制可执行程序，无法通过纯文本静态审计验证其全部行为。',
    source: 'structured',
  },
  {
    id: 'DATAFLOW_CREDENTIAL_TO_NETWORK',
    title: '跨语句/跨文件凭据读取并外传链路',
    category: 'skill',
    severity: 'high',
    explanation: 'AST 污点数据流引擎追踪到本地敏感凭据或私钥流向外部网络请求。',
    source: 'deep',
  },
  {
    id: 'TOXIC_FLOW_UNTRUSTED_TO_PRIVILEGED',
    title: '跨组件毒性攻击链（外部输入直达高权执行）',
    category: 'mcp',
    severity: 'high',
    explanation: '同一宿主同时具备非受控外部输入摄取与无人值守高权限执行通道。',
    source: 'deep',
  },
  {
    id: 'SECRET_HARDCODED_VALUE',
    title: '本地配置文件中可能留存明文访问密钥',
    category: 'secret',
    severity: 'high',
    explanation: '检测到高熵 API 令牌或私钥直接明文写入智能体配置或技能文件。',
    source: 'structured',
  },
];

export function listRuleCatalog(): RuleCatalogItem[] {
  const byId = new Map<string, RuleCatalogItem>();
  for (const item of STRUCTURED_AND_DEEP_RULES) {
    byId.set(item.id, item);
  }
  for (const rule of BUILTIN_RULE_PACK.rules) {
    if (!byId.has(rule.id)) {
      byId.set(rule.id, {
        id: rule.id,
        title: rule.title,
        category: rule.category,
        severity: rule.severity,
        explanation: rule.explanation,
        source: 'builtin',
      });
    }
  }
  const severityOrder: Record<RuleCatalogItem['severity'], number> = { high: 0, medium: 1, low: 2 };
  return [...byId.values()].sort(
    (a, b) => (severityOrder[a.severity] - severityOrder[b.severity]) || a.id.localeCompare(b.id),
  );
}
