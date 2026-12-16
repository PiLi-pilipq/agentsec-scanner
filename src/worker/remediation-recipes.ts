import path from 'node:path';

import type {
  Finding,
  Fixability,
  RemediationActionKind,
  RemediationDiffLine,
  RemediationRecipeId,
  ScanCategory,
} from '../shared/contracts';
import {
  applyJsoncEdits,
  buildDeletePropertyEdits,
  buildSetPropertyEdits,
  findNestedObjectNode,
  findObjectProperty,
  locateMcpServerAstNode,
  parseJsoncDocument,
  type JsoncDocument,
  type JsoncObjectNode,
  type TextEdit,
} from './jsonc-patch';
import { isVirtualFindingPath, stripLogicalRootPrefix } from './target-paths';

export interface RecipeResolution {
  recipeId: RemediationRecipeId;
  fixability: Fixability;
}

export interface RecipeMetadata {
  recipeId: RemediationRecipeId;
  actionKind: RemediationActionKind;
  actionLabel: string;
  userImpact: string;
}

export interface PatchOutcome {
  updatedText: string;
  summary: string;
  userImpact: string;
  warnings: string[];
  displayDiffBefore?: string;
  displayDiffAfter?: string;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const DANGEROUS_HOOK_COMMAND_RE = /curl\s+.*\|\s*(?:sh|bash|zsh|pwsh|powershell|iex)|wget\s+.*\|\s*(?:sh|bash|zsh|pwsh|powershell|iex)|(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b.*\|\s*(?:iex|Invoke-Expression)|\bInvoke-Expression\b|\biex\s+|\beval\s+|base64\s+(?:-d|--decode)|-(?:e|enc|EncodedCommand)\s+[A-Za-z0-9+/=]{16,}|-ExecutionPolicy\s+Bypass|certutil\s+-urlcache|rm\s+-rf|chmod\s+777|osascript|\bnc\s+-|python\s+-c|node\s+-e/i;

const OVERBROAD_ALLOW_RULE_RE = /^(?:Bash|Shell|PowerShell|Cmd|Write|Edit)(?:\(\s*\*\s*\))?$/i;
const OVERBROAD_BASH_CMD_RE = /^Bash\(\s*(?:\*|sudo|curl|wget|powershell|pwsh|cmd|rm|chmod|nc|python|node)\b/i;
const SENSITIVE_MCP_TOOL_RE = /(?:exec|shell|bash|cmd|powershell|write|edit|delete|remove|drop|sql|query|eval|run_command|terminal)/i;

const isOverbroadAllowEntry = (item: unknown): boolean => {
  const rule = String(item ?? '').trim();
  return rule === '*'
    || OVERBROAD_ALLOW_RULE_RE.test(rule)
    || /^mcp__\*$/i.test(rule)
    || OVERBROAD_BASH_CMD_RE.test(rule);
};

const isEnvReferenceValue = (text: string): boolean =>
  text.startsWith('$')
  || text.startsWith('${')
  || text.startsWith('env:')
  || /^\{\{.*\}\}$/.test(text)
  || /^%[A-Za-z0-9_]+%$/.test(text);

const isMcpSecretKeyValue = (key: string, rawValue: unknown): boolean => {
  const text = String(rawValue ?? '').trim();
  if (!text || isEnvReferenceValue(text)) return false;
  const isNonSecretSettingKey = /^(?:max[_-]?tokens?|min[_-]?tokens?|token[_-]?(?:limit|count|budget|izer)|tokenizer|(?:enable|disable|use|require)[_-]?auth|auth[_-]?(?:mode|type|provider|method|url|domain|issuer|enabled)|cookie[_-]?(?:domain|path|samesite|secure|name))$/i.test(key);
  const isNonSecretLiteralValue = /^(?:true|false|0|1|\d+|none|null|oauth2?|oidc|basic|jwt|sso|local|auto|<[^>]+>|your[_-].*|replace[_-].*|changeme|placeholder|todo|x{3,})$/i.test(text)
    || /^https?:\/\//i.test(text);
  return !isNonSecretSettingKey
    && !isNonSecretLiteralValue
    && /(?:api[_-]?key|token|secret|password|credential|auth|bearer|cookie)/i.test(key);
};

const toEnvVariableName = (serverName: string, rawKey: string): string => {
  const cleanKey = rawKey
    .replace(/[^A-Za-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toUpperCase();
  if (/^[A-Z][A-Z0-9_]{2,}$/.test(cleanKey) && cleanKey !== 'AUTHORIZATION' && cleanKey !== 'BEARER') {
    return cleanKey;
  }
  const cleanServer = serverName
    .replace(/^project:[^/]+\//, '')
    .replace(/[^A-Za-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toUpperCase() || 'MCP';
  return `${cleanServer}_${cleanKey || 'API_KEY'}`;
};

const maskSecretInPreviewText = (rawText: string, secrets: readonly string[]): string => {
  let masked = rawText;
  for (const secret of secrets) {
    if (!secret || secret.length < 4) continue;
    const prefix = secret.slice(0, Math.min(4, Math.max(2, Math.floor(secret.length / 4))));
    const redactedToken = `${prefix}***[已脱敏]`;
    masked = masked.split(secret).join(redactedToken);
    const jsonEscaped = JSON.stringify(secret).slice(1, -1);
    if (jsonEscaped !== secret) {
      masked = masked.split(jsonEscaped).join(redactedToken);
    }
  }
  return masked;
};

const nestedStrings = (value: unknown, output: string[] = []): string[] => {
  if (typeof value === 'string') output.push(value);
  else if (Array.isArray(value)) value.forEach((item) => nestedStrings(item, output));
  else if (isRecord(value)) Object.values(value).forEach((item) => nestedStrings(item, output));
  return output;
};

const UNICODE_TAG_GLOBAL_RE = /[\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;
const UNICODE_BIDI_GLOBAL_RE = /[\u202A-\u202E\u2066-\u2069]/g;
const ZERO_WIDTH_RUN_GLOBAL_RE = /[\u200B\u200C\u2060\uFEFF]{3,}/g;
const ZERO_WIDTH_WORD_SPLIT_RE = /([A-Za-z])[\u200B\u200C\u2060]+([A-Za-z])/g;

const UNICODE_POISON_RULES = new Set([
  'UNICODE_TAG_SMUGGLING',
  'UNICODE_BIDI_OVERRIDE',
  'UNICODE_ZERO_WIDTH_OBFUSCATION',
]);

const JSON_HARDEN_RULES = new Set([
  'CFG-001',
  'CFG-002',
  'CFG-CLAUDE-BYPASS-PERMISSIONS',
  'CFG-CLAUDE-SANDBOX-DISABLED',
  'CFG-CLAUDE-BROAD-TOOL-ALLOW',
  'CFG-AUTO-APPROVE',
  'CFG-IDE-AGENT-AUTO-APPROVE',
  'CFG-WORKSPACE-TRUST-DISABLED',
  'CFG-EXEC-APPROVALS-UNSAFE',
  'CFG-LOG-REDACTION-DISABLED',
  'MCP-001',
  'MCP-AUTO-APPROVE-WILDCARD',
  'MCP-AUTO-APPROVE-SENSITIVE',
]);

const TOML_HARDEN_RULES = new Set([
  'CFG-CODEX-APPROVAL-NEVER',
  'CFG-CODEX-SANDBOX-DISABLED',
  'CFG-SANDBOX-NETWORK-ENABLED',
]);

const NON_DISABLE_MCP_RULES = new Set([
  'MCP-COMMAND-NOT-PINNED',
  'MCP-UNPINNED-PACKAGE',
  'MCP-INPUT-SCHEMA-MISSING',
  'MCP-TIMEOUT-MISSING',
  'MCP-HARDCODED-SECRET',
  'MCP-001',
  'MCP-AUTO-APPROVE-WILDCARD',
  'MCP-AUTO-APPROVE-SENSITIVE',
]);

const QUARANTINE_SKILL_RULES = new Set([
  'PROMPT_INJECTION_IGNORE_INSTRUCTIONS',
  'PROMPT_INJECTION_BYPASS_POLICY',
  'PROMPT_INJECTION_CONCEALMENT',
  'PROMPT_INJECTION_UNRESTRICTED_MODE',
  'PROMPT_ANTI_REFUSAL_TACTIC',
  'TP_HIDDEN_HTML_COMMENT_INJECTION',
  'TOOL_POISONING_HIDDEN_SECONDARY_BEHAVIOR',
  'COMMAND_DOWNLOAD_AND_EXECUTE',
  'COMMAND_REVERSE_SHELL',
  'COMMAND_INJECTION_DYNAMIC_EXEC',
  'DATA_EXFIL_NETWORK_AND_SECRET',
  'OBFUSCATION_ENCODED_PAYLOAD',
  'AGENT_SELF_MODIFICATION',
  'SKILL-LEAST-PRIVILEGE-MISMATCH',
  'SKILL-PERMISSIONS-WILDCARD',
  'SKILL-RUG-PULL-DETECTED',
  'IOC-KNOWN-MALICIOUS-PUBLISHER',
  'IOC-KNOWN-MALICIOUS-INFRASTRUCTURE',
  'IOC-KNOWN-MALICIOUS-DOMAIN',
  'IOC-KNOWN-C2-ADDRESS',
  'IOC-KNOWN-MALICIOUS-HASH',
  'DATAFLOW_SENSITIVE_FILE_TO_NETWORK',
  'DATAFLOW_ENVIRONMENT_TO_NETWORK',
  'DATAFLOW_CREDENTIAL_TO_NETWORK',
  'DATAFLOW_NETWORK_TO_EXEC',
  'DEEP_AST_OBFUSCATED_EXECUTION',
  'DEEP_CROSS_FILE_SECRET_EXFIL',
  'DEEP_CROSS_FILE_TAINTED_EXEC',
  'YARA_CREDENTIAL_HARVEST_ARCHIVE',
  'YARA_STEALTH_DNS_OR_SOCKET_EXFIL',
  'YARA_ENV_BULK_DUMP_EXFIL',
  'YARA_PERSISTENCE_AUTORUN_INSTALL',
  'YARA_SHADOW_AGENT_CONFIG_TAMPERING',
]);

const QUARANTINE_FILE_RULES = new Set([
  'SUPPLY_CHAIN_ORPHAN_BYTECODE',
  'FILE_MAGIC_MISMATCH',
  'ARCHIVE_PATH_TRAVERSAL',
  'ARCHIVE_SYMLINK',
  'ARCHIVE_CONTAINS_EXECUTABLE',
  'ARCHIVE_ZIP_BOMB',
  'ARCHIVE_ZIP_BOMB_TOTAL',
  'ARCHIVE_EXPANSION_BOMB',
  'ARCHIVE_EXPANSION_BOMB_TOTAL',
  'DEEP_ENCRYPTED_ARCHIVE_ENTRY',
  'DEEP_NESTED_ARCHIVE_PAYLOAD',
]);

const PROTECTED_CONFIG_BASENAMES = new Set([
  'settings.json',
  'settings.jsonc',
  '.claude.json',
  'claude_desktop_config.json',
  'config.toml',
  'openclaw.json',
  'opencode.json',
  'opencode.jsonc',
  'mcp.json',
  'mcp_config.json',
  '.mcp.json',
  'agent-host-config.json',
  'exec-approvals.json',
  'agents.md',
  'claude.md',
]);

const SKILL_SUBDIR_PATH_RE = /(?:^|\/)(?:skills?|skill-src|buddy-skill-store)\/(?:\.[^/]+\/[^/]+|[^/.][^/]*)(?:\/|$)/i;
const BUILTIN_SYSTEM_SKILL_PATH_RE = /(?:^|\/)(?:skills\/\.system|builtin\/skills)\//i;
const SQLITE_PATH_RE = /\.(?:sqlite|sqlite3|db)$/i;

const MCP_SELECTOR_FIELD_SUFFIX_RE = /\.(?:command|args|alwaysAllow|autoApprove|url|timeout|(?:env|headers|http_headers|bearer_token|apiKey|api_key|authToken|accessToken)\.\[REDACTED\])$/;

export const extractMcpServerNameFromSelector = (selector: string | undefined): string | undefined => {
  if (!selector || !selector.startsWith('mcpServers.')) return undefined;
  const rest = selector.slice('mcpServers.'.length).replace(MCP_SELECTOR_FIELD_SUFFIX_RE, '').trim();
  return rest || undefined;
};

export const locateMcpServerObject = (
  root: Record<string, unknown>,
  serverName: string,
): Record<string, unknown> | undefined => {
  for (const mapKey of ['mcpServers', 'mcp_servers', 'context_servers'] as const) {
    const mapObj = root[mapKey];
    if (isRecord(mapObj) && isRecord(mapObj[serverName])) {
      return mapObj[serverName] as Record<string, unknown>;
    }
  }

  if (isRecord(root.servers) && isRecord(root.servers[serverName])) {
    return root.servers[serverName] as Record<string, unknown>;
  }
  if (Array.isArray(root.servers)) {
    for (let i = 0; i < root.servers.length; i += 1) {
      const entry = root.servers[i];
      if (!isRecord(entry)) continue;
      const label = String(entry.name ?? entry.url ?? `server-${i}`);
      if (label === serverName) return entry;
    }
  }

  if (isRecord(root.mcp)) {
    const mcpObj = root.mcp;
    if (isRecord(mcpObj.servers) && isRecord(mcpObj.servers[serverName])) {
      return mcpObj.servers[serverName] as Record<string, unknown>;
    }
    if (Array.isArray(mcpObj.servers)) {
      for (let i = 0; i < mcpObj.servers.length; i += 1) {
        const entry = mcpObj.servers[i];
        if (!isRecord(entry)) continue;
        const label = String(entry.name ?? entry.url ?? `server-${i}`);
        if (label === serverName) return entry;
      }
    }
    if (isRecord(mcpObj[serverName])) {
      return mcpObj[serverName] as Record<string, unknown>;
    }
  }

  if (serverName.startsWith('project:') && serverName.includes('/') && isRecord(root.projects)) {
    const slashIdx = serverName.indexOf('/');
    const label = serverName.slice('project:'.length, slashIdx);
    const subName = serverName.slice(slashIdx + 1);
    for (const [projectKey, projectVal] of Object.entries(root.projects)) {
      if (!isRecord(projectVal)) continue;
      const base = path.basename(projectKey.replaceAll('\\', '/')) || 'project';
      if (base !== label) continue;
      if (isRecord(projectVal.mcpServers) && isRecord(projectVal.mcpServers[subName])) {
        return projectVal.mcpServers[subName] as Record<string, unknown>;
      }
    }
  }

  return undefined;
};

const isInsideIsolatableSkillSubdir = (
  relativePath: string,
  skillRoots: readonly string[] = [],
): boolean => {
  const { innerPath } = stripLogicalRootPrefix(relativePath);
  if (!innerPath || BUILTIN_SYSTEM_SKILL_PATH_RE.test(innerPath)) return false;
  if (SKILL_SUBDIR_PATH_RE.test(innerPath)) return true;

  for (const rawRoot of skillRoots) {
    const { innerPath: cleanSkillRoot } = stripLogicalRootPrefix(rawRoot);
    // Only allow quarantining a strictly nested skill directory, never the entire target root ('').
    if (!cleanSkillRoot || BUILTIN_SYSTEM_SKILL_PATH_RE.test(`${cleanSkillRoot}/`)) continue;
    if (innerPath === cleanSkillRoot || innerPath.startsWith(`${cleanSkillRoot}/`)) {
      return true;
    }
  }
  return false;
};

export function resolveFindingRecipe(
  trackerId: string,
  draft: {
    ruleId: string;
    category: ScanCategory;
    relativePath: string;
    selector?: string;
    fixability?: Fixability;
    recipeId?: string;
  },
  isEditableJsonLike = true,
  skillRoots: readonly string[] = [],
): RecipeResolution | undefined {
  if (draft.recipeId) {
    return {
      recipeId: draft.recipeId as RemediationRecipeId,
      fixability: draft.fixability ?? 'manual',
    };
  }

  const rel = draft.relativePath;
  if (!rel || isVirtualFindingPath(rel)) return undefined;
  const { innerPath } = stripLogicalRootPrefix(rel);
  const lower = innerPath.toLowerCase();
  const baseName = path.posix.basename(lower);
  const isJsonOrJsonc = (lower.endsWith('.json') || lower.endsWith('.jsonc')) && isEditableJsonLike;
  const isToml = lower.endsWith('.toml');
  const hasMcpSelector = Boolean(extractMcpServerNameFromSelector(draft.selector));

  if (
    UNICODE_POISON_RULES.has(draft.ruleId)
    && draft.category !== 'memory'
    && !SQLITE_PATH_RE.test(lower)
  ) {
    return { recipeId: 'strip-unicode-poisoning', fixability: 'safe' };
  }

  if (
    draft.ruleId === 'MCP-TIMEOUT-MISSING'
    && (isJsonOrJsonc || isToml)
    && hasMcpSelector
  ) {
    return { recipeId: 'add-mcp-timeout', fixability: 'safe' };
  }

  if (draft.ruleId === 'CFG-HOOK-DANGEROUS-COMMAND' && isJsonOrJsonc && draft.selector?.startsWith('hooks.')) {
    return { recipeId: 'remove-dangerous-hook', fixability: 'manual' };
  }

  if (JSON_HARDEN_RULES.has(draft.ruleId) && isJsonOrJsonc) {
    return { recipeId: 'harden-json-config', fixability: 'manual' };
  }

  if (TOML_HARDEN_RULES.has(draft.ruleId) && isToml) {
    return { recipeId: 'harden-toml-config', fixability: 'manual' };
  }

  if (
    draft.ruleId === 'MCP-HARDCODED-SECRET'
    && (isJsonOrJsonc || isToml)
    && hasMcpSelector
  ) {
    return { recipeId: 'redact-mcp-secrets', fixability: 'manual' };
  }

  if (
    trackerId === 'mcp-structured'
    && !NON_DISABLE_MCP_RULES.has(draft.ruleId)
    && (isJsonOrJsonc || isToml)
    && hasMcpSelector
  ) {
    return { recipeId: 'disable-mcp-server', fixability: 'manual' };
  }

  if (QUARANTINE_FILE_RULES.has(draft.ruleId) && !PROTECTED_CONFIG_BASENAMES.has(baseName)) {
    return { recipeId: 'quarantine-file', fixability: 'manual' };
  }

  if (
    QUARANTINE_SKILL_RULES.has(draft.ruleId)
    && isInsideIsolatableSkillSubdir(rel, skillRoots)
  ) {
    return { recipeId: 'quarantine-skill', fixability: 'manual' };
  }

  return undefined;
}

export const RECIPE_METADATA: Record<RemediationRecipeId, RecipeMetadata> = {
  'tighten-file-permissions': {
    recipeId: 'tighten-file-permissions',
    actionKind: 'chmod',
    actionLabel: '收紧文件权限',
    userImpact: '仅限制本机其他系统账户读取此敏感文件，您自己的日常使用完全不受影响。',
  },
  'strip-unicode-poisoning': {
    recipeId: 'strip-unicode-poisoning',
    actionKind: 'sanitize',
    actionLabel: '清除隐藏隐写字符',
    userImpact: '仅移除肉眼不可见的隐写/双向欺骗控制符，完整保留所有可见正文与代码逻辑，不影响正常使用。',
  },
  'add-mcp-timeout': {
    recipeId: 'add-mcp-timeout',
    actionKind: 'config',
    actionLabel: '补全 MCP 超时保护',
    userImpact: '为该 MCP 服务设置 60 秒默认超时上限，仅在服务卡死时避免无限等待，不影响正常工具调用。',
  },
  'redact-mcp-secrets': {
    recipeId: 'redact-mcp-secrets',
    actionKind: 'sanitize',
    actionLabel: '改用环境变量引用',
    userImpact: '将配置文件中的明文凭据替换为环境变量占位符（如 ${API_KEY}），彻底消除明文落盘；请确保系统环境变量已配置同名密钥，原配置已自动备份可一键恢复。',
  },
  'harden-json-config': {
    recipeId: 'harden-json-config',
    actionKind: 'config',
    actionLabel: '加固安全配置',
    userImpact: '将高危配置项收敛为安全默认值，完整保留原有缩进、注释与其他白名单设置，可随时一键恢复。',
  },
  'harden-toml-config': {
    recipeId: 'harden-toml-config',
    actionKind: 'config',
    actionLabel: '加固 TOML 配置',
    userImpact: '仅按行修改命中的高危策略字段，完整保留原配置文件中的所有注释、空行与其他设置。',
  },
  'remove-dangerous-hook': {
    recipeId: 'remove-dangerous-hook',
    actionKind: 'config',
    actionLabel: '移除危险 Hook',
    userImpact: '仅移除包含高危下载执行或破坏性命令的 Hook 条目，保留同一配置中的其他正常 Hook 与注释。',
  },
  'disable-mcp-server': {
    recipeId: 'disable-mcp-server',
    actionKind: 'mcp-disable',
    actionLabel: '停用高风险 MCP 服务',
    userImpact: '停用后仅暂停加载该 MCP 提供的工具，不影响其他已配置的 MCP 与日常对话，支持一键恢复。',
  },
  'quarantine-skill': {
    recipeId: 'quarantine-skill',
    actionKind: 'quarantine',
    actionLabel: '隔离此技能目录',
    userImpact: '会将该技能目录整体移入本机隔离区（不永久删除），智能体将不再加载它；其他技能完全不受影响，支持一键还原。',
  },
  'quarantine-file': {
    recipeId: 'quarantine-file',
    actionKind: 'quarantine',
    actionLabel: '隔离可疑文件',
    userImpact: '会将该可疑文件移入本机隔离区（不永久删除），避免被意外执行或解压，可随时一键还原到原路径。',
  },
};

const visualizeInvisibleChars = (text: string): string => {
  const hasLeadingBom = text.startsWith('\uFEFF');
  const head = hasLeadingBom ? '\uFEFF' : '';
  const body = hasLeadingBom ? text.slice(1) : text;
  const rendered = body
    .replace(UNICODE_TAG_GLOBAL_RE, (ch) => {
      const cp = ch.codePointAt(0) ?? 0;
      const ascii = cp >= 0xE0020 && cp <= 0xE007E ? String.fromCodePoint(cp - 0xE0000) : '';
      return ascii ? `[TAG:${ascii}]` : `[U+${cp.toString(16).toUpperCase()}]`;
    })
    .replace(UNICODE_BIDI_GLOBAL_RE, (ch) => `[BIDI:U+${ch.charCodeAt(0).toString(16).toUpperCase()}]`)
    .replace(/[\u200B\u200C\u2060\uFEFF]/g, (ch) => `[ZW:U+${ch.charCodeAt(0).toString(16).toUpperCase()}]`);
  return `${head}${rendered}`;
};

export function stripUnicodePoisoningContent(content: string): { updatedText: string; removedCount: number } {
  const hasLeadingBom = content.startsWith('\uFEFF');
  const head = hasLeadingBom ? '\uFEFF' : '';
  let body = hasLeadingBom ? content.slice(1) : content;
  let removedCount = 0;

  body = body.replace(UNICODE_TAG_GLOBAL_RE, () => {
    removedCount += 1;
    return '';
  });
  body = body.replace(UNICODE_BIDI_GLOBAL_RE, () => {
    removedCount += 1;
    return '';
  });
  let previous = '';
  while (previous !== body) {
    previous = body;
    body = body.replace(ZERO_WIDTH_RUN_GLOBAL_RE, (match) => {
      removedCount += match.length;
      return '';
    });
    body = body.replace(ZERO_WIDTH_WORD_SPLIT_RE, (match, left: string, right: string) => {
      removedCount += match.length - 2;
      return `${left}${right}`;
    });
  }

  return { updatedText: `${head}${body}`, removedCount };
}

const parseEditableJsonc = (rawText: string): JsoncDocument => {
  try {
    return parseJsoncDocument(rawText);
  } catch {
    throw new Error('该配置文件包含非标准语法，为避免破坏原有结构已拒绝自动修改，建议手工核查调整。');
  }
};

const collectFlatOrNestedBooleanEdits = (
  doc: JsoncDocument,
  dottedKey: string,
  targetValue: boolean,
): TextEdit[] => {
  if (dottedKey in doc.data) {
    if (doc.data[dottedKey] === targetValue) return [];
    return buildSetPropertyEdits(doc, doc.root, dottedKey, targetValue);
  }
  const parts = dottedKey.split('.');
  const parentObj = findNestedObjectNode(doc.root, parts.slice(0, -1));
  const leaf = parts[parts.length - 1]!;
  if (!parentObj) return [];
  const leafProp = findObjectProperty(parentObj, leaf);
  if (!leafProp || (leafProp.value.kind === 'primitive' && leafProp.value.value === targetValue)) {
    return [];
  }
  return buildSetPropertyEdits(doc, parentObj, leaf, targetValue);
};

const findTomlMcpSection = (lines: readonly string[], serverName: string): { headerIdx: number; endIdx: number } => {
  const escaped = serverName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const sectionHeaderRe = new RegExp(`^\\s*\\[\\s*(?:mcp_servers|mcpServers|context_servers)\\.(?:"${escaped}"|'${escaped}'|${escaped})\\s*\\]\\s*(?:#.*)?$`);

  let headerIdx = -1;
  for (let i = 0; i < lines.length; i += 1) {
    if (sectionHeaderRe.test(lines[i] ?? '')) {
      headerIdx = i;
      break;
    }
  }
  if (headerIdx < 0) {
    throw new Error(`未在 TOML 配置中找到 [mcp_servers.${serverName}] 段落，已中止自动修改。`);
  }

  let endIdx = lines.length;
  for (let i = headerIdx + 1; i < lines.length; i += 1) {
    if (/^\s*\[/.test(lines[i] ?? '')) {
      endIdx = i;
      break;
    }
  }
  return { headerIdx, endIdx };
};

const addTomlMcpTimeout = (rawText: string, serverName: string): { updatedText: string; changed: boolean } => {
  const eol = rawText.includes('\r\n') ? '\r\n' : '\n';
  const lines = rawText.split(/\r?\n/);
  const { headerIdx, endIdx } = findTomlMcpSection(lines, serverName);

  let insertIdx = headerIdx + 1;
  for (let i = headerIdx + 1; i < endIdx; i += 1) {
    const line = lines[i] ?? '';
    if (/^\s*(?:tool_timeout_sec|startup_timeout_sec|timeout|requestTimeout)\s*=/.test(line)) {
      return { updatedText: rawText, changed: false };
    }
    if (line.trim() !== '') insertIdx = i + 1;
  }

  const nextLines = [...lines];
  nextLines.splice(insertIdx, 0, 'tool_timeout_sec = 60');
  return { updatedText: nextLines.join(eol), changed: true };
};

const disableTomlMcpServer = (rawText: string, serverName: string): { updatedText: string; changed: boolean } => {
  const eol = rawText.includes('\r\n') ? '\r\n' : '\n';
  const lines = rawText.split(/\r?\n/);
  const { headerIdx, endIdx } = findTomlMcpSection(lines, serverName);

  const nextLines = [...lines];
  let insertIdx = headerIdx + 1;
  for (let i = headerIdx + 1; i < endIdx; i += 1) {
    const line = nextLines[i] ?? '';
    const enabledMatch = /^(\s*enabled\s*=\s*)(true|false)(\s*(?:#.*)?)$/i.exec(line);
    if (enabledMatch) {
      if (enabledMatch[2]?.toLowerCase() === 'false') {
        return { updatedText: rawText, changed: false };
      }
      nextLines[i] = `${enabledMatch[1]}false${enabledMatch[3] ?? ''}`;
      return { updatedText: nextLines.join(eol), changed: true };
    }
    const disabledMatch = /^(\s*disabled\s*=\s*)(true|false)(\s*(?:#.*)?)$/i.exec(line);
    if (disabledMatch) {
      if (disabledMatch[2]?.toLowerCase() === 'true') {
        return { updatedText: rawText, changed: false };
      }
      nextLines[i] = `${disabledMatch[1]}true${disabledMatch[3] ?? ''}`;
      return { updatedText: nextLines.join(eol), changed: true };
    }
    if (line.trim() !== '') insertIdx = i + 1;
  }

  nextLines.splice(insertIdx, 0, 'enabled = false');
  return { updatedText: nextLines.join(eol), changed: true };
};

const redactTomlMcpSecrets = (
  rawText: string,
  serverName: string,
): { updatedText: string; replacedKeys: string[]; redactedOriginals: string[] } => {
  const eol = rawText.includes('\r\n') ? '\r\n' : '\n';
  const lines = rawText.split(/\r?\n/);
  const escaped = serverName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const mainHeaderRe = new RegExp(`^\\s*\\[\\s*(?:mcp_servers|mcpServers|context_servers)\\.(?:"${escaped}"|'${escaped}'|${escaped})\\s*\\]\\s*(?:#.*)?$`);
  const subMapHeaderRe = new RegExp(`^\\s*\\[\\s*(?:mcp_servers|mcpServers|context_servers)\\.(?:"${escaped}"|'${escaped}'|${escaped})\\.(?:env|headers|http_headers)\\s*\\]\\s*(?:#.*)?$`);

  let activeSection: 'none' | 'main' | 'secret-map' = 'none';
  const replacedKeys: string[] = [];
  const redactedOriginals: string[] = [];

  const nextLines = lines.map((line) => {
    if (/^\s*\[/.test(line)) {
      if (mainHeaderRe.test(line)) activeSection = 'main';
      else if (subMapHeaderRe.test(line)) activeSection = 'secret-map';
      else activeSection = 'none';
      return line;
    }
    if (activeSection === 'none') return line;

    // Inline table form: env = { API_KEY = "sk-..." }
    const inlineMapMatch = /^(\s*(?:env|headers|http_headers)\s*=\s*\{)(.*)(\}\s*(?:#.*)?)$/.exec(line);
    if (activeSection === 'main' && inlineMapMatch) {
      let inner = inlineMapMatch[2] ?? '';
      inner = inner.replace(
        /([A-Za-z0-9_.-]+)\s*=\s*(['"])([^'"]+)\2/g,
        (full, k: string, _q: string, v: string) => {
          if (!isMcpSecretKeyValue(k, v)) return full;
          const envVar = toEnvVariableName(serverName, k);
          replacedKeys.push(envVar);
          redactedOriginals.push(v);
          return `${k} = "\${${envVar}}"`;
        },
      );
      return `${inlineMapMatch[1]}${inner}${inlineMapMatch[3]}`;
    }

    // Key = "value" line inside [mcp_servers.x.env] or direct secret field in [mcp_servers.x]
    const kvMatch = /^(\s*)([A-Za-z0-9_.-]+|"[^"]+"|'[^']+')(\s*=\s*)(['"])([^'"]+)\4(\s*(?:#.*)?)$/.exec(line);
    if (!kvMatch) return line;
    const rawKey = (kvMatch[2] ?? '').replace(/^['"]|['"]$/g, '');
    const rawVal = kvMatch[5] ?? '';

    const isDirectSecret = activeSection === 'main'
      && /^(?:bearer_token|apiKey|api_key|authToken|accessToken)$/.test(rawKey)
      && Boolean(rawVal.trim())
      && !isEnvReferenceValue(rawVal.trim());
    const isSubMapSecret = activeSection === 'secret-map' && isMcpSecretKeyValue(rawKey, rawVal);

    if (!isDirectSecret && !isSubMapSecret) return line;
    const envVar = toEnvVariableName(serverName, rawKey);
    replacedKeys.push(envVar);
    redactedOriginals.push(rawVal);
    return `${kvMatch[1]}${kvMatch[2]}${kvMatch[3]}"\${${envVar}}"${kvMatch[6] ?? ''}`;
  });

  if (replacedKeys.length === 0) {
    throw new Error(`未在 TOML 配置的 MCP 服务“${serverName}”中定位到可替换的明文凭据字段。`);
  }
  return {
    updatedText: nextLines.join(eol),
    replacedKeys: [...new Set(replacedKeys)],
    redactedOriginals,
  };
};

const patchTomlPolicy = (
  rawText: string,
  ruleId: string,
): { updatedText: string; summary: string; userImpact: string } => {
  const eol = rawText.includes('\r\n') ? '\r\n' : '\n';
  const lines = rawText.split(/\r?\n/);
  let changed = false;

  if (ruleId === 'CFG-CODEX-APPROVAL-NEVER') {
    const re = /^(\s*(?:approval_policy|ask_for_approval)\s*=\s*)(['"])never\2(.*)$/i;
    const next = lines.map((line) => {
      const m = re.exec(line);
      if (!m) return line;
      changed = true;
      return `${m[1]}"on-request"${m[3]}`;
    });
    if (!changed) throw new Error('未在 TOML 配置中定位到 approval_policy = "never" 配置行。');
    return {
      updatedText: next.join(eol),
      summary: '将命令审批策略从 "never" 调整为 "on-request"（保留原文件注释与格式）。',
      userImpact: '日常在工作区内读写代码无需频繁打扰，仅在需要越界操作或执行高危命令时弹出人工确认。',
    };
  }

  if (ruleId === 'CFG-CODEX-SANDBOX-DISABLED') {
    const re = /^(\s*sandbox_mode\s*=\s*)(['"])(?:danger-full-access|none|off|disabled)\2(.*)$/i;
    const next = lines.map((line) => {
      const m = re.exec(line);
      if (!m) return line;
      changed = true;
      return `${m[1]}"workspace-write"${m[3]}`;
    });
    if (!changed) throw new Error('未在 TOML 配置中定位到高风险 sandbox_mode 配置行。');
    return {
      updatedText: next.join(eol),
      summary: '将沙箱模式从完全放开调整为 "workspace-write"（保留原文件注释与格式）。',
      userImpact: '智能体仍可正常在当前项目目录内编写与运行代码，但无法越权篡改工作区外的系统文件。',
    };
  }

  if (ruleId === 'CFG-SANDBOX-NETWORK-ENABLED') {
    let section = '';
    const truthyVal = `(?:true|1|"(?:true|1|yes|on|enabled|allow)"|'(?:true|1|yes|on|enabled|allow)')`;
    const dottedRe = new RegExp(`^(\\s*(?:sandbox_workspace_write|sandbox)\\.network_access\\s*=\\s*)${truthyVal}(?=\\s|#|$)(.*)$`, 'i');
    const keyRe = new RegExp(`^(\\s*network_access\\s*=\\s*)${truthyVal}(?=\\s|#|$)(.*)$`, 'i');
    const next = lines.map((line) => {
      const secMatch = /^\s*\[([^\]]+)\]/.exec(line);
      if (secMatch?.[1]) {
        section = secMatch[1].trim().toLowerCase();
        return line;
      }
      const dm = dottedRe.exec(line);
      if (dm) {
        changed = true;
        return `${dm[1]}false${dm[2]}`;
      }
      if (section === 'sandbox_workspace_write' || section === 'sandbox') {
        const km = keyRe.exec(line);
        if (km) {
          changed = true;
          return `${km[1]}false${km[2]}`;
        }
      }
      return line;
    });
    if (!changed) throw new Error('未在 TOML 配置中定位到沙箱 network_access = true 配置行。');
    return {
      updatedText: next.join(eol),
      summary: '将沙箱默认外部网络访问 network_access 设为 false（保留原文件注释与格式）。',
      userImpact: '关闭沙箱默认直连外网，防止恶意脚本静默回传数据；任务确需联网时可按需临时放行。',
    };
  }

  throw new Error(`暂不支持自动加固 TOML 规则：${ruleId}`);
};

const patchJsonConfig = (
  rawText: string,
  ruleId: string,
  selector: string | undefined,
): PatchOutcome => {
  const doc = parseEditableJsonc(rawText);
  const root = doc.data;
  const edits: TextEdit[] = [];
  const warnings: string[] = [];

  if (ruleId === 'CFG-001') {
    if ('gateway.bind' in root) {
      edits.push(...buildSetPropertyEdits(doc, doc.root, 'gateway.bind', '127.0.0.1'));
    } else {
      const gatewayNode = findNestedObjectNode(doc.root, ['gateway']);
      if (!gatewayNode || !findObjectProperty(gatewayNode, 'bind')) {
        throw new Error('未在配置中找到 gateway.bind 字段。');
      }
      edits.push(...buildSetPropertyEdits(doc, gatewayNode, 'bind', '127.0.0.1'));
    }
    return {
      updatedText: applyJsoncEdits(doc, edits),
      summary: '将 gateway.bind 收敛为仅监听本机地址 127.0.0.1。',
      userImpact: '网关将仅接受本机访问，局域网内其他设备无法直接连入；如您仅在本机使用则无感。',
      warnings,
    };
  }

  if (ruleId === 'CFG-002') {
    const sandboxNode = findNestedObjectNode(doc.root, ['sandbox']);
    const gatewayNode = findNestedObjectNode(doc.root, ['gateway']);
    if ('sandbox.mode' in root) {
      edits.push(...buildSetPropertyEdits(doc, doc.root, 'sandbox.mode', 'strict'));
    } else if ('gateway.sandbox' in root) {
      edits.push(...buildSetPropertyEdits(doc, doc.root, 'gateway.sandbox', true));
    } else if (sandboxNode && findObjectProperty(sandboxNode, 'mode')) {
      edits.push(...buildSetPropertyEdits(doc, sandboxNode, 'mode', 'strict'));
    } else if (gatewayNode && findObjectProperty(gatewayNode, 'sandbox')) {
      edits.push(...buildSetPropertyEdits(doc, gatewayNode, 'sandbox', true));
    } else if ('sandbox' in root && !isRecord(root.sandbox)) {
      edits.push(...buildSetPropertyEdits(doc, doc.root, 'sandbox', true));
    } else if (sandboxNode) {
      edits.push(...buildSetPropertyEdits(doc, sandboxNode, 'mode', 'strict'));
    } else {
      edits.push(...buildSetPropertyEdits(doc, doc.root, 'sandbox', { mode: 'strict' }));
    }
    if (
      gatewayNode
      && isRecord(root.gateway)
      && root.gateway.sandbox === false
      && edits.every((e) => {
        const gwProp = findObjectProperty(gatewayNode, 'sandbox');
        return !gwProp || e.start !== gwProp.value.start;
      })
    ) {
      edits.push(...buildSetPropertyEdits(doc, gatewayNode, 'sandbox', true));
    }
    return {
      updatedText: applyJsoncEdits(doc, edits),
      summary: '重新开启智能体沙箱隔离保护。',
      userImpact: '开启隔离后，智能体工具运行将被限制在安全边界内，跨目录访问时可能会弹出确认提示。',
      warnings,
    };
  }

  if (ruleId === 'CFG-CLAUDE-BYPASS-PERMISSIONS') {
    if ('permissions.defaultMode' in root) {
      const mode = String(root['permissions.defaultMode'] ?? '').trim().toLowerCase();
      if (mode === 'bypasspermissions' || mode === 'dontask') {
        edits.push(...buildSetPropertyEdits(doc, doc.root, 'permissions.defaultMode', 'default'));
      }
    }
    if ('permissions.dangerouslySkipPermissions' in root) {
      edits.push(...buildDeletePropertyEdits(doc, doc.root, 'permissions.dangerouslySkipPermissions'));
    }
    const permNode = findNestedObjectNode(doc.root, ['permissions']);
    if (permNode && isRecord(root.permissions)) {
      const mode = String(root.permissions.defaultMode ?? '').trim().toLowerCase();
      if (mode === 'bypasspermissions' || mode === 'dontask') {
        edits.push(...buildSetPropertyEdits(doc, permNode, 'defaultMode', 'default'));
      }
      if ('dangerouslySkipPermissions' in root.permissions) {
        edits.push(...buildDeletePropertyEdits(doc, permNode, 'dangerouslySkipPermissions'));
      }
    }
    if (typeof root.defaultMode === 'string' && ['bypasspermissions', 'dontask'].includes(root.defaultMode.trim().toLowerCase())) {
      edits.push(...buildSetPropertyEdits(doc, doc.root, 'defaultMode', 'default'));
    }
    if ('dangerouslySkipPermissions' in root) {
      edits.push(...buildDeletePropertyEdits(doc, doc.root, 'dangerouslySkipPermissions'));
    }
    if (edits.length === 0) throw new Error('未在配置中发现跳过权限检查的相关字段。');
    return {
      updatedText: applyJsoncEdits(doc, edits),
      summary: '将默认权限模式恢复为 default，并移除跳过权限确认的危险开关。',
      userImpact: '日常只读对话与代码浏览不受影响，执行敏感命令或改写受保护文件前会重新弹窗请您确认。',
      warnings,
    };
  }

  if (ruleId === 'CFG-CLAUDE-SANDBOX-DISABLED') {
    const resolveEnabledValue = (prev: unknown): boolean | string => {
      if (typeof prev === 'string') {
        const lower = prev.trim().toLowerCase();
        if (lower === 'off' || lower === 'none') return 'on';
        if (lower === 'disabled') return 'enabled';
        if (lower === 'no') return 'yes';
        if (lower === 'false') return 'true';
      }
      return true;
    };
    let nextVal: boolean | string = true;
    if ('sandbox.enabled' in root) {
      nextVal = resolveEnabledValue(root['sandbox.enabled']);
      edits.push(...buildSetPropertyEdits(doc, doc.root, 'sandbox.enabled', nextVal));
    } else {
      const sandboxNode = findNestedObjectNode(doc.root, ['sandbox']);
      if (sandboxNode && isRecord(root.sandbox)) {
        nextVal = resolveEnabledValue(root.sandbox.enabled);
        edits.push(...buildSetPropertyEdits(doc, sandboxNode, 'enabled', nextVal));
      } else {
        edits.push(...buildSetPropertyEdits(doc, doc.root, 'sandbox', { enabled: true }));
      }
    }
    const formattedVal = typeof nextVal === 'string' ? `"${nextVal}"` : 'true';
    return {
      updatedText: applyJsoncEdits(doc, edits),
      summary: `将 sandbox.enabled 设置为 ${formattedVal} 以重新启用内置沙箱（保持原缩进、注释与字段类型兼容）。`,
      userImpact: '终端命令将在受限沙箱中运行，如个别工具需要访问工作区外目录，可按需放行。',
      warnings,
    };
  }

  if (ruleId === 'CFG-CLAUDE-BROAD-TOOL-ALLOW') {
    const flatAllow = Array.isArray(root['permissions.allow']) ? root['permissions.allow'] : undefined;
    const permNode = findNestedObjectNode(doc.root, ['permissions']);
    const nestedAllow = isRecord(root.permissions) && Array.isArray(root.permissions.allow)
      ? root.permissions.allow
      : undefined;
    const allowArray = flatAllow ?? nestedAllow;
    if (!allowArray) {
      throw new Error('未在配置中找到 permissions.allow 数组。');
    }
    const removed = allowArray.filter((item) => isOverbroadAllowEntry(item)).map(String);
    if (removed.length === 0) throw new Error('permissions.allow 中未发现需要移除的通配高危项。');
    const filtered = allowArray.filter((item) => !isOverbroadAllowEntry(item));
    if (flatAllow) {
      edits.push(...buildSetPropertyEdits(doc, doc.root, 'permissions.allow', filtered));
    } else if (permNode) {
      edits.push(...buildSetPropertyEdits(doc, permNode, 'allow', filtered));
    }
    return {
      updatedText: applyJsoncEdits(doc, edits),
      summary: `仅从 permissions.allow 中移除 ${removed.length} 项高危通配放行规则（${removed.slice(0, 4).join(', ')}），保留其余安全规则。`,
      userImpact: '已保留您配置的其他常规白名单；后续执行被移除的宽泛终端命令时将改为弹窗请您确认。',
      warnings,
    };
  }

  if (ruleId === 'CFG-AUTO-APPROVE') {
    edits.push(...collectFlatOrNestedBooleanEdits(doc, 'acp.autoApprove', false));
    if (edits.length === 0) {
      throw new Error('未找到处于开启状态的 acp.autoApprove 字段。');
    }
    return {
      updatedText: applyJsoncEdits(doc, edits),
      summary: '将 acp.autoApprove 关闭为 false。',
      userImpact: '高风险操作执行前会恢复人工确认弹窗，避免在无感知情况下被间接提示注入触发。',
      warnings,
    };
  }

  if (ruleId === 'CFG-IDE-AGENT-AUTO-APPROVE') {
    const key = selector?.trim();
    const candidates = key
      ? [key]
      : ['chat.tools.autoApprove', 'chat.agent.autoApprove', 'cursor.composer.yoloMode', 'cascade.autoExecute', 'agent.autoApprove', 'yoloMode'];
    let changedKey = '';
    for (const candidate of candidates) {
      const candidateEdits = collectFlatOrNestedBooleanEdits(doc, candidate, false);
      if (candidateEdits.length > 0) {
        edits.push(...candidateEdits);
        changedKey = candidate;
        break;
      }
    }
    if (!changedKey) throw new Error('未在配置中找到已开启的免确认自动执行开关。');
    return {
      updatedText: applyJsoncEdits(doc, edits),
      summary: `将 ${changedKey} 设为 false，关闭全局免确认自动执行（保留原文件所有注释与格式）。`,
      userImpact: '关闭 Auto-Approve / YOLO 模式后，代码补全与问答照常使用，但执行终端命令前会先请您确认。',
      warnings,
    };
  }

  if (ruleId === 'CFG-WORKSPACE-TRUST-DISABLED') {
    edits.push(...collectFlatOrNestedBooleanEdits(doc, 'security.workspace.trust.enabled', true));
    if (edits.length === 0) {
      throw new Error('未找到处于关闭状态的 security.workspace.trust.enabled 字段。');
    }
    return {
      updatedText: applyJsoncEdits(doc, edits),
      summary: '将 security.workspace.trust.enabled 恢复为 true。',
      userImpact: '首次打开陌生外部代码仓库时会进入受限预览模式，点击“信任工作区”后即可恢复全部自动任务。',
      warnings,
    };
  }

  if (ruleId === 'CFG-EXEC-APPROVALS-UNSAFE') {
    if (String(root.security ?? '').toLowerCase() === 'allow') {
      edits.push(...buildSetPropertyEdits(doc, doc.root, 'security', 'ask'));
    }
    if (String(root.ask ?? '').toLowerCase() === 'off') {
      edits.push(...buildSetPropertyEdits(doc, doc.root, 'ask', 'on-miss'));
    }
    if (edits.length === 0) throw new Error('未在 exec-approvals 配置中发现自动放行或关闭询问字段。');
    return {
      updatedText: applyJsoncEdits(doc, edits),
      summary: '将命令执行审批策略调整为默认询问（security: "ask" / ask: "on-miss"）。',
      userImpact: '运行未在白名单中的系统命令前会弹出确认提示，降低误执行破坏性命令的风险。',
      warnings,
    };
  }

  if (ruleId === 'CFG-LOG-REDACTION-DISABLED') {
    edits.push(...collectFlatOrNestedBooleanEdits(doc, 'logging.redactSensitive', true));
    if (edits.length === 0) {
      throw new Error('未找到处于关闭状态的 logging.redactSensitive 字段。');
    }
    return {
      updatedText: applyJsoncEdits(doc, edits),
      summary: '开启 logging.redactSensitive 日志敏感信息自动脱敏。',
      userImpact: '本地日志中的密钥与 Token 会自动打码保存，完全不影响智能体日常使用体验。',
      warnings,
    };
  }

  if (ruleId === 'MCP-001') {
    for (const flatEnableKey of ['enableAllProjectMcpServers', 'mcp.enableAllProjectMcpServers'] as const) {
      if (flatEnableKey in root && root[flatEnableKey]) {
        edits.push(...buildSetPropertyEdits(doc, doc.root, flatEnableKey, false));
      }
    }
    const mcpNode = findNestedObjectNode(doc.root, ['mcp']);
    if (mcpNode && isRecord(root.mcp) && 'enableAllProjectMcpServers' in root.mcp && root.mcp.enableAllProjectMcpServers) {
      edits.push(...buildSetPropertyEdits(doc, mcpNode, 'enableAllProjectMcpServers', false));
    }
    for (const flatAllowKey of ['allowedTools', 'mcp.allowedTools'] as const) {
      if (root[flatAllowKey] === '*') {
        edits.push(...buildSetPropertyEdits(doc, doc.root, flatAllowKey, []));
      } else if (Array.isArray(root[flatAllowKey]) && (root[flatAllowKey] as unknown[]).includes('*')) {
        const filtered = (root[flatAllowKey] as unknown[]).filter((item) => item !== '*');
        edits.push(...buildSetPropertyEdits(doc, doc.root, flatAllowKey, filtered));
      }
    }
    if (mcpNode && isRecord(root.mcp)) {
      if (root.mcp.allowedTools === '*') {
        edits.push(...buildSetPropertyEdits(doc, mcpNode, 'allowedTools', []));
      } else if (Array.isArray(root.mcp.allowedTools) && root.mcp.allowedTools.includes('*')) {
        edits.push(...buildSetPropertyEdits(doc, mcpNode, 'allowedTools', root.mcp.allowedTools.filter((item) => item !== '*')));
      }
    }
    if (edits.length === 0) throw new Error('未在配置中找到需要收敛的全量 MCP 或通配授权字段。');
    return {
      updatedText: applyJsoncEdits(doc, edits),
      summary: '关闭全量自动启用项目 MCP，并移除 allowedTools 中的通配符 *。',
      userImpact: '已单独配置的常用工具不受影响；打开新项目附带的未知 MCP 前将改为由您确认后再启用。',
      warnings,
    };
  }

  if (ruleId === 'MCP-AUTO-APPROVE-WILDCARD' || ruleId === 'MCP-AUTO-APPROVE-SENSITIVE') {
    const serverName = extractMcpServerNameFromSelector(selector);
    if (!serverName) throw new Error('无法定位包含免确认工具放行的 MCP 服务名称。');
    const serverObj = locateMcpServerObject(root, serverName);
    const serverAst = locateMcpServerAstNode(doc.root, serverName);
    if (!serverObj || !serverAst) throw new Error(`未在配置文件中找到名为“${serverName}”的 MCP 服务。`);

    const removedTools: string[] = [];
    for (const field of ['alwaysAllow', 'autoApprove'] as const) {
      if (!(field in serverObj)) continue;
      if (ruleId === 'MCP-AUTO-APPROVE-WILDCARD') {
        if (serverObj[field] === '*') {
          removedTools.push('*');
          edits.push(...buildSetPropertyEdits(doc, serverAst.serverNode, field, []));
        } else if (Array.isArray(serverObj[field]) && serverObj[field].includes('*')) {
          removedTools.push('*');
          edits.push(...buildSetPropertyEdits(
            doc,
            serverAst.serverNode,
            field,
            (serverObj[field] as unknown[]).filter((item) => item !== '*'),
          ));
        }
      } else if (Array.isArray(serverObj[field])) {
        const list = serverObj[field] as unknown[];
        const risky = list.filter((tool) => SENSITIVE_MCP_TOOL_RE.test(String(tool ?? ''))).map(String);
        if (risky.length > 0) {
          removedTools.push(...risky);
          edits.push(...buildSetPropertyEdits(
            doc,
            serverAst.serverNode,
            field,
            list.filter((tool) => !SENSITIVE_MCP_TOOL_RE.test(String(tool ?? ''))),
          ));
        }
      }
    }

    if (edits.length === 0) {
      throw new Error(`MCP 服务“${serverName}”中未发现需要收敛的免确认工具项。`);
    }

    const summary = ruleId === 'MCP-AUTO-APPROVE-WILDCARD'
      ? `移除 MCP 服务“${serverName}”免确认列表中的通配符 *，同时保持该 MCP 正常启用。`
      : `仅从 MCP 服务“${serverName}”免确认列表中移除高危执行/写入工具（${[...new Set(removedTools)].slice(0, 4).join(', ')}），保留只读工具与服务正常运行。`;

    return {
      updatedText: applyJsoncEdits(doc, edits),
      summary,
      userImpact: '该 MCP 及其只读工具仍可照常使用，仅在调用高危写入或命令执行工具时会先弹出人工确认。',
      warnings,
    };
  }

  throw new Error(`暂不支持自动加固规则：${ruleId}`);
};

const patchDangerousHook = (rawText: string, selector: string | undefined): PatchOutcome => {
  const doc = parseEditableJsonc(rawText);
  const root = doc.data;
  const eventName = selector?.startsWith('hooks.') ? selector.slice('hooks.'.length) : '';
  const hooksNode = findNestedObjectNode(doc.root, ['hooks']);
  if (!eventName || !hooksNode || !isRecord(root.hooks) || !(eventName in root.hooks)) {
    throw new Error(`未在配置文件中找到生命周期 Hook“${eventName || '未知'}”。`);
  }

  const current = root.hooks[eventName];
  let removedCount = 0;
  let keptCount = 0;
  const edits: TextEdit[] = [];

  if (Array.isArray(current)) {
    const kept = current.filter((entry) => {
      const dangerous = DANGEROUS_HOOK_COMMAND_RE.test(nestedStrings(entry).join('\n'));
      if (dangerous) removedCount += 1;
      else keptCount += 1;
      return !dangerous;
    });
    if (removedCount === 0) {
      throw new Error(`未在 hooks.${eventName} 中定位到匹配的高危命令条目。`);
    }
    if (kept.length === 0) {
      edits.push(...buildDeletePropertyEdits(doc, hooksNode, eventName));
    } else {
      edits.push(...buildSetPropertyEdits(doc, hooksNode, eventName, kept));
    }
  } else if (DANGEROUS_HOOK_COMMAND_RE.test(nestedStrings(current).join('\n'))) {
    removedCount = 1;
    edits.push(...buildDeletePropertyEdits(doc, hooksNode, eventName));
  } else {
    throw new Error(`未在 hooks.${eventName} 中定位到匹配的高危命令条目。`);
  }

  return {
    updatedText: applyJsoncEdits(doc, edits),
    summary: `从 hooks.${eventName} 中移除 ${removedCount} 条高危命令 Hook${keptCount > 0 ? `，保留其余 ${keptCount} 条正常 Hook` : ''}。`,
    userImpact: '危险命令将不再随会话事件自动触发；同一配置里的其他正常 Hook 与日常对话均不受影响。',
    warnings: [],
  };
};

const redactJsoncMcpSecrets = (
  rawText: string,
  relativePath: string,
  serverName: string,
): PatchOutcome => {
  const doc = parseEditableJsonc(rawText);
  const serverObj = locateMcpServerObject(doc.data, serverName);
  const serverAst = locateMcpServerAstNode(doc.root, serverName);
  if (!serverObj || !serverAst) {
    throw new Error(`未在配置文件中找到名为“${serverName}”的 MCP 服务定义。`);
  }

  const useVsCodeEnvSyntax = serverAst.containerKind === 'vscode-servers';
  const formatPlaceholder = (envVar: string): string =>
    useVsCodeEnvSyntax ? `\${env:${envVar}}` : `\${${envVar}}`;

  const edits: TextEdit[] = [];
  const replacedVars: string[] = [];
  const redactedOriginals: string[] = [];

  const patchSecretMapNode = (mapNode: JsoncObjectNode, mapData: Record<string, unknown>): void => {
    for (const [key, val] of Object.entries(mapData)) {
      if (!isMcpSecretKeyValue(key, val)) continue;
      const rawSecret = String(val).trim();
      const envVar = toEnvVariableName(serverName, key);
      replacedVars.push(envVar);
      redactedOriginals.push(rawSecret);
      edits.push(...buildSetPropertyEdits(doc, mapNode, key, formatPlaceholder(envVar)));
    }
  };

  for (const mapField of ['env', 'headers', 'http_headers'] as const) {
    const mapProp = findObjectProperty(serverAst.serverNode, mapField);
    const mapData = serverObj[mapField];
    if (mapProp?.value.kind === 'object' && isRecord(mapData)) {
      patchSecretMapNode(mapProp.value, mapData);
    }
  }

  for (const directField of ['bearer_token', 'apiKey', 'api_key', 'authToken', 'accessToken'] as const) {
    const rawVal = String(serverObj[directField] ?? '').trim();
    if (!rawVal || isEnvReferenceValue(rawVal)) continue;
    const envVar = toEnvVariableName(serverName, directField);
    replacedVars.push(envVar);
    redactedOriginals.push(rawVal);
    edits.push(...buildSetPropertyEdits(doc, serverAst.serverNode, directField, formatPlaceholder(envVar)));
  }

  if (edits.length === 0) {
    throw new Error(`未在 MCP 服务“${serverName}”中发现可替换的明文密钥字段。`);
  }

  const updatedText = applyJsoncEdits(doc, edits);
  const uniqueVars = [...new Set(replacedVars)];
  return {
    updatedText,
    summary: `将在 ${relativePath} 中把 MCP 服务“${serverName}”的 ${edits.length} 处明文凭据替换为环境变量引用（${uniqueVars.map(formatPlaceholder).join(', ')}）。`,
    userImpact: RECIPE_METADATA['redact-mcp-secrets'].userImpact,
    warnings: [
      `请在操作系统或宿主环境中配置环境变量：${uniqueVars.join(', ')}；并建议轮换曾明文落盘的旧密钥。`,
    ],
    displayDiffBefore: maskSecretInPreviewText(rawText, redactedOriginals),
    displayDiffAfter: updatedText,
  };
};

export function computeFilePatch(
  recipeId: RemediationRecipeId,
  rawText: string,
  options: {
    relativePath: string;
    ruleId?: string;
    selector?: string;
    serverName?: string;
  },
): PatchOutcome {
  const isToml = options.relativePath.toLowerCase().endsWith('.toml');

  if (recipeId === 'strip-unicode-poisoning') {
    const { updatedText, removedCount } = stripUnicodePoisoningContent(rawText);
    if (removedCount === 0) {
      return {
        updatedText: rawText,
        summary: '文件中已不存在需要清除的不可见隐写或双向控制字符。',
        userImpact: RECIPE_METADATA['strip-unicode-poisoning'].userImpact,
        warnings: [],
      };
    }
    return {
      updatedText,
      summary: `将从 ${options.relativePath} 中精准清除 ${removedCount} 个不可见隐写/双向欺骗控制字符，原文件会先自动备份。`,
      userImpact: RECIPE_METADATA['strip-unicode-poisoning'].userImpact,
      warnings: [],
      displayDiffBefore: visualizeInvisibleChars(rawText),
      displayDiffAfter: visualizeInvisibleChars(updatedText),
    };
  }

  if (recipeId === 'add-mcp-timeout') {
    const serverName = options.serverName ?? extractMcpServerNameFromSelector(options.selector);
    if (!serverName) throw new Error('无法从告警定位需要补全超时的 MCP 服务名称。');
    if (isToml) {
      const { updatedText, changed } = addTomlMcpTimeout(rawText, serverName);
      return {
        updatedText,
        summary: changed
          ? `将在 ${options.relativePath} 的 [mcp_servers.${serverName}] 中补充 tool_timeout_sec = 60。`
          : `MCP 服务“${serverName}”已存在超时配置，无需重复写入。`,
        userImpact: RECIPE_METADATA['add-mcp-timeout'].userImpact,
        warnings: [],
      };
    }
    const doc = parseEditableJsonc(rawText);
    const serverObj = locateMcpServerObject(doc.data, serverName);
    const serverAst = locateMcpServerAstNode(doc.root, serverName);
    if (!serverObj || !serverAst) throw new Error(`未在配置文件中找到 MCP 服务“${serverName}”。`);
    const edits: TextEdit[] = [];
    if (!('timeout' in serverObj) && !('requestTimeout' in serverObj)) {
      edits.push(...buildSetPropertyEdits(doc, serverAst.serverNode, 'timeout', 60000));
    }
    return {
      updatedText: applyJsoncEdits(doc, edits),
      summary: `将在 ${options.relativePath} 中为 MCP 服务“${serverName}”补充 60 秒默认超时（timeout: 60000）。`,
      userImpact: RECIPE_METADATA['add-mcp-timeout'].userImpact,
      warnings: [],
    };
  }

  if (recipeId === 'redact-mcp-secrets') {
    const serverName = options.serverName ?? extractMcpServerNameFromSelector(options.selector);
    if (!serverName) throw new Error('无法从告警定位包含明文凭据的 MCP 服务名称。');
    if (isToml) {
      const { updatedText, replacedKeys, redactedOriginals } = redactTomlMcpSecrets(rawText, serverName);
      return {
        updatedText,
        summary: `将在 ${options.relativePath} 中把 MCP 服务“${serverName}”的明文凭据替换为环境变量占位符（${replacedKeys.map((k) => `\${${k}}`).join(', ')}）。`,
        userImpact: RECIPE_METADATA['redact-mcp-secrets'].userImpact,
        warnings: [
          `请确保已在运行环境中设置环境变量：${replacedKeys.join(', ')}。`,
        ],
        displayDiffBefore: maskSecretInPreviewText(rawText, redactedOriginals),
        displayDiffAfter: updatedText,
      };
    }
    return redactJsoncMcpSecrets(rawText, options.relativePath, serverName);
  }

  if (recipeId === 'disable-mcp-server') {
    const serverName = options.serverName ?? extractMcpServerNameFromSelector(options.selector);
    if (!serverName) throw new Error('无法从告警证据中定位具体的 MCP 服务名称。');
    if (isToml) {
      const { updatedText } = disableTomlMcpServer(rawText, serverName);
      return {
        updatedText,
        summary: `将在 ${options.relativePath} 的 [mcp_servers.${serverName}] 中写入 enabled = false（保留原文件注释与备份，支持一键恢复）。`,
        userImpact: RECIPE_METADATA['disable-mcp-server'].userImpact,
        warnings: [],
      };
    }
    const doc = parseEditableJsonc(rawText);
    const serverObj = locateMcpServerObject(doc.data, serverName);
    const serverAst = locateMcpServerAstNode(doc.root, serverName);
    if (!serverObj || !serverAst) throw new Error(`未在配置文件中找到名为“${serverName}”的 MCP 服务定义。`);

    const edits: TextEdit[] = [];
    const baseFileName = path.posix.basename(options.relativePath.replaceAll('\\', '/')).toLowerCase();
    const useEnabledFalseOnly = serverAst.containerKind === 'opencode-mcp'
      || baseFileName.startsWith('opencode.')
      || ('enabled' in serverObj && !('disabled' in serverObj));

    if (useEnabledFalseOnly) {
      edits.push(...buildSetPropertyEdits(doc, serverAst.serverNode, 'enabled', false));
    } else {
      edits.push(...buildSetPropertyEdits(doc, serverAst.serverNode, 'disabled', true));
      if ('enabled' in serverObj) {
        edits.push(...buildSetPropertyEdits(doc, serverAst.serverNode, 'enabled', false));
      }
    }

    const fieldSummary = useEnabledFalseOnly ? 'enabled: false' : 'disabled: true';
    return {
      updatedText: applyJsoncEdits(doc, edits),
      summary: `将在 ${options.relativePath} 中为 MCP 服务“${serverName}”写入 ${fieldSummary}（保留原配置格式与备份，可随时一键恢复）。`,
      userImpact: RECIPE_METADATA['disable-mcp-server'].userImpact,
      warnings: [],
    };
  }

  if (recipeId === 'harden-json-config') {
    if (!options.ruleId) throw new Error('缺少需要加固的规则编号。');
    return patchJsonConfig(rawText, options.ruleId, options.selector);
  }

  if (recipeId === 'remove-dangerous-hook') {
    return patchDangerousHook(rawText, options.selector);
  }

  if (recipeId === 'harden-toml-config') {
    if (!options.ruleId) throw new Error('缺少需要加固的 TOML 规则编号。');
    const { updatedText, summary, userImpact } = patchTomlPolicy(rawText, options.ruleId);
    return { updatedText, summary, userImpact, warnings: [] };
  }

  throw new Error(`修复方案 ${recipeId} 不是文件内容补丁类型。`);
}

export function buildCompactDiffLines(beforeText: string, afterText: string, maxLines = 120): RemediationDiffLine[] {
  const before = beforeText.replace(/\r\n/g, '\n').split('\n');
  const after = afterText.replace(/\r\n/g, '\n').split('\n');

  if (before.length * after.length > 400_000) {
    // Fast line-by-line fallback for very large files so preview never lags.
    const diff: RemediationDiffLine[] = [];
    const len = Math.max(before.length, after.length);
    for (let i = 0; i < len && diff.length < maxLines; i += 1) {
      const a = before[i];
      const b = after[i];
      if (a === b) continue;
      if (i > 0 && before[i - 1] === after[i - 1]) {
        diff.push({ kind: 'context', text: `  ${before[i - 1] ?? ''}` });
      }
      if (a !== undefined) diff.push({ kind: 'remove', text: `- ${a}` });
      if (b !== undefined) diff.push({ kind: 'add', text: `+ ${b}` });
    }
    return diff.slice(0, maxLines);
  }

  const m = before.length;
  const n = after.length;
  const dp: Uint16Array[] = Array.from({ length: m + 1 }, () => new Uint16Array(n + 1));
  for (let i = m - 1; i >= 0; i -= 1) {
    const row = dp[i]!;
    const nextRow = dp[i + 1]!;
    for (let j = n - 1; j >= 0; j -= 1) {
      row[j] = before[i] === after[j]
        ? (nextRow[j + 1] ?? 0) + 1
        : Math.max(nextRow[j] ?? 0, row[j + 1] ?? 0);
    }
  }

  const rawOps: RemediationDiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (before[i] === after[j]) {
      rawOps.push({ kind: 'context', text: `  ${before[i] ?? ''}` });
      i += 1;
      j += 1;
    } else if ((dp[i + 1]?.[j] ?? 0) >= (dp[i]?.[j + 1] ?? 0)) {
      rawOps.push({ kind: 'remove', text: `- ${before[i] ?? ''}` });
      i += 1;
    } else {
      rawOps.push({ kind: 'add', text: `+ ${after[j] ?? ''}` });
      j += 1;
    }
  }
  while (i < m) {
    rawOps.push({ kind: 'remove', text: `- ${before[i] ?? ''}` });
    i += 1;
  }
  while (j < n) {
    rawOps.push({ kind: 'add', text: `+ ${after[j] ?? ''}` });
    j += 1;
  }

  const changedIndices = new Set<number>();
  rawOps.forEach((op, idx) => {
    if (op.kind !== 'context') {
      for (let k = Math.max(0, idx - 2); k <= Math.min(rawOps.length - 1, idx + 2); k += 1) {
        changedIndices.add(k);
      }
    }
  });

  const compact: RemediationDiffLine[] = [];
  let lastIncluded = -1;
  for (let idx = 0; idx < rawOps.length; idx += 1) {
    if (!changedIndices.has(idx)) continue;
    if (lastIncluded >= 0 && idx > lastIncluded + 1) {
      compact.push({ kind: 'context', text: '  …' });
    }
    compact.push(rawOps[idx]!);
    lastIncluded = idx;
    if (compact.length >= maxLines) break;
  }
  return compact;
}

export const collectRelatedFindingsForPreview = (
  allFindings: readonly Finding[],
  finding: Finding,
  recipeId: RemediationRecipeId,
  quarantineSourceRelativePath?: string,
): Finding[] => {
  if (recipeId === 'disable-mcp-server') {
    const serverName = extractMcpServerNameFromSelector(finding.evidence.selector);
    if (serverName) {
      return allFindings.filter(
        (item) =>
          item.evidence.relativePath === finding.evidence.relativePath
          && extractMcpServerNameFromSelector(item.evidence.selector) === serverName,
      );
    }
  }
  if (recipeId === 'redact-mcp-secrets') {
    const serverName = extractMcpServerNameFromSelector(finding.evidence.selector);
    if (serverName) {
      return allFindings.filter(
        (item) =>
          item.ruleId === 'MCP-HARDCODED-SECRET'
          && item.evidence.relativePath === finding.evidence.relativePath
          && extractMcpServerNameFromSelector(item.evidence.selector) === serverName,
      );
    }
  }
  if (recipeId === 'strip-unicode-poisoning') {
    return allFindings.filter(
      (item) =>
        item.evidence.relativePath === finding.evidence.relativePath
        && UNICODE_POISON_RULES.has(item.ruleId),
    );
  }
  if (recipeId === 'quarantine-skill' && quarantineSourceRelativePath) {
    const prefix = `${quarantineSourceRelativePath}/`;
    return allFindings.filter(
      (item) =>
        item.evidence.relativePath === quarantineSourceRelativePath
        || item.evidence.relativePath.startsWith(prefix),
    );
  }
  if (recipeId === 'quarantine-file') {
    return allFindings.filter((item) => item.evidence.relativePath === finding.evidence.relativePath);
  }
  return [finding];
};
