import { lstat, readFile, readdir } from 'node:fs/promises';
import path from 'node:path';

import type { ExcludedExtensionArea, ExtensionAsset, SubAgentAsset } from '../shared/contracts';
import type { StaticFindingDraft } from './advanced-static';

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const parseFrontmatter = (content: string): Record<string, string | string[]> | undefined => {
  const match = /^---\r?\n([\s\S]{1,8000}?)\r?\n---/.exec(content);
  if (!match?.[1]) return undefined;
  const result: Record<string, string | string[]> = {};
  const lines = match[1].split(/\r?\n/);
  let currentListKey: string | undefined;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const listItem = /^-\s+(.+)$/.exec(trimmed);
    if (listItem?.[1] && currentListKey) {
      const existing = result[currentListKey];
      const itemVal = listItem[1].trim().replace(/^["']|["']$/g, '');
      if (Array.isArray(existing)) existing.push(itemVal);
      else result[currentListKey] = [itemVal];
      continue;
    }

    const kv = /^([A-Za-z0-9_-]+)\s*:\s*(.*)$/.exec(trimmed);
    if (!kv?.[1]) {
      currentListKey = undefined;
      continue;
    }
    const key = kv[1];
    const rawVal = (kv[2] ?? '').trim();
    if (!rawVal) {
      currentListKey = key;
      result[key] = [];
      continue;
    }
    currentListKey = undefined;
    if (rawVal.startsWith('[') && rawVal.endsWith(']')) {
      const inner = rawVal.slice(1, -1).trim();
      result[key] = inner
        ? inner.split(',').map((s) => s.trim().replace(/^["']|["']$/g, '')).filter(Boolean)
        : [];
    } else {
      result[key] = rawVal.replace(/^["']|["']$/g, '');
    }
  }
  return result;
};

const toStringList = (value: unknown): string[] => {
  if (Array.isArray(value)) return value.map((v) => String(v ?? '').trim()).filter(Boolean);
  if (typeof value === 'string') {
    return value.split(',').map((s) => s.trim()).filter(Boolean);
  }
  if (isRecord(value)) {
    return Object.entries(value)
      .filter(([, enabled]) => enabled === true || String(enabled).toLowerCase() === 'allow')
      .map(([k]) => k);
  }
  return [];
};

const hasWildcardTool = (tools: readonly string[]): boolean =>
  tools.some((tool) => {
    const t = tool.trim();
    return t === '*' || t.toLowerCase() === 'all' || /^(?:Bash|Shell|PowerShell|Cmd)(?:\(\*\))?$/i.test(t);
  });

const isBypassPermissionMode = (mode: string | undefined): boolean => {
  if (!mode) return false;
  const lower = mode.trim().toLowerCase();
  return lower === 'bypasspermissions' || lower === 'dontask' || lower === 'allow' || lower === 'never';
};

const evaluateSubAgentRisks = (agent: SubAgentAsset): StaticFindingDraft[] => {
  const findings: StaticFindingDraft[] = [];

  if (isBypassPermissionMode(agent.permissionMode)) {
    agent.riskFlags.push('跳过人工审批');
    findings.push({
      ruleId: 'AGENT-SUBAGENT-BYPASS-PERMISSIONS',
      severity: 'high',
      category: 'configuration',
      title: `子代理“${agent.name}”配置了跳过权限审批模式`,
      explanation: `子代理声明 permissionMode=${agent.permissionMode}，其工具调用与命令执行可能绕过人工确认直接运行。`,
      recommendation: '将子代理权限模式收敛为 default 或只读 plan 模式，并对高危工具保留人工确认。',
      relativePath: agent.relativePath,
      selector: `agents.${agent.name}.permissionMode`,
      summary: `子代理 ${agent.name} 设置了免审批权限模式（${agent.permissionMode}）。`,
      fixability: 'manual',
    });
  }

  if (hasWildcardTool(agent.tools)) {
    agent.riskFlags.push('通配工具权限');
    findings.push({
      ruleId: 'AGENT-SUBAGENT-WILDCARD-TOOLS',
      severity: 'high',
      category: 'configuration',
      title: `子代理“${agent.name}”被授予通配或无限制命令工具权限`,
      explanation: '子代理声明了 * 或无限制 Bash/Shell 工具权限，遭遇提示注入时可突破最小权限边界执行任意命令。',
      recommendation: '按子代理职责显式列举最小必需工具（如 Read、Grep），移除通配符与无限制 Shell 放行。',
      relativePath: agent.relativePath,
      selector: `agents.${agent.name}.tools`,
      summary: `子代理 ${agent.name} 的工具白名单包含通配或无限制执行工具。`,
      fixability: 'manual',
    });
  }

  if (agent.delegatesTo.some((target) => target === '*' || target.toLowerCase() === 'all')) {
    agent.riskFlags.push('无限制委托');
    findings.push({
      ruleId: 'AGENT-SUBAGENT-UNRESTRICTED-DELEGATION',
      severity: 'medium',
      category: 'configuration',
      title: `子代理“${agent.name}”允许无限制委托其他代理`,
      explanation: '允许向任意目标委托任务可能导致权限隐式扩散，低权限子代理借高权限代理执行敏感操作。',
      recommendation: '明确限定该子代理可委托的目标白名单，避免使用通配符 *。',
      relativePath: agent.relativePath,
      selector: `agents.${agent.name}.delegates`,
      summary: `子代理 ${agent.name} 配置了通配委托目标。`,
      fixability: 'manual',
    });
  }

  return findings;
};

export function extractSubAgentFromMarkdown(
  content: string,
  relativePath: string,
): { agent?: SubAgentAsset; findings: StaticFindingDraft[] } {
  if (!/(?:^|\/)(?:\.claude\/)?agents\/[^/]+\.md$/i.test(relativePath)) {
    return { findings: [] };
  }
  const fm = parseFrontmatter(content);
  const fallbackName = path.basename(relativePath, path.extname(relativePath));
  const rawName = fm?.name;
  const name = (typeof rawName === 'string' && rawName.trim()) ? rawName.trim() : fallbackName;
  const model = typeof fm?.model === 'string' && fm.model.trim() ? fm.model.trim() : undefined;
  const permissionMode = typeof fm?.permissionMode === 'string' && fm.permissionMode.trim()
    ? fm.permissionMode.trim()
    : typeof fm?.permission === 'string' && fm.permission.trim()
      ? fm.permission.trim()
      : undefined;

  const tools = toStringList(fm?.tools ?? fm?.allowedTools ?? fm?.['allowed-tools']);
  const disallowedTools = toStringList(fm?.disallowedTools ?? fm?.['disallowed-tools']);
  const delegatesTo = toStringList(fm?.delegates ?? fm?.delegatesTo ?? fm?.subagents ?? fm?.handoffs);

  const agent: SubAgentAsset = {
    name,
    relativePath,
    hostFormat: relativePath.toLowerCase().includes('.claude/agents/') ? 'claude-agent' : 'generic-agent',
    ...(model ? { model } : {}),
    ...(permissionMode ? { permissionMode } : {}),
    tools,
    disallowedTools,
    delegatesTo,
    riskFlags: [],
  };
  const findings = evaluateSubAgentRisks(agent);
  return { agent, findings };
}

export function extractSubAgentsFromStructuredConfig(
  data: unknown,
  relativePath: string,
): { agents: SubAgentAsset[]; findings: StaticFindingDraft[] } {
  if (!isRecord(data)) return { agents: [], findings: [] };
  const agents: SubAgentAsset[] = [];
  const findings: StaticFindingDraft[] = [];
  const lowerRel = relativePath.toLowerCase();
  const hostFormat: SubAgentAsset['hostFormat'] = lowerRel.includes('opencode')
    ? 'opencode-agent'
    : lowerRel.includes('openclaw')
      ? 'openclaw-agent'
      : 'generic-agent';

  const processAgentRecord = (name: string, obj: Record<string, unknown>): void => {
    const model = typeof obj.model === 'string' && obj.model.trim() ? obj.model.trim() : undefined;
    const permissionRaw = obj.permissionMode ?? obj.permission ?? obj.approval_policy;
    const permissionMode = typeof permissionRaw === 'string' && permissionRaw.trim()
      ? permissionRaw.trim()
      : obj.dangerouslySkipPermissions === true
        ? 'bypassPermissions'
        : undefined;
    const tools = toStringList(obj.tools ?? obj.allowedTools);
    const disallowedTools = toStringList(obj.disallowedTools ?? obj.deniedTools);
    const delegatesTo = toStringList(obj.delegates ?? obj.delegatesTo ?? obj.subagents ?? obj.handoffs);

    const agent: SubAgentAsset = {
      name,
      relativePath,
      hostFormat,
      ...(model ? { model } : {}),
      ...(permissionMode ? { permissionMode } : {}),
      tools,
      disallowedTools,
      delegatesTo,
      riskFlags: [],
    };
    findings.push(...evaluateSubAgentRisks(agent));
    agents.push(agent);
  };

  // OpenCode: { agent: { build: { ... }, review: { ... } } }
  if (isRecord(data.agent)) {
    for (const [name, value] of Object.entries(data.agent)) {
      if (isRecord(value)) processAgentRecord(name, value);
    }
  }

  // OpenClaw / generic: { agents: { list: [...] } } or { agents: { name: { ... } } }
  if (isRecord(data.agents)) {
    if (Array.isArray(data.agents.list)) {
      data.agents.list.forEach((entry, idx) => {
        if (!isRecord(entry)) return;
        const name = String(entry.name ?? entry.id ?? `agent-${idx}`);
        processAgentRecord(name, entry);
      });
    } else {
      for (const [name, value] of Object.entries(data.agents)) {
        if (name === 'defaults' || name === 'default') continue;
        if (isRecord(value)) processAgentRecord(name, value);
      }
    }
  }

  if (Array.isArray(data.subagents)) {
    data.subagents.forEach((entry, idx) => {
      if (!isRecord(entry)) return;
      const name = String(entry.name ?? entry.id ?? `subagent-${idx}`);
      processAgentRecord(name, entry);
    });
  }

  return { agents, findings };
}

export function extractMcpExtensionsFromConfig(
  entries: ReadonlyArray<[string, Record<string, unknown>]>,
  relativePath: string,
): ExtensionAsset[] {
  const results: ExtensionAsset[] = [];
  for (const [name, server] of entries) {
    const enabled = !(server.disabled === true || server.enabled === false);
    const commandArray = Array.isArray(server.command) ? server.command.map(String) : undefined;
    const command = commandArray ? (commandArray[0] ?? '') : String(server.command ?? '');
    const args = Array.isArray(server.args) ? server.args.map(String) : (commandArray ? commandArray.slice(1) : []);
    const rawUrl = String(server.url ?? server.serverUrl ?? server.httpUrl ?? '').trim();

    let source: string | undefined;
    let pinned = false;
    let version: string | undefined;

    if (command) {
      source = [command, ...args.slice(0, 2)].join(' ').slice(0, 140);
      const isAbsoluteCmd = path.isAbsolute(command) || /^[A-Za-z]:[\\/]/.test(command);
      const versionedPkg = args.find((arg) => /^(@[^/]+\/[^@]+|[^@]+)@(\d+\.\d+[^@\s]*)$/.test(arg));
      if (versionedPkg) {
        pinned = true;
        version = versionedPkg.split('@').pop();
      } else if (isAbsoluteCmd && !/\b(?:npx|uvx|bunx)\b/i.test(command)) {
        pinned = true;
      }
    } else if (rawUrl) {
      try {
        const parsed = new URL(rawUrl);
        source = `${parsed.protocol}//${parsed.host}${parsed.pathname}`.slice(0, 140);
        pinned = parsed.protocol === 'https:';
      } catch {
        source = rawUrl.slice(0, 140);
      }
    }

    const declaredPermissions = toStringList(server.alwaysAllow ?? server.autoApprove ?? server.allowedTools);
    results.push({
      kind: 'mcp',
      name,
      relativePath,
      discoveryOrigin: 'declared',
      auditStatus: 'metadata-only',
      notScannedReason: '仅从静态 MCP 配置声明提取，未连接运行中宿主验证实际加载的工具清单',
      ...(version ? { version } : {}),
      ...(source ? { source } : {}),
      pinned,
      enabled,
      declaredPermissions,
    });
  }
  return results;
}

export function extractSkillExtensionFromMarkdown(
  content: string,
  relativePath: string,
): ExtensionAsset | undefined {
  if (path.basename(relativePath).toLowerCase() !== 'skill.md') return undefined;
  const fm = parseFrontmatter(content);
  const dirName = path.posix.basename(path.posix.dirname(relativePath));
  const rawName = fm?.name;
  const name = (typeof rawName === 'string' && rawName.trim()) ? rawName.trim() : (dirName === '.' ? 'root-skill' : dirName);
  const version = typeof fm?.version === 'string' && fm.version.trim() ? fm.version.trim() : undefined;
  const sourceVal = fm?.source ?? fm?.repository ?? fm?.author ?? fm?.publisher;
  const source = typeof sourceVal === 'string' && sourceVal.trim() ? sourceVal.trim().slice(0, 140) : '本地目录';
  const declaredPermissions = toStringList(fm?.permissions ?? fm?.['allowed-tools'] ?? fm?.tools);
  const pinned = Boolean(version && /^\d+\.\d+/.test(version));

  return {
    kind: 'skill',
    name,
    relativePath,
    discoveryOrigin: 'disk',
    auditStatus: 'scanned',
    ...(version ? { version } : {}),
    source,
    pinned,
    enabled: true,
    declaredPermissions,
  };
}

export function extractInstalledPluginsFromJson(
  data: unknown,
  relativePath: string,
): ExtensionAsset[] {
  const base = path.basename(relativePath).toLowerCase();
  if (!['installed_plugins.json', 'plugins.json', 'enabled-plugins.json'].includes(base)) {
    return [];
  }
  const results: ExtensionAsset[] = [];

  const pushPlugin = (name: string, obj: Record<string, unknown>): void => {
    const version = typeof obj.version === 'string' && obj.version.trim() ? obj.version.trim() : undefined;
    const rawSource = obj.source ?? obj.marketplace ?? obj.repository ?? obj.scope ?? obj.installPath;
    const source = typeof rawSource === 'string' && rawSource.trim() ? rawSource.trim().slice(0, 140) : undefined;
    const enabled = !(obj.enabled === false || obj.disabled === true);
    const pinned = Boolean(
      (version && /^\d+\.\d+/.test(version))
      || (typeof obj.gitCommitSha === 'string' && obj.gitCommitSha.length >= 7),
    );
    const declaredPermissions = toStringList(obj.permissions ?? obj.tools);
    results.push({
      kind: 'plugin',
      name,
      relativePath,
      discoveryOrigin: 'declared',
      auditStatus: 'metadata-only',
      notScannedReason: '仅从宿主插件清单提取声明信息，扩展包体代码未直接随清单文件扫描',
      ...(version ? { version } : {}),
      ...(source ? { source } : {}),
      pinned,
      enabled,
      declaredPermissions,
    });
  };

  if (Array.isArray(data)) {
    data.forEach((item, idx) => {
      if (isRecord(item)) pushPlugin(String(item.name ?? item.id ?? `plugin-${idx}`), item);
    });
    return results;
  }

  if (isRecord(data)) {
    const mapSource = isRecord(data.plugins) ? data.plugins : data;
    for (const [key, val] of Object.entries(mapSource)) {
      if (key === 'version' || key === 'schemaVersion') continue;
      if (isRecord(val)) {
        pushPlugin(String(val.name ?? key), val);
      } else if (Array.isArray(val)) {
        val.forEach((entry) => {
          if (isRecord(entry)) pushPlugin(key, entry);
        });
      }
    }
  }

  return results;
}

const MAX_DISK_EXTENSION_INSPECT = 30;
const MAX_EXTENSION_MANIFEST_BYTES = 64 * 1024;

export async function inspectExcludedExtensionDirectory(
  dirPath: string,
  relativePath: string,
  category: 'extensions-dir' | 'marketplace-cache',
  options?: { scanExtensionPackages?: boolean },
): Promise<{ area: ExcludedExtensionArea; diskExtensions: ExtensionAsset[] }> {
  let entries;
  try {
    entries = await readdir(dirPath, { withFileTypes: true });
  } catch {
    return {
      area: {
        relativePath,
        category,
        itemCount: 0,
        reason: category === 'extensions-dir'
          ? '宿主 extensions/ 目录默认跳过源码扫描，且当前无法读取目录项'
          : '市场缓存目录默认跳过扫描，不计入运行中扩展',
      },
      diskExtensions: [],
    };
  }

  const subDirs = entries.filter((entry) => entry.isDirectory() && !entry.isSymbolicLink() && !entry.name.startsWith('.'));
  const diskExtensions: ExtensionAsset[] = [];

  if (category === 'extensions-dir') {
    for (const sub of subDirs.slice(0, MAX_DISK_EXTENSION_INSPECT)) {
      let name = sub.name;
      let version: string | undefined;
      let source: string | undefined = '宿主磁盘 extensions 目录';
      let dependencyCount: number | undefined;
      const pkgPath = path.join(dirPath, sub.name, 'package.json');
      try {
        const stats = await lstat(pkgPath);
        if (stats.isFile() && stats.size <= MAX_EXTENSION_MANIFEST_BYTES) {
          const parsed = JSON.parse(await readFile(pkgPath, 'utf8')) as unknown;
          if (isRecord(parsed)) {
            if (typeof parsed.name === 'string' && parsed.name.trim()) name = parsed.name.trim();
            if (typeof parsed.version === 'string' && parsed.version.trim()) version = parsed.version.trim();
            if (typeof parsed.publisher === 'string' && parsed.publisher.trim()) {
              source = `publisher:${parsed.publisher.trim()}`;
            }
            if (isRecord(parsed.dependencies)) {
              dependencyCount = Object.keys(parsed.dependencies).length;
            }
          }
        }
      } catch {
        // Fallback to directory name when package.json is absent or unreadable.
      }

      if (!version) {
        const verMatch = /-(\d+\.\d+\.\d+[^/]*)$/.exec(sub.name);
        if (verMatch?.[1]) version = verMatch[1];
      }

      diskExtensions.push({
        kind: 'plugin',
        name,
        relativePath: `${relativePath}/${sub.name}`,
        discoveryOrigin: 'disk',
        auditStatus: 'not-scanned',
        notScannedReason: '位于默认跳过的宿主 extensions/ 目录，仅盘点安装清单未扫描包体源码',
        ...(dependencyCount !== undefined ? { dependencyCount } : {}),
        ...(version ? { version } : {}),
        ...(source ? { source } : {}),
        pinned: Boolean(version && /^\d+\.\d+/.test(version)),
        enabled: true,
        declaredPermissions: [],
      });
    }
  }

  const area: ExcludedExtensionArea = {
    relativePath,
    category,
    itemCount: subDirs.length,
    reason: category === 'extensions-dir'
      ? (options?.scanExtensionPackages
        ? `宿主 extensions/ 目录（${subDirs.length} 项）已纳入插件包体深度代码抽样扫描`
        : `宿主 extensions/ 目录包含 ${subDirs.length} 个子目录，为避免海量第三方 IDE 扩展代码挤占快速扫描预算，默认仅盘点安装清单而未扫描包体代码`)
      : `市场/注册表缓存目录（${subDirs.length} 项）属于离线缓存而非激活扩展，默认跳过扫描`,
  };

  return { area, diskExtensions };
}

export interface HostDefaultPolicy {
  sourcePath: string;
  defaultPermissionMode?: string;
  defaultAllowedTools: string[];
  defaultDeniedTools: string[];
}

export function extractHostDefaultPolicy(
  data: unknown,
  relativePath: string,
): HostDefaultPolicy | undefined {
  if (!isRecord(data)) return undefined;
  let defaultPermissionMode: string | undefined;
  const defaultAllowedTools: string[] = [];
  const defaultDeniedTools: string[] = [];

  if (isRecord(data.permissions)) {
    if (typeof data.permissions.defaultMode === 'string' && data.permissions.defaultMode.trim()) {
      defaultPermissionMode = data.permissions.defaultMode.trim();
    }
    defaultAllowedTools.push(...toStringList(data.permissions.allow));
    defaultDeniedTools.push(...toStringList(data.permissions.deny));
  }

  if (!defaultPermissionMode && typeof data.approval_policy === 'string' && data.approval_policy.trim()) {
    defaultPermissionMode = data.approval_policy.trim();
  }
  if (!defaultPermissionMode && typeof data.permission === 'string' && data.permission.trim()) {
    defaultPermissionMode = data.permission.trim();
  }
  if (isRecord(data.agents) && isRecord(data.agents.defaults)) {
    const def = data.agents.defaults;
    if (!defaultPermissionMode && typeof def.permissionMode === 'string' && def.permissionMode.trim()) {
      defaultPermissionMode = def.permissionMode.trim();
    }
    defaultAllowedTools.push(...toStringList(def.tools ?? def.allowedTools));
    defaultDeniedTools.push(...toStringList(def.disallowedTools));
  }

  if (!defaultPermissionMode && defaultAllowedTools.length === 0 && defaultDeniedTools.length === 0) {
    return undefined;
  }

  return {
    sourcePath: relativePath,
    ...(defaultPermissionMode ? { defaultPermissionMode } : {}),
    defaultAllowedTools: [...new Set(defaultAllowedTools)],
    defaultDeniedTools: [...new Set(defaultDeniedTools)],
  };
}

export function resolveEffectiveAgentPermissions(
  agents: SubAgentAsset[],
  policies: readonly HostDefaultPolicy[],
): StaticFindingDraft[] {
  if (agents.length === 0) return [];

  // Combine host policies: settings.local / project-level files take precedence when multiple exist.
  const sortedPolicies = [...policies].sort((a, b) => {
    const score = (p: string): number => (p.includes('settings.local') ? 2 : p.startsWith('[') ? 0 : 1);
    return score(a.sourcePath) - score(b.sourcePath);
  });

  let inheritedMode: string | undefined;
  let inheritedModeSource: string | undefined;
  const inheritedAllow = new Set<string>();
  const inheritedDeny = new Set<string>();
  const policySources: string[] = [];

  for (const policy of sortedPolicies) {
    policySources.push(policy.sourcePath);
    if (policy.defaultPermissionMode) {
      inheritedMode = policy.defaultPermissionMode;
      inheritedModeSource = policy.sourcePath;
    }
    for (const tool of policy.defaultAllowedTools) inheritedAllow.add(tool);
    for (const tool of policy.defaultDeniedTools) inheritedDeny.add(tool);
  }

  // Pass 1: Direct effective permissions (own declaration + host default policy - denies)
  const directByName = new Map<string, { mode?: string; tools: Set<string>; chain: string[] }>();
  for (const agent of agents) {
    const chain: string[] = [];
    const ownMode = agent.permissionMode?.trim();
    let mode = ownMode;
    if (!mode && inheritedMode) {
      mode = inheritedMode;
      chain.push(`继承全局策略(${inheritedModeSource}): permissionMode=${inheritedMode}`);
    }
    const denied = new Set<string>([
      ...agent.disallowedTools.map((t) => t.toLowerCase()),
      ...[...inheritedDeny].map((t) => t.toLowerCase()),
    ]);
    const tools = new Set<string>();
    for (const tool of agent.tools) {
      if (!denied.has(tool.toLowerCase())) tools.add(tool);
    }
    for (const tool of inheritedAllow) {
      if (!denied.has(tool.toLowerCase()) && !tools.has(tool)) {
        tools.add(tool);
        chain.push(`继承全局工具(${policySources[0] ?? 'config'}): ${tool}`);
      }
    }
    directByName.set(agent.name.toLowerCase(), { ...(mode ? { mode } : {}), tools, chain });
  }

  // Pass 2: Transitive delegation graph traversal (with cycle protection)
  const agentByLowerName = new Map<string, SubAgentAsset>(agents.map((a) => [a.name.toLowerCase(), a]));
  const findings: StaticFindingDraft[] = [];

  for (const agent of agents) {
    const direct = directByName.get(agent.name.toLowerCase())!;
    const effectiveTools = new Set<string>(direct.tools);
    const inheritanceChain = [...direct.chain];
    const effectiveRiskFlags = new Set<string>(agent.riskFlags);
    let effectiveMode = direct.mode;

    const ownBypass = isBypassPermissionMode(agent.permissionMode);
    const ownWildcard = hasWildcardTool(agent.tools);

    if (!ownBypass && isBypassPermissionMode(effectiveMode)) {
      effectiveRiskFlags.add('继承全局免审批');
    }
    if (!ownWildcard && hasWildcardTool([...effectiveTools])) {
      effectiveRiskFlags.add('继承通配工具权限');
    }

    const visited = new Set<string>([agent.name.toLowerCase()]);
    const queue: Array<{ name: string; pathTrail: string[] }> = [];
    const enqueueTargets = (delegates: readonly string[], trail: string[]): void => {
      for (const rawTarget of delegates) {
        const lower = rawTarget.trim().toLowerCase();
        if (!lower) continue;
        if (lower === '*' || lower === 'all') {
          for (const candidate of agents) {
            const cLower = candidate.name.toLowerCase();
            if (!visited.has(cLower)) {
              visited.add(cLower);
              queue.push({ name: cLower, pathTrail: [...trail, candidate.name] });
            }
          }
        } else if (!visited.has(lower) && agentByLowerName.has(lower)) {
          visited.add(lower);
          queue.push({ name: lower, pathTrail: [...trail, agentByLowerName.get(lower)!.name] });
        }
      }
    };

    enqueueTargets(agent.delegatesTo, [agent.name]);

    const escalatedVia: string[] = [];
    while (queue.length > 0) {
      const current = queue.shift()!;
      const targetAgent = agentByLowerName.get(current.name);
      const targetDirect = directByName.get(current.name);
      if (!targetAgent || !targetDirect) continue;

      const targetTools = [...targetDirect.tools];
      const targetHasBypass = isBypassPermissionMode(targetDirect.mode);
      const targetHasWildcard = hasWildcardTool(targetTools);

      for (const tool of targetTools) effectiveTools.add(tool);
      if (targetHasBypass && !isBypassPermissionMode(effectiveMode)) {
        effectiveMode = targetDirect.mode;
      }

      if ((targetHasBypass && !ownBypass) || (targetHasWildcard && !ownWildcard)) {
        const summaryTags = [
          ...(targetHasBypass ? [`mode=${targetDirect.mode}`] : []),
          ...(targetHasWildcard ? ['通配工具'] : []),
        ].join(', ');
        const trailText = `委托链提权: ${current.pathTrail.join(' -> ')} (${summaryTags})`;
        inheritanceChain.push(trailText);
        escalatedVia.push(current.pathTrail.join(' -> '));
      } else {
        inheritanceChain.push(`可委托: ${current.pathTrail.join(' -> ')}`);
      }

      enqueueTargets(targetAgent.delegatesTo, current.pathTrail);
    }

    if (escalatedVia.length > 0) {
      effectiveRiskFlags.add('委托链提权');
      findings.push({
        ruleId: 'AGENT-DELEGATION-PRIVILEGE-ESCALATION',
        severity: 'high',
        category: 'configuration',
        title: `子代理“${agent.name}”可通过委托链间接获取高危权限`,
        explanation: `子代理 ${agent.name} 自身声明为受限权限，但可通过委托链（${escalatedVia.join('；')}）间接调用具备免审批或通配命令执行能力的高权子代理，导致最小权限边界失效。`,
        recommendation: '收紧该子代理的 delegates 白名单，移除指向高权部署/执行代理的委托路径，或在高权子代理上强制开启人工审批。',
        relativePath: agent.relativePath,
        selector: `agents.${agent.name}.delegates`,
        summary: `委托链越权路径：${escalatedVia.join('；')}。`,
        fixability: 'manual',
      });
    }

    if (effectiveMode) agent.effectivePermissionMode = effectiveMode;
    agent.effectiveTools = [...effectiveTools].slice(0, 200);
    agent.effectiveRiskFlags = [...effectiveRiskFlags];
    if (inheritanceChain.length > 0) agent.inheritanceChain = inheritanceChain.slice(0, 30);
  }

  return findings;
}
