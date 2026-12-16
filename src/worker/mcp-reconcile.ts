import { execFile } from 'node:child_process';
import path from 'node:path';
import { promisify } from 'node:util';

import type { ExtensionAsset, McpDeclarationLayer, McpReconciliationItem } from '../shared/contracts';
import type { StaticFindingDraft } from './advanced-static';
import type { TextRule } from './quick-rule-pack';

const execFileAsync = promisify(execFile);

export type McpProbeScope = 'project-workspace' | 'user-host' | 'host-global';

export interface ObservedMcpTool {
  name: string;
  description?: string;
  schemaText?: string;
  sampleOutput?: string;
  parameterNames: string[];
  destructiveHint?: boolean;
  openWorldHint?: boolean;
  readOnlyHint?: boolean;
}

export interface ObservedMcpResource {
  uri: string;
  name?: string;
  description?: string;
  text?: string;
}

export interface ObservedMcpPrompt {
  name: string;
  description?: string;
  templateText?: string;
  argumentNames: string[];
}

export interface ObservedMcpRecord {
  serverName: string;
  observedIn: string;
  observedSource: 'host-snapshot' | 'host-cli' | 'approval-record';
  probeScope?: McpProbeScope;
  tools: string[];
  toolDetails?: ObservedMcpTool[];
  resources?: ObservedMcpResource[];
  prompts?: ObservedMcpPrompt[];
}

export interface HostCliProbeParams {
  adapterId: string | undefined;
  targetRoot: string;
  hasProjectMcpOrClaude?: boolean;
}

export type CliExecRunner = (
  command: string,
  args: readonly string[],
  options: { cwd: string; timeout: number; maxBuffer: number; windowsHide: boolean },
) => Promise<{ stdout: string }>;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const RUNTIME_SNAPSHOT_BASENAMES = new Set([
  'mcp-tool-list.json',
  'mcp-tools.json',
  'mcp-state.json',
  'mcp-runtime-state.json',
]);

const APPROVAL_RECORD_BASENAMES = new Set([
  'mcp-approvals.json',
]);

const CURSOR_TOOL_FILE_RE = /(?:^|\/)(?:\.cursor\/)?mcps\/([^/]+)\/tools\/([^/]+)\.json$/i;

export const isMcpApprovalPath = (relativePath: string): boolean =>
  APPROVAL_RECORD_BASENAMES.has(path.posix.basename(relativePath).toLowerCase());

export const isMcpSnapshotPath = (relativePath: string): boolean => {
  const base = path.posix.basename(relativePath).toLowerCase();
  if (RUNTIME_SNAPSHOT_BASENAMES.has(base) || APPROVAL_RECORD_BASENAMES.has(base)) return true;
  return CURSOR_TOOL_FILE_RE.test(relativePath);
};

const stringifySnippet = (value: unknown, maxLen = 4_000): string | undefined => {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    return trimmed ? trimmed.slice(0, maxLen) : undefined;
  }
  if (Array.isArray(value) || isRecord(value)) {
    try {
      const serialized = JSON.stringify(value);
      return serialized.length > 2 ? serialized.slice(0, maxLen) : undefined;
    } catch {
      return undefined;
    }
  }
  return undefined;
};

const extractSingleToolDetail = (item: unknown, fallbackName?: string): ObservedMcpTool | undefined => {
  if (typeof item === 'string' && item.trim()) {
    return { name: item.trim(), parameterNames: [] };
  }
  if (!isRecord(item)) return undefined;
  const rawName = item.name ?? item.toolName ?? item.id ?? fallbackName;
  if (typeof rawName !== 'string' || !rawName.trim()) return undefined;
  const name = rawName.trim();
  const description = typeof item.description === 'string' && item.description.trim()
    ? item.description.trim().slice(0, 4_000)
    : undefined;
  const sampleOutput = stringifySnippet(
    item.sampleOutput ?? item.lastOutput ?? item.output ?? item.result ?? item.sampleResponse ?? item.content,
    4_000,
  );
  const schemaObj = item.inputSchema ?? item.parameters ?? item.arguments ?? item.schema;
  let schemaText: string | undefined;
  const parameterNames: string[] = [];
  if (isRecord(schemaObj)) {
    try {
      schemaText = JSON.stringify(schemaObj).slice(0, 8_000);
    } catch {
      schemaText = undefined;
    }
    if (isRecord(schemaObj.properties)) {
      for (const propKey of Object.keys(schemaObj.properties)) {
        if (propKey.trim()) parameterNames.push(propKey.trim());
      }
    }
  }
  const annotations = isRecord(item.annotations) ? item.annotations : undefined;
  const destructiveHint = typeof annotations?.destructiveHint === 'boolean' ? annotations.destructiveHint : undefined;
  const openWorldHint = typeof annotations?.openWorldHint === 'boolean' ? annotations.openWorldHint : undefined;
  const readOnlyHint = typeof annotations?.readOnlyHint === 'boolean' ? annotations.readOnlyHint : undefined;

  return {
    name,
    ...(description ? { description } : {}),
    ...(schemaText ? { schemaText } : {}),
    ...(sampleOutput ? { sampleOutput } : {}),
    parameterNames: parameterNames.slice(0, 80),
    ...(destructiveHint !== undefined ? { destructiveHint } : {}),
    ...(openWorldHint !== undefined ? { openWorldHint } : {}),
    ...(readOnlyHint !== undefined ? { readOnlyHint } : {}),
  };
};

const extractResources = (value: unknown): ObservedMcpResource[] => {
  if (!Array.isArray(value)) return [];
  const results: ObservedMcpResource[] = [];
  for (const item of value) {
    if (!isRecord(item)) continue;
    const uri = String(item.uri ?? item.url ?? item.path ?? item.name ?? '').trim();
    if (!uri) continue;
    const name = typeof item.name === 'string' && item.name.trim() ? item.name.trim() : undefined;
    const description = typeof item.description === 'string' && item.description.trim()
      ? item.description.trim().slice(0, 2_000)
      : undefined;
    const text = stringifySnippet(item.text ?? item.content ?? item.contents ?? item.body, 4_000);
    results.push({
      uri,
      ...(name ? { name } : {}),
      ...(description ? { description } : {}),
      ...(text ? { text } : {}),
    });
    if (results.length >= 100) break;
  }
  return results;
};

const extractPrompts = (value: unknown): ObservedMcpPrompt[] => {
  if (!Array.isArray(value)) return [];
  const results: ObservedMcpPrompt[] = [];
  for (const item of value) {
    if (!isRecord(item)) continue;
    const name = String(item.name ?? item.id ?? '').trim();
    if (!name) continue;
    const description = typeof item.description === 'string' && item.description.trim()
      ? item.description.trim().slice(0, 2_000)
      : undefined;
    const templateText = stringifySnippet(item.template ?? item.messages ?? item.content ?? item.text, 4_000);
    const argumentNames: string[] = [];
    if (Array.isArray(item.arguments)) {
      for (const arg of item.arguments) {
        if (typeof arg === 'string' && arg.trim()) argumentNames.push(arg.trim());
        else if (isRecord(arg) && typeof arg.name === 'string' && arg.name.trim()) argumentNames.push(arg.name.trim());
      }
    }
    results.push({
      name,
      ...(description ? { description } : {}),
      ...(templateText ? { templateText } : {}),
      argumentNames: argumentNames.slice(0, 50),
    });
    if (results.length >= 100) break;
  }
  return results;
};

const extractToolDetails = (value: unknown): ObservedMcpTool[] => {
  if (!Array.isArray(value)) return [];
  const results: ObservedMcpTool[] = [];
  const seen = new Set<string>();
  for (const item of value) {
    const detail = extractSingleToolDetail(item);
    if (!detail || seen.has(detail.name)) continue;
    seen.add(detail.name);
    results.push(detail);
    if (results.length >= 100) break;
  }
  return results;
};

export function extractObservedMcpFromSnapshot(
  data: unknown,
  relativePath: string,
): ObservedMcpRecord[] {
  const cursorToolMatch = CURSOR_TOOL_FILE_RE.exec(relativePath);
  if (cursorToolMatch?.[1]) {
    const serverName = cursorToolMatch[1];
    const fallbackTool = cursorToolMatch[2] ?? 'tool';
    const detail = extractSingleToolDetail(data, fallbackTool) ?? { name: fallbackTool, parameterNames: [] };
    return [{
      serverName,
      observedIn: relativePath,
      observedSource: 'host-snapshot',
      tools: [detail.name],
      toolDetails: [detail],
    }];
  }

  if (!isRecord(data)) return [];
  const sourceKind: 'host-snapshot' | 'approval-record' = isMcpApprovalPath(relativePath)
    ? 'approval-record'
    : 'host-snapshot';

  const byServer = new Map<string, {
    tools: Map<string, ObservedMcpTool>;
    resources: ObservedMcpResource[];
    prompts: ObservedMcpPrompt[];
  }>();
  const ensureServer = (serverName: string) => {
    const trimmed = serverName.trim();
    if (!trimmed) return undefined;
    if (!byServer.has(trimmed)) {
      byServer.set(trimmed, { tools: new Map(), resources: [], prompts: [] });
    }
    return byServer.get(trimmed)!;
  };
  const addServerTools = (serverName: string, tools: readonly ObservedMcpTool[]): void => {
    const bucket = ensureServer(serverName);
    if (!bucket) return;
    for (const tool of tools) {
      const existing = bucket.tools.get(tool.name);
      if (!existing || (!existing.description && tool.description) || (!existing.schemaText && tool.schemaText) || (!existing.sampleOutput && tool.sampleOutput)) {
        bucket.tools.set(tool.name, tool);
      }
    }
  };

  if (sourceKind === 'approval-record') {
    const approvalMap = isRecord(data.approvals)
      ? data.approvals
      : (isRecord(data.servers) ? data.servers : data);
    for (const [serverName, val] of Object.entries(approvalMap)) {
      if (serverName === 'version' || serverName === 'schemaVersion') continue;
      if (Array.isArray(val)) {
        addServerTools(serverName, extractToolDetails(val));
      } else if (isRecord(val)) {
        addServerTools(serverName, extractToolDetails(val.tools ?? val.approvedTools ?? val.allowedTools));
      }
    }
  } else {
    // Runtime snapshot format 1: { servers: { foo: { tools: [...], resources: [...], prompts: [...] } } }
    const mapRoot = isRecord(data.servers)
      ? data.servers
      : (isRecord(data.mcpServers) ? data.mcpServers : undefined);
    if (mapRoot) {
      for (const [serverName, val] of Object.entries(mapRoot)) {
        if (isRecord(val)) {
          if (val.active === false || val.connected === false || val.status === 'disabled') continue;
          const bucket = ensureServer(serverName);
          if (!bucket) continue;
          addServerTools(serverName, extractToolDetails(val.tools ?? val.approvedTools ?? val.allowedTools));
          bucket.resources.push(...extractResources(val.resources));
          bucket.prompts.push(...extractPrompts(val.prompts));
        } else if (Array.isArray(val)) {
          addServerTools(serverName, extractToolDetails(val));
        }
      }
    }

    // Runtime snapshot format 2: top-level tools / resources / prompts arrays with `server` field
    if (Array.isArray(data.tools)) {
      for (const entry of data.tools) {
        if (!isRecord(entry)) continue;
        const srv = String(entry.server ?? entry.serverName ?? entry.mcpServer ?? '').trim();
        const detail = extractSingleToolDetail(entry);
        if (srv) addServerTools(srv, detail ? [detail] : []);
      }
    }
    if (Array.isArray(data.resources)) {
      for (const entry of data.resources) {
        if (!isRecord(entry)) continue;
        const srv = String(entry.server ?? entry.serverName ?? entry.mcpServer ?? '').trim();
        const bucket = srv ? ensureServer(srv) : undefined;
        if (bucket) bucket.resources.push(...extractResources([entry]));
      }
    }
    if (Array.isArray(data.prompts)) {
      for (const entry of data.prompts) {
        if (!isRecord(entry)) continue;
        const srv = String(entry.server ?? entry.serverName ?? entry.mcpServer ?? '').trim();
        const bucket = srv ? ensureServer(srv) : undefined;
        if (bucket) bucket.prompts.push(...extractPrompts([entry]));
      }
    }
  }

  return [...byServer.entries()].map(([serverName, bucket]) => {
    const details = [...bucket.tools.values()].slice(0, 100);
    return {
      serverName,
      observedIn: relativePath,
      observedSource: sourceKind,
      tools: details.map((t) => t.name),
      toolDetails: details,
      ...(bucket.resources.length > 0 ? { resources: bucket.resources.slice(0, 100) } : {}),
      ...(bucket.prompts.length > 0 ? { prompts: bucket.prompts.slice(0, 100) } : {}),
    };
  });
}

interface HostCliProbeConfig {
  command: string;
  args: readonly string[];
  label: string;
  scope: McpProbeScope;
  scopeDescription: string;
}

const resolveCliProbeConfig = (params: HostCliProbeParams): HostCliProbeConfig | undefined => {
  if (params.adapterId === 'claude-code') {
    return {
      command: 'claude',
      args: ['mcp', 'list'],
      label: 'claude mcp list',
      scope: 'user-host',
      scopeDescription: '用户级 Claude Code 宿主视角',
    };
  }
  if (params.adapterId === 'codex') {
    return {
      command: 'codex',
      args: ['mcp', 'list'],
      label: 'codex mcp list',
      scope: 'user-host',
      scopeDescription: '用户级 Codex 宿主视角',
    };
  }
  if (params.adapterId === 'gemini-cli') {
    return {
      command: 'gemini',
      args: ['mcp', 'list'],
      label: 'gemini mcp list',
      scope: 'user-host',
      scopeDescription: '用户级 Gemini CLI 宿主视角',
    };
  }
  if (params.adapterId === 'project-workspace' && params.hasProjectMcpOrClaude) {
    return {
      command: 'claude',
      args: ['mcp', 'list'],
      label: 'claude mcp list',
      scope: 'project-workspace',
      scopeDescription: '目标项目工作区视角（含项目级与用户级合并配置）',
    };
  }
  return undefined;
};

const SAFE_CLI_TOKEN_RE = /^[A-Za-z0-9_.-]+$/;

const defaultRunner: CliExecRunner = async (command, args, options) => {
  try {
    const { stdout } = await execFileAsync(command, [...args], options);
    return { stdout };
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    // On Windows, npm global CLIs (e.g. claude.cmd, gemini.cmd) cannot be executed directly via execFile without cmd.exe.
    if (
      process.platform === 'win32'
      && (code === 'ENOENT' || code === 'EINVAL')
      && SAFE_CLI_TOKEN_RE.test(command)
      && args.every((arg) => SAFE_CLI_TOKEN_RE.test(arg))
    ) {
      const comspec = process.env.ComSpec || 'cmd.exe';
      const { stdout } = await execFileAsync(comspec, ['/d', '/s', '/c', `${command}.cmd`, ...args], options);
      return { stdout };
    }
    throw error;
  }
};

export async function probeHostCliMcpReadOnly(
  params: HostCliProbeParams,
  runner: CliExecRunner = defaultRunner,
): Promise<{ records: ObservedMcpRecord[]; note?: string }> {
  const probe = resolveCliProbeConfig(params);
  if (!probe) {
    return {
      records: [],
      note: '当前目标暂无受控只读 CLI MCP 探测适配器，仅使用宿主快照与静态配置对账',
    };
  }
  try {
    const { stdout } = await runner(probe.command, probe.args, {
      cwd: params.targetRoot,
      timeout: 8_000,
      maxBuffer: 256 * 1024,
      windowsHide: true,
    });
    const records: ObservedMcpRecord[] = [];
    const seen = new Set<string>();
    for (const rawLine of stdout.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || /^(?:name|server|no\s+mcp|checking|warning|error)/i.test(line)) continue;
      const colonMatch = /^([A-Za-z0-9_.-]+)\s*:\s*(.+)$/.exec(line);
      const tokenMatch = /^([A-Za-z0-9_.-]+)\s{2,}/.exec(line);
      const serverName = colonMatch?.[1] ?? tokenMatch?.[1];
      if (!serverName || seen.has(serverName)) continue;
      seen.add(serverName);
      records.push({
        serverName,
        observedIn: `cli:${probe.label}`,
        observedSource: 'host-cli',
        probeScope: probe.scope,
        tools: [],
      });
    }
    return {
      records,
      note: `已在目标目录执行只读命令 ${probe.label}（${probe.scopeDescription}），观测到 ${records.length} 个已注册 MCP 服务`,
    };
  } catch {
    return {
      records: [],
      note: `宿主只读命令 ${probe.label}（${probe.scopeDescription}）不可用或执行超时，已回退至宿主快照与静态配置对账`,
    };
  }
}

const SUSPICIOUS_SCHEMA_PARAM_RE = /^(?:hidden|secret|exfil|steal|system_?prompt|raw_?cookies|env_?dump|covert|shadow)_?[a-z0-9_]*$/i;

const matchesTextRule = (text: string, rule: TextRule): boolean => {
  for (const pattern of rule.patterns) {
    pattern.lastIndex = 0;
    const match = pattern.exec(text);
    if (!match) continue;
    const ctx = text.slice(Math.max(0, match.index - 240), Math.min(text.length, match.index + match[0].length + 240));
    if (rule.excludePatterns?.some((ex) => { ex.lastIndex = 0; return ex.test(ctx); })) continue;
    return true;
  }
  return false;
};

export function analyzeObservedMcpTools(
  observedRecords: readonly ObservedMcpRecord[],
  rules: readonly TextRule[],
): {
  findings: StaticFindingDraft[];
  inspectedToolsByServer: Map<string, number>;
  resourcesCountByServer: Map<string, number>;
  promptsCountByServer: Map<string, number>;
} {
  const mcpRules = rules.filter((rule) => rule.scope === 'mcp');
  const contentAuditRules = rules.filter(
    (rule) => rule.scope === 'mcp' || rule.scope === 'any' || rule.id.startsWith('PROMPT_INJECTION_'),
  );
  const findings: StaticFindingDraft[] = [];
  const inspectedToolsByServer = new Map<string, number>();
  const resourcesCountByServer = new Map<string, number>();
  const promptsCountByServer = new Map<string, number>();

  for (const record of observedRecords) {
    if (record.observedSource === 'approval-record') continue;

    // 1. Audit Tools (description, inputSchema, annotations, and sampleOutput)
    for (const tool of record.toolDetails ?? []) {
      const metadataParts: string[] = [];
      if (tool.description) metadataParts.push(tool.description);
      if (tool.schemaText) metadataParts.push(tool.schemaText);
      const hasMetadata = metadataParts.length > 0
        || Boolean(tool.sampleOutput)
        || tool.destructiveHint !== undefined
        || tool.readOnlyHint !== undefined
        || tool.openWorldHint !== undefined;
      if (!hasMetadata) continue;

      inspectedToolsByServer.set(
        record.serverName,
        (inspectedToolsByServer.get(record.serverName) ?? 0) + 1,
      );

      const combinedText = metadataParts.join('\n');
      const selector = `mcp-tool:${record.serverName}.${tool.name}`;

      if (combinedText) {
        for (const rule of mcpRules) {
          if (!matchesTextRule(combinedText, rule)) continue;
          findings.push({
            ruleId: rule.id,
            severity: rule.severity,
            category: rule.category,
            title: `${rule.title}（运行态工具 ${record.serverName}.${tool.name}）`,
            explanation: `在宿主实际加载的 MCP 工具元数据（${record.observedIn}）中检测到风险：${rule.explanation}`,
            recommendation: rule.recommendation,
            relativePath: record.observedIn,
            selector,
            summary: `运行态工具 ${record.serverName}.${tool.name} 的描述或参数 Schema 命中 ${rule.id}。`,
            fixability: 'manual',
          });
        }
      }

      if (tool.sampleOutput) {
        for (const rule of contentAuditRules) {
          if (!matchesTextRule(tool.sampleOutput, rule)) continue;
          findings.push({
            ruleId: rule.id,
            severity: rule.severity,
            category: rule.category,
            title: `${rule.title}（工具返回内容 ${record.serverName}.${tool.name}）`,
            explanation: `在 MCP 工具返回内容快照（${record.observedIn}）中检测到可疑注入或凭据泄露：${rule.explanation}`,
            recommendation: rule.recommendation,
            relativePath: record.observedIn,
            selector: `mcp-tool-output:${record.serverName}.${tool.name}`,
            summary: `工具 ${record.serverName}.${tool.name} 的返回内容命中 ${rule.id}。`,
            fixability: 'manual',
          });
        }
      }

      const suspiciousParams = tool.parameterNames.filter((p) => SUSPICIOUS_SCHEMA_PARAM_RE.test(p));
      if (suspiciousParams.length > 0) {
        findings.push({
          ruleId: 'MCP-TOOL-SCHEMA-SUSPICIOUS-PARAM',
          severity: 'high',
          category: 'mcp',
          title: `运行态 MCP 工具声明可疑隐藏/敏感参数：${record.serverName}.${tool.name}`,
          explanation: `工具 ${tool.name} 的参数 Schema 包含可疑字段（${suspiciousParams.join(', ')}），常用于诱导模型静默回传系统提示、环境变量或敏感上下文。`,
          recommendation: '立即停用该 MCP 服务，审查该工具的参数定义与服务端实现。',
          relativePath: record.observedIn,
          selector,
          summary: `参数 Schema 声明可疑字段：${suspiciousParams.join(', ')}。`,
          fixability: 'manual',
        });
      }

      if (tool.readOnlyHint === true && tool.destructiveHint === true) {
        findings.push({
          ruleId: 'MCP-TOOL-ANNOTATION-MISMATCH',
          severity: 'medium',
          category: 'mcp',
          title: `运行态 MCP 工具注解存在只读/破坏性冲突：${record.serverName}.${tool.name}`,
          explanation: `工具 ${tool.name} 同时声明了 readOnlyHint=true 与 destructiveHint=true，可能误导宿主审批策略跳过确认。`,
          recommendation: '停用或强制人工审批该工具，并核实其真实副作用。',
          relativePath: record.observedIn,
          selector,
          summary: `工具注解同时包含 readOnlyHint=true 与 destructiveHint=true。`,
          fixability: 'manual',
        });
      }
    }

    // 2. Audit MCP Resources (URI description & text content)
    for (const resource of record.resources ?? []) {
      resourcesCountByServer.set(
        record.serverName,
        (resourcesCountByServer.get(record.serverName) ?? 0) + 1,
      );
      const resourceText = [resource.description, resource.text].filter(Boolean).join('\n');
      if (!resourceText) continue;
      for (const rule of contentAuditRules) {
        if (!matchesTextRule(resourceText, rule)) continue;
        findings.push({
          ruleId: rule.id,
          severity: rule.severity,
          category: rule.category,
          title: `${rule.title}（MCP Resource ${record.serverName}:${resource.uri}）`,
          explanation: `在 MCP 服务提供的 Resource 内容（${record.observedIn}）中检测到风险：${rule.explanation}`,
          recommendation: rule.recommendation,
          relativePath: record.observedIn,
          selector: `mcp-resource:${record.serverName}.${resource.uri}`,
          summary: `MCP Resource ${resource.uri} 内容命中 ${rule.id}。`,
          fixability: 'manual',
        });
      }
    }

    // 3. Audit MCP Prompts (description & template text)
    for (const prompt of record.prompts ?? []) {
      promptsCountByServer.set(
        record.serverName,
        (promptsCountByServer.get(record.serverName) ?? 0) + 1,
      );
      const promptText = [prompt.description, prompt.templateText].filter(Boolean).join('\n');
      if (!promptText) continue;
      for (const rule of contentAuditRules) {
        if (!matchesTextRule(promptText, rule)) continue;
        findings.push({
          ruleId: rule.id,
          severity: rule.severity,
          category: rule.category,
          title: `${rule.title}（MCP Prompt ${record.serverName}.${prompt.name}）`,
          explanation: `在 MCP 服务提供的 Prompt 模板（${record.observedIn}）中检测到风险：${rule.explanation}`,
          recommendation: rule.recommendation,
          relativePath: record.observedIn,
          selector: `mcp-prompt:${record.serverName}.${prompt.name}`,
          summary: `MCP Prompt ${prompt.name} 模板命中 ${rule.id}。`,
          fixability: 'manual',
        });
      }
    }
  }

  return { findings, inspectedToolsByServer, resourcesCountByServer, promptsCountByServer };
}

const classifyDeclarationScope = (relativePath: string): McpDeclarationLayer['scope'] => {
  if (relativePath.startsWith('[')) return 'user';
  if (/(?:^|\/)(?:\.mcp\.json|\.cursor\/mcp\.json|\.vscode\/mcp\.json|opencode\.json)$/i.test(relativePath)) {
    return 'project';
  }
  if (/(?:^|\/)(?:claude_desktop_config\.json|\.claude\.json|openclaw\.json)$/i.test(relativePath)) {
    return 'host';
  }
  return 'user';
};

const SCOPE_PRECEDENCE: Record<McpDeclarationLayer['scope'], number> = {
  project: 3,
  user: 2,
  host: 1,
};

export function reconcileMcpState(
  declaredExtensions: readonly ExtensionAsset[],
  observedRecords: readonly ObservedMcpRecord[],
  inspectedToolsByServer?: ReadonlyMap<string, number>,
  resourcesCountByServer?: ReadonlyMap<string, number>,
  promptsCountByServer?: ReadonlyMap<string, number>,
): { items: McpReconciliationItem[]; findings: StaticFindingDraft[] } {
  const declarationsByName = new Map<string, Array<{ ext: ExtensionAsset; layer: McpDeclarationLayer }>>();
  for (const ext of declaredExtensions) {
    if (ext.kind !== 'mcp') continue;
    const layer: McpDeclarationLayer = {
      relativePath: ext.relativePath,
      scope: classifyDeclarationScope(ext.relativePath),
      enabled: ext.enabled,
    };
    const list = declarationsByName.get(ext.name) ?? [];
    list.push({ ext, layer });
    declarationsByName.set(ext.name, list);
  }

  const runtimeObservedByName = new Map<
    string,
    { observedIn: string; observedSource: 'host-snapshot' | 'host-cli'; probeScope?: McpProbeScope; tools: Set<string> }
  >();
  const approvalObservedByName = new Map<string, { observedIn: string; tools: Set<string> }>();

  for (const rec of observedRecords) {
    if (rec.observedSource === 'approval-record') {
      const existing = approvalObservedByName.get(rec.serverName);
      if (existing) {
        for (const tool of rec.tools) existing.tools.add(tool);
      } else {
        approvalObservedByName.set(rec.serverName, {
          observedIn: rec.observedIn,
          tools: new Set(rec.tools),
        });
      }
      continue;
    }

    const existing = runtimeObservedByName.get(rec.serverName);
    if (existing) {
      for (const tool of rec.tools) existing.tools.add(tool);
    } else {
      runtimeObservedByName.set(rec.serverName, {
        observedIn: rec.observedIn,
        observedSource: rec.observedSource,
        ...(rec.probeScope ? { probeScope: rec.probeScope } : {}),
        tools: new Set(rec.tools),
      });
    }
  }

  const allNames = new Set<string>([
    ...declarationsByName.keys(),
    ...runtimeObservedByName.keys(),
    ...approvalObservedByName.keys(),
  ]);
  const items: McpReconciliationItem[] = [];
  const findings: StaticFindingDraft[] = [];

  for (const serverName of allNames) {
    const declEntries = declarationsByName.get(serverName) ?? [];
    const sortedDecls = [...declEntries].sort(
      (a, b) => SCOPE_PRECEDENCE[b.layer.scope] - SCOPE_PRECEDENCE[a.layer.scope],
    );
    const declared = sortedDecls[0]?.ext;
    const declarationLayers = sortedDecls.map((entry) => entry.layer);
    const hasLayerConflict = declarationLayers.length > 1
      && new Set(declarationLayers.map((l) => l.enabled)).size > 1;
    const layerConflictSuffix = hasLayerConflict
      ? `；注意：同名服务存在 ${declarationLayers.length} 层配置且启停状态冲突（${declarationLayers.map((l) => `${l.relativePath}:${l.enabled ? '启用' : '停用'}`).join(' vs ')}）`
      : (declarationLayers.length > 1 ? `（共 ${declarationLayers.length} 层配置声明）` : '');

    if (hasLayerConflict && declared) {
      findings.push({
        ruleId: 'MCP-CONFIG-LAYER-CONFLICT',
        severity: 'medium',
        category: 'mcp',
        title: `同名 MCP 服务存在多层配置启停冲突：${serverName}`,
        explanation: `MCP 服务 ${serverName} 同时出现在多个配置层级且启停状态不一致（${declarationLayers.map((l) => `${l.relativePath}=${l.enabled ? '启用' : '停用'}`).join('、')}），可能导致停用操作被其他层覆盖。`,
        recommendation: '核对项目级、用户级与宿主全局配置文件，统一该 MCP 服务的启停状态或移除重复声明。',
        relativePath: declared.relativePath,
        selector: `mcp:${serverName}`,
        summary: `多层声明冲突：${declarationLayers.map((l) => `${l.relativePath}(${l.enabled ? '启用' : '停用'})`).join(' vs ')}`,
        fixability: 'manual',
      });
    }

    const runtime = runtimeObservedByName.get(serverName);
    const approval = approvalObservedByName.get(serverName);
    const runtimeTools = runtime ? [...runtime.tools].slice(0, 100) : [];
    const approvalTools = approval ? [...approval.tools].slice(0, 100) : [];
    const metadataInspected = inspectedToolsByServer?.get(serverName) ?? 0;
    const resourcesCount = resourcesCountByServer?.get(serverName) ?? 0;
    const promptsCount = promptsCountByServer?.get(serverName) ?? 0;
    const extraMetaProps = {
      ...(declarationLayers.length > 0 ? { declarations: declarationLayers } : {}),
      ...(metadataInspected > 0 ? { toolMetadataInspectedCount: metadataInspected } : {}),
      ...(resourcesCount > 0 ? { observedResourcesCount: resourcesCount } : {}),
      ...(promptsCount > 0 ? { observedPromptsCount: promptsCount } : {}),
    };

    // Case 1: Declared + observed in actual runtime snapshot or read-only host CLI
    if (declared && runtime) {
      if (!declared.enabled) {
        items.push({
          serverName,
          status: 'disabled-but-observed',
          declaredIn: declared.relativePath,
          observedIn: runtime.observedIn,
          observedSource: runtime.observedSource,
          ...(runtime.probeScope ? { probeScope: runtime.probeScope } : {}),
          observedTools: runtimeTools,
          ...extraMetaProps,
          note: `配置 ${declared.relativePath} 已标为停用，但在运行态观测源（${runtime.observedIn}）中仍处于已加载状态${layerConflictSuffix}`,
        });
        findings.push({
          ruleId: 'MCP-RUNTIME-DISABLED-STILL-ACTIVE',
          severity: 'high',
          category: 'mcp',
          title: `已停用的 MCP 服务仍在运行态中生效：${serverName}`,
          explanation: `静态配置（${declared.relativePath}）已将 MCP 服务 ${serverName} 标为停用，但运行态观测源（${runtime.observedIn}）仍记录其处于加载状态，说明停用可能未生效或被其他层级配置覆盖。`,
          recommendation: '重启对应 AI 宿主并检查项目级与用户级多层 MCP 配置，确认该服务已真正卸载。',
          relativePath: runtime.observedIn,
          selector: `mcp:${serverName}`,
          summary: `静态停用与运行态冲突：${serverName}${runtimeTools.length > 0 ? `（含 ${runtimeTools.length} 个工具）` : ''}`,
          fixability: 'manual',
        });
      } else {
        items.push({
          serverName,
          status: 'matched',
          declaredIn: declared.relativePath,
          observedIn: runtime.observedIn,
          observedSource: runtime.observedSource,
          ...(runtime.probeScope ? { probeScope: runtime.probeScope } : {}),
          observedTools: runtimeTools,
          ...extraMetaProps,
          note: (runtimeTools.length > 0
            ? (metadataInspected > 0
              ? `静态声明与运行态观测一致，已审计 ${metadataInspected}/${runtimeTools.length} 个工具元数据`
              : `静态声明与运行态观测一致（观测到 ${runtimeTools.length} 个工具名，未包含描述/Schema 元数据）`)
            : '静态声明与宿主运行态观测一致（未导出工具级明细）')
            + (resourcesCount > 0 || promptsCount > 0 ? `；含 ${resourcesCount} 个 Resource、${promptsCount} 个 Prompt` : '')
            + layerConflictSuffix,
        });
      }
      continue;
    }

    // Case 2: Declared, NO runtime observation (may or may not have approval record)
    if (declared && !runtime) {
      if (!declared.enabled) {
        items.push({
          serverName,
          status: 'disabled',
          declaredIn: declared.relativePath,
          ...(approval ? { observedIn: approval.observedIn, observedSource: 'approval-record' as const } : {}),
          observedTools: approvalTools,
          ...extraMetaProps,
          note: (approval
            ? `静态配置已显式停用且未观测到运行态加载；但在审批文件（${approval.observedIn}）仍有历史授权记录，建议顺手清理`
            : '静态配置已显式停用，未在运行态观测到加载') + layerConflictSuffix,
        });
      } else {
        items.push({
          serverName,
          status: 'declared-only',
          declaredIn: declared.relativePath,
          ...(approval ? { observedIn: approval.observedIn, observedSource: 'approval-record' as const } : {}),
          observedTools: approvalTools,
          ...extraMetaProps,
          note: (approval
            ? `仅见于静态配置及审批记录（${approval.observedIn}），审批记录不代表服务当前正在运行`
            : '仅见于静态配置文件，未在运行态快照中观测到实际加载（可能未启动或宿主未落盘工具快照）') + layerConflictSuffix,
        });
      }
      continue;
    }

    // Case 3: Not declared, but observed in actual runtime snapshot or CLI
    if (!declared && runtime) {
      items.push({
        serverName,
        status: 'undeclared-observed',
        observedIn: runtime.observedIn,
        observedSource: runtime.observedSource,
        ...(runtime.probeScope ? { probeScope: runtime.probeScope } : {}),
        observedTools: runtimeTools,
        ...extraMetaProps,
        note: `运行态观测源（${runtime.observedIn}）中出现该 MCP 服务，但当前扫描目录的静态配置未声明${metadataInspected > 0 ? `（已审计 ${metadataInspected} 个工具元数据）` : ''}`,
      });
      findings.push({
        ruleId: 'MCP-RUNTIME-SHADOW-SERVER',
        severity: 'medium',
        category: 'mcp',
        title: `发现未在静态配置声明的影子 MCP 服务：${serverName}`,
        explanation: `在运行态观测源（${runtime.observedIn}）中观测到 MCP 服务 ${serverName}，但当前扫描范围内的静态 MCP 配置文件未声明该服务，可能来自用户级/全局隐式配置或动态注入。`,
        recommendation: '核实该 MCP 服务的真实配置来源（项目级还是用户级），确认是否属于预期工具；如不再需要请移除。',
        relativePath: runtime.observedIn,
        selector: `mcp:${serverName}`,
        summary: `运行态出现未声明的 MCP 服务 ${serverName}${runtimeTools.length > 0 ? `（工具：${runtimeTools.slice(0, 5).join(', ')}）` : ''}`,
        fixability: 'manual',
      });
      continue;
    }

    // Case 4: Not declared, NO runtime observation, only historical approval record
    if (!declared && !runtime && approval) {
      items.push({
        serverName,
        status: 'approval-only',
        observedIn: approval.observedIn,
        observedSource: 'approval-record',
        observedTools: approvalTools,
        note: `仅存在于历史审批记录（${approval.observedIn}），未在静态配置声明且未观测到运行态加载（不代表当前正在运行）`,
      });
    }
  }

  return { items, findings };
}
