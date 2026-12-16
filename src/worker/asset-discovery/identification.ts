import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, realpath } from 'node:fs/promises';
import path from 'node:path';
import type { TraversalEntry } from './traversal';
import type { AssetKind, IdentifiedAsset, IdentificationIssueReason, IdentificationOptions, IdentificationSummary, SupportedAgentId } from './identification-types';

export const IDENTIFICATION_LIMITS = Object.freeze({ maxFileBytes: 256 * 1024, maxTotalBytes: 16 * 1024 * 1024, maxAssets: 10_000 });

export const SUPPORTED_AGENT_IDS: readonly SupportedAgentId[] = [
  'openclaw', 'claude-code', 'claude-desktop', 'cursor', 'codex', 'gemini-cli',
  'antigravity', 'windsurf', 'trae', 'qoder', 'github-copilot', 'kiro',
  'cline', 'roo-code', 'continue', 'opencode', 'agent-skills-hub',
];

export const AGENT_DISPLAY_NAMES: ReadonlyMap<SupportedAgentId, string> = new Map<SupportedAgentId, string>([
  ['openclaw', 'OpenClaw'],
  ['claude-code', 'Claude Code'],
  ['claude-desktop', 'Claude Desktop'],
  ['cursor', 'Cursor'],
  ['codex', 'Codex'],
  ['gemini-cli', 'Gemini CLI'],
  ['antigravity', 'Google Antigravity'],
  ['windsurf', 'Windsurf'],
  ['trae', 'Trae'],
  ['qoder', 'Qoder'],
  ['github-copilot', 'GitHub Copilot'],
  ['kiro', 'Kiro'],
  ['cline', 'Cline'],
  ['roo-code', 'Roo Code'],
  ['continue', 'Continue'],
  ['opencode', 'OpenCode'],
  ['agent-skills-hub', 'Agent Skills (.agents)'],
]);

const markers: Record<string, SupportedAgentId> = {
  '.openclaw': 'openclaw',
  '.claude': 'claude-code',
  '.cursor': 'cursor',
  '.codex': 'codex',
  '.gemini': 'gemini-cli',
  '.antigravity': 'antigravity',
  '.windsurf': 'windsurf',
  '.trae': 'trae',
  '.trae-cn': 'trae',
  '.qoder': 'qoder',
  '.qoder-cn': 'qoder',
  '.kiro': 'kiro',
  '.cline': 'cline',
  '.roo': 'roo-code',
  '.continue': 'continue',
  '.opencode': 'opencode',
  '.agents': 'agent-skills-hub',
};

const packageAgents: Record<string, SupportedAgentId> = {
  openclaw: 'openclaw',
  '@anthropic-ai/claude-code': 'claude-code',
  '@openai/codex': 'codex',
  '@google/gemini-cli': 'gemini-cli',
  'opencode-ai': 'opencode',
  '@continuedev/cli': 'continue',
};

const instructions: Record<string, SupportedAgentId | null> = {
  'claude.md': 'claude-code',
  'gemini.md': 'gemini-cli',
  'codex.md': 'codex',
  'agents.md': null,
  '.cursorrules': 'cursor',
  '.windsurfrules': 'windsurf',
  '.clinerules': 'cline',
  '.roorules': 'roo-code',
};

const lookup = <T>(table: Record<string, T>, name: string): T | undefined =>
  Object.prototype.hasOwnProperty.call(table, name) ? table[name] : undefined;
const normalize = (value: string): string => value.split(path.sep).join('/');
const within = (root: string, file: string): boolean => {
  const relative = path.relative(root, file);
  return relative === '' || relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative);
};
const key = (value: string): string => process.platform === 'win32' ? value.toLowerCase() : value;
const record = (value: unknown): value is Record<string, unknown> =>
  !!value && typeof value === 'object' && !Array.isArray(value);
const hasObject = (data: Record<string, unknown>, names: string[]): boolean => names.some((name) => record(data[name]));
const hasNonEmptyHooks = (data: Record<string, unknown>): boolean => {
  const hooks = data.hooks;
  if (Array.isArray(hooks)) return hooks.length > 0;
  if (record(hooks)) return Object.keys(hooks).length > 0;
  return false;
};
const hasStructuredSubAgents = (data: Record<string, unknown>, fileBase: string): boolean => {
  if (fileBase === 'openclaw.json' && record(data.agents)) {
    if (Array.isArray(data.agents.list) && data.agents.list.length > 0) return true;
    return Object.entries(data.agents).some(([entryKey, val]) => entryKey !== 'defaults' && entryKey !== 'list' && record(val));
  }
  if ((fileBase === 'opencode.json' || fileBase === 'opencode.jsonc')) {
    const bucket = record(data.agent) ? data.agent : record(data.agents) ? data.agents : undefined;
    if (bucket) return Object.values(bucket).some((val) => record(val));
  }
  return false;
};

// Strip JSONC comments and trailing commas without altering quoted URLs or strings.
const parseJsonObject = (text: string, allowComments: boolean): unknown => {
  if (!allowComments) return JSON.parse(text);
  let stripped = '';
  let quoted = false;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const current = text[i]!;
    if (quoted) {
      stripped += current;
      if (escaped) escaped = false;
      else if (current === '\\') escaped = true;
      else if (current === '"') quoted = false;
    } else if (current === '"') { quoted = true; stripped += current; }
    else if (current === '/' && text[i + 1] === '/') {
      while (i < text.length && text[i] !== '\n') { stripped += ' '; i++; }
      stripped += '\n';
    } else if (current === '/' && text[i + 1] === '*') {
      stripped += '  '; i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) { stripped += /\s/.test(text[i]!) ? text[i] : ' '; i++; }
      if (i >= text.length) throw new Error('Unterminated comment');
      stripped += '  '; i++;
    } else stripped += current;
  }
  let cleaned = '';
  quoted = false; escaped = false;
  for (let i = 0; i < stripped.length; i++) {
    const current = stripped[i]!;
    if (quoted) {
      cleaned += current;
      if (escaped) escaped = false;
      else if (current === '\\') escaped = true;
      else if (current === '"') quoted = false;
    } else if (current === '"') { quoted = true; cleaned += current; }
    else if (current === ',') {
      let following = i + 1;
      while (following < stripped.length && /\s/.test(stripped[following]!)) following++;
      if (stripped[following] !== '}' && stripped[following] !== ']') cleaned += current;
    } else cleaned += current;
  }
  return JSON.parse(cleaned);
};

const archivePattern = /(?:openclaw|claude|cursor|codex|gemini|antigravity|windsurf|trae|qoder|kiro|opencode).*(?:\.zip|\.tgz|\.tar\.gz|\.7z|\.rar|setup\.exe|installer\.exe|\.msi|\.dmg)$/i;
const entryCommandPattern = /^(?:codex|claude|cursor|gemini|openclaw|windsurf|trae|qoder|kiro|opencode|antigravity)(?:\.exe|\.cmd|\.ps1)$/;
const entryCommandToAgent: Record<string, SupportedAgentId> = {
  codex: 'codex',
  claude: 'claude-code',
  cursor: 'cursor',
  gemini: 'gemini-cli',
  openclaw: 'openclaw',
  windsurf: 'windsurf',
  trae: 'trae',
  qoder: 'qoder',
  kiro: 'kiro',
  opencode: 'opencode',
  antigravity: 'antigravity',
};

const RULE_SCOPED_AGENTS = new Set<SupportedAgentId>(['windsurf', 'trae', 'qoder', 'roo-code', 'continue', 'cline']);

export class AssetRecognizer {
  private readonly assets = new Map<string, IdentifiedAsset>();
  private readonly summary: IdentificationSummary = {
    ruleVersion: 'agentsec.identification.v2', status: 'completed', supportedAgents: [...SUPPORTED_AGENT_IDS], assets: [],
    filesRead: 0, bytesRead: 0, issues: 0, issueCounts: {}, issueExamples: [], issueExamplesOmitted: 0,
  };
  public constructor(private readonly root: string, private readonly options: IdentificationOptions = {}) {}
  private relative(file: string): string { return normalize(path.relative(this.root, file)) || '.'; }
  private context(file: string): { agentId: SupportedAgentId; root: string } | undefined {
    let current = path.dirname(file);
    while (within(this.root, current)) {
      const normal = normalize(current).toLowerCase();
      // Check multi-segment nested layouts before single-segment dot-markers (e.g. .gemini/antigravity vs .gemini).
      if (/\/\.gemini\/antigravity$/.test(normal)) return { agentId: 'antigravity', root: current };
      if (/\/\.codeium\/windsurf$/.test(normal)) return { agentId: 'windsurf', root: current };
      if (/\/(?:roaming|application support|\.config)\/claude$/.test(normal)) return { agentId: 'claude-desktop', root: current };
      if (/\/\.config\/opencode$/.test(normal)) return { agentId: 'opencode', root: current };
      if (/\/cursor\/user$/.test(normal)) return { agentId: 'cursor', root: current };
      if (/\/windsurf\/user$/.test(normal)) return { agentId: 'windsurf', root: current };
      if (/\/(?:trae|trae cn)\/user$/.test(normal)) return { agentId: 'trae', root: current };
      if (/\/(?:qoder|qoder cn)\/user$/.test(normal)) return { agentId: 'qoder', root: current };
      if (/\/kiro\/user$/.test(normal)) return { agentId: 'kiro', root: current };
      const agentId = lookup(markers, path.basename(current).toLowerCase());
      if (agentId) return { agentId, root: current };
      if (key(current) === key(this.root)) break;
      const parent = path.dirname(current);
      if (parent === current) break;
      current = parent;
    }
    return undefined;
  }
  private origin(file: string, fallback: IdentifiedAsset['origin']): IdentifiedAsset['origin'] {
    // Evaluate the asset's full path so selecting the sample directory itself still preserves its provenance.
    const segments = normalize(file).toLowerCase().split('/');
    if (segments.some((item) => ['fixtures', 'fixture', 'samples', 'sample', 'examples', 'example', 'tests', '__tests__', 'testdata'].includes(item))) return 'example';
    if (segments.includes('node_modules') || segments.includes('site-packages')) return 'dependency-package';
    return fallback;
  }
  private async issue(file: string, reason: IdentificationIssueReason): Promise<void> {
    const issue = { relativePath: this.relative(file), reason };
    this.summary.status = 'partial';
    this.summary.issues++;
    this.summary.issueCounts[reason] = (this.summary.issueCounts[reason] ?? 0) + 1;
    if (this.summary.issueExamples.length < 20) this.summary.issueExamples.push(issue);
    else this.summary.issueExamplesOmitted++;
    await this.options.onIdentificationIssue?.(issue);
  }
  private async add(file: string, agentId: SupportedAgentId | null, kind: AssetKind, confidence: IdentifiedAsset['confidence'],
    evidence: string[], origin: IdentifiedAsset['origin'] = 'configuration', instanceRoot?: string): Promise<void> {
    const id = 'asset_' + createHash('sha256').update(key(file) + '|' + kind + '|' + (agentId ?? 'shared')).digest('hex').slice(0, 20);
    const existing = this.assets.get(id);
    if (existing) return;
    if (this.assets.size >= IDENTIFICATION_LIMITS.maxAssets) { await this.issue(file, 'asset-limit'); return; }
    const asset: IdentifiedAsset = {
      id, agentId, agentName: agentId ? AGENT_DISPLAY_NAMES.get(agentId) ?? agentId : '共享 / 未确定归属',
      kind, confidence, identity: confidence === 'low' ? 'suspected' : 'matched',
      origin: this.origin(file, origin), path: file, relativePath: this.relative(file), evidence,
      ...(instanceRoot ? { instanceRoot } : {}),
    };
    this.assets.set(id, asset);
    await this.options.onAsset?.(asset);
  }
  private async read(file: string): Promise<string | undefined> {
    if (this.options.signal?.aborted) return undefined;
    if (this.summary.bytesRead >= IDENTIFICATION_LIMITS.maxTotalBytes) { await this.issue(file, 'read-budget'); return undefined; }
    let handle;
    let failure: IdentificationIssueReason | undefined;
    let text: string | undefined;
    try {
      const info = await lstat(file);
      if (info.isSymbolicLink()) failure = 'link';
      else if (!info.isFile()) failure = 'invalid-format';
      else if (!within(this.root, await realpath(file))) failure = 'outside-root';
      else {
        handle = await open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
        const opened = await handle.stat();
        if (!opened.isFile() || opened.ino !== info.ino || opened.dev !== info.dev) failure = 'invalid-format';
        else if (opened.size > IDENTIFICATION_LIMITS.maxFileBytes) failure = 'too-large';
        else {
          const remaining = IDENTIFICATION_LIMITS.maxTotalBytes - this.summary.bytesRead;
          if (opened.size > remaining) failure = 'read-budget';
          else {
            const buffer = Buffer.alloc(Math.min(IDENTIFICATION_LIMITS.maxFileBytes + 1, remaining));
            const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
            this.summary.filesRead++;
            this.summary.bytesRead += bytesRead;
            if (bytesRead > IDENTIFICATION_LIMITS.maxFileBytes) failure = 'too-large';
            else text = buffer.subarray(0, bytesRead).toString('utf8').replace(/^\uFEFF/, '');
          }
        }
      }
    } catch { failure = 'unreadable'; }
    finally { await handle?.close(); }
    if (failure) await this.issue(file, failure);
    return text;
  }
  public async observe(entry: TraversalEntry): Promise<void> {
    const file = path.resolve(entry.path);
    if (!within(this.root, file)) { await this.issue(file, 'outside-root'); return; }
    if (this.options.signal?.aborted) return;
    const base = path.basename(file).toLowerCase();
    const normalFile = normalize(file).toLowerCase();
    if (entry.type === 'directory') {
      // Directory names are only hints, never proof of installation.
      const context = this.context(path.join(file, '_'));
      const own = context?.root === file ? context.agentId : lookup(markers, base);
      if (own && (lookup(markers, base) || context?.root === file)) {
        await this.add(file, own, 'agent-directory', 'low', ['命中已知配置目录布局；仅目录名不能证明安装'], 'unknown', file);
      }
      return;
    }
    const context = this.context(file);
    const agent = context?.agentId ?? null;
    const instance = context?.root;
    if (archivePattern.test(base)) { await this.add(file, null, 'archive', 'low', ['文件名包含受支持 Agent 名称及安装包/归档后缀；未打开或执行'], 'archive'); return; }
    if (entryCommandPattern.test(base)) {
      const command = base.split('.')[0]!;
      const id = lookup(entryCommandToAgent, command);
      if (id) {
        await this.add(file, id, 'application-entry', 'low', ['命中命令入口文件名，未读取二进制或执行，尚未确认安装'], 'unknown');
        return;
      }
    }

    const copilotInstruction = (base === 'copilot-instructions.md' && normalFile.includes('/.github/'))
      || (base.endsWith('.instructions.md') && normalFile.includes('/.github/instructions/'));
    const clineRulesDir = base.endsWith('.md') && normalFile.includes('/.clinerules/');
    const cursorRule = context?.agentId === 'cursor' && base.endsWith('.mdc') && normalFile.includes('/rules/');
    const scopedRule = !!context && RULE_SCOPED_AGENTS.has(context.agentId)
      && (base.endsWith('.md') || base.endsWith('.mdc')) && normalFile.includes('/rules/');
    const kiroSteering = context?.agentId === 'kiro' && base.endsWith('.md') && normalFile.includes('/steering/');
    const instruction = Object.prototype.hasOwnProperty.call(instructions, base)
      || copilotInstruction || clineRulesDir || cursorRule || scopedRule || kiroSteering;

    const subagent = !!context && base.endsWith('.md')
      && /\/agents\/[^/]+\.md$/i.test(normalFile)
      && !['readme.md', 'agents.md'].includes(base);

    const hookFile = base === 'hooks.json' && !!context;
    const pluginFile = (['installed_plugins.json', 'plugins.json', 'marketplace.json'].includes(base) && !!context)
      || (base === 'plugin.json' && (normalFile.includes('/.claude-plugin/') || (!!context && normalFile.includes('/plugins/'))));

    const continueYamlConfig = context?.agentId === 'continue' && (base === 'config.yaml' || base === 'config.yml');
    const continueJsonConfig = context?.agentId === 'continue' && base === 'config.json';
    const configuration = base === 'openclaw.json' || base === 'claude_desktop_config.json' || base === '.claude.json'
      || base === 'opencode.json' || base === 'opencode.jsonc' || base === 'cline_mcp_settings.json'
      || (base === 'exec-approvals.json' && agent === 'openclaw')
      || (base === 'mcp_settings.json' && (agent === 'roo-code' || agent === 'cline'))
      || ['.mcp.json', 'mcp.json', 'mcp_config.json'].includes(base)
      || base === 'config.toml'
      || continueYamlConfig || continueJsonConfig
      || ['settings.json', 'settings.local.json'].includes(base) && !!context;

    const memory = (/^(?:memory|soul|identity)\.md$/.test(base)
      || /\/(?:memory|memories)\//i.test(normalFile) && /\.(?:md|txt|sqlite|sqlite3|db)$/.test(base)) && !!context;
    if (memory && /\.(?:sqlite|sqlite3|db)$/.test(base)) {
      await this.add(file, agent, 'memory', 'low', ['Agent 配置范围的记忆目录中发现数据库后缀；未读取数据库，内容待后续分析器确认'], 'configuration', instance);
      return;
    }
    const skill = base === 'skill.md';
    const manifest = base === 'package.json' || !!context && ['package-lock.json', 'requirements.txt', 'pyproject.toml'].includes(base);
    if (!instruction && !subagent && !hookFile && !pluginFile && !configuration && !memory && !skill && !manifest) return;

    const text = await this.read(file);
    if (text === undefined) {
      if (configuration && context) await this.add(file, agent, 'configuration', 'low', ['已知配置文件位置，但未能读取或超过识别预算'], 'configuration', instance);
      return;
    }

    if (instruction || memory || skill || subagent) {
      if (text.includes('\u0000')) { await this.issue(file, 'invalid-format'); return; }
      if (!text.trim()) {
        if (instruction) {
          const owner = this.resolveInstructionOwner(base, copilotInstruction, clineRulesDir, cursorRule, agent);
          await this.add(file, owner, 'instruction', 'low', ['命中指令文件名，内容为空；保留位置线索，不代表存在有效指令'], 'configuration', instance);
        }
        return;
      }
      if (skill) {
        const header = text.match(/^---\s*\r?\n([\s\S]*?)\r?\n---(?:\s|$)/)?.[1] ?? '';
        const structured = /^name\s*:\s*\S+/m.test(header) && /^description\s*:\s*\S+/m.test(header);
        await this.add(file, agent, 'skill', structured ? 'medium' : 'low',
          [structured ? 'SKILL.md 含 name/description 元数据及描述正文；未执行技能' : '命中 SKILL.md，但未确认完整技能元数据'], 'configuration', instance);
      } else if (subagent) {
        const header = text.match(/^---\s*\r?\n([\s\S]*?)\r?\n---(?:\s|$)/)?.[1] ?? '';
        const structured = /^(?:name|description|tools|permissionMode|model)\s*:/m.test(header);
        await this.add(file, agent, 'subagent', structured ? 'medium' : 'low',
          [structured ? 'Agent 目录下的子代理定义含结构化前置元数据；未执行代理' : '命中 Agent 子代理 Markdown 文件，缺少结构化前置元数据'], 'configuration', instance);
      } else if (memory) {
        await this.add(file, agent, 'memory', 'medium', ['已知 Agent 配置目录中的记忆/身份文件；仅用于归类，不判断内容安全'], 'configuration', instance);
      } else {
        const owner = this.resolveInstructionOwner(base, copilotInstruction, clineRulesDir, cursorRule, agent);
        await this.add(file, owner, 'instruction', 'medium', [
          base === 'agents.md' ? '通用 AGENTS.md 指令文件，不能仅凭文件名归属 Codex'
            : copilotInstruction ? '命中 GitHub Copilot 仓库指令文件且正文非空'
            : '命中受支持的 Agent 指令文件且正文非空',
        ], 'configuration', instance);
      }
      return;
    }

    if (continueYamlConfig) {
      if (text.includes('\u0000')) { await this.issue(file, 'invalid-format'); return; }
      const matched = /^\s*(?:models|mcpServers|rules|context|systemMessage)\s*:/m.test(text);
      await this.add(file, 'continue', 'configuration', matched ? 'high' : 'low',
        [matched ? 'Continue YAML 配置含特征配置段；仅特征匹配，未执行完整 YAML 校验' : 'Continue 目录中的 YAML 文件，缺少特征配置段'], 'configuration', instance);
      if (/^\s*mcpServers\s*:/m.test(text)) {
        await this.add(file, 'continue', 'mcp', 'medium', ['Continue 配置含 mcpServers 声明；未连接任何服务'], 'configuration', instance);
      }
      return;
    }

    if (base === 'config.toml') {
      const keys = ['model', 'model_provider', 'approval_policy', 'sandbox_mode'].filter((name) => new RegExp('^\\s*' + name + '\\s*=\\s*[^#\\s]', 'm').test(text));
      const mcp = /^\s*\[mcp_servers(?:\.[^\]]+)?\]/m.test(text);
      const strong = keys.length >= 2 && (keys.includes('approval_policy') || keys.includes('sandbox_mode')) || mcp;
      if (agent === 'codex' || strong) {
        await this.add(file, 'codex', 'configuration', strong ? 'high' : 'low', [strong ? '命中 Codex TOML 特征键/表；仅特征匹配，不是完整 TOML 校验' : 'Codex 目录中的 config.toml，缺少足够的配置特征'], 'configuration', instance ?? path.dirname(file));
        if (mcp) await this.add(file, 'codex', 'mcp', 'medium', ['Codex 配置含 mcp_servers 表；未连接任何服务'], 'configuration', instance ?? path.dirname(file));
      }
      return;
    }
    if (['requirements.txt', 'pyproject.toml'].includes(base)) {
      if (text.trim()) await this.add(file, agent, 'dependency-manifest', 'medium', ['Agent 配置范围中的依赖清单；尚未执行依赖漏洞查询'], 'configuration', instance);
      return;
    }

    let data: unknown;
    const allowJsonc = ['settings.json', 'settings.local.json', 'mcp.json', '.mcp.json', 'mcp_config.json', 'opencode.json', 'opencode.jsonc', 'config.json', 'hooks.json', 'mcp_settings.json', 'cline_mcp_settings.json'].includes(base);
    try { data = parseJsonObject(text, allowJsonc); }
    catch {
      await this.issue(file, 'invalid-format');
      if (configuration) await this.add(file, agent, 'configuration', 'low', ['命中特征文件名，但配置格式未能解析'], 'configuration', instance);
      else if (hookFile) await this.add(file, agent, 'hook', 'low', ['命中 hooks.json 文件名，但格式未能解析'], 'configuration', instance);
      else if (pluginFile) await this.add(file, agent, 'plugin', 'low', ['命中插件清单文件名，但格式未能解析'], 'configuration', instance);
      return;
    }
    if (!record(data)) { await this.issue(file, 'invalid-format'); return; }

    if (base === 'package.json') {
      const packageAgent = typeof data.name === 'string' ? lookup(packageAgents, data.name) : undefined;
      if (packageAgent) await this.add(file, packageAgent, 'dependency-manifest', 'high', ['package.json 的包名与受支持 Agent 精确匹配；仅确认包声明，不证明已安装或来源可信'], 'source-project', path.dirname(file));
      else if (context) await this.add(file, agent, 'dependency-manifest', 'medium', ['已知 Agent 目录内的 package.json 依赖清单'], 'configuration', instance);
      return;
    }
    if (base === 'package-lock.json') { await this.add(file, agent, 'dependency-manifest', 'medium', ['已知 Agent 目录内的依赖锁定文件'], 'configuration', instance); return; }

    if (hookFile) {
      const structured = hasNonEmptyHooks(data) || Object.keys(data).length > 0;
      await this.add(file, agent, 'hook', structured ? 'high' : 'low',
        [structured ? 'Agent 目录内的 hooks.json 含生命周期钩子声明；未执行任何钩子' : 'hooks.json 内容为空，缺少有效钩子声明'], 'configuration', instance);
      return;
    }

    if (pluginFile) {
      const structured = hasObject(data, ['plugins', 'installed', 'mcpServers']) || Array.isArray(data.plugins)
        || (typeof data.name === 'string' && data.name.trim().length > 0);
      await this.add(file, agent, 'plugin', structured ? 'medium' : 'low',
        [structured ? '命中插件/扩展清单文件且含结构化字段；仅记录元数据，未加载插件' : '命中插件清单文件名，缺少结构化字段'], 'configuration', instance);
      if (hasObject(data, ['mcpServers', 'servers'])) {
        await this.add(file, agent, 'mcp', agent ? 'medium' : 'low', ['插件清单含 mcpServers/servers 声明；未连接任何服务'], 'configuration', instance);
      }
      return;
    }

    if (base === 'openclaw.json') {
      const matched = hasObject(data, ['gateway', 'agents', 'skills', 'tools', 'channels']);
      await this.add(file, 'openclaw', 'configuration', matched ? 'high' : 'low', [matched ? 'openclaw.json 含 OpenClaw 特征配置结构' : '命中 openclaw.json 文件名，但缺少特征配置结构'], 'configuration', instance ?? path.dirname(file));
    } else if (base === 'exec-approvals.json' && agent === 'openclaw') {
      const matched = hasObject(data, ['defaults', 'agents', 'approvals']) || Array.isArray(data.allowlist);
      await this.add(file, 'openclaw', 'configuration', matched ? 'high' : 'low', [matched ? 'OpenClaw exec-approvals.json 含命令审批策略结构' : 'OpenClaw 目录中的 exec-approvals.json，结构证据不足'], 'configuration', instance);
    } else if (base === 'claude_desktop_config.json') {
      await this.add(file, 'claude-desktop', 'configuration', record(data.mcpServers) ? 'high' : 'low', [record(data.mcpServers) ? 'Claude Desktop 配置文件名及 mcpServers 结构匹配' : 'Claude Desktop 配置文件名匹配，结构证据不足'], 'configuration', instance ?? path.dirname(file));
    } else if (base === '.claude.json') {
      const matched = ['projects', 'mcpServers', 'numStartups', 'hasCompletedOnboarding'].some((name) => Object.prototype.hasOwnProperty.call(data, name));
      await this.add(file, 'claude-code', 'configuration', matched ? 'high' : 'low', [matched ? '.claude.json 含 Claude Code 特征字段' : '.claude.json 文件名匹配，但结构证据不足'], 'configuration', instance ?? path.dirname(file));
    } else if (base === 'opencode.json' || base === 'opencode.jsonc') {
      const matched = hasObject(data, ['provider', 'agent', 'agents', 'mcp', 'permission', 'tools']) || typeof data.model === 'string';
      await this.add(file, 'opencode', 'configuration', matched ? 'high' : 'low', [matched ? 'opencode 配置含 OpenCode 特征结构' : '命中 opencode 配置文件名，但缺少特征结构'], 'configuration', instance ?? path.dirname(file));
    } else if (base === 'cline_mcp_settings.json') {
      await this.add(file, 'cline', 'configuration', record(data.mcpServers) ? 'high' : 'low', [record(data.mcpServers) ? 'Cline MCP 配置文件名及 mcpServers 结构匹配' : 'Cline MCP 配置文件名匹配，结构证据不足'], 'configuration', instance ?? path.dirname(file));
    } else if (base === 'mcp_settings.json' && (agent === 'roo-code' || agent === 'cline')) {
      await this.add(file, agent, 'configuration', record(data.mcpServers) ? 'high' : 'low', ['命中 Agent 目录内 mcp_settings.json 配置结构'], 'configuration', instance);
    } else if (continueJsonConfig) {
      const matched = Array.isArray(data.models) || hasObject(data, ['mcpServers', 'experimental']);
      await this.add(file, 'continue', 'configuration', matched ? 'high' : 'low', [matched ? 'Continue config.json 含特征配置结构' : 'Continue 目录中的 config.json，结构证据不足'], 'configuration', instance);
    } else if (['settings.json', 'settings.local.json'].includes(base) && agent) {
      await this.add(file, agent, 'configuration', 'medium', ['已知 Agent 配置目录及 settings 文件结构匹配；不代表程序已安装'], 'configuration', instance);
    }

    const ownerForEmbedded = base === 'claude_desktop_config.json' ? 'claude-desktop'
      : base === '.claude.json' ? 'claude-code'
      : base === 'openclaw.json' ? 'openclaw'
      : (base === 'opencode.json' || base === 'opencode.jsonc') ? 'opencode'
      : base === 'cline_mcp_settings.json' ? 'cline'
      : agent;
    const embeddedRoot = instance ?? (ownerForEmbedded ? path.dirname(file) : undefined);

    if (hasObject(data, ['mcpServers', 'servers', 'context_servers']) || ((base === 'opencode.json' || base === 'opencode.jsonc') && record(data.mcp))) {
      await this.add(file, ownerForEmbedded, 'mcp', ownerForEmbedded ? 'high' : 'medium', ['配置含 MCP 服务定义对象；仅建立本地配置记录，不连接服务'], 'configuration', embeddedRoot);
    }
    if (hasNonEmptyHooks(data)) {
      await this.add(file, ownerForEmbedded, 'hook', ownerForEmbedded ? 'high' : 'medium', ['配置含 hooks 生命周期钩子声明；仅记录配置线索，不执行钩子命令'], 'configuration', embeddedRoot);
    }
    if (hasStructuredSubAgents(data, base)) {
      await this.add(file, ownerForEmbedded, 'subagent', 'medium', ['配置含结构化子代理定义；仅建立本地资产记录，不执行代理'], 'configuration', embeddedRoot);
    }
  }
  private resolveInstructionOwner(
    base: string,
    copilotInstruction: boolean,
    clineRulesDir: boolean,
    cursorRule: boolean,
    agent: SupportedAgentId | null,
  ): SupportedAgentId | null {
    if (copilotInstruction) return 'github-copilot';
    if (clineRulesDir) return 'cline';
    if (cursorRule) return 'cursor';
    if (Object.prototype.hasOwnProperty.call(instructions, base)) {
      return instructions[base] ?? agent;
    }
    return agent;
  }
  public result(): IdentificationSummary {
    this.summary.assets = [...this.assets.values()];
    return { ...this.summary, assets: [...this.summary.assets], issueCounts: { ...this.summary.issueCounts }, issueExamples: [...this.summary.issueExamples] };
  }
}
