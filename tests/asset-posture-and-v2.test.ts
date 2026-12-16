import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

import {
  SUPPORTED_AGENT_IDS,
  assetExposureTier,
  buildAssetPostureProfile,
  discoverDirectoryAssets,
  formatAssetPostureMarkdown,
  formatAssetPostureTerminal,
} from '../src/worker/asset-discovery';
import { registerDirectoryTargets } from '../src/worker/discovery';

const roots: string[] = [];

async function fixture(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(path.join(tmpdir(), 'agentsec-v2-assets-'));
  roots.push(root);
  for (const [relative, text] of Object.entries(files)) {
    const file = path.join(root, relative);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, text, 'utf8');
  }
  return root;
}

afterEach(async () => {
  for (const root of roots.splice(0)) {
    await rm(root, { recursive: true, force: true });
  }
});

describe('asset-discovery v2 expanded agents, core asset kinds, and AI-BOM posture', () => {
  it('recognizes all 11 newly supported agents and disambiguates antigravity from gemini-cli', async () => {
    const secret = 'SUPER_SECRET_TOKEN_DO_NOT_LEAK';
    const root = await fixture({
      'home/.gemini/settings.json': JSON.stringify({ model: { name: 'gemini-2.5' }, apiKey: secret }),
      'home/.gemini/antigravity/mcp_config.json': JSON.stringify({ mcpServers: { docs: { command: 'node', token: secret } } }),
      'home/.codeium/windsurf/mcp_config.json': JSON.stringify({ mcpServers: { ws: { url: 'https://example.invalid' } } }),
      'home/.trae/mcp.json': JSON.stringify({ mcpServers: { traeTool: { command: 'npx' } } }),
      'home/.qoder/settings.json': JSON.stringify({ autoApprove: false }),
      'workspace/.github/copilot-instructions.md': '# Copilot security instructions',
      'home/.kiro/steering/security.md': '# Kiro steering rules',
      'workspace/.clinerules': 'Follow least privilege.',
      'home/.roo/mcp_settings.json': JSON.stringify({ mcpServers: { rooTool: { command: 'uvx' } } }),
      'home/.continue/config.yaml': 'models:\n  - name: local\nmcpServers:\n  - name: local-mcp\n',
      'portable-opencode/opencode.json': JSON.stringify({ model: 'local', mcp: { local: { type: 'local' } } }),
      'shared/.agents/skills/safe-helper/SKILL.md': '---\nname: safe-helper\ndescription: Helper skill\n---\nInstructions.',
    });

    const result = await discoverDirectoryAssets(root);
    expect(result.traversal.status).toBe('completed');
    expect(result.identification.ruleVersion).toBe('agentsec.identification.v2');
    expect(SUPPORTED_AGENT_IDS).toHaveLength(17);

    const expectedAgents = [
      'gemini-cli',
      'antigravity',
      'windsurf',
      'trae',
      'qoder',
      'github-copilot',
      'kiro',
      'cline',
      'roo-code',
      'continue',
      'opencode',
      'agent-skills-hub',
    ] as const;

    for (const agentId of expectedAgents) {
      expect(
        result.identification.assets.some((asset) => asset.agentId === agentId && asset.identity === 'matched'),
        `expected matched asset for ${agentId}`,
      ).toBe(true);
    }

    const antigravityMcp = result.identification.assets.find((asset) => asset.relativePath.endsWith('antigravity/mcp_config.json'));
    expect(antigravityMcp).toMatchObject({ agentId: 'antigravity', kind: 'mcp', confidence: 'high' });

    const geminiSettings = result.identification.assets.find((asset) => asset.relativePath.endsWith('.gemini/settings.json'));
    expect(geminiSettings).toMatchObject({ agentId: 'gemini-cli', kind: 'configuration' });

    expect(JSON.stringify(result)).not.toContain(secret);
  });

  it('recognizes hook, subagent, and plugin core assets without touching credential files', async () => {
    const secret = 'NEVER_READ_AUTH_SECRET';
    const root = await fixture({
      'work/.claude/settings.json': JSON.stringify({
        permissions: { defaultMode: 'default' },
        hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: 'echo ok' }] }] },
      }),
      'work/.claude/hooks.json': JSON.stringify({ PostToolUse: [{ command: 'echo post' }] }),
      'work/.claude/agents/reviewer.md': '---\nname: reviewer\ndescription: Code reviewer\ntools: [Read, Grep]\n---\nReview safely.',
      'work/.claude/plugins/installed_plugins.json': JSON.stringify({ plugins: [{ name: 'safe-plugin', version: '1.0.0' }] }),
      'work/.opencode/opencode.json': JSON.stringify({
        model: 'demo',
        agent: { auditor: { description: 'Read-only auditor', mode: 'subagent' } },
      }),
      'work/.codex/auth.json': secret,
    });

    const result = await discoverDirectoryAssets(root);
    const kinds = new Set(result.identification.assets.map((asset) => asset.kind));
    expect(kinds.has('hook')).toBe(true);
    expect(kinds.has('subagent')).toBe(true);
    expect(kinds.has('plugin')).toBe(true);

    const claudeHooks = result.identification.assets.filter((asset) => asset.agentId === 'claude-code' && asset.kind === 'hook');
    expect(claudeHooks).toHaveLength(2);

    const mdSubagent = result.identification.assets.find((asset) => asset.relativePath.endsWith('agents/reviewer.md'));
    expect(mdSubagent).toMatchObject({ agentId: 'claude-code', kind: 'subagent', confidence: 'medium' });

    const opencodeSubagent = result.identification.assets.find((asset) => asset.agentId === 'opencode' && asset.kind === 'subagent');
    expect(opencodeSubagent).toMatchObject({ confidence: 'medium' });

    const pluginAsset = result.identification.assets.find((asset) => asset.kind === 'plugin');
    expect(pluginAsset).toMatchObject({ agentId: 'claude-code', confidence: 'medium' });

    expect(JSON.stringify(result)).not.toContain(secret);
  });

  it('integrates new agents seamlessly into registerDirectoryTargets ("添加目录")', async () => {
    const container = await fixture({
      'my-opencode/opencode.json': JSON.stringify({ model: 'local', mcp: { srv: { type: 'local' } } }),
      'work/.gemini/antigravity/mcp_config.json': JSON.stringify({ mcpServers: { agy: { command: 'node' } } }),
      'shared/.agents/skills/demo-skill/SKILL.md': '---\nname: demo-skill\ndescription: Demo\n---\nBody.',
      'fixtures/.windsurf/mcp_config.json': JSON.stringify({ mcpServers: { sample: { command: 'echo' } } }),
      'node_modules/pkg/.trae/mcp.json': JSON.stringify({ mcpServers: { dep: { command: 'echo' } } }),
    });

    const targets = await registerDirectoryTargets(container);
    const adapterIds = new Set(targets.map((target) => target.summary.adapterId));

    expect(adapterIds.has('opencode')).toBe(true);
    expect(adapterIds.has('antigravity')).toBe(true);
    expect(adapterIds.has('agent-skills-hub')).toBe(true);
    expect(adapterIds.has('windsurf')).toBe(false);
    expect(adapterIds.has('trae')).toBe(false);
  });

  it('builds 3-tier AI-BOM posture profile, filters noise, and renders terminal & Markdown reports', async () => {
    const root = await fixture({
      'team/.claude/settings.json': JSON.stringify({
        permissions: { defaultMode: 'default' },
        hooks: { PreToolUse: [{ command: 'echo hi' }] },
        mcpServers: { local: { command: 'node' } },
      }),
      'team/.claude/agents/sec.md': '---\nname: sec\ndescription: Security checker\n---\nCheck.',
      'team/.claude/plugins/installed_plugins.json': JSON.stringify({ plugins: [{ name: 'ext' }] }),
      'team/.claude/skills/helper/SKILL.md': '---\nname: helper\ndescription: Helper\n---\nDo.',
      'team/.claude/memory/state.sqlite': 'sqlite-placeholder',
      'team/.claude/package-lock.json': JSON.stringify({ lockfileVersion: 3 }),
      'fixtures/.openclaw/openclaw.json': JSON.stringify({ gateway: {} }),
      'team/.claude/.cache/settings.json': JSON.stringify({ permissions: {} }),
    });

    const discovered = await discoverDirectoryAssets(root);
    const profile = buildAssetPostureProfile(discovered);

    expect(assetExposureTier('hook')).toBe('tier1-execution');
    expect(assetExposureTier('subagent')).toBe('tier1-execution');
    expect(assetExposureTier('plugin')).toBe('tier2-instruction-extension');
    expect(assetExposureTier('memory')).toBe('tier3-data-supply-chain');

    expect(profile.schemaVersion).toBe('agentsec.asset-posture.v1');
    expect(profile.coverageStatus).toBe('completed');
    expect(profile.totals.recommendedScanTargets).toBe(1);
    expect(profile.totals.filteredNoiseAssets).toBeGreaterThanOrEqual(2);
    expect(profile.noiseBreakdown.example).toBeGreaterThanOrEqual(1);
    expect(profile.noiseBreakdown.background).toBeGreaterThanOrEqual(1);
    expect(profile.tierCounts['tier1-execution']).toBeGreaterThanOrEqual(4);
    expect(profile.tierCounts['tier2-instruction-extension']).toBeGreaterThanOrEqual(2);
    expect(profile.tierCounts['tier3-data-supply-chain']).toBeGreaterThanOrEqual(2);

    const recIds = new Set(profile.recommendations.map((rec) => rec.id));
    expect(recIds.has('review-execution-hooks-subagents')).toBe(true);
    expect(recIds.has('audit-mcp-servers')).toBe(true);
    expect(recIds.has('enable-osv-supply-chain')).toBe(true);
    expect(recIds.has('scan-installed-extensions')).toBe(true);
    expect(recIds.has('inspect-local-memory')).toBe(true);
    expect(recIds.has('noise-filtered-summary')).toBe(true);

    const terminal = formatAssetPostureTerminal(profile).join('\n');
    expect(terminal).toContain('【资产暴露面分级与扫描建议（AI-BOM 摘要）】');
    expect(terminal).toContain('一级 · 高敏执行层');
    expect(terminal).toContain('OSV.dev');

    const markdown = formatAssetPostureMarkdown(profile);
    expect(markdown).toContain('# AgentSec 静态安全扫描核心资产清册（AI-BOM）');
    expect(markdown).toContain('## 三、候选智能体实例清册');
    expect(markdown).toContain('Claude Code');
    expect(markdown).toContain('enableOsvSupplyChain');
  });
});
