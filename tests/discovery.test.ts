import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import {
  agentAdapterIds,
  discoverTargets,
  registerDirectoryTargets,
  registerManualSingleTarget,
  registerTarget,
} from '../src/worker/discovery';

const temporaryDirectories: string[] = [];
const originalRoot = process.env.AGENTSEC_SCAN_ROOT;
const originalProjectRoots = process.env.AGENTSEC_PROJECT_ROOTS;

afterEach(async () => {
  if (originalRoot === undefined) delete process.env.AGENTSEC_SCAN_ROOT;
  else process.env.AGENTSEC_SCAN_ROOT = originalRoot;
  if (originalProjectRoots === undefined) delete process.env.AGENTSEC_PROJECT_ROOTS;
  else process.env.AGENTSEC_PROJECT_ROOTS = originalProjectRoots;
  await Promise.all(temporaryDirectories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

describe('agent adapter discovery', () => {
  it('identifies OpenClaw and records its configured version', async () => {
    const parent = await mkdtemp(path.join(tmpdir(), 'agentsec-adapter-'));
    temporaryDirectories.push(parent);
    const root = path.join(parent, '.openclaw');
    await mkdir(root);
    await writeFile(path.join(root, 'openclaw.json'), JSON.stringify({ version: '2026.8.1' }));

    const target = await registerTarget(root);
    expect(target.summary).toMatchObject({
      name: 'OpenClaw', kind: 'OpenClaw Agent', adapterId: 'openclaw', detectedVersion: '2026.8.1', status: 'ready',
    });
  });

  it('uses configured target roots and does not invent absent installations', async () => {
    const parent = await mkdtemp(path.join(tmpdir(), 'agentsec-discover-'));
    temporaryDirectories.push(parent);
    const cursor = path.join(parent, '.cursor');
    await mkdir(cursor);
    process.env.AGENTSEC_SCAN_ROOT = [cursor, path.join(parent, 'missing')].join(path.delimiter);

    const targets = await discoverTargets();
    expect(targets).toHaveLength(1);
    expect(targets[0]?.summary.adapterId).toBe('cursor');
    expect(agentAdapterIds()).toEqual(expect.arrayContaining([
      'openclaw', 'claude-desktop', 'claude-code', 'codex', 'antigravity', 'gemini-cli',
      'cursor', 'windsurf', 'trae', 'qoder', 'workbuddy', 'codebuddy', 'github-copilot',
      'vscode-agent-host', 'cherry-studio', 'agent-skills-hub', 'generic',
    ]));
  });

  it('identifies Codex, Windows Claude Desktop, Antigravity, WorkBuddy, Qoder and Trae installations', async () => {
    const parent = await mkdtemp(path.join(tmpdir(), 'agentsec-multi-adapter-'));
    temporaryDirectories.push(parent);

    const codexRoot = path.join(parent, '.codex');
    await mkdir(codexRoot, { recursive: true });
    await writeFile(path.join(codexRoot, 'version.json'), JSON.stringify({ latest_version: '0.147.0' }));

    const winClaudeDesktop = path.join(parent, 'Roaming', 'Claude');
    await mkdir(winClaudeDesktop, { recursive: true });

    const antigravityRoot = path.join(parent, '.gemini', 'antigravity');
    await mkdir(antigravityRoot, { recursive: true });

    const workbuddyRoot = path.join(parent, '.workbuddy');
    await mkdir(workbuddyRoot, { recursive: true });
    await writeFile(path.join(workbuddyRoot, 'last-launch.json'), JSON.stringify({ version: '5.12.3' }));

    const qoderRoot = path.join(parent, '.qoder-cn');
    await mkdir(qoderRoot, { recursive: true });

    const traeRoot = path.join(parent, '.trae-cn');
    await mkdir(traeRoot, { recursive: true });

    expect((await registerTarget(codexRoot)).summary).toMatchObject({
      name: 'OpenAI Codex', adapterId: 'codex', detectedVersion: '0.147.0',
    });
    expect((await registerTarget(winClaudeDesktop)).summary).toMatchObject({
      name: 'Claude Desktop', adapterId: 'claude-desktop',
    });
    expect((await registerTarget(antigravityRoot)).summary).toMatchObject({
      name: 'Google Antigravity', adapterId: 'antigravity',
    });
    expect((await registerTarget(workbuddyRoot)).summary).toMatchObject({
      name: 'WorkBuddy', adapterId: 'workbuddy', detectedVersion: '5.12.3',
    });
    expect((await registerTarget(qoderRoot)).summary).toMatchObject({
      name: 'Qoder', adapterId: 'qoder',
    });
    expect((await registerTarget(traeRoot)).summary).toMatchObject({
      name: 'Trae', adapterId: 'trae',
    });
  });

  it('auto-discovers project workspaces containing project-level agent instructions and ignores plain repos', async () => {
    const parent = await mkdtemp(path.join(tmpdir(), 'agentsec-proj-discover-'));
    temporaryDirectories.push(parent);

    const hostDir = path.join(parent, '.cursor');
    await mkdir(hostDir, { recursive: true });

    const repoWithAgentCfg = path.join(parent, 'my-agent-repo');
    await mkdir(path.join(repoWithAgentCfg, '.github'), { recursive: true });
    await writeFile(path.join(repoWithAgentCfg, '.github', 'copilot-instructions.md'), '# Rules\nUse strict types.\n', 'utf8');

    const plainRepo = path.join(parent, 'plain-library');
    await mkdir(plainRepo, { recursive: true });
    await writeFile(path.join(plainRepo, 'README.md'), '# Plain Library\n', 'utf8');

    process.env.AGENTSEC_SCAN_ROOT = hostDir;
    process.env.AGENTSEC_PROJECT_ROOTS = [repoWithAgentCfg, plainRepo].join(path.delimiter);

    const targets = await discoverTargets();
    const projectTarget = targets.find((t) => t.summary.adapterId === 'project-workspace');
    expect(projectTarget).toBeDefined();
    expect(projectTarget?.summary.kind).toBe('Project Workspace');
    expect(projectTarget?.summary.name).toContain('项目 ·');
    expect(targets.some((t) => t.rootPath.endsWith('plain-library'))).toBe(false);
  });

  it('does not auto-import arbitrary project workspaces when AGENTSEC_PROJECT_ROOTS is unset', async () => {
    const parent = await mkdtemp(path.join(tmpdir(), 'agentsec-no-auto-proj-'));
    temporaryDirectories.push(parent);
    const hostDir = path.join(parent, '.cursor');
    await mkdir(hostDir, { recursive: true });

    process.env.AGENTSEC_SCAN_ROOT = hostDir;
    delete process.env.AGENTSEC_PROJECT_ROOTS;

    const targets = await discoverTargets();
    expect(targets.some((t) => t.summary.adapterId === 'project-workspace')).toBe(false);
  });

  it('uses asset-discovery to identify non-standard/portable single agent directories', async () => {
    const parent = await mkdtemp(path.join(tmpdir(), 'agentsec-portable-'));
    temporaryDirectories.push(parent);

    const portableCodex = path.join(parent, 'my-codex-box');
    await mkdir(portableCodex, { recursive: true });
    await writeFile(
      path.join(portableCodex, 'config.toml'),
      'model = "o4-mini"\napproval_policy = "on-request"\nsandbox_mode = "workspace-write"\n',
      'utf8',
    );

    const portableOpenClaw = path.join(parent, 'openclaw-backup');
    await mkdir(portableOpenClaw, { recursive: true });
    await writeFile(
      path.join(portableOpenClaw, 'openclaw.json'),
      JSON.stringify({ version: '2026.9.0', gateway: { bind: '127.0.0.1' } }),
      'utf8',
    );

    const codexTargets = await registerDirectoryTargets(portableCodex);
    expect(codexTargets).toHaveLength(1);
    expect(codexTargets[0]?.summary).toMatchObject({
      adapterId: 'codex',
      name: 'OpenAI Codex (my-codex-box)',
      kind: '编程智能体',
    });

    const singleRestored = await registerManualSingleTarget(portableOpenClaw);
    expect(singleRestored.summary).toMatchObject({
      adapterId: 'openclaw',
      name: 'OpenClaw (openclaw-backup)',
      detectedVersion: '2026.9.0',
    });
  });

  it('discovers multiple real agent instances inside a parent folder while excluding fixtures, node_modules, and cache', async () => {
    const container = await mkdtemp(path.join(tmpdir(), 'agentsec-multi-inst-'));
    temporaryDirectories.push(container);

    // 1. Real Claude Code instance under work/.claude
    const claudeDir = path.join(container, 'work', '.claude');
    await mkdir(claudeDir, { recursive: true });
    await writeFile(path.join(claudeDir, 'settings.json'), JSON.stringify({ permissions: { defaultMode: 'default' } }), 'utf8');

    // 2. Real Codex instance under personal/.codex
    const codexDir = path.join(container, 'personal', '.codex');
    await mkdir(codexDir, { recursive: true });
    await writeFile(path.join(codexDir, 'config.toml'), 'approval_policy = "on-request"\nsandbox_mode = "read-only"\n', 'utf8');

    // 2b. Real Cursor instance containing only hooks.json (PR #5 v2 hook asset kind)
    const cursorHookDir = path.join(container, 'hooks-only', '.cursor');
    await mkdir(cursorHookDir, { recursive: true });
    await writeFile(path.join(cursorHookDir, 'hooks.json'), JSON.stringify({ PreToolUse: [{ command: 'echo check' }] }), 'utf8');

    // 3. Noise directories that must be filtered out: fixtures, node_modules, .cache
    await mkdir(path.join(container, 'fixtures', '.openclaw'), { recursive: true });
    await writeFile(path.join(container, 'fixtures', '.openclaw', 'openclaw.json'), JSON.stringify({ gateway: {} }), 'utf8');
    await mkdir(path.join(container, 'node_modules', 'demo', '.cursor'), { recursive: true });
    await writeFile(path.join(container, 'node_modules', 'demo', '.cursor', 'mcp.json'), JSON.stringify({ mcpServers: {} }), 'utf8');
    await mkdir(path.join(container, 'work', '.claude', '.cache'), { recursive: true });
    await writeFile(path.join(container, 'work', '.claude', '.cache', 'settings.json'), JSON.stringify({}), 'utf8');

    const discovered = await registerDirectoryTargets(container);
    expect(discovered).toHaveLength(3);
    const byAdapter = new Map(discovered.map((t) => [t.summary.adapterId, t]));
    expect(byAdapter.get('claude-code')?.summary.name).toBe('Claude Code (work)');
    expect(byAdapter.get('codex')?.summary.name).toBe('OpenAI Codex (personal)');
    expect(byAdapter.get('cursor')?.summary.name).toBe('Cursor (hooks-only)');
    expect(byAdapter.has('openclaw')).toBe(false);
    expect(discovered.every((t) => !t.rootPath.includes('node_modules') && !t.rootPath.includes('fixtures'))).toBe(true);
  });

  it('keeps ordinary source code repositories as a single workspace target instead of splitting nested agent folders', async () => {
    const repo = await mkdtemp(path.join(tmpdir(), 'agentsec-src-repo-'));
    temporaryDirectories.push(repo);

    await writeFile(path.join(repo, 'package.json'), JSON.stringify({ name: 'demo-app', version: '1.0.0' }), 'utf8');
    await mkdir(path.join(repo, '.claude'), { recursive: true });
    await writeFile(path.join(repo, '.claude', 'settings.json'), JSON.stringify({ permissions: { defaultMode: 'default' } }), 'utf8');

    const registered = await registerDirectoryTargets(repo);
    expect(registered).toHaveLength(1);
    expect(registered[0]?.summary.adapterId).toBe('project-workspace');
    expect(registered[0]?.summary.kind).toBe('Project Workspace');
  });

  it('falls back cleanly to a generic target for an empty custom directory', async () => {
    const emptyDir = await mkdtemp(path.join(tmpdir(), 'agentsec-empty-custom-'));
    temporaryDirectories.push(emptyDir);

    const registered = await registerDirectoryTargets(emptyDir);
    expect(registered).toHaveLength(1);
    expect(registered[0]?.summary.adapterId).toBe('generic');
  });
});
