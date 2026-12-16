import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { agentAdapterIds, discoverTargets, registerTarget } from '../src/worker/discovery';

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
});
