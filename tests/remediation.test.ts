import { chmod, cp, lstat, mkdtemp, rm, symlink, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterEach, describe, expect, it } from 'vitest';

import type { InternalTarget } from '../src/worker/discovery';
import { RemediationStore } from '../src/worker/remediation';
import { scanTarget } from '../src/worker/scanner';

const fixtureRoot = fileURLToPath(new URL('../fixtures/openclaw-risky', import.meta.url));
const temporaryDirectories: string[] = [];

afterEach(async () => {
  await Promise.all(temporaryDirectories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

describe.skipIf(process.platform === 'win32')('safe remediation (POSIX permissions)', () => {
  it('tightens permissions and can roll the change back', async () => {
    const rootPath = await mkdtemp(path.join(tmpdir(), 'agentsec-fix-'));
    const dataPath = await mkdtemp(path.join(tmpdir(), 'agentsec-data-'));
    temporaryDirectories.push(rootPath, dataPath);
    await cp(fixtureRoot, rootPath, { recursive: true });
    const sensitivePath = path.join(rootPath, 'config.json');
    await chmod(sensitivePath, 0o644);
    const scanTargetValue: InternalTarget = {
      rootPath,
      summary: { id: 'fix-target', name: 'Fix Target', kind: 'Local Agent', status: 'ready' },
    };
    const scan = await scanTarget(scanTargetValue, () => undefined);
    const store = new RemediationStore(dataPath);
    await store.initialize();
    const plan = store.createPlan(scan);

    const applied = await store.apply(plan.id, scanTargetValue);
    expect(applied.status).toBe('applied');
    expect((await lstat(sensitivePath)).mode & 0o777).toBe(0o600);
    expect(store.list()).toHaveLength(1);

    const rolledBack = await store.rollback(applied.id, scanTargetValue);
    expect(rolledBack.status).toBe('rolled_back');
    expect((await lstat(sensitivePath)).mode & 0o777).toBe(0o644);
  });

  it('refuses a remediation target replaced by an escaping symbolic link', async () => {
    const rootPath = await mkdtemp(path.join(tmpdir(), 'agentsec-link-root-'));
    const dataPath = await mkdtemp(path.join(tmpdir(), 'agentsec-link-data-'));
    const outsidePath = await mkdtemp(path.join(tmpdir(), 'agentsec-link-outside-'));
    temporaryDirectories.push(rootPath, dataPath, outsidePath);
    await cp(fixtureRoot, rootPath, { recursive: true });
    const sensitivePath = path.join(rootPath, 'config.json');
    await chmod(sensitivePath, 0o644);
    const scanTargetValue: InternalTarget = {
      rootPath,
      summary: { id: 'link-target', name: 'Link Target', kind: 'Local Agent', status: 'ready' },
    };
    const scan = await scanTarget(scanTargetValue, () => undefined);
    const store = new RemediationStore(dataPath);
    const plan = store.createPlan(scan);
    const outsideFile = path.join(outsidePath, 'outside.json');
    await writeFile(outsideFile, '{}', { mode: 0o644 });
    await unlink(sensitivePath);
    await symlink(outsideFile, sensitivePath);

    const transaction = await store.apply(plan.id, scanTargetValue);

    expect(transaction.status).toBe('failed');
    expect((await lstat(outsideFile)).mode & 0o777).toBe(0o644);
  });
});
