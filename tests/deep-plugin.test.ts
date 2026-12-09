import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { ANALYZER_PLUGIN_SCHEMA_VERSION, runOptionalDeepPlugin } from '../src/worker/deep-plugin';

const temporaryDirectories: string[] = [];
const originalManifest = process.env.AGENTSEC_DEEP_PLUGIN_MANIFEST;

afterEach(async () => {
  if (originalManifest === undefined) delete process.env.AGENTSEC_DEEP_PLUGIN_MANIFEST;
  else process.env.AGENTSEC_DEEP_PLUGIN_MANIFEST = originalManifest;
  await Promise.all(temporaryDirectories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

describe('deep analyzer plugin boundary', () => {
  it('reports an explicit skipped state when no plugin is installed', async () => {
    delete process.env.AGENTSEC_DEEP_PLUGIN_MANIFEST;
    const result = await runOptionalDeepPlugin('/tmp');
    expect(result.status).toBe('skipped');
    expect(result.reason).toContain('未配置');
  });

  it('rejects unsigned or incorrectly signed plugins before execution', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'agentsec-plugin-'));
    temporaryDirectories.push(root);
    await writeFile(path.join(root, 'plugin.cjs'), 'process.stdout.write("should-not-run")');
    const manifestPath = path.join(root, 'manifest.json');
    await writeFile(manifestPath, JSON.stringify({
      schemaVersion: ANALYZER_PLUGIN_SCHEMA_VERSION,
      id: 'test.deep',
      version: '1.0.0',
      runtime: 'node',
      entrypoint: 'plugin.cjs',
      entrypointSha256: '0'.repeat(64),
      capabilities: ['skill-yara'],
      timeoutMs: 5_000,
      signature: Buffer.alloc(64, 1).toString('base64'),
    }));
    process.env.AGENTSEC_DEEP_PLUGIN_MANIFEST = manifestPath;

    const result = await runOptionalDeepPlugin(root);
    expect(result.status).toBe('degraded');
    expect(result.reason).toContain('签名无效');
  });

  it('rejects manifest entrypoint traversal', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'agentsec-plugin-path-'));
    temporaryDirectories.push(root);
    const manifestPath = path.join(root, 'manifest.json');
    await writeFile(manifestPath, JSON.stringify({
      schemaVersion: ANALYZER_PLUGIN_SCHEMA_VERSION,
      id: 'test.deep',
      version: '1.0.0',
      runtime: 'native',
      entrypoint: '../outside',
      entrypointSha256: '0'.repeat(64),
      capabilities: ['skill-yara'],
      timeoutMs: 5_000,
      signature: Buffer.alloc(64, 1).toString('base64'),
    }));
    process.env.AGENTSEC_DEEP_PLUGIN_MANIFEST = manifestPath;

    const result = await runOptionalDeepPlugin(root);
    expect(result.status).toBe('degraded');
    expect(result.reason).toMatch(/Invalid input|invalid/i);
  });
});
