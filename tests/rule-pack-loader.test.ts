import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import {
  RULE_PACK_SCHEMA_VERSION,
  canonicalRulePackManifest,
  loadRulePack,
} from '../src/worker/rule-pack-loader';

const temporaryDirectories: string[] = [];

afterEach(async () => {
  await Promise.all(temporaryDirectories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

const createSignedPack = async (): Promise<{
  directory: string;
  manifestPath: string;
  publicKey: string;
  manifest: Record<string, unknown>;
}> => {
  const directory = await mkdtemp(path.join(tmpdir(), 'agentsec-rule-pack-'));
  temporaryDirectories.push(directory);
  const pack = {
    schemaVersion: RULE_PACK_SCHEMA_VERSION,
    id: 'agentsec-test-overlay',
    version: '2026.08.test.1',
    mode: 'overlay',
    rules: [{
      id: 'OVERLAY_TEST_RULE',
      scope: 'skill',
      severity: 'medium',
      category: 'skill',
      title: 'Signed overlay rule',
      explanation: 'Test explanation',
      recommendation: 'Test recommendation',
      patterns: [{ source: 'signed-overlay-marker', flags: 'i' }],
      evidence: 'Signed rule matched.',
    }],
  };
  const rawPack = JSON.stringify(pack);
  await writeFile(path.join(directory, 'rules.json'), rawPack);
  const manifest: Record<string, unknown> = {
    schemaVersion: RULE_PACK_SCHEMA_VERSION,
    id: pack.id,
    version: pack.version,
    packFile: 'rules.json',
    packSha256: createHash('sha256').update(rawPack).digest('hex'),
    channel: 'stable',
    rolloutPercent: 100,
    issuedAt: '2026-08-11T00:00:00.000Z',
  };
  const keys = generateKeyPairSync('ed25519');
  manifest.signature = sign(null, canonicalRulePackManifest(manifest), keys.privateKey).toString('base64');
  const manifestPath = path.join(directory, 'manifest.json');
  await writeFile(manifestPath, JSON.stringify(manifest));
  return {
    directory,
    manifestPath,
    publicKey: keys.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    manifest,
  };
};

describe('signed rule pack loader', () => {
  it('loads a signed overlay and persists it as the last-known-good version', async () => {
    const signed = await createSignedPack();
    const dataDirectory = path.join(signed.directory, 'state');
    const loaded = await loadRulePack({
      manifestPath: signed.manifestPath,
      dataDirectory,
      publicKey: signed.publicKey,
      installationId: 'test-installation',
    });

    expect(loaded.source).toBe('signed');
    expect(loaded.version).toBe('2026.08.test.1');
    expect(loaded.rules.some((rule) => rule.id === 'OVERLAY_TEST_RULE')).toBe(true);

    await writeFile(signed.manifestPath, JSON.stringify({ ...signed.manifest, signature: 'x'.repeat(88) }));
    const fallback = await loadRulePack({
      manifestPath: signed.manifestPath,
      dataDirectory,
      publicKey: signed.publicKey,
      installationId: 'test-installation',
    });
    expect(fallback.source).toBe('last-known-good');
    expect(fallback.status).toBe('degraded');
    expect(fallback.reason).toContain('已回退到最近可信版本');
    expect(fallback.rules.some((rule) => rule.id === 'OVERLAY_TEST_RULE')).toBe(true);
  });

  it('rejects an invalid pack and safely retains the built-in rules', async () => {
    const signed = await createSignedPack();
    await writeFile(signed.manifestPath, JSON.stringify({ ...signed.manifest, packSha256: '0'.repeat(64) }));
    const loaded = await loadRulePack({
      manifestPath: signed.manifestPath,
      publicKey: signed.publicKey,
    });

    expect(loaded.source).toBe('builtin');
    expect(loaded.status).toBe('degraded');
    expect(loaded.rules.some((rule) => rule.id === 'PROMPT_INJECTION_IGNORE_INSTRUCTIONS')).toBe(true);
  });
});
