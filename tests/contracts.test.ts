import { cp, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterEach, describe, expect, it } from 'vitest';

import { WORKER_SCHEMA_VERSION } from '../src/shared/contracts';
import { workerMessageSchema, workerRequestSchema } from '../src/shared/schemas';
import type { InternalTarget } from '../src/worker/discovery';
import { scanTarget } from '../src/worker/scanner';

const fixtureRoot = fileURLToPath(new URL('../fixtures/openclaw-safe', import.meta.url));
const temporaryDirectories: string[] = [];

afterEach(async () => {
  await Promise.all(temporaryDirectories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

describe('versioned worker contract', () => {
  it('accepts a complete scan response produced by the worker', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'agentsec-contract-'));
    temporaryDirectories.push(root);
    await cp(fixtureRoot, root, { recursive: true });
    const target: InternalTarget = {
      rootPath: root,
      summary: { id: 'contract-target', name: 'Contract Target', kind: 'Local Agent', status: 'ready' },
    };
    const result = await scanTarget(target, () => undefined);

    expect(workerMessageSchema.parse({
      schemaVersion: WORKER_SCHEMA_VERSION,
      type: 'response',
      requestId: 'request-1',
      ok: true,
      payload: result,
    })).toBeTruthy();
  });

  it('rejects requests without the current schema version', () => {
    expect(() => workerRequestSchema.parse({ requestId: 'request-1', operation: 'discover' })).toThrow();
    expect(workerRequestSchema.parse({
      schemaVersion: WORKER_SCHEMA_VERSION,
      requestId: 'request-1',
      operation: 'discover',
    })).toBeTruthy();
  });

  it('rejects malformed success payloads instead of trusting worker output', () => {
    expect(() => workerMessageSchema.parse({
      schemaVersion: WORKER_SCHEMA_VERSION,
      type: 'response',
      requestId: 'request-1',
      ok: true,
      payload: { id: 'fake-scan', findings: [] },
    })).toThrow();
  });
});
