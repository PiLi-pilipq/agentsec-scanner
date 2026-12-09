import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import type { RemediationTransaction } from '../src/shared/contracts';
import { WorkerClient } from '../src/main/worker-client';

const temporaryDirectories: string[] = [];
const clients: WorkerClient[] = [];

const fakeWorker = async (): Promise<{ workerPath: string; dataPath: string }> => {
  const root = await mkdtemp(path.join(tmpdir(), 'agentsec-worker-client-'));
  temporaryDirectories.push(root);
  const dataPath = path.join(root, 'data');
  await mkdir(dataPath);
  const workerPath = path.join(root, 'worker.cjs');
  await writeFile(workerPath, `
const readline = require('node:readline');
const input = readline.createInterface({ input: process.stdin });
input.on('line', (line) => {
  const request = JSON.parse(line);
  if (request.operation !== 'history') return;
  process.stdout.write(JSON.stringify({
    schemaVersion: 'agentsec.worker.v1', type: 'response', requestId: request.requestId, ok: true, payload: []
  }) + '\\n');
});
`);
  return { workerPath, dataPath };
};

afterEach(async () => {
  clients.splice(0).forEach((client) => client.stop());
  await Promise.all(temporaryDirectories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

describe('worker lifecycle', () => {
  it('terminates an active scan on cancellation and can start a fresh worker', async () => {
    const fixture = await fakeWorker();
    const client = new WorkerClient(fixture.workerPath, fixture.dataPath, () => undefined);
    clients.push(client);
    const pending = client.request({ operation: 'discover' }, 5_000);

    client.stop('扫描已取消。');

    await expect(pending).rejects.toThrow('扫描已取消');
    await expect(client.request<RemediationTransaction[]>({ operation: 'history' }, 1_000)).resolves.toEqual([]);
  });

  it('kills a timed-out worker and recovers on the next request', async () => {
    const fixture = await fakeWorker();
    const client = new WorkerClient(fixture.workerPath, fixture.dataPath, () => undefined);
    clients.push(client);

    await expect(client.request({ operation: 'discover' }, 30)).rejects.toThrow('超时');
    await expect(client.request<RemediationTransaction[]>({ operation: 'history' }, 1_000)).resolves.toEqual([]);
  });
});
