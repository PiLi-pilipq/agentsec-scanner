import { existsSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { createInterface } from 'node:readline';

import type {
  DesktopEvent,
  WorkerMessage,
  WorkerPayload,
  WorkerRequest,
  WorkerRequestInput,
} from '../shared/contracts';
import { WORKER_SCHEMA_VERSION } from '../shared/contracts';
import { workerMessageSchema } from '../shared/schemas';

interface PendingRequest {
  resolve: (payload: WorkerPayload) => void;
  reject: (error: Error) => void;
  timeout: NodeJS.Timeout;
}

export class WorkerClient {
  private process: ChildProcessWithoutNullStreams | undefined;
  private readonly pending = new Map<string, PendingRequest>();

  public constructor(
    private readonly workerPath: string,
    private readonly dataDirectory: string,
    private readonly emitEvent: (event: DesktopEvent) => void,
    private readonly deepPluginManifestPath?: string,
  ) {}

  public async request<T extends WorkerPayload>(
    request: WorkerRequestInput,
    timeoutMs = 120_000,
  ): Promise<T> {
    const worker = this.ensureStarted();
    const requestId = randomUUID();
    const message = { ...request, requestId, schemaVersion: WORKER_SCHEMA_VERSION } as WorkerRequest;
    return new Promise<T>((resolve, reject) => {
      const timeout = setTimeout(() => {
        this.terminate(new Error('本地扫描超时，工作进程已终止。'));
      }, timeoutMs);
      this.pending.set(requestId, {
        resolve: (payload) => resolve(payload as T),
        reject,
        timeout,
      });
      worker.stdin.write(`${JSON.stringify(message)}\n`);
    });
  }

  public stop(reason = '本地扫描进程已停止。'): void {
    this.terminate(new Error(reason));
  }

  private terminate(error: Error): void {
    const child = this.process;
    this.process = undefined;
    for (const pending of this.pending.values()) {
      clearTimeout(pending.timeout);
      pending.reject(error);
    }
    this.pending.clear();
    if (!child || child.killed) return;
    child.kill('SIGTERM');
    const hardKill = setTimeout(() => {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    }, 1_500);
    hardKill.unref();
  }

  private ensureStarted(): ChildProcessWithoutNullStreams {
    if (this.process && !this.process.killed) return this.process;
    const configuredPlugin = process.env.AGENTSEC_DEEP_PLUGIN_MANIFEST
      ?? (this.deepPluginManifestPath && existsSync(this.deepPluginManifestPath) ? this.deepPluginManifestPath : undefined);
    const child = spawn(process.execPath, [this.workerPath], {
      env: {
        ...process.env,
        ELECTRON_RUN_AS_NODE: '1',
        AGENTSEC_DATA_DIR: this.dataDirectory,
        ...(configuredPlugin ? { AGENTSEC_DEEP_PLUGIN_MANIFEST: configuredPlugin } : {}),
      },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    this.process = child;
    const lines = createInterface({ input: child.stdout, crlfDelay: Infinity });
    lines.on('line', (line) => this.receive(line));
    child.stderr.on('data', (chunk: Buffer) => {
      console.error(`[scanner-worker] ${chunk.toString('utf8').trim()}`);
    });
    child.on('exit', () => {
      if (this.process !== child) return;
      this.process = undefined;
      for (const pending of this.pending.values()) {
        clearTimeout(pending.timeout);
        pending.reject(new Error('本地扫描进程已意外退出。'));
      }
      this.pending.clear();
    });
    return child;
  }

  private receive(line: string): void {
    let message: WorkerMessage;
    try {
      message = workerMessageSchema.parse(JSON.parse(line)) as WorkerMessage;
    } catch {
      console.error('[scanner-worker] Ignored malformed or incompatible JSONL response.');
      return;
    }
    if (message.type === 'event') {
      this.emitEvent(message.event);
      return;
    }
    const pending = this.pending.get(message.requestId);
    if (!pending) return;
    clearTimeout(pending.timeout);
    this.pending.delete(message.requestId);
    if (message.ok) pending.resolve(message.payload);
    else pending.reject(new Error(message.error));
  }
}
