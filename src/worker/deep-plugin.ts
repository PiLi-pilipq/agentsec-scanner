import { createHash, randomUUID, verify } from 'node:crypto';
import { lstat, readFile, realpath } from 'node:fs/promises';
import path from 'node:path';
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { createInterface } from 'node:readline';

import { z } from 'zod';

import type { AnalyzerStatus, Fixability, ScanCategory, Severity } from '../shared/contracts';

export const ANALYZER_PLUGIN_SCHEMA_VERSION = 'agentsec.analyzer.v1' as const;
const MAX_PLUGIN_OUTPUT_BYTES = 10 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 120_000;

// Release builds must replace this trust root through the controlled signing process.
// The matching private key is intentionally not present in this repository.
const ANALYZER_SIGNING_PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAnVXmBS7Qhj7ECdm2h/V4RqjeL7vAdWRsGoU6VNE530Y=
-----END PUBLIC KEY-----`;

declare const __AGENTSEC_BUILD_ANALYZER_PUBKEY__: string | undefined;

const trustedPublicKeys = (): string[] => {
  const keys = [ANALYZER_SIGNING_PUBLIC_KEY];
  if (typeof __AGENTSEC_BUILD_ANALYZER_PUBKEY__ === 'string' && __AGENTSEC_BUILD_ANALYZER_PUBKEY__.includes('BEGIN PUBLIC KEY')) {
    keys.push(__AGENTSEC_BUILD_ANALYZER_PUBKEY__);
  }
  return keys;
};

const relativeEntrySchema = z.string().min(1).max(500).refine((value) => !path.isAbsolute(value) && !value.split(/[\\/]/).includes('..'));

const manifestSchema = z.object({
  schemaVersion: z.literal(ANALYZER_PLUGIN_SCHEMA_VERSION),
  id: z.string().regex(/^[a-z0-9][a-z0-9._-]{1,79}$/),
  version: z.string().min(1).max(80),
  runtime: z.enum(['node', 'native', 'python']),
  entrypoint: relativeEntrySchema,
  runtimePath: relativeEntrySchema.optional(),
  entrypointSha256: z.string().regex(/^[a-f0-9]{64}$/),
  capabilities: z.array(z.enum(['skill-yara', 'skill-ast', 'skill-dataflow', 'skill-archive', 'mcp-yara', 'mcp-behavioral', 'memory-behavioral'])).min(1),
  timeoutMs: z.number().int().min(1_000).max(600_000).default(DEFAULT_TIMEOUT_MS),
  signature: z.string().min(40).max(500),
});

const pluginFindingSchema = z.object({
  ruleId: z.string().min(1).max(160),
  severity: z.enum(['high', 'medium', 'low']),
  category: z.enum(['configuration', 'skill', 'mcp', 'memory', 'secret']),
  title: z.string().min(1).max(240),
  explanation: z.string().min(1).max(2_000),
  recommendation: z.string().min(1).max(2_000),
  relativePath: z.string().max(2_048),
  selector: z.string().max(512).optional(),
  summary: z.string().min(1).max(2_000),
  fixability: z.enum(['manual', 'none']).default('manual'),
});

const pluginOutputSchema = z.object({
  schemaVersion: z.literal(ANALYZER_PLUGIN_SCHEMA_VERSION),
  status: z.enum(['completed', 'degraded']),
  objectsDiscovered: z.number().int().nonnegative(),
  objectsScanned: z.number().int().nonnegative(),
  findings: z.array(pluginFindingSchema).max(100_000),
  reason: z.string().max(2_000).optional(),
});

type PluginManifest = z.infer<typeof manifestSchema>;

export interface DeepPluginFinding {
  ruleId: string;
  severity: Severity;
  category: ScanCategory;
  title: string;
  explanation: string;
  recommendation: string;
  relativePath: string;
  selector?: string;
  summary: string;
  fixability: Exclude<Fixability, 'safe'>;
}

export interface DeepPluginResult {
  status: AnalyzerStatus;
  objectsDiscovered: number;
  objectsScanned: number;
  findings: DeepPluginFinding[];
  reason?: string;
  pluginId?: string;
  pluginVersion?: string;
}

const canonicalManifest = (manifest: PluginManifest): Buffer => Buffer.from(JSON.stringify({
  schemaVersion: manifest.schemaVersion,
  id: manifest.id,
  version: manifest.version,
  runtime: manifest.runtime,
  entrypoint: manifest.entrypoint,
  ...(manifest.runtimePath ? { runtimePath: manifest.runtimePath } : {}),
  entrypointSha256: manifest.entrypointSha256,
  capabilities: manifest.capabilities,
  timeoutMs: manifest.timeoutMs,
}), 'utf8');

const containedPath = async (root: string, relativePath: string): Promise<string> => {
  const candidate = await realpath(path.join(root, relativePath));
  const normalizedRoot = root.endsWith(path.sep) ? root : `${root}${path.sep}`;
  if (candidate !== root && !candidate.startsWith(normalizedRoot)) throw new Error('分析插件路径越过插件目录。');
  const stats = await lstat(candidate);
  if (!stats.isFile() || stats.isSymbolicLink()) throw new Error('分析插件入口不是普通文件。');
  return candidate;
};

const validateRelativeFindingPath = (targetRoot: string, relativePath: string): string => {
  if (path.isAbsolute(relativePath) || relativePath.split(/[\\/]/).includes('..')) throw new Error('分析插件返回了越界证据路径。');
  const resolved = path.resolve(targetRoot, relativePath);
  const normalizedRoot = targetRoot.endsWith(path.sep) ? targetRoot : `${targetRoot}${path.sep}`;
  if (resolved !== targetRoot && !resolved.startsWith(normalizedRoot)) throw new Error('分析插件返回了目标范围之外的证据。');
  return relativePath.split(path.sep).join('/');
};

const unavailable = (reason: string): DeepPluginResult => ({
  status: 'skipped', objectsDiscovered: 0, objectsScanned: 0, findings: [], reason,
});

const execute = async (
  command: string,
  args: string[],
  input: object,
  timeoutMs: number,
  runAsNode = false,
): Promise<string> => new Promise((resolve, reject) => {
  const child = spawn(command, args, {
    shell: false,
    stdio: ['pipe', 'pipe', 'pipe'],
    env: {
      LANG: process.env.LANG ?? 'C.UTF-8',
      LC_ALL: process.env.LC_ALL ?? 'C.UTF-8',
      TMPDIR: process.env.TMPDIR ?? process.env.TEMP ?? '/tmp',
      ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
      ...(runAsNode ? { ELECTRON_RUN_AS_NODE: '1' } : {}),
      AGENTSEC_ANALYZER_PLUGIN: '1',
    },
  });
  const stdout: Buffer[] = [];
  const stderr: Buffer[] = [];
  let outputBytes = 0;
  let settled = false;
  const finish = (error?: Error, output?: string): void => {
    if (settled) return;
    settled = true;
    clearTimeout(timeout);
    if (error) reject(error);
    else resolve(output ?? '');
  };
  const timeout = setTimeout(() => {
    child.kill('SIGKILL');
    finish(new Error('深度分析插件执行超时。'));
  }, timeoutMs);
  child.stdout.on('data', (chunk: Buffer) => {
    outputBytes += chunk.length;
    if (outputBytes > MAX_PLUGIN_OUTPUT_BYTES) {
      child.kill('SIGKILL');
      finish(new Error('深度分析插件输出超过限制。'));
      return;
    }
    stdout.push(chunk);
  });
  child.stderr.on('data', (chunk: Buffer) => {
    if (stderr.reduce((total, item) => total + item.length, 0) < 64 * 1024) stderr.push(chunk);
  });
  child.once('error', (error) => finish(error));
  child.once('exit', (code, signal) => {
    if (code !== 0) {
      const diagnostic = Buffer.concat(stderr).toString('utf8').trim().slice(0, 1_000);
      finish(new Error(`深度分析插件异常退出（${signal ?? code ?? 'unknown'}）${diagnostic ? `：${diagnostic}` : ''}`));
      return;
    }
    finish(undefined, Buffer.concat(stdout).toString('utf8'));
  });
  child.stdin.end(`${JSON.stringify(input)}\n`);
});

interface VerifiedPluginDescriptor {
  cacheKey: string;
  manifest: PluginManifest;
  command: string;
  args: string[];
  runAsNode: boolean;
}

interface PendingDaemonCall {
  resolve: (output: unknown) => void;
  reject: (error: Error) => void;
  timeout: NodeJS.Timeout;
}

let cachedVerifiedPlugin: VerifiedPluginDescriptor | null = null;

class PersistentPluginDaemon {
  private child: ChildProcessWithoutNullStreams | null = null;
  private activeCacheKey = '';
  private readonly pending = new Map<string, PendingDaemonCall>();
  private cleanupRegistered = false;

  public async call(
    descriptor: VerifiedPluginDescriptor,
    input: object,
    timeoutMs: number,
  ): Promise<unknown> {
    if (this.activeCacheKey !== descriptor.cacheKey) {
      this.shutdown();
    }
    const child = this.ensureStarted(descriptor);
    const id = randomUUID();
    return new Promise<unknown>((resolve, reject) => {
      const timeout = setTimeout(() => {
        this.pending.delete(id);
        this.shutdown(new Error('深度分析插件执行超时。'));
        reject(new Error('深度分析插件执行超时。'));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timeout });
      child.stdin.write(`${JSON.stringify({ id, input })}\n`);
    });
  }

  public shutdown(reason = new Error('深度分析插件已停止。')): void {
    const child = this.child;
    this.child = null;
    this.activeCacheKey = '';
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timeout);
      entry.reject(reason);
      this.pending.delete(id);
    }
    if (child && !child.killed) {
      try { child.stdin.end(); } catch { /* ignore */ }
      try { child.kill('SIGTERM'); } catch { /* ignore */ }
    }
  }

  private ensureStarted(descriptor: VerifiedPluginDescriptor): ChildProcessWithoutNullStreams {
    if (this.child && !this.child.killed && this.child.exitCode === null) {
      return this.child;
    }
    const child = spawn(descriptor.command, [...descriptor.args, '--persistent'], {
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
      env: {
        LANG: process.env.LANG ?? 'C.UTF-8',
        LC_ALL: process.env.LC_ALL ?? 'C.UTF-8',
        TMPDIR: process.env.TMPDIR ?? process.env.TEMP ?? '/tmp',
        ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
        ...(descriptor.runAsNode ? { ELECTRON_RUN_AS_NODE: '1' } : {}),
        AGENTSEC_ANALYZER_PLUGIN: '1',
        AGENTSEC_ANALYZER_PERSISTENT: '1',
      },
    });
    this.child = child;
    this.activeCacheKey = descriptor.cacheKey;

    if (!this.cleanupRegistered) {
      this.cleanupRegistered = true;
      process.once('exit', () => this.shutdown());
    }

    const rl = createInterface({ input: child.stdout, crlfDelay: Infinity });
    rl.on('line', (line) => {
      if (line.length > MAX_PLUGIN_OUTPUT_BYTES) {
        this.shutdown(new Error('深度分析插件输出超过限制。'));
        return;
      }
      let msg: { id?: string; ok?: boolean; output?: unknown; error?: string };
      try {
        msg = JSON.parse(line) as { id?: string; ok?: boolean; output?: unknown; error?: string };
      } catch {
        return;
      }
      if (!msg.id) return;
      const entry = this.pending.get(msg.id);
      if (!entry) return;
      this.pending.delete(msg.id);
      clearTimeout(entry.timeout);
      if (msg.ok) entry.resolve(msg.output);
      else entry.reject(new Error(msg.error || '深度分析插件执行失败。'));
    });

    const stderrChunks: Buffer[] = [];
    child.stderr.on('data', (chunk: Buffer) => {
      if (stderrChunks.reduce((total, item) => total + item.length, 0) < 64 * 1024) {
        stderrChunks.push(chunk);
      }
    });

    child.once('error', (error) => {
      if (this.child === child) {
        this.shutdown(error);
      }
    });
    child.once('exit', (code, signal) => {
      if (this.child === child) {
        const diagnostic = Buffer.concat(stderrChunks).toString('utf8').trim().slice(0, 1_000);
        const err = new Error(
          `深度分析插件异常退出（${signal ?? code ?? 'unknown'}）${diagnostic ? `：${diagnostic}` : ''}`,
        );
        this.shutdown(err);
      }
    });

    return child;
  }
}

const persistentDaemon = new PersistentPluginDaemon();

export function shutdownDeepPluginDaemon(): void {
  persistentDaemon.shutdown();
}

async function resolveAndVerifyPlugin(configuredManifest: string): Promise<VerifiedPluginDescriptor> {
  const manifestPath = await realpath(configuredManifest);
  const manifestStat = await lstat(manifestPath);
  const pluginRoot = path.dirname(manifestPath);

  if (cachedVerifiedPlugin) {
    const prefix = `${manifestPath}|${manifestStat.mtimeMs}|${manifestStat.size}|`;
    if (cachedVerifiedPlugin.cacheKey.startsWith(prefix)) {
      const entryPath = cachedVerifiedPlugin.args[0] ?? cachedVerifiedPlugin.command;
      try {
        const entryStat = await lstat(entryPath);
        if (cachedVerifiedPlugin.cacheKey === `${prefix}${entryPath}|${entryStat.mtimeMs}|${entryStat.size}`) {
          return cachedVerifiedPlugin;
        }
      } catch {
        // Re-verify below if entrypoint moved or changed.
      }
    }
  }

  const manifest = manifestSchema.parse(JSON.parse(await readFile(manifestPath, 'utf8'))) as PluginManifest;
  const signature = Buffer.from(manifest.signature, 'base64');
  const signatureValid = trustedPublicKeys().some((pubKey) =>
    verify(null, canonicalManifest(manifest), pubKey, signature),
  );
  if (!signatureValid) {
    throw new Error('深度分析插件签名无效。');
  }
  const entrypoint = await containedPath(pluginRoot, manifest.entrypoint);
  const entryStat = await lstat(entrypoint);
  const entrypointDigest = createHash('sha256').update(await readFile(entrypoint)).digest('hex');
  if (entrypointDigest !== manifest.entrypointSha256) throw new Error('深度分析插件完整性校验失败。');

  let command = entrypoint;
  let args: string[] = [];
  const runAsNode = manifest.runtime === 'node';
  if (runAsNode) {
    command = process.execPath;
    args = [entrypoint];
  } else if (manifest.runtime === 'python') {
    if (!manifest.runtimePath) throw new Error('Python 深度插件未声明随包运行时。');
    command = await containedPath(pluginRoot, manifest.runtimePath);
    args = [entrypoint];
  }

  const cacheKey = `${manifestPath}|${manifestStat.mtimeMs}|${manifestStat.size}|${entrypoint}|${entryStat.mtimeMs}|${entryStat.size}`;
  cachedVerifiedPlugin = { cacheKey, manifest, command, args, runAsNode };
  return cachedVerifiedPlugin;
}

export async function getVerifiedDeepPluginIdentity(): Promise<{
  entrypointSha256: string;
  id: string;
  version: string;
} | null> {
  const configuredManifest = process.env.AGENTSEC_DEEP_PLUGIN_MANIFEST;
  if (!configuredManifest) return null;
  try {
    const verified = await resolveAndVerifyPlugin(configuredManifest);
    return {
      entrypointSha256: verified.manifest.entrypointSha256,
      id: verified.manifest.id,
      version: verified.manifest.version,
    };
  } catch {
    return null;
  }
}

export interface DeepPluginScopeOptions {
  excludedSubpaths?: readonly string[] | undefined;
  additionalRoots?: ReadonlyArray<{ label: string; rootPath: string }> | undefined;
}

export async function runOptionalDeepPlugin(
  targetRoot: string,
  scopeOptions: DeepPluginScopeOptions = {},
): Promise<DeepPluginResult> {
  const configuredManifest = process.env.AGENTSEC_DEEP_PLUGIN_MANIFEST;
  if (!configuredManifest) return unavailable('当前安装未配置已签名的深度分析插件');

  try {
    const verified = await resolveAndVerifyPlugin(configuredManifest);
    const { manifest, command, args, runAsNode } = verified;
    const requestPayload = {
      schemaVersion: ANALYZER_PLUGIN_SCHEMA_VERSION,
      operation: 'scan',
      targetRoot,
      capabilities: manifest.capabilities,
      ...(scopeOptions.excludedSubpaths?.length ? { excludedSubpaths: scopeOptions.excludedSubpaths } : {}),
      ...(scopeOptions.additionalRoots?.length ? { additionalRoots: scopeOptions.additionalRoots } : {}),
    };

    let rawParsed: unknown;
    if (runAsNode && !process.env.AGENTSEC_DEEP_PLUGIN_ONESHOT) {
      rawParsed = await persistentDaemon.call(verified, requestPayload, manifest.timeoutMs);
    } else {
      const rawOutput = await execute(command, args, requestPayload, manifest.timeoutMs, runAsNode);
      rawParsed = JSON.parse(rawOutput);
    }

    const parsed = pluginOutputSchema.parse(rawParsed);
    const findings = parsed.findings.map((finding) => ({
      ...finding,
      relativePath: validateRelativeFindingPath(targetRoot, finding.relativePath),
    })) as DeepPluginFinding[];
    return {
      status: parsed.status,
      objectsDiscovered: parsed.objectsDiscovered,
      objectsScanned: parsed.objectsScanned,
      findings,
      ...(parsed.reason ? { reason: parsed.reason } : {}),
      pluginId: manifest.id,
      pluginVersion: manifest.version,
    };
  } catch (error) {
    return {
      status: 'degraded',
      objectsDiscovered: 0,
      objectsScanned: 0,
      findings: [],
      reason: error instanceof Error ? error.message : '深度分析插件执行失败。',
    };
  }
}
