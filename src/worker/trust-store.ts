import { createHash, randomUUID } from 'node:crypto';
import { lstat, mkdir, readdir, readFile, realpath, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';

import type { Finding, TrustEntry, TrustScope } from '../shared/contracts';
import type { InternalTarget } from './discovery';
import { resolveSkillQuarantineDir } from './quarantine';
import { isPathInsideRoot, normalizeLogicalPath, resolveTargetScope } from './target-paths';

const MAX_SINGLE_TRUST_FILE_BYTES = 64 * 1024 * 1024;
const MAX_TOTAL_TRUST_BYTES = 256 * 1024 * 1024;
const MAX_TRUST_DIRECTORY_FILES = 10_000;

const IGNORED_TRUST_DIR_NAMES = new Set([
  '.git',
  'node_modules',
  '.venv',
  'venv',
  '__pycache__',
  '.pytest_cache',
  '.mypy_cache',
  '.ruff_cache',
  '.cache',
]);

const IGNORED_TRUST_FILE_NAMES = new Set([
  '.ds_store',
  'thumbs.db',
  'desktop.ini',
]);

const hashDirectoryManifest = async (dirPath: string): Promise<string> => {
  const entries: Array<{ rel: string; size: number; sha256: string }> = [];
  let totalBytes = 0;
  const walk = async (current: string, prefix: string): Promise<void> => {
    const items = await readdir(current, { withFileTypes: true });
    items.sort((a, b) => a.name.localeCompare(b.name));
    for (const item of items) {
      const lowerName = item.name.toLowerCase();
      if (item.isDirectory() && IGNORED_TRUST_DIR_NAMES.has(lowerName)) continue;
      if (item.isFile() && IGNORED_TRUST_FILE_NAMES.has(lowerName)) continue;
      const fullPath = path.join(current, item.name);
      const rel = prefix ? `${prefix}/${item.name}` : item.name;
      const stats = await lstat(fullPath);
      if (stats.isSymbolicLink()) {
        entries.push({ rel, size: 0, sha256: createHash('sha256').update(`symlink:${rel}`).digest('hex') });
      } else if (stats.isDirectory()) {
        await walk(fullPath, rel);
      } else if (stats.isFile()) {
        if (stats.size > MAX_SINGLE_TRUST_FILE_BYTES) {
          throw new Error(`目录内文件体积超过 64 MiB（${rel}），无法计算信任指纹。`);
        }
        totalBytes += stats.size;
        if (totalBytes > MAX_TOTAL_TRUST_BYTES) {
          throw new Error('目录总体积超过 256 MiB，无法计算信任指纹。');
        }
        entries.push({
          rel,
          size: stats.size,
          sha256: createHash('sha256').update(await readFile(fullPath)).digest('hex'),
        });
      }
      if (entries.length > MAX_TRUST_DIRECTORY_FILES) {
        throw new Error('目录包含文件过多，无法计算可信指纹。');
      }
    }
  };
  await walk(dirPath, '');
  entries.sort((a, b) => a.rel.localeCompare(b.rel));
  return createHash('sha256').update(JSON.stringify(entries)).digest('hex');
};

export async function computeTrustFingerprint(
  targetOrRoot: InternalTarget | string,
  relativePath: string,
  scope: TrustScope,
): Promise<{ contentHash: string; normalizedRelativePath: string }> {
  const trimmed = normalizeLogicalPath(relativePath);
  if (!trimmed) {
    throw new Error('该告警没有关联的有效路径，无法计算指纹。');
  }

  if (scope === 'skill') {
    const skillDir = await resolveSkillQuarantineDir(targetOrRoot, trimmed);
    const contentHash = await hashDirectoryManifest(skillDir.sourceAbs);
    return {
      contentHash,
      normalizedRelativePath: skillDir.sourceRelativePath,
    };
  }

  const targetScope = await resolveTargetScope(targetOrRoot, trimmed);
  if (targetScope.kind === 'companion' && targetScope.companionFileAbs) {
    const stats = await lstat(targetScope.companionFileAbs);
    if (!stats.isFile() || stats.isSymbolicLink()) {
      throw new Error('伴随配置文件不是常规文件，已拒绝计算指纹。');
    }
    if (stats.size > MAX_SINGLE_TRUST_FILE_BYTES) {
      throw new Error('信任目标文件超过 64 MiB 上限，无法计算指纹。');
    }
    const contentHash = createHash('sha256').update(await readFile(targetScope.companionFileAbs)).digest('hex');
    return {
      contentHash,
      normalizedRelativePath: targetScope.logicalRelativePath,
    };
  }

  const canonicalRoot = targetScope.rootAbs;
  const resolved = path.resolve(canonicalRoot, targetScope.innerRelativePath);
  if (!isPathInsideRoot(canonicalRoot, resolved, true)) {
    throw new Error('信任目标超出智能体目录，已拒绝操作。');
  }
  const linkStats = await lstat(resolved);
  if (linkStats.isSymbolicLink()) {
    throw new Error('不支持对符号链接计算信任指纹。');
  }
  const canonicalTarget = await realpath(resolved);
  if (!isPathInsideRoot(canonicalRoot, canonicalTarget, true)) {
    throw new Error('信任目标通过符号链接超出智能体目录，已拒绝操作。');
  }

  const innerRel = normalizeLogicalPath(path.relative(canonicalRoot, canonicalTarget));
  const normalizedRelativePath = innerRel
    ? `${targetScope.displayPrefix}${innerRel}`
    : targetScope.logicalRelativePath;

  if (linkStats.isDirectory()) {
    const contentHash = await hashDirectoryManifest(canonicalTarget);
    return { contentHash, normalizedRelativePath };
  }

  if (!linkStats.isFile()) {
    throw new Error('仅支持对常规文件或目录计算 SHA-256 指纹。');
  }
  if (linkStats.size > MAX_SINGLE_TRUST_FILE_BYTES) {
    throw new Error('信任目标文件超过 64 MiB 上限，无法计算指纹。');
  }
  const contentHash = createHash('sha256').update(await readFile(canonicalTarget)).digest('hex');
  return { contentHash, normalizedRelativePath };
}

export class TrustStore {
  private readonly entries = new Map<string, TrustEntry>();
  private writeQueue: Promise<void> = Promise.resolve();

  public constructor(private readonly dataDirectory: string) {}

  public async initialize(): Promise<void> {
    try {
      const source = path.join(this.dataDirectory, 'trust-zone.json');
      const saved = JSON.parse(await readFile(source, 'utf8')) as TrustEntry[];
      for (const entry of saved) this.entries.set(entry.id, entry);
    } catch {
      // Missing or invalid trust file does not block startup.
    }
  }

  public async addEntry(input: {
    target: InternalTarget;
    relativePath: string;
    scope: TrustScope;
    title: string;
    ruleId?: string;
  }): Promise<TrustEntry> {
    const { contentHash, normalizedRelativePath } = await computeTrustFingerprint(
      input.target,
      input.relativePath,
      input.scope,
    );

    const existing = [...this.entries.values()].find(
      (item) =>
        item.targetId === input.target.summary.id
        && item.scope === input.scope
        && item.relativePath === normalizedRelativePath
        && (input.scope !== 'finding' || item.ruleId === input.ruleId),
    );

    const entry: TrustEntry = {
      id: existing?.id ?? `trust_${randomUUID()}`,
      targetId: input.target.summary.id,
      targetName: input.target.summary.name,
      scope: input.scope,
      relativePath: normalizedRelativePath,
      ...(input.scope === 'finding' && input.ruleId ? { ruleId: input.ruleId } : {}),
      title: input.title,
      contentHash,
      createdAt: new Date().toISOString(),
      status: 'active',
    };

    this.entries.set(entry.id, entry);
    await this.persist();
    return { ...entry };
  }

  public async evaluateForTarget(target: InternalTarget): Promise<TrustEntry[]> {
    const active: TrustEntry[] = [];
    let dirty = false;

    for (const entry of this.entries.values()) {
      if (entry.targetId !== target.summary.id) continue;
      const previousStatus = entry.status;
      const previousNote = entry.statusNote;
      try {
        const { contentHash } = await computeTrustFingerprint(
          target,
          entry.relativePath,
          entry.scope,
        );
        if (contentHash === entry.contentHash) {
          entry.status = 'active';
          delete entry.statusNote;
          active.push({ ...entry });
        } else {
          entry.status = 'tampered';
          entry.statusNote = '检测到文件或技能目录在加入信任后发生变更，为防止静默篡改已自动失效并重新恢复检测。';
        }
      } catch (error) {
        const code = (error as NodeJS.ErrnoException | undefined)?.code;
        if (code === 'ENOENT' || (error instanceof Error && /不存在|不在独立/.test(error.message))) {
          entry.status = 'stale';
          entry.statusNote = '原路径文件或目录已不存在，可点击“清理失效记录”自动清理。';
        } else {
          entry.status = 'stale';
          entry.statusNote = error instanceof Error ? error.message : '原路径当前不可读取。';
        }
      }
      if (entry.status !== previousStatus || entry.statusNote !== previousNote) {
        dirty = true;
      }
    }

    if (dirty) await this.persist();
    return active;
  }

  public filterFindings(
    findings: readonly Finding[],
    activeEntries: readonly TrustEntry[],
  ): { remaining: Finding[]; suppressedCount: number } {
    if (activeEntries.length === 0) {
      return { remaining: [...findings], suppressedCount: 0 };
    }
    const remaining: Finding[] = [];
    let suppressedCount = 0;

    for (const finding of findings) {
      const rel = normalizeLogicalPath(finding.evidence.relativePath);
      const trusted = activeEntries.some((entry) => {
        if (entry.status !== 'active') return false;
        if (entry.scope === 'finding') {
          return entry.relativePath === rel && entry.ruleId === finding.ruleId;
        }
        if (entry.scope === 'file') {
          return entry.relativePath === rel;
        }
        return rel === entry.relativePath || rel.startsWith(`${entry.relativePath}/`);
      });
      if (trusted) suppressedCount += 1;
      else remaining.push(finding);
    }

    return { remaining, suppressedCount };
  }

  public async list(getTarget: (targetId: string) => InternalTarget | undefined): Promise<TrustEntry[]> {
    const evaluatedTargets = new Set<string>();
    for (const entry of this.entries.values()) {
      if (evaluatedTargets.has(entry.targetId)) continue;
      evaluatedTargets.add(entry.targetId);
      const target = getTarget(entry.targetId);
      if (target) {
        await this.evaluateForTarget(target);
      }
    }
    return [...this.entries.values()]
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((item) => ({ ...item }));
  }

  public getEntry(entryId: string): TrustEntry | undefined {
    const found = this.entries.get(entryId);
    return found ? { ...found } : undefined;
  }

  public async remove(entryId: string): Promise<TrustEntry> {
    const existing = this.entries.get(entryId);
    if (!existing) {
      throw new Error('未找到对应的信任规则。');
    }
    this.entries.delete(entryId);
    await this.persist();
    return { ...existing };
  }

  public async pruneStale(getTarget: (targetId: string) => InternalTarget | undefined): Promise<number> {
    await this.list(getTarget);
    let removedCount = 0;
    for (const [id, entry] of this.entries.entries()) {
      if (entry.status === 'stale') {
        this.entries.delete(id);
        removedCount += 1;
      }
    }
    if (removedCount > 0) await this.persist();
    return removedCount;
  }

  private async persist(): Promise<void> {
    const payload = JSON.stringify([...this.entries.values()], null, 2);
    const destination = path.join(this.dataDirectory, 'trust-zone.json');
    this.writeQueue = this.writeQueue.then(async () => {
      await mkdir(this.dataDirectory, { recursive: true, mode: 0o700 });
      const tempPath = `${destination}.${process.pid}.${randomUUID()}.tmp`;
      await writeFile(tempPath, payload, { encoding: 'utf8', mode: 0o600 });
      await rename(tempPath, destination);
    });
    await this.writeQueue;
  }
}
