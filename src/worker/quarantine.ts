import { createHash } from 'node:crypto';
import { cp, lstat, mkdir, readdir, readFile, realpath, rename, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';

import type { InternalTarget } from './discovery';
import { isPathInsideRoot, normalizeLogicalPath, resolveTargetScope } from './target-paths';

export interface QuarantineTargetResolution {
  kind: 'skill' | 'file';
  sourceAbs: string;
  sourceRelativePath: string;
  fileCount: number;
}

export interface QuarantineMoveResult {
  quarantinePath: string;
  payloadPath: string;
  manifestHash: string;
  fileCount: number;
}

interface ManifestFileEntry {
  relativePath: string;
  size: number;
  sha256: string;
}

const MAX_QUARANTINE_FILES = 5_000;
const MAX_SINGLE_QUARANTINE_FILE_BYTES = 64 * 1024 * 1024;
const MAX_TOTAL_QUARANTINE_BYTES = 256 * 1024 * 1024;

const PROTECTED_DIR_NAMES = new Set([
  'skills',
  'skill',
  'skill-src',
  'buddy-skill-store',
  '.system',
  '.curated',
  '.claude',
  '.codex',
  '.cursor',
  '.openclaw',
  '.gemini',
  '.windsurf',
  'workspace',
  'config',
  'configs',
  'memory',
  'memories',
  'hooks',
  'agents',
  'rules',
  'commands',
  'mcps',
  'mcp',
]);

const PROTECTED_ROOT_CONFIG_FILES = new Set([
  'settings.json',
  'settings.jsonc',
  '.claude.json',
  'claude_desktop_config.json',
  'config.toml',
  'openclaw.json',
  'opencode.json',
  'opencode.jsonc',
  'mcp.json',
  'mcp_config.json',
  '.mcp.json',
  'agent-host-config.json',
  'exec-approvals.json',
  'agents.md',
  'claude.md',
]);

const isPathStrictlyInside = (parentDir: string, candidate: string): boolean =>
  isPathInsideRoot(parentDir, candidate, false);

const collectFileEntries = async (
  rootPath: string,
  kind: 'skill' | 'file',
): Promise<ManifestFileEntry[]> => {
  if (kind === 'file') {
    const stats = await lstat(rootPath);
    if (!stats.isFile() || stats.isSymbolicLink()) {
      throw new Error('隔离目标不是常规文件，已拒绝操作。');
    }
    if (stats.size > MAX_SINGLE_QUARANTINE_FILE_BYTES) {
      throw new Error('待隔离文件体积超过 64 MiB 安全上限，请手工核查并移动。');
    }
    const content = await readFile(rootPath);
    return [{
      relativePath: 'file',
      size: content.length,
      sha256: createHash('sha256').update(content).digest('hex'),
    }];
  }

  const entries: ManifestFileEntry[] = [];
  let totalBytes = 0;
  const walk = async (currentDir: string, prefix: string): Promise<void> => {
    const dirEntries = await readdir(currentDir, { withFileTypes: true });
    dirEntries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of dirEntries) {
      const fullPath = path.join(currentDir, entry.name);
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      const stats = await lstat(fullPath);
      if (stats.isSymbolicLink()) {
        entries.push({
          relativePath: rel,
          size: 0,
          sha256: createHash('sha256').update(`symlink:${rel}`).digest('hex'),
        });
      } else if (stats.isDirectory()) {
        await walk(fullPath, rel);
      } else if (stats.isFile()) {
        if (stats.size > MAX_SINGLE_QUARANTINE_FILE_BYTES) {
          throw new Error(`待隔离目录包含超过 64 MiB 的大文件（${rel}），已拒绝自动隔离。`);
        }
        totalBytes += stats.size;
        if (totalBytes > MAX_TOTAL_QUARANTINE_BYTES) {
          throw new Error('待隔离技能目录总大小超过 128 MiB 上限，已拒绝自动隔离。');
        }
        entries.push({
          relativePath: rel,
          size: stats.size,
          sha256: createHash('sha256').update(await readFile(fullPath)).digest('hex'),
        });
      }
      if (entries.length > MAX_QUARANTINE_FILES) {
        throw new Error(`待隔离目录包含超过 ${MAX_QUARANTINE_FILES} 个文件，为防止误隔离工作区已拒绝操作。`);
      }
    }
  };
  await walk(rootPath, '');
  entries.sort((a, b) => a.relativePath.localeCompare(b.relativePath));
  return entries;
};

const computeManifestHash = (entries: readonly ManifestFileEntry[]): string =>
  createHash('sha256').update(JSON.stringify(entries)).digest('hex');

const hasSkillMarker = async (dirPath: string): Promise<boolean> => {
  try {
    const entries = await readdir(dirPath);
    return entries.some((name) => name.toLowerCase() === 'skill.md');
  } catch {
    return false;
  }
};

export async function resolveSkillQuarantineDir(
  targetOrRoot: InternalTarget | string,
  findingRelativePath: string,
): Promise<QuarantineTargetResolution> {
  const scope = await resolveTargetScope(targetOrRoot, findingRelativePath);
  if (scope.kind === 'companion') {
    throw new Error('伴随全局配置文件不支持整目录隔离操作。');
  }
  const canonicalRoot = scope.rootAbs;
  const resolvedFinding = path.resolve(canonicalRoot, scope.innerRelativePath);
  if (!isPathStrictlyInside(canonicalRoot, resolvedFinding)) {
    throw new Error('目标路径超出智能体目录，已拒绝隔离操作。');
  }
  const canonicalFinding = await realpath(resolvedFinding);
  if (!isPathStrictlyInside(canonicalRoot, canonicalFinding)) {
    throw new Error('目标路径通过符号链接超出智能体目录，已拒绝隔离操作。');
  }

  const findingStat = await lstat(canonicalFinding);
  let cursor = findingStat.isDirectory() ? canonicalFinding : path.dirname(canonicalFinding);
  let skillDir: string | undefined;

  while (isPathStrictlyInside(canonicalRoot, cursor)) {
    if (await hasSkillMarker(cursor)) {
      skillDir = cursor;
      break;
    }
    const parent = path.dirname(cursor);
    if (parent === cursor) break;
    cursor = parent;
  }

  if (!skillDir) {
    const posixRel = normalizeLogicalPath(scope.innerRelativePath);
    const match = /^((?:.+\/)?(?:skills?|skill-src|buddy-skill-store)\/([^/]+))(?:\/|$)/i.exec(posixRel);
    const matchedRoot = match?.[1];
    const matchedName = match?.[2];
    if (matchedRoot && matchedName && !matchedName.startsWith('.')) {
      const candidate = await realpath(path.resolve(canonicalRoot, matchedRoot));
      const candidateStat = await lstat(candidate);
      if (candidateStat.isDirectory() && !candidateStat.isSymbolicLink() && isPathStrictlyInside(canonicalRoot, candidate)) {
        skillDir = candidate;
      }
    }
  }

  if (!skillDir) {
    throw new Error('该文件不在独立的技能子目录内，为避免误隔离其他配置已拒绝整目录隔离。');
  }

  const innerSkillRel = normalizeLogicalPath(path.relative(canonicalRoot, skillDir));
  if (/(?:^|\/)(?:skills\/\.system|builtin\/skills)(?:\/|$)/i.test(innerSkillRel)) {
    throw new Error('内置系统技能目录受保护，不支持隔离操作。');
  }

  const baseName = path.basename(skillDir).toLowerCase();
  if (PROTECTED_DIR_NAMES.has(baseName)) {
    throw new Error(`目录“${path.basename(skillDir)}”属于受保护的系统或集合目录，已拒绝整目录隔离。`);
  }

  const skillDirStat = await lstat(skillDir);
  if (!skillDirStat.isDirectory() || skillDirStat.isSymbolicLink()) {
    throw new Error('待隔离技能目录不是常规目录，已拒绝操作。');
  }

  const entries = await collectFileEntries(skillDir, 'skill');
  return {
    kind: 'skill',
    sourceAbs: skillDir,
    sourceRelativePath: `${scope.displayPrefix}${innerSkillRel}`,
    fileCount: entries.length,
  };
}

export async function resolveFileQuarantineTarget(
  targetOrRoot: InternalTarget | string,
  findingRelativePath: string,
): Promise<QuarantineTargetResolution> {
  const scope = await resolveTargetScope(targetOrRoot, findingRelativePath);
  if (scope.kind === 'companion') {
    throw new Error('核心伴随配置文件受保护，不支持移入隔离区。');
  }
  const canonicalRoot = scope.rootAbs;
  const resolvedFinding = path.resolve(canonicalRoot, scope.innerRelativePath);
  if (!isPathStrictlyInside(canonicalRoot, resolvedFinding)) {
    throw new Error('隔离目标超出智能体目录，已拒绝操作。');
  }
  const linkStat = await lstat(resolvedFinding);
  if (linkStat.isSymbolicLink() || !linkStat.isFile()) {
    throw new Error('仅支持对常规文件执行隔离操作，已跳过符号链接或目录。');
  }
  const canonicalFinding = await realpath(resolvedFinding);
  if (!isPathStrictlyInside(canonicalRoot, canonicalFinding)) {
    throw new Error('隔离目标超出智能体目录，已拒绝操作。');
  }

  const baseLower = path.basename(canonicalFinding).toLowerCase();
  if (PROTECTED_ROOT_CONFIG_FILES.has(baseLower)) {
    throw new Error(`核心宿主配置文件“${path.basename(canonicalFinding)}”受保护，不支持整文件隔离。`);
  }

  const innerRel = normalizeLogicalPath(path.relative(canonicalRoot, canonicalFinding));
  return {
    kind: 'file',
    sourceAbs: canonicalFinding,
    sourceRelativePath: `${scope.displayPrefix}${innerRel}`,
    fileCount: 1,
  };
}

const moveWithCrossDeviceFallback = async (
  sourceAbs: string,
  destinationAbs: string,
  kind: 'skill' | 'file',
  expectedManifestHash: string,
): Promise<void> => {
  try {
    await rename(sourceAbs, destinationAbs);
    return;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (code !== 'EXDEV' && code !== 'EPERM' && code !== 'EACCES') {
      throw error;
    }
  }

  await cp(sourceAbs, destinationAbs, {
    recursive: kind === 'skill',
    verbatimSymlinks: true,
    errorOnExist: true,
    force: false,
  });
  const copiedEntries = await collectFileEntries(destinationAbs, kind);
  const copiedHash = computeManifestHash(copiedEntries);
  if (copiedHash !== expectedManifestHash) {
    await rm(destinationAbs, { recursive: true, force: true }).catch(() => undefined);
    throw new Error('跨卷移动隔离文件时校验哈希不一致，已取消隔离以保护原文件。');
  }
  await rm(sourceAbs, { recursive: true, force: true });
};

export async function moveToQuarantine(
  sourceAbs: string,
  quarantineEntryDir: string,
  sourceRelativePath: string,
  kind: 'skill' | 'file',
): Promise<QuarantineMoveResult> {
  const entries = await collectFileEntries(sourceAbs, kind);
  const manifestHash = computeManifestHash(entries);
  await mkdir(quarantineEntryDir, { recursive: true, mode: 0o700 });
  const payloadPath = path.join(quarantineEntryDir, 'payload');

  await moveWithCrossDeviceFallback(sourceAbs, payloadPath, kind, manifestHash);

  const manifestPath = path.join(quarantineEntryDir, 'manifest.json');
  await writeFile(
    manifestPath,
    JSON.stringify({
      kind,
      sourceRelativePath,
      quarantinedAt: new Date().toISOString(),
      fileCount: entries.length,
      manifestHash,
      files: entries,
    }, null, 2),
    { mode: 0o600 },
  );

  return {
    quarantinePath: quarantineEntryDir,
    payloadPath,
    manifestHash,
    fileCount: entries.length,
  };
}

export async function restoreFromQuarantine(
  targetOrRoot: InternalTarget | string,
  sourceRelativePath: string,
  quarantinePath: string,
  expectedManifestHash: string,
  kind: 'skill' | 'file',
): Promise<void> {
  const scope = await resolveTargetScope(targetOrRoot, sourceRelativePath);
  if (scope.kind === 'companion') {
    throw new Error('伴随全局配置不支持隔离区还原。');
  }
  const canonicalRoot = scope.rootAbs;
  const destinationAbs = path.resolve(canonicalRoot, scope.innerRelativePath);
  if (!isPathStrictlyInside(canonicalRoot, destinationAbs)) {
    throw new Error('还原目标超出智能体目录，已拒绝操作。');
  }

  let destinationExists = false;
  try {
    await lstat(destinationAbs);
    destinationExists = true;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (code !== 'ENOENT') throw error;
  }
  if (destinationExists) {
    throw new Error('原位置已存在同名文件或目录，为避免覆盖新内容，已停止从隔离区还原。');
  }

  const payloadPath = path.join(quarantinePath, 'payload');
  const currentEntries = await collectFileEntries(payloadPath, kind);
  const currentHash = computeManifestHash(currentEntries);
  if (currentHash !== expectedManifestHash) {
    throw new Error('隔离区中的备份文件已发生变化或损坏，为确保安全已停止还原。');
  }

  const parentDir = path.dirname(destinationAbs);
  await mkdir(parentDir, { recursive: true });
  const canonicalParent = await realpath(parentDir);
  if (
    canonicalParent !== canonicalRoot
    && !isPathStrictlyInside(canonicalRoot, canonicalParent)
  ) {
    throw new Error('还原目标的父目录通过符号链接超出智能体目录，已拒绝操作。');
  }

  await moveWithCrossDeviceFallback(payloadPath, destinationAbs, kind, expectedManifestHash);
  await rm(quarantinePath, { recursive: true, force: true }).catch(() => undefined);
}
