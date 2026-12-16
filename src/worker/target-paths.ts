import { lstat, realpath } from 'node:fs/promises';
import path from 'node:path';

import type { InternalTarget } from './discovery';

export interface ResolvedTargetScope {
  kind: 'primary' | 'additional' | 'companion';
  /** Canonical realpath of the containing root directory (or parent directory for companion files). */
  rootAbs: string;
  /** Normalized POSIX path relative to `rootAbs`. */
  innerRelativePath: string;
  /** Prefix used in finding `relativePath` (e.g. `"[user-config]/"` or `""`). */
  displayPrefix: string;
  /**Normalized full logical relativePath as stored on Finding / Quarantine / Trust records. */
  logicalRelativePath: string;
  /** Set only when `kind === 'companion'` so containment is locked to that exact file. */
  companionFileAbs?: string;
}

export const normalizeLogicalPath = (value: string): string =>
  value.replaceAll('\\', '/').trim().replace(/^\/+|\/+$/g, '');

/**
 * Returns true if `relativePath` is a virtual/runtime-only identifier (e.g. `[host-cli:claude mcp list]`)
 * rather than a filesystem path inside the primary root, a declared `[label]/...` additional root, or a companion file.
 */
export const isVirtualFindingPath = (relativePath: string): boolean => {
  const normalized = normalizeLogicalPath(relativePath);
  if (!normalized || path.isAbsolute(normalized)) return true;
  if (normalized.split('/').some((seg) => seg === '..')) return true;
  if (normalized.startsWith('[')) {
    return !/^\[[^\]]+\]\/.+$/.test(normalized);
  }
  return false;
};

export const stripLogicalRootPrefix = (relativePath: string): { prefix: string; innerPath: string } => {
  const normalized = normalizeLogicalPath(relativePath);
  const match = /^(\[[^\]]+\]\/)(.+)$/.exec(normalized);
  if (match?.[1] && match[2]) {
    return { prefix: match[1], innerPath: match[2] };
  }
  return { prefix: '', innerPath: normalized };
};

export const isPathInsideRoot = (canonicalRoot: string, candidateAbs: string, allowEqual = false): boolean => {
  const resolvedRoot = path.resolve(canonicalRoot);
  const resolvedCandidate = path.resolve(candidateAbs);
  if (resolvedCandidate === resolvedRoot) return allowEqual;
  const normalizedRoot = resolvedRoot.endsWith(path.sep) ? resolvedRoot : `${resolvedRoot}${path.sep}`;
  return resolvedCandidate.startsWith(normalizedRoot);
};

export const toTargetOrRoot = (targetOrRoot: InternalTarget | string): InternalTarget =>
  typeof targetOrRoot === 'string'
    ? {
        rootPath: targetOrRoot,
        summary: {
          id: 'local-root',
          name: path.basename(targetOrRoot) || 'target',
          kind: 'directory',
          status: 'ready',
        },
      }
    : targetOrRoot;

/**
 * Maps a finding's logical `relativePath` to its authorized root (`primary`, declared `additionalRoots`, or `companionFiles`).
 */
export async function resolveTargetScope(
  targetOrRoot: InternalTarget | string,
  relativePath: string,
): Promise<ResolvedTargetScope> {
  const target = toTargetOrRoot(targetOrRoot);
  const normalized = normalizeLogicalPath(relativePath);
  if (!normalized || path.isAbsolute(normalized)) {
    throw new Error('该风险项属于虚拟或外部绝对路径，已拒绝访问。');
  }
  if (normalized.split('/').some((seg) => seg === '..')) {
    throw new Error('目标路径包含上级跳转，超出智能体目录范围，已拒绝操作。');
  }

  for (const companionPath of target.companionFiles ?? []) {
    const base = path.basename(companionPath);
    if (normalized === base || normalized === `[companion]/${base}`) {
      const resolvedCompanion = path.resolve(companionPath);
      const linkStats = await lstat(resolvedCompanion);
      if (linkStats.isSymbolicLink()) {
        throw new Error('伴随配置文件为符号链接，为保障安全已拒绝自动修改。');
      }
      const canonicalFile = await realpath(resolvedCompanion);
      return {
        kind: 'companion',
        rootAbs: path.dirname(canonicalFile),
        innerRelativePath: path.basename(canonicalFile),
        displayPrefix: normalized.startsWith('[companion]/') ? '[companion]/' : '',
        logicalRelativePath: normalized,
        companionFileAbs: canonicalFile,
      };
    }
  }

  for (const extra of target.additionalRoots ?? []) {
    const prefix = `[${extra.label}]/`;
    if (normalized.startsWith(prefix)) {
      const innerRel = normalized.slice(prefix.length).replace(/^\/+/, '');
      if (!innerRel || innerRel.split('/').some((seg) => seg === '..')) {
        throw new Error('扩展配置根路径非法，已拒绝操作。');
      }
      const canonicalExtraRoot = await realpath(path.resolve(extra.rootPath));
      return {
        kind: 'additional',
        rootAbs: canonicalExtraRoot,
        innerRelativePath: innerRel,
        displayPrefix: prefix,
        logicalRelativePath: `${prefix}${innerRel}`,
      };
    }
  }

  if (normalized.startsWith('[')) {
    throw new Error('该路径属于运行态观测或未授权虚拟上下文，不支持直接修改本地文件。');
  }

  const canonicalPrimaryRoot = await realpath(path.resolve(target.rootPath));
  return {
    kind: 'primary',
    rootAbs: canonicalPrimaryRoot,
    innerRelativePath: normalized,
    displayPrefix: '',
    logicalRelativePath: normalized,
  };
}

/**
 * Resolves and verifies an existing file inside `target` (primary root, declared additional roots, or companion files),
 * rejecting symlink escapes and non-file targets.
 */
export async function resolveContainedTargetFile(
  targetOrRoot: InternalTarget | string,
  relativePath: string,
  options: { rejectSymlinkLeaf?: boolean } = {},
): Promise<string> {
  const scope = await resolveTargetScope(targetOrRoot, relativePath);
  if (scope.kind === 'companion' && scope.companionFileAbs) {
    const stats = await lstat(scope.companionFileAbs);
    if (!stats.isFile()) {
      throw new Error('伴随配置文件不是常规文件，已拒绝访问。');
    }
    return scope.companionFileAbs;
  }

  const candidateAbs = path.resolve(scope.rootAbs, scope.innerRelativePath);
  if (!isPathInsideRoot(scope.rootAbs, candidateAbs, false)) {
    throw new Error('目标文件超出智能体授权目录范围，已拒绝操作。');
  }
  const leafStats = await lstat(candidateAbs);
  if (options.rejectSymlinkLeaf && leafStats.isSymbolicLink()) {
    throw new Error('目标文件为符号链接，为防止越界修改已拒绝操作。');
  }
  const canonicalTarget = await realpath(candidateAbs);
  if (!isPathInsideRoot(scope.rootAbs, canonicalTarget, false)) {
    throw new Error('目标文件通过符号链接超出智能体授权目录范围，已拒绝操作。');
  }
  const canonicalStats = await lstat(canonicalTarget);
  if (!canonicalStats.isFile()) {
    throw new Error('目标路径不是常规文件。');
  }
  return canonicalTarget;
}
