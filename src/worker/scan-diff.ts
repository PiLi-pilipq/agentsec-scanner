import { createHash } from 'node:crypto';

import type { Finding, ScanDiffItem, ScanDiffSummary, ScanResult } from '../shared/contracts';

const SUBSTANTIVE_SKIP_REASONS = new Set(['too-large', 'unreadable', 'parse-error', 'file-limit']);

const hashShort = (value: string): string =>
  createHash('sha256').update(value).digest('hex').slice(0, 16);

/**
 * Strips volatile line numbers or SQLite row indices so moving code lines
 * does not turn a persisting finding into a false "resolved + new" pair.
 */
const normalizeSelector = (selector: string | undefined): string => {
  if (!selector) return '';
  const trimmed = selector.trim();
  if (/^line:\d+(?:-\d+)?$/i.test(trimmed)) return '';
  return trimmed
    .replace(/:line:\d+(?:-\d+)?$/i, '')
    .replace(/\[\d+\]$/, '[]');
};

const normalizeSummary = (summary: string): string =>
  summary.trim().replace(/\s+/g, ' ').slice(0, 180);

export const buildStableFingerprint = (
  ruleId: string,
  relativePath: string,
  selector: string | undefined,
  summary: string,
): string => {
  const semanticSelector = normalizeSelector(selector);
  const basis = semanticSelector
    ? `${ruleId}|${relativePath}|sel:${semanticSelector}`
    : `${ruleId}|${relativePath}|sum:${normalizeSummary(summary)}`;
  return `fp_${hashShort(basis)}`;
};

export const findingFingerprint = (finding: Finding): string =>
  finding.fingerprint
  ?? buildStableFingerprint(
    finding.ruleId,
    finding.evidence.relativePath,
    finding.evidence.selector,
    finding.evidence.summary,
  );

export interface ScanDiffContext {
  /** Relative paths that were skipped due to unreadable/parse-error/too-large/file-limit. */
  skippedPaths?: ReadonlySet<string>;
}

/**
 * Computes a 4-state baseline diff (new / persisting / resolved / unverified)
 * between a previous scan of the same target and the current scan.
 *
 * Crucially, a disappeared finding is only marked "resolved" when its analyzer
 * completed cleanly and its file was not skipped; otherwise it is marked "unverified".
 */
export function computeScanDiff(
  previous: ScanResult,
  current: ScanResult,
  context: ScanDiffContext = {},
): ScanDiffSummary {
  const previousMap = new Map<string, Finding>();
  for (const item of previous.findings) {
    const fp = findingFingerprint(item);
    if (!previousMap.has(fp)) previousMap.set(fp, item);
  }

  const currentMap = new Map<string, Finding>();
  for (const item of current.findings) {
    const fp = findingFingerprint(item);
    if (!currentMap.has(fp)) currentMap.set(fp, item);
  }

  const newFingerprints: string[] = [];
  const persistingFingerprints: string[] = [];
  for (const fp of currentMap.keys()) {
    if (previousMap.has(fp)) persistingFingerprints.push(fp);
    else newFingerprints.push(fp);
  }

  const currentAnalyzers = new Map(current.coverage.analyzers.map((a) => [a.id, a]));
  const hasFileLimitSkip = current.coverage.skipSummary.some((s) => s.reason === 'file-limit');
  const hasAnySubstantiveSkip = current.coverage.skipSummary.some((s) => SUBSTANTIVE_SKIP_REASONS.has(s.reason));

  const resolved: ScanDiffItem[] = [];
  const unverified: ScanDiffItem[] = [];

  for (const [fp, prevFinding] of previousMap.entries()) {
    if (currentMap.has(fp)) continue;

    let unverifiedReason: string | undefined;
    if (current.filesScanned === 0) {
      unverifiedReason = '本次扫描未检查到任何有效文件，无法确认历史风险是否已消除。';
    } else if (prevFinding.analyzerId) {
      const analyzer = currentAnalyzers.get(prevFinding.analyzerId);
      if (!analyzer || analyzer.status !== 'completed') {
        const stateText = analyzer?.status === 'degraded' ? '已降级' : '已跳过';
        unverifiedReason = `所属分析引擎（${analyzer?.label ?? prevFinding.analyzerId}）本次${stateText}，无法确认已修复。`;
      }
    }

    if (!unverifiedReason && context.skippedPaths?.has(prevFinding.evidence.relativePath)) {
      unverifiedReason = '原告警所在文件本次因解析失败、超限或无权限被跳过，无法确认已修复。';
    } else if (!unverifiedReason && hasFileLimitSkip) {
      unverifiedReason = '本次扫描触发了文件数量上限，部分文件未被覆盖，无法确认已修复。';
    } else if (!unverifiedReason && !context.skippedPaths && hasAnySubstantiveSkip && current.coverage.status === 'partial') {
      unverifiedReason = '本次扫描存在未覆盖或跳过的文件，无法确认历史告警已消除。';
    }

    const baseItem = {
      fingerprint: fp,
      ruleId: prevFinding.ruleId,
      severity: prevFinding.severity,
      category: prevFinding.category,
      title: prevFinding.title,
      relativePath: prevFinding.evidence.relativePath,
      ...(prevFinding.evidence.selector ? { selector: prevFinding.evidence.selector } : {}),
    };

    if (unverifiedReason) {
      unverified.push({ ...baseItem, status: 'unverified', reason: unverifiedReason });
    } else {
      resolved.push({ ...baseItem, status: 'resolved' });
    }
  }

  return {
    previousScanId: previous.id,
    previousCompletedAt: previous.completedAt,
    counts: {
      new: newFingerprints.length,
      persisting: persistingFingerprints.length,
      resolved: resolved.length,
      unverified: unverified.length,
    },
    newFingerprints,
    persistingFingerprints,
    resolved,
    unverified,
  };
}
