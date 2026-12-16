import { lstat, readFile, realpath } from 'node:fs/promises';
import path from 'node:path';
import * as zlib from 'node:zlib';

import type { FindingPreview, FindingPreviewLine, ScanResult } from '../shared/contracts';
import type { InternalTarget } from './discovery';

const MAX_PREVIEW_FILE_BYTES = 2 * 1024 * 1024;
const COMPRESSED_TEXT_LOG_RE = /\.(?:jsonl?|log|txt|md)\.(?:zst|gz)$/i;
const CONTEXT_BEFORE = 12;
const CONTEXT_AFTER = 16;
const MAX_LINE_CHARS = 400;

const NON_TEXT_EXTENSIONS = new Set([
  '.db', '.sqlite', '.sqlite3', '.zip', '.tar', '.tgz', '.gz', '.7z', '.rar',
  '.pyc', '.pyo', '.pyd', '.wasm', '.exe', '.dll', '.so', '.dylib', '.bin',
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.pdf',
]);

const SECRET_REDACTION_PATTERNS: readonly RegExp[] = [
  /\b(?:gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|sk-ant-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{12,}|xox[baprs]-[A-Za-z0-9-]{12,}|hf_[A-Za-z0-9]{12,}|npm_[A-Za-z0-9]{12,})\b/g,
  /((?:api[_-]?key|access[_-]?token|bearer[_-]?token|auth[_-]?token|secret|password)\s*["':=]+\s*["']?)([A-Za-z0-9_./+=-]{8,})(["']?)/gi,
];

const ensureContainedFile = async (rootDir: string, candidatePath: string): Promise<string> => {
  const resolvedRoot = path.resolve(rootDir);
  const resolvedCandidate = path.resolve(candidatePath);
  const normalizedRoot = resolvedRoot.endsWith(path.sep) ? resolvedRoot : `${resolvedRoot}${path.sep}`;
  if (resolvedCandidate !== resolvedRoot && !resolvedCandidate.startsWith(normalizedRoot)) {
    throw new Error('目标文件超出智能体目录范围，已拒绝访问。');
  }
  const [canonicalRoot, canonicalTarget] = await Promise.all([
    realpath(resolvedRoot),
    realpath(resolvedCandidate),
  ]);
  const normalizedCanonicalRoot = canonicalRoot.endsWith(path.sep) ? canonicalRoot : `${canonicalRoot}${path.sep}`;
  if (canonicalTarget !== canonicalRoot && !canonicalTarget.startsWith(normalizedCanonicalRoot)) {
    throw new Error('目标文件通过符号链接超出智能体目录范围，已拒绝访问。');
  }
  const stats = await lstat(canonicalTarget);
  if (!stats.isFile()) {
    throw new Error('目标路径不是可预览的普通文件。');
  }
  return canonicalTarget;
};

/**
 * Resolves a finding's relativePath to a verified absolute path inside the target's
 * primary root, declared additional roots, or declared companion files.
 */
export async function resolveSafeFindingPath(
  target: InternalTarget,
  relativePath: string,
): Promise<string> {
  const normalized = relativePath.replaceAll('\\', '/').trim();
  if (!normalized) throw new Error('该告警没有对应的文件路径。');

  for (const companionPath of target.companionFiles ?? []) {
    const base = path.basename(companionPath);
    if (normalized === base || normalized === `[companion]/${base}`) {
      const canonical = await realpath(companionPath);
      const stats = await lstat(canonical);
      if (!stats.isFile()) throw new Error('伴随配置文件不可访问。');
      return canonical;
    }
  }

  for (const extra of target.additionalRoots ?? []) {
    const prefix = `[${extra.label}]/`;
    if (normalized.startsWith(prefix)) {
      const innerRel = normalized.slice(prefix.length);
      return ensureContainedFile(extra.rootPath, path.join(extra.rootPath, innerRel));
    }
  }

  if (normalized.startsWith('[') || path.isAbsolute(normalized)) {
    throw new Error('无法安全定位该虚拟或外部路径。');
  }

  return ensureContainedFile(target.rootPath, path.join(target.rootPath, normalized));
}

const inferAnchorLine = (lines: readonly string[], selector: string | undefined): number | undefined => {
  if (!selector) return undefined;
  const lineMatch = /(?:^|:)line:(\d+)/i.exec(selector);
  if (lineMatch?.[1]) {
    const parsed = Number.parseInt(lineMatch[1], 10);
    if (Number.isFinite(parsed) && parsed >= 1) return Math.min(lines.length, parsed);
  }

  const tokens = selector
    .split(/[.:/\[\]]+/)
    .map((part) => part.trim())
    .filter((part) => part.length >= 2 && !['mcpServers', 'REDACT', 'REDACTED', 'line'].includes(part));

  for (const token of tokens) {
    const needle = token.toLowerCase();
    const idx = lines.findIndex((line) => line.toLowerCase().includes(needle));
    if (idx >= 0) return idx + 1;
  }
  return undefined;
};

const redactLine = (text: string): { text: string; redacted: boolean } => {
  let redacted = false;
  let output = text;
  output = output.replace(SECRET_REDACTION_PATTERNS[0]!, (match) => {
    redacted = true;
    return `${match.slice(0, 4)}***[已脱敏]`;
  });
  output = output.replace(SECRET_REDACTION_PATTERNS[1]!, (full, prefix: string, secret: string, suffix: string) => {
    if (/^(?:\$\{|env:|process\.|os\.|your_|example|placeholder|sample|false|true)/i.test(secret)) {
      return full;
    }
    redacted = true;
    return `${prefix}${secret.slice(0, 3)}***[已脱敏]${suffix}`;
  });
  return { text: output, redacted };
};

export async function buildFindingPreview(
  scan: ScanResult,
  findingId: string,
  target: InternalTarget,
): Promise<FindingPreview> {
  const finding = scan.findings.find((item) => item.id === findingId);
  if (!finding) throw new Error('未找到该告警记录，请重新扫描后再试。');

  const filePath = await resolveSafeFindingPath(target, finding.evidence.relativePath);
  const ext = path.extname(filePath).toLowerCase();
  const isCompressedTextLog = COMPRESSED_TEXT_LOG_RE.test(filePath);
  if (!isCompressedTextLog && NON_TEXT_EXTENSIONS.has(ext)) {
    throw new Error(`该文件（${ext || '二进制'}）不是纯文本文档，建议使用“在文件夹中定位”核实。`);
  }

  const stats = await lstat(filePath);
  if (stats.size > MAX_PREVIEW_FILE_BYTES) {
    throw new Error('该文档超过 2 MiB 在线预览上限，请使用“在文件夹中定位”通过本地编辑器查看。');
  }

  let raw: string;
  if (isCompressedTextLog) {
    const buf = await readFile(filePath);
    if (filePath.toLowerCase().endsWith('.zst')) {
      const zstdDecompress = (zlib as { zstdDecompressSync?: (b: Buffer, opts?: { maxOutputLength?: number }) => Buffer }).zstdDecompressSync;
      if (typeof zstdDecompress !== 'function') {
        throw new Error('当前 Node.js 运行时不支持 Zstd 解压预览，请使用“在文件夹中定位”核实。');
      }
      try {
        raw = zstdDecompress(buf, { maxOutputLength: MAX_PREVIEW_FILE_BYTES }).toString('utf8');
      } catch {
        throw new Error('该压缩会话解压后超过 2 MiB 预览上限或格式异常，请使用“在文件夹中定位”查看。');
      }
    } else {
      try {
        raw = zlib.gunzipSync(buf, { maxOutputLength: MAX_PREVIEW_FILE_BYTES }).toString('utf8');
      } catch {
        throw new Error('该压缩会话解压后超过 2 MiB 预览上限或格式异常，请使用“在文件夹中定位”查看。');
      }
    }
  } else {
    raw = await readFile(filePath, 'utf8');
  }
  if (raw.includes('\u0000')) {
    throw new Error('检测到二进制内容，无法以纯文本方式预览，请使用“在文件夹中定位”核实。');
  }

  const allLines = raw.split(/\r?\n/);
  const totalLines = allLines.length;
  const anchorLine = inferAnchorLine(allLines, finding.evidence.selector);
  const startLine = anchorLine ? Math.max(1, anchorLine - CONTEXT_BEFORE) : 1;
  const endLine = anchorLine
    ? Math.min(totalLines, anchorLine + CONTEXT_AFTER)
    : Math.min(totalLines, 30);

  let anyRedacted = false;
  const previewLines: FindingPreviewLine[] = [];
  for (let lineNum = startLine; lineNum <= endLine; lineNum += 1) {
    const rawLine = allLines[lineNum - 1] ?? '';
    const clipped = rawLine.length > MAX_LINE_CHARS ? `${rawLine.slice(0, MAX_LINE_CHARS)} …` : rawLine;
    const { text, redacted } = redactLine(clipped);
    if (redacted) anyRedacted = true;
    previewLines.push({
      lineNumber: lineNum,
      text,
      highlighted: anchorLine !== undefined && lineNum === anchorLine,
    });
  }

  return {
    findingId: finding.id,
    relativePath: finding.evidence.relativePath,
    ...(finding.evidence.selector ? { selector: finding.evidence.selector } : {}),
    startLine,
    endLine,
    totalLines,
    truncated: startLine > 1 || endLine < totalLines,
    redacted: anyRedacted,
    lines: previewLines,
  };
}
