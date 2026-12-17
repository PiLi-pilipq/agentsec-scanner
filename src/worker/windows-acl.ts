import { execFile } from 'node:child_process';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const ICACLS_TIMEOUT_MS = 3_000;
const ICACLS_MAX_BUFFER = 128 * 1024;
export const MAX_WINDOWS_ACL_FILES_PER_SCAN = 60;

export interface WindowsAclEntry {
  principal: string;
  rawRights: string[];
  accessLevel: 'write' | 'read' | 'none';
  denied: boolean;
  inheritOnly: boolean;
}

export interface WindowsAclRiskAssessment {
  overbroad: boolean;
  severity: 'high' | 'medium';
  riskyEntries: WindowsAclEntry[];
  summary: string;
}

export type WindowsAclCheckResult =
  | { status: 'ok'; assessment: WindowsAclRiskAssessment }
  | { status: 'error'; reason: string };

const BROAD_PRINCIPAL_RE = /^(?:(?:nt authority\\)?everyone|所有人|\*?s-1-1-0|(?:builtin\\)?users|builtin\\用户|\*?s-1-5-32-545|(?:nt authority\\)?authenticated users|(?:nt authority\\)?经过身份验证的用户|\*?s-1-5-11|(?:builtin\\)?guests|builtin\\来宾|\*?s-1-5-32-546|(?:nt authority\\)?anonymous logon|(?:nt authority\\)?匿名登录|\*?s-1-5-7)$/i;

const INHERITANCE_FLAGS = new Set(['I', 'OI', 'CI', 'IO', 'NP']);
const WRITE_RIGHTS = new Set(['F', 'M', 'W', 'GA', 'GW', 'WD', 'AD', 'WDAC', 'WO', 'D', 'DC']);
const READ_RIGHTS = new Set(['R', 'RX', 'GR', 'RD', 'REA', 'RC']);

const extractRightsTokens = (rightsPart: string): string[] => {
  const tokens: string[] = [];
  const parenRe = /\(([^)]+)\)/g;
  let match: RegExpExecArray | null;
  while ((match = parenRe.exec(rightsPart)) !== null) {
    const inner = match[1]?.trim();
    if (!inner) continue;
    for (const part of inner.split(',')) {
      const cleaned = part.trim().toUpperCase();
      if (cleaned) tokens.push(cleaned);
    }
  }
  return tokens;
};

const classifyRights = (tokens: readonly string[]): { accessLevel: WindowsAclEntry['accessLevel']; denied: boolean; inheritOnly: boolean } => {
  const denied = tokens.includes('DENY');
  const inheritOnly = tokens.includes('IO');
  if (denied || tokens.includes('N')) {
    return { accessLevel: 'none', denied, inheritOnly };
  }
  const effective = tokens.filter((t) => !INHERITANCE_FLAGS.has(t));
  if (effective.some((t) => WRITE_RIGHTS.has(t))) {
    return { accessLevel: 'write', denied, inheritOnly };
  }
  if (effective.some((t) => READ_RIGHTS.has(t))) {
    return { accessLevel: 'read', denied, inheritOnly };
  }
  return { accessLevel: 'none', denied, inheritOnly };
};

/**
 * Parses `icacls.exe <filePath>` output into structured ACE records.
 * Supports English and Chinese Windows locales as well as canonical SIDs.
 */
export function parseIcaclsOutput(output: string, filePath: string): WindowsAclEntry[] {
  const entries: WindowsAclEntry[] = [];
  const normalizedTarget = filePath.trim();
  const normalizedTargetLower = normalizedTarget.toLowerCase();
  const lines = output.split(/\r?\n/);

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    if (/^(?:Successfully processed|已成功处理)\s+\d+/i.test(trimmed)) continue;

    let aceText = trimmed;
    if (normalizedTarget && aceText.toLowerCase().startsWith(normalizedTargetLower)) {
      const rest = aceText.slice(normalizedTarget.length);
      if (/^\s+/.test(rest)) {
        aceText = rest.trim();
      }
    }

    const colonIdx = aceText.indexOf(':(');
    if (colonIdx <= 0) continue;

    const principal = aceText.slice(0, colonIdx).trim();
    const rightsPart = aceText.slice(colonIdx + 1).trim();
    if (!principal || !rightsPart) continue;

    const rawRights = extractRightsTokens(rightsPart);
    if (rawRights.length === 0) continue;

    const { accessLevel, denied, inheritOnly } = classifyRights(rawRights);
    entries.push({ principal, rawRights, accessLevel, denied, inheritOnly });
  }

  return entries;
}

const formatRightsSummary = (entry: WindowsAclEntry): string => {
  const effective = entry.rawRights.filter((t) => !INHERITANCE_FLAGS.has(t));
  const tag = entry.accessLevel === 'write' ? '可读写/完全控制' : '可读';
  return `${entry.principal} (${tag}: ${effective.join(',')})`;
};

/**
 * Evaluates whether parsed Windows ACE entries grant overbroad access to non-owner broad groups
 * (Everyone, BUILTIN\Users, Authenticated Users, Guests, Anonymous Logon).
 */
export function evaluateWindowsAclRisk(entries: readonly WindowsAclEntry[]): WindowsAclRiskAssessment {
  const riskyEntries = entries.filter(
    (entry) =>
      !entry.denied
      && !entry.inheritOnly
      && entry.accessLevel !== 'none'
      && BROAD_PRINCIPAL_RE.test(entry.principal),
  );

  if (riskyEntries.length === 0) {
    return {
      overbroad: false,
      severity: 'medium',
      riskyEntries: [],
      summary: 'Windows ACL 仅授权当前用户或系统管理员访问。',
    };
  }

  const hasWrite = riskyEntries.some((entry) => entry.accessLevel === 'write');
  const details = riskyEntries.map(formatRightsSummary).join('；');
  return {
    overbroad: true,
    severity: hasWrite ? 'high' : 'medium',
    riskyEntries,
    summary: `Windows ACL 允许宽泛用户组访问该敏感文件：${details}。`,
  };
}

/**
 * Read-only Windows ACL check backed by system `icacls.exe`.
 * Never modifies permissions, never invokes a shell, and enforces a strict timeout.
 */
export async function inspectWindowsFileAcl(filePath: string): Promise<WindowsAclCheckResult> {
  if (process.platform !== 'win32') {
    return { status: 'error', reason: '非 Windows 平台跳过 Windows ACL 检查' };
  }
  const resolved = path.resolve(filePath);
  if (!resolved || resolved.startsWith('-') || resolved.startsWith('/')) {
    return { status: 'error', reason: '无效的 Windows 文件路径' };
  }

  try {
    const { stdout } = await execFileAsync('icacls.exe', [resolved], {
      windowsHide: true,
      timeout: ICACLS_TIMEOUT_MS,
      maxBuffer: ICACLS_MAX_BUFFER,
      encoding: 'utf8',
    });
    const entries = parseIcaclsOutput(stdout, resolved);
    if (entries.length === 0) {
      return { status: 'error', reason: '未能解析 Windows ACL 输出条目' };
    }
    return { status: 'ok', assessment: evaluateWindowsAclRisk(entries) };
  } catch (error: unknown) {
    const code = typeof error === 'object' && error !== null && 'code' in error
      ? String((error as { code?: unknown }).code ?? '')
      : '';
    return {
      status: 'error',
      reason: code ? `Windows ACL 只读查询失败（${code}）` : 'Windows ACL 只读查询失败',
    };
  }
}
