import os from 'node:os';

import type {
  Finding,
  ReportExportFormat,
  ReportExportPayload,
  ScanResult,
  Severity,
} from '../shared/contracts';
import { APP_VERSION, APP_VERSION_TAG } from '../shared/version';
import { buildSarifReport } from './sarif';

const escapeHtml = (value: string): string =>
  value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');

const escapeRegex = (value: string): string =>
  value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export function redactSensitivePaths(text: string): string {
  if (!text) return text;
  let out = text;

  try {
    const home = os.homedir();
    if (home && home.length >= 3) {
      const forwardHome = home.replaceAll('\\', '/');
      out = out.replace(new RegExp(escapeRegex(home), 'gi'), '<HOME>');
      out = out.replace(new RegExp(escapeRegex(forwardHome), 'gi'), '<HOME>');
    }
  } catch {
    // Ignore os.homedir failures in restricted environments.
  }

  out = out
    .replace(/[A-Za-z]:\\Users\\[^\\/\s"'`]+/g, '<HOME>')
    .replace(/[A-Za-z]:\/Users\/[^\\/\s"'`]+/g, '<HOME>')
    .replace(/\/Users\/[^/\s"'`]+/g, '<HOME>')
    .replace(/\/home\/[^/\s"'`]+/g, '<HOME>');

  try {
    const username = os.userInfo().username;
    if (username && username.length >= 3) {
      out = out.replace(new RegExp(`(?<=^|[\\\\/@\\s"'(:])${escapeRegex(username)}(?=$|[\\\\/@\\s"'):])`, 'gi'), '<USER>');
    }
  } catch {
    // Ignore userInfo failures.
  }

  return out;
}

const sanitizeFinding = (finding: Finding): Finding => ({
  ...finding,
  title: redactSensitivePaths(finding.title),
  explanation: redactSensitivePaths(finding.explanation),
  recommendation: redactSensitivePaths(finding.recommendation),
  evidence: {
    ...finding.evidence,
    relativePath: redactSensitivePaths(finding.evidence.relativePath),
    ...(finding.evidence.selector ? { selector: redactSensitivePaths(finding.evidence.selector) } : {}),
    summary: redactSensitivePaths(finding.evidence.summary),
  },
  ...(finding.llmReview ? {
    llmReview: {
      ...finding.llmReview,
      rationale: redactSensitivePaths(finding.llmReview.rationale),
    },
  } : {}),
});

const sanitizeScanResult = (result: ScanResult): ScanResult => ({
  ...result,
  target: {
    ...result.target,
    name: redactSensitivePaths(result.target.name),
  },
  findings: result.findings.map(sanitizeFinding),
});

const safeFileSlug = (name: string): string =>
  name
    .toLowerCase()
    .replace(/[^a-z0-9\u4e00-\u9fa5_-]+/gi, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48) || 'agent-report';

const severityLabel: Record<Severity, string> = {
  high: '高风险',
  medium: '中风险',
  low: '低风险',
};

const computeSimpleScore = (result: ScanResult): number => {
  if (result.filesScanned === 0) return 0;
  const penalty = Math.min(92, result.counts.high * 22 + result.counts.medium * 6 + result.counts.low * 2);
  return Math.max(8, 100 - penalty);
};

const buildMarkdownReport = (result: ScanResult, redacted: boolean): string => {
  const score = computeSimpleScore(result);
  const lines: string[] = [
    `# AgentSec Scanner 安全扫描报告 — ${result.target.name}`,
    '',
    `- **安全评分**：${result.filesScanned === 0 ? '—' : `${score} / 100`}`,
    `- **扫描时间**：${result.completedAt}`,
    `- **已检文件**：${result.filesScanned.toLocaleString()} 个（覆盖状态：${result.coverage.status === 'complete' ? '完整覆盖' : '部分覆盖'}）`,
    `- **风险汇总**：共 **${result.counts.total}** 项（高风险 ${result.counts.high} · 中风险 ${result.counts.medium} · 低风险 ${result.counts.low}）`,
    `- **规则包版本**：\`${result.coverage.rulePackVersion}\``,
    `- **隐私路径脱敏**：${redacted ? '已开启（已隐去本机主目录与用户名）' : '未开启'}`,
    '',
    '---',
    '',
    '## 风险明细',
    '',
  ];

  if (result.findings.length === 0) {
    lines.push('本次扫描未发现需要处置的安全风险。');
  } else {
    result.findings.forEach((f, idx) => {
      lines.push(`### ${idx + 1}. [${severityLabel[f.severity]}] ${f.title}`);
      lines.push('');
      lines.push(`- **规则编号**：\`${f.ruleId}\``);
      lines.push(`- **位置**：\`${f.evidence.relativePath}${f.evidence.selector ? ` (${f.evidence.selector})` : ''}\``);
      if (f.standards?.length) {
        lines.push(`- **对应标准**：${f.standards.map((s) => `\`${s}\``).join(' · ')}`);
      }
      lines.push(`- **检出摘要**：${f.evidence.summary}`);
      lines.push(`- **风险说明**：${f.explanation}`);
      lines.push(`- **处置建议**：${f.recommendation}`);
      lines.push('');
    });
  }

  return lines.join('\n');
};

const buildHtmlReport = (result: ScanResult, redacted: boolean): string => {
  const score = computeSimpleScore(result);
  const scoreColor = score >= 85 ? '#059669' : score >= 60 ? '#1d4ed8' : '#e11d48';
  const findingsHtml = result.findings.length === 0
    ? '<div class="empty">本次扫描未发现安全隐患。</div>'
    : result.findings.map((f, idx) => {
      const badgeClass = f.severity;
      const standards = (f.standards ?? []).map((tag) => `<span class="std">${escapeHtml(tag)}</span>`).join('');
      return `
        <article class="finding ${badgeClass}">
          <div class="finding-head">
            <span class="sev ${badgeClass}">${severityLabel[f.severity]}</span>
            <code class="rule">${escapeHtml(f.ruleId)}</code>
            <span class="idx">#${idx + 1}</span>
          </div>
          <h3>${escapeHtml(f.title)}</h3>
          <div class="loc"><code>${escapeHtml(f.evidence.relativePath)}${f.evidence.selector ? ` · ${escapeHtml(f.evidence.selector)}` : ''}</code></div>
          <p class="summary">${escapeHtml(f.evidence.summary)}</p>
          <p class="explain">${escapeHtml(f.explanation)}</p>
          <div class="rec"><strong>修复建议：</strong>${escapeHtml(f.recommendation)}</div>
          ${standards ? `<div class="stds">${standards}</div>` : ''}
        </article>`;
    }).join('');

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>AgentSec Scanner 安全报告 - ${escapeHtml(result.target.name)}</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; padding: 28px 20px 48px; background: #f2f6fb; color: #1e293b; font: 14px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; }
    .wrap { max-width: 960px; margin: 0 auto; display: grid; gap: 18px; }
    .hero { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 18px; padding: 22px 26px; background: linear-gradient(135deg, #ffffff 0%, #f1f6ff 60%, #ecfdf7 100%); border: 1px solid #dce5f2; border-radius: 14px; }
    .hero-left { display: flex; align-items: center; gap: 18px; }
    .score { width: 64px; height: 64px; border-radius: 50%; display: grid; place-items: center; font-size: 22px; font-weight: 800; color: ${scoreColor}; border: 4px solid ${scoreColor}; background: #fff; flex-shrink: 0; }
    h1 { margin: 0; font-size: 20px; color: #0f1b33; }
    .meta { margin-top: 4px; color: #4b5d7a; font-size: 12.5px; }
    .tiles { display: flex; gap: 10px; }
    .tile { min-width: 78px; padding: 10px 14px; text-align: center; background: #fff; border: 1px solid #dce5f2; border-radius: 10px; }
    .tile span { display: block; font-size: 11px; color: #64748b; }
    .tile b { font-size: 20px; color: #0f1b33; }
    .tile.high b { color: #e11d48; }
    .tile.medium b { color: #d97706; }
    .tile.low b { color: #0284c7; }
    .finding { padding: 18px 20px; background: #fff; border: 1px solid #dce5f2; border-left: 4px solid #cbd5e1; border-radius: 12px; display: grid; gap: 8px; }
    .finding.high { border-left-color: #e11d48; }
    .finding.medium { border-left-color: #d97706; }
    .finding.low { border-left-color: #0284c7; }
    .finding-head { display: flex; align-items: center; gap: 8px; }
    .sev { padding: 2px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 700; }
    .sev.high { background: rgba(225,29,72,.1); color: #e11d48; }
    .sev.medium { background: rgba(217,119,6,.12); color: #d97706; }
    .sev.low { background: rgba(2,132,199,.1); color: #0284c7; }
    .rule, .loc code { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; padding: 2px 7px; border-radius: 5px; background: #f5f8fd; border: 1px solid #dce5f2; color: #334155; }
    .idx { margin-left: auto; color: #94a3b8; font-size: 12px; }
    h3 { margin: 2px 0 0; font-size: 16px; color: #0f1b33; }
    p { margin: 0; }
    .summary { color: #334155; font-size: 13px; }
    .explain { color: #526480; font-size: 13px; }
    .rec { padding: 10px 12px; border-radius: 8px; background: #f5f8fd; font-size: 13px; color: #0f1b33; }
    .stds { display: flex; flex-wrap: wrap; gap: 6px; }
    .std { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 11px; padding: 2px 8px; border-radius: 5px; background: rgba(2,132,199,.09); color: #0369a1; }
    .empty { padding: 28px; text-align: center; background: #fff; border: 1px solid #dce5f2; border-radius: 12px; color: #059669; font-weight: 600; }
    footer { text-align: center; color: #7c8da8; font-size: 12px; margin-top: 8px; }
    @media print { body { background: #fff; padding: 0; } .finding { break-inside: avoid; } }
  </style>
</head>
<body>
  <main class="wrap">
    <section class="hero">
      <div class="hero-left">
        <div class="score">${result.filesScanned === 0 ? '—' : score}</div>
        <div>
          <h1>${escapeHtml(result.target.name)} · 安全扫描报告</h1>
          <div class="meta">已检查 ${result.filesScanned.toLocaleString()} 文件 · 规则包 ${escapeHtml(result.coverage.rulePackVersion)} · ${escapeHtml(result.completedAt)}${redacted ? ' · 已脱敏本机路径' : ''}</div>
        </div>
      </div>
      <div class="tiles">
        <div class="tile high"><span>高风险</span><b>${result.counts.high}</b></div>
        <div class="tile medium"><span>中风险</span><b>${result.counts.medium}</b></div>
        <div class="tile low"><span>低风险</span><b>${result.counts.low}</b></div>
      </div>
    </section>
    ${findingsHtml}
    <footer>Generated locally by AgentSec Scanner ${APP_VERSION_TAG} · Pure Offline Security Audit</footer>
  </main>
</body>
</html>`;
};

export function buildFormattedReport(
  rawResult: ScanResult,
  format: ReportExportFormat,
  redactPaths: boolean,
): ReportExportPayload {
  const result = redactPaths ? sanitizeScanResult(rawResult) : rawResult;
  const dateStamp = new Date(result.completedAt).toISOString().slice(0, 10);
  const slug = safeFileSlug(result.target.name);

  if (format === 'sarif') {
    const sarif = buildSarifReport(result);
    return {
      format: 'sarif',
      content: redactPaths ? redactSensitivePaths(sarif.sarifJson) : sarif.sarifJson,
      suggestedFileName: sarif.suggestedFileName,
    };
  }

  if (format === 'json') {
    const jsonPayload = JSON.stringify({
      tool: 'AgentSec Scanner',
      version: APP_VERSION,
      exportedAt: new Date().toISOString(),
      redacted: redactPaths,
      target: result.target,
      filesScanned: result.filesScanned,
      counts: result.counts,
      coverage: result.coverage,
      findings: result.findings,
    }, null, 2);
    return {
      format: 'json',
      content: redactPaths ? redactSensitivePaths(jsonPayload) : jsonPayload,
      suggestedFileName: `agentsec-${slug}-${dateStamp}.json`,
    };
  }

  if (format === 'markdown') {
    const md = buildMarkdownReport(result, redactPaths);
    return {
      format: 'markdown',
      content: redactPaths ? redactSensitivePaths(md) : md,
      suggestedFileName: `agentsec-${slug}-${dateStamp}.md`,
    };
  }

  const html = buildHtmlReport(result, redactPaths);
  return {
    format: 'html',
    content: redactPaths ? redactSensitivePaths(html) : html,
    suggestedFileName: `agentsec-${slug}-${dateStamp}.html`,
  };
}
