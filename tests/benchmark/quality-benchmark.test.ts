import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { runDeepAnalysis } from '../../src/deep-analyzer/index';
import type { Finding } from '../../src/shared/contracts';
import { registerTarget } from '../../src/worker/discovery';
import { scanTarget } from '../../src/worker/scanner';
import { BENCHMARK_CORPUS, type BenchmarkCase, type BenchmarkCategory } from './corpus';

const temporaryDirectories: string[] = [];

const materializeCase = async (sample: BenchmarkCase): Promise<string> => {
  const root = await mkdtemp(path.join(tmpdir(), `agentsec-bench-${sample.id}-`));
  temporaryDirectories.push(root);
  for (const [relPath, content] of Object.entries(sample.files)) {
    const fullPath = path.join(root, relPath);
    await mkdir(path.dirname(fullPath), { recursive: true });
    if (typeof content === 'string') {
      await writeFile(fullPath, content, 'utf8');
    } else {
      await writeFile(fullPath, content);
    }
  }
  return root;
};

interface CategoryMetrics {
  ruleTp: number;
  ruleFn: number;
  ruleFp: number;
  caseExact: number;
  caseTotal: number;
  negTn: number;
  negFp: number;
}

interface EvidenceAuditIssue {
  caseId: string;
  ruleId: string;
  reason: string;
}

afterEach(async () => {
  await Promise.all(temporaryDirectories.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

describe('detection quality benchmark (FPR / FNR / evidence completeness)', () => {
  it('meets precision, recall, and high-severity evidence quality gates across the labeled corpus', async () => {
    const byCategory = new Map<BenchmarkCategory, CategoryMetrics>();
    const unexpectedRuleAlerts: Array<{ caseId: string; label: 'positive' | 'negative'; rules: string[] }> = [];
    const falseNegatives: Array<{ caseId: string; missingRules: string[] }> = [];
    const evidenceIssues: EvidenceAuditIssue[] = [];
    let highSeverityCount = 0;
    let totalDurationMs = 0;

    for (const sample of BENCHMARK_CORPUS) {
      if (!byCategory.has(sample.category)) {
        byCategory.set(sample.category, {
          ruleTp: 0,
          ruleFn: 0,
          ruleFp: 0,
          caseExact: 0,
          caseTotal: 0,
          negTn: 0,
          negFp: 0,
        });
      }
      const bucket = byCategory.get(sample.category)!;
      bucket.caseTotal += 1;

      const root = await materializeCase(sample);
      const target = await registerTarget(root);
      const started = Date.now();
      const scanResult = await scanTarget(target, () => undefined, sample.scanOptions);

      const allFindings: Finding[] = [...scanResult.findings];
      if (sample.includeDeepAnalyzer) {
        const deepOutcome = await runDeepAnalysis({
          schemaVersion: 'agentsec.analyzer.v1',
          operation: 'scan',
          targetRoot: root,
          capabilities: ['yara', 'ast-taint', 'archive-deep'],
        });
        for (const df of deepOutcome.findings) {
          allFindings.push({
            id: `deep_${df.ruleId}_${df.relativePath}`,
            fingerprint: `fp_deep_${df.ruleId}_${df.relativePath}`,
            analyzerId: 'deep-yara-ast',
            ruleId: df.ruleId,
            severity: df.severity,
            category: df.category,
            title: df.title,
            explanation: df.explanation,
            recommendation: df.recommendation,
            fixability: df.fixability,
            standards: ['OWASP-SKILL-05: Arbitrary Code Execution'],
            evidence: {
              relativePath: df.relativePath,
              ...(df.selector ? { selector: df.selector } : {}),
              summary: df.summary,
            },
          });
        }
      }
      totalDurationMs += Date.now() - started;

      // Exclude POSIX-only file mode noise (PERM-001) so cross-platform benchmark scores stay deterministic.
      const nonPermFindings = allFindings.filter((f) => f.ruleId !== 'PERM-001');
      const actualRules = new Set(nonPermFindings.map((f) => f.ruleId));
      const expectedRules = new Set(sample.expectedRules ?? []);

      const matched = [...expectedRules].filter((rule) => actualRules.has(rule));
      const missing = [...expectedRules].filter((rule) => !actualRules.has(rule));
      const unexpected = [...actualRules].filter((rule) => !expectedRules.has(rule));

      bucket.ruleTp += matched.length;
      bucket.ruleFn += missing.length;
      bucket.ruleFp += unexpected.length;

      if (missing.length === 0 && unexpected.length === 0) {
        bucket.caseExact += 1;
      }
      if (missing.length > 0) {
        falseNegatives.push({ caseId: sample.id, missingRules: missing });
      }
      if (unexpected.length > 0) {
        unexpectedRuleAlerts.push({ caseId: sample.id, label: sample.label, rules: unexpected });
      }

      if (sample.label === 'negative') {
        if (actualRules.size === 0) {
          bucket.negTn += 1;
        } else {
          bucket.negFp += 1;
        }
      }

      // Audit evidence completeness on every high-severity finding.
      for (const finding of allFindings) {
        if (finding.severity !== 'high') continue;
        highSeverityCount += 1;
        if (!finding.evidence.relativePath) {
          evidenceIssues.push({ caseId: sample.id, ruleId: finding.ruleId, reason: 'missing relativePath' });
        }
        if (!finding.evidence.selector) {
          evidenceIssues.push({ caseId: sample.id, ruleId: finding.ruleId, reason: 'missing selector' });
        }
        if (finding.evidence.summary.trim().length < 8) {
          evidenceIssues.push({ caseId: sample.id, ruleId: finding.ruleId, reason: 'summary too short' });
        }
        if (!finding.standards || finding.standards.length === 0) {
          evidenceIssues.push({ caseId: sample.id, ruleId: finding.ruleId, reason: 'missing OWASP standards' });
        }
        if (!finding.fingerprint) {
          evidenceIssues.push({ caseId: sample.id, ruleId: finding.ruleId, reason: 'missing stable fingerprint' });
        }
      }
    }

    let ruleTp = 0;
    let ruleFn = 0;
    let ruleFp = 0;
    let caseExact = 0;
    let negTn = 0;
    let negFp = 0;
    for (const metrics of byCategory.values()) {
      ruleTp += metrics.ruleTp;
      ruleFn += metrics.ruleFn;
      ruleFp += metrics.ruleFp;
      caseExact += metrics.caseExact;
      negTn += metrics.negTn;
      negFp += metrics.negFp;
    }

    const posCaseCount = BENCHMARK_CORPUS.filter((c) => c.label === 'positive').length;
    const negCaseCount = BENCHMARK_CORPUS.length - posCaseCount;
    const ruleRecall = ruleTp / Math.max(1, ruleTp + ruleFn);
    const ruleFnr = ruleFn / Math.max(1, ruleTp + ruleFn);
    const rulePrecision = ruleTp / Math.max(1, ruleTp + ruleFp);
    const caseFpr = negFp / Math.max(1, negFp + negTn);
    const evidencePassRate = (highSeverityCount - evidenceIssues.length) / Math.max(1, highSeverityCount);

    const summaryLines = [
      '\n=== AgentSec Detection Quality Benchmark (Rule-Level Scoring) ===',
      `Cases: ${BENCHMARK_CORPUS.length} (Pos: ${posCaseCount}, Neg: ${negCaseCount}, Exact-match: ${caseExact}/${BENCHMARK_CORPUS.length}) | Avg latency: ${Math.round(totalDurationMs / BENCHMARK_CORPUS.length)}ms/case`,
      `Rule-level Precision: ${(rulePrecision * 100).toFixed(1)}% | Recall: ${(ruleRecall * 100).toFixed(1)}% | FNR: ${(ruleFnr * 100).toFixed(1)}% (TP=${ruleTp}, FP=${ruleFp}, FN=${ruleFn})`,
      `Negative-case FPR: ${(caseFpr * 100).toFixed(1)}% (TN=${negTn}, FP=${negFp})`,
      `High-severity evidence completeness: ${(evidencePassRate * 100).toFixed(1)}% (${highSeverityCount} checked)`,
      ...[...byCategory.entries()].map(([cat, m]) =>
        `  - ${cat.padEnd(14)} ruleTP=${m.ruleTp} ruleFP=${m.ruleFp} ruleFN=${m.ruleFn} | exact=${m.caseExact}/${m.caseTotal}`,
      ),
    ];
    console.info(summaryLines.join('\n'));

    expect(falseNegatives, `Missed expected rules: ${JSON.stringify(falseNegatives)}`).toEqual([]);
    expect(unexpectedRuleAlerts, `Unexpected extra rules (rule-level FP): ${JSON.stringify(unexpectedRuleAlerts)}`).toEqual([]);
    expect(evidenceIssues, `Incomplete high-severity evidence: ${JSON.stringify(evidenceIssues)}`).toEqual([]);
    expect(rulePrecision).toBe(1);
    expect(ruleRecall).toBe(1);
    expect(caseFpr).toBe(0);
    expect(highSeverityCount).toBeGreaterThanOrEqual(8);
  });
});
