import type { Finding, SarifExportPayload, ScanResult, Severity } from '../shared/contracts';
import { APP_VERSION } from '../shared/version';
import { inferStandards } from './owasp-taxonomy';

const sarifLevel = (severity: Severity): 'error' | 'warning' | 'note' => {
  switch (severity) {
    case 'high': return 'error';
    case 'medium': return 'warning';
    case 'low': return 'note';
  }
};

const extractStartLine = (selector?: string): number | undefined => {
  if (!selector) return undefined;
  const match = /^line:(\d+)$/.exec(selector);
  if (!match?.[1]) return undefined;
  const parsed = Number.parseInt(match[1], 10);
  return Number.isInteger(parsed) && parsed >= 1 ? parsed : undefined;
};

/**
 * Generates an OASIS SARIF 2.1.0 compliant JSON report from a local ScanResult
 * (interoperable with GitHub Code Scanning, GitLab SAST, and SkillSpector CI pipelines).
 */
export function buildSarifReport(result: ScanResult): SarifExportPayload {
  const rulesById = new Map<string, Finding>();
  for (const finding of result.findings) {
    if (!rulesById.has(finding.ruleId)) rulesById.set(finding.ruleId, finding);
  }

  const rules = [...rulesById.values()].map((sample) => {
    const standards = sample.standards ?? inferStandards(sample.ruleId, sample.category);
    return {
      id: sample.ruleId,
      shortDescription: { text: sample.title },
      fullDescription: { text: sample.explanation },
      help: {
        text: `${sample.explanation}\n\n建议措施：${sample.recommendation}`,
        markdown: `**风险说明**：${sample.explanation}\n\n**处置建议**：${sample.recommendation}`,
      },
      defaultConfiguration: {
        level: sarifLevel(sample.severity),
      },
      properties: {
        category: sample.category,
        tags: ['security', 'ai-agent', sample.category, ...standards],
      },
    };
  });

  const sarifResults = result.findings.map((finding) => {
    const startLine = extractStartLine(finding.evidence.selector);
    const uri = (finding.evidence.relativePath || '.').replaceAll('\\', '/').replace(/^\[[^\]]+\]\//, '');
    return {
      ruleId: finding.ruleId,
      level: sarifLevel(finding.severity),
      message: {
        text: `${finding.title}：${finding.evidence.summary}`,
      },
      partialFingerprints: {
        primaryLocationLineHash: finding.id,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri,
              uriBaseId: '%SRCROOT%',
            },
            ...(startLine ? { region: { startLine } } : {}),
          },
          ...(finding.evidence.selector && !startLine
            ? { logicalLocations: [{ name: finding.evidence.selector, kind: 'member' }] }
            : {}),
        },
      ],
      properties: {
        category: finding.category,
        fixability: finding.fixability,
        recommendation: finding.recommendation,
        ...(finding.standards ? { standards: finding.standards } : {}),
        ...(finding.llmReview ? { llmReview: finding.llmReview } : {}),
      },
    };
  });

  const document = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'AgentSec Scanner',
            version: APP_VERSION,
            semanticVersion: APP_VERSION,
            informationUri: 'https://agentsec.example/',
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            startTimeUtc: result.startedAt,
            endTimeUtc: result.completedAt,
            properties: {
              targetName: result.target.name,
              targetKind: result.target.kind,
              rulePackVersion: result.coverage.rulePackVersion,
              coverageStatus: result.coverage.status,
              filesDiscovered: result.coverage.filesDiscovered,
              filesScanned: result.filesScanned,
            },
          },
        ],
        results: sarifResults,
      },
    ],
  };

  const safeTargetName = result.target.name.toLowerCase().replace(/[^a-z0-9._-]+/gi, '-').replace(/^-+|-+$/g, '') || 'agent';
  const dateStamp = result.completedAt.slice(0, 10);

  return {
    sarifJson: JSON.stringify(document, null, 2),
    suggestedFileName: `agentsec-${safeTargetName}-${dateStamp}.sarif.json`,
  };
}
