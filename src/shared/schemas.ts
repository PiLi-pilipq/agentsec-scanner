import { z } from 'zod';

import { WORKER_SCHEMA_VERSION } from './contracts';

const idSchema = z.string().min(1).max(160);
const timestampSchema = z.string().min(1).max(80);

export const targetIdSchema = idSchema;
export const scanIdSchema = idSchema;
export const findingIdSchema = idSchema;
export const planIdSchema = idSchema;
export const transactionIdSchema = idSchema;

export const scanOptionsSchema = z.object({
  enableOsvSupplyChain: z.boolean().optional(),
  enableOllamaReview: z.boolean().optional(),
  includeSessionContext: z.boolean().optional(),
  probeLiveMcpState: z.boolean().optional(),
  includeInstalledExtensions: z.boolean().optional(),
});

const llmSemanticReviewSchema = z.object({
  verdict: z.enum(['confirmed', 'benign', 'uncertain']),
  model: z.string().min(1).max(120),
  rationale: z.string().min(1).max(1_000),
});

const versionEnvelope = { schemaVersion: z.literal(WORKER_SCHEMA_VERSION) } as const;

const targetSummarySchema = z.object({
  id: idSchema,
  name: z.string().min(1).max(240),
  kind: z.string().min(1).max(120),
  adapterId: z.string().min(1).max(80).optional(),
  detectedVersion: z.string().min(1).max(80).optional(),
  status: z.enum(['ready', 'unavailable']),
  lastScanAt: timestampSchema.optional(),
});

const findingSchema = z.object({
  id: idSchema,
  fingerprint: idSchema.optional(),
  analyzerId: idSchema.optional(),
  ruleId: idSchema,
  severity: z.enum(['high', 'medium', 'low']),
  category: z.enum(['configuration', 'skill', 'mcp', 'memory', 'secret']),
  title: z.string().min(1).max(240),
  explanation: z.string().min(1).max(2_000),
  recommendation: z.string().min(1).max(2_000),
  fixability: z.enum(['safe', 'manual', 'none']),
  recipeId: idSchema.optional(),
  standards: z.array(z.string().min(1).max(120)).max(12).optional(),
  llmReview: llmSemanticReviewSchema.optional(),
  evidence: z.object({
    relativePath: z.string().max(2_048),
    selector: z.string().max(512).optional(),
    summary: z.string().min(1).max(2_000),
  }),
});

const scanDiffItemSchema = z.object({
  fingerprint: idSchema,
  ruleId: idSchema,
  severity: z.enum(['high', 'medium', 'low']),
  category: z.enum(['configuration', 'skill', 'mcp', 'memory', 'secret']),
  title: z.string().min(1).max(240),
  relativePath: z.string().max(2_048),
  selector: z.string().max(512).optional(),
  status: z.enum(['new', 'persisting', 'resolved', 'unverified']),
  reason: z.string().max(500).optional(),
});

const scanDiffSummarySchema = z.object({
  previousScanId: scanIdSchema,
  previousCompletedAt: timestampSchema,
  counts: z.object({
    new: z.number().int().nonnegative(),
    persisting: z.number().int().nonnegative(),
    resolved: z.number().int().nonnegative(),
    unverified: z.number().int().nonnegative(),
  }),
  newFingerprints: z.array(idSchema).max(100_000),
  persistingFingerprints: z.array(idSchema).max(100_000),
  resolved: z.array(scanDiffItemSchema).max(100_000),
  unverified: z.array(scanDiffItemSchema).max(100_000),
});

const riskCountsSchema = z.object({
  high: z.number().int().nonnegative(),
  medium: z.number().int().nonnegative(),
  low: z.number().int().nonnegative(),
  total: z.number().int().nonnegative(),
  safelyFixable: z.number().int().nonnegative(),
});

const analyzerCoverageSchema = z.object({
  id: idSchema,
  label: z.string().min(1).max(160),
  status: z.enum(['completed', 'skipped', 'degraded']),
  objectsDiscovered: z.number().int().nonnegative(),
  objectsScanned: z.number().int().nonnegative(),
  findings: z.number().int().nonnegative(),
  reason: z.string().max(1_000).optional(),
});

const skipSummarySchema = z.object({
  reason: z.enum(['unsupported-type', 'too-large', 'unreadable', 'symlink', 'file-limit', 'parse-error']),
  count: z.number().int().positive(),
  description: z.string().min(1).max(500),
});

const subAgentAssetSchema = z.object({
  name: z.string().min(1).max(240),
  relativePath: z.string().max(2_048),
  hostFormat: z.enum(['claude-agent', 'opencode-agent', 'openclaw-agent', 'generic-agent']),
  model: z.string().max(160).optional(),
  permissionMode: z.string().max(120).optional(),
  tools: z.array(z.string().max(160)).max(200),
  disallowedTools: z.array(z.string().max(160)).max(200),
  delegatesTo: z.array(z.string().max(160)).max(100),
  riskFlags: z.array(z.string().max(160)).max(32),
  effectivePermissionMode: z.string().max(120).optional(),
  effectiveTools: z.array(z.string().max(160)).max(300).optional(),
  effectiveRiskFlags: z.array(z.string().max(160)).max(32).optional(),
  inheritanceChain: z.array(z.string().max(300)).max(50).optional(),
});

const extensionAssetSchema = z.object({
  kind: z.enum(['mcp', 'skill', 'plugin']),
  name: z.string().min(1).max(240),
  relativePath: z.string().max(2_048),
  discoveryOrigin: z.enum(['declared', 'disk']),
  auditStatus: z.enum(['scanned', 'partial', 'metadata-only', 'not-scanned']),
  notScannedReason: z.string().max(500).optional(),
  scannedFileCount: z.number().int().nonnegative().optional(),
  dependencyCount: z.number().int().nonnegative().optional(),
  version: z.string().max(120).optional(),
  source: z.string().max(512).optional(),
  pinned: z.boolean(),
  enabled: z.boolean(),
  declaredPermissions: z.array(z.string().max(160)).max(100),
});

const excludedExtensionAreaSchema = z.object({
  relativePath: z.string().max(2_048),
  category: z.enum(['extensions-dir', 'marketplace-cache']),
  itemCount: z.number().int().nonnegative(),
  reason: z.string().min(1).max(500),
});

const mcpDeclarationLayerSchema = z.object({
  relativePath: z.string().max(2_048),
  scope: z.enum(['project', 'user', 'host']),
  enabled: z.boolean(),
});

const mcpReconciliationItemSchema = z.object({
  serverName: z.string().min(1).max(240),
  status: z.enum(['matched', 'declared-only', 'undeclared-observed', 'disabled-but-observed', 'disabled', 'approval-only']),
  declaredIn: z.string().max(2_048).optional(),
  declarations: z.array(mcpDeclarationLayerSchema).max(32).optional(),
  observedIn: z.string().max(2_048).optional(),
  observedSource: z.enum(['host-snapshot', 'host-cli', 'approval-record']).optional(),
  probeScope: z.enum(['project-workspace', 'user-host', 'host-global']).optional(),
  observedTools: z.array(z.string().max(160)).max(200),
  toolMetadataInspectedCount: z.number().int().nonnegative().optional(),
  observedResourcesCount: z.number().int().nonnegative().optional(),
  observedPromptsCount: z.number().int().nonnegative().optional(),
  note: z.string().min(1).max(500),
});

const assetInventorySchema = z.object({
  agents: z.array(subAgentAssetSchema).max(2_000),
  extensions: z.array(extensionAssetSchema).max(5_000),
  excludedExtensionAreas: z.array(excludedExtensionAreaSchema).max(200).optional(),
  mcpReconciliation: z.array(mcpReconciliationItemSchema).max(1_000).optional(),
});

const scanResultSchema = z.object({
  id: scanIdSchema,
  target: targetSummarySchema,
  startedAt: timestampSchema,
  completedAt: timestampSchema,
  durationMs: z.number().nonnegative(),
  filesScanned: z.number().int().nonnegative(),
  coverage: z.object({
    status: z.enum(['complete', 'partial']),
    profile: z.literal('quick'),
    rulePackVersion: z.string().min(1).max(160),
    filesDiscovered: z.number().int().nonnegative(),
    filesScanned: z.number().int().nonnegative(),
    filesSkipped: z.number().int().nonnegative(),
    skipSummary: z.array(skipSummarySchema).max(20),
    analyzers: z.array(analyzerCoverageSchema).max(40),
  }),
  counts: riskCountsSchema,
  findings: z.array(findingSchema).max(100_000),
  diff: scanDiffSummarySchema.optional(),
  inventory: assetInventorySchema.optional(),
});

const mcpDisablePreviewSchema = z.object({
  planId: planIdSchema,
  scanId: scanIdSchema,
  targetId: targetIdSchema,
  findingId: findingIdSchema,
  relativePath: z.string().max(2_048),
  serverName: z.string().min(1).max(240),
  commandOrUrl: z.string().max(512),
  impactedFindingCount: z.number().int().nonnegative(),
  impactedRules: z.array(idSchema).max(64),
  summary: z.string().min(1).max(2_000),
});

const findingPreviewSchema = z.object({
  findingId: findingIdSchema,
  relativePath: z.string().max(2_048),
  selector: z.string().max(512).optional(),
  startLine: z.number().int().positive(),
  endLine: z.number().int().positive(),
  totalLines: z.number().int().nonnegative(),
  truncated: z.boolean(),
  redacted: z.boolean(),
  lines: z.array(z.object({
    lineNumber: z.number().int().positive(),
    text: z.string().max(2_000),
    highlighted: z.boolean(),
  })).max(200),
});

const resolvedFindingPathSchema = z.object({
  absolutePath: z.string().min(1).max(4_096),
});

const sarifExportPayloadSchema = z.object({
  sarifJson: z.string().min(2).max(50 * 1024 * 1024),
  suggestedFileName: z.string().min(1).max(240),
});

const remediationItemSchema = z.object({
  findingId: idSchema,
  title: z.string().min(1).max(240),
  relativePath: z.string().max(2_048),
  recipeId: idSchema,
  serverName: z.string().max(240).optional(),
  selector: z.string().max(512).optional(),
});

const remediationPlanSchema = z.object({
  id: planIdSchema,
  scanId: scanIdSchema,
  targetId: targetIdSchema,
  createdAt: timestampSchema,
  items: z.array(remediationItemSchema).max(100_000),
});

const remediationTransactionSchema = z.object({
  id: transactionIdSchema,
  planId: planIdSchema,
  targetId: targetIdSchema,
  createdAt: timestampSchema,
  status: z.enum(['applied', 'rolled_back', 'failed']),
  changedCount: z.number().int().nonnegative(),
  message: z.string().min(1).max(2_000),
  rescan: scanResultSchema.optional(),
});

const progressEventSchema = z.object({
  type: z.literal('scan-progress'),
  scanId: z.string().max(160),
  phase: z.enum(['discovering', 'configuration', 'skills', 'mcp', 'memory', 'finalizing']),
  percent: z.number().min(0).max(100),
  message: z.string().min(1).max(500),
});

const workerPayloadSchema = z.union([
  targetSummarySchema,
  z.array(targetSummarySchema),
  scanResultSchema,
  z.array(scanResultSchema),
  sarifExportPayloadSchema,
  mcpDisablePreviewSchema,
  findingPreviewSchema,
  resolvedFindingPathSchema,
  remediationPlanSchema,
  remediationTransactionSchema,
  z.array(remediationTransactionSchema),
]);

export const workerRequestSchema = z.discriminatedUnion('operation', [
  z.object({ ...versionEnvelope, requestId: idSchema, operation: z.literal('discover') }),
  z.object({ ...versionEnvelope, requestId: idSchema, operation: z.literal('register-target'), rootPath: z.string().min(1) }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('scan'),
    targetId: targetIdSchema,
    options: scanOptionsSchema.optional(),
  }),
  z.object({ ...versionEnvelope, requestId: idSchema, operation: z.literal('export-sarif'), scanId: scanIdSchema }),
  z.object({ ...versionEnvelope, requestId: idSchema, operation: z.literal('plan-fixes'), scanId: scanIdSchema }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('plan-mcp-disable'),
    scanId: scanIdSchema,
    findingId: findingIdSchema,
  }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('preview-finding'),
    scanId: scanIdSchema,
    findingId: findingIdSchema,
  }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('resolve-finding-path'),
    scanId: scanIdSchema,
    findingId: findingIdSchema,
  }),
  z.object({ ...versionEnvelope, requestId: idSchema, operation: z.literal('apply-fixes'), planId: planIdSchema }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('rollback'),
    transactionId: transactionIdSchema,
  }),
  z.object({ ...versionEnvelope, requestId: idSchema, operation: z.literal('history') }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('scan-history'),
    targetId: targetIdSchema.optional(),
  }),
]);

export const workerMessageSchema = z.union([
  z.object({ ...versionEnvelope, type: z.literal('event'), requestId: idSchema, event: progressEventSchema }),
  z.object({
    ...versionEnvelope,
    type: z.literal('response'),
    requestId: idSchema,
    ok: z.literal(true),
    payload: workerPayloadSchema,
  }),
  z.object({
    ...versionEnvelope,
    type: z.literal('response'),
    requestId: idSchema,
    ok: z.literal(false),
    error: z.string().min(1).max(4_000),
  }),
]);

export {
  analyzerCoverageSchema,
  findingSchema,
  remediationPlanSchema,
  remediationTransactionSchema,
  sarifExportPayloadSchema,
  scanResultSchema,
  targetSummarySchema,
};
