export type Severity = 'high' | 'medium' | 'low';

export const WORKER_SCHEMA_VERSION = 'agentsec.worker.v1' as const;
export const QUICK_RULE_PACK_VERSION = 'agentsec.quick.2026.12.1' as const;

export type ScanCategory = 'configuration' | 'skill' | 'mcp' | 'memory' | 'secret';

export type Fixability = 'safe' | 'manual' | 'none';

export interface ScanOptions {
  enableOsvSupplyChain?: boolean | undefined;
  enableOllamaReview?: boolean | undefined;
  includeSessionContext?: boolean | undefined;
  probeLiveMcpState?: boolean | undefined;
  includeInstalledExtensions?: boolean | undefined;
}

export interface LlmSemanticReview {
  verdict: 'confirmed' | 'benign' | 'uncertain';
  model: string;
  rationale: string;
}

export interface RiskCounts {
  high: number;
  medium: number;
  low: number;
  total: number;
  safelyFixable: number;
}

export interface TargetSummary {
  id: string;
  name: string;
  kind: string;
  adapterId?: string;
  detectedVersion?: string;
  status: 'ready' | 'unavailable';
  lastScanAt?: string;
}

export interface Finding {
  id: string;
  fingerprint?: string;
  analyzerId?: string;
  ruleId: string;
  severity: Severity;
  category: ScanCategory;
  title: string;
  explanation: string;
  recommendation: string;
  fixability: Fixability;
  recipeId?: string;
  standards?: string[];
  llmReview?: LlmSemanticReview;
  evidence: {
    relativePath: string;
    selector?: string;
    summary: string;
  };
}

export type FindingDiffStatus = 'new' | 'persisting' | 'resolved' | 'unverified';

export interface ScanDiffItem {
  fingerprint: string;
  ruleId: string;
  severity: Severity;
  category: ScanCategory;
  title: string;
  relativePath: string;
  selector?: string;
  status: FindingDiffStatus;
  reason?: string;
}

export interface ScanDiffSummary {
  previousScanId: string;
  previousCompletedAt: string;
  counts: {
    new: number;
    persisting: number;
    resolved: number;
    unverified: number;
  };
  newFingerprints: string[];
  persistingFingerprints: string[];
  resolved: ScanDiffItem[];
  unverified: ScanDiffItem[];
}

export type AnalyzerStatus = 'completed' | 'skipped' | 'degraded';

export interface AnalyzerCoverage {
  id: string;
  label: string;
  status: AnalyzerStatus;
  objectsDiscovered: number;
  objectsScanned: number;
  findings: number;
  reason?: string;
}

export interface SkipSummary {
  reason: 'unsupported-type' | 'too-large' | 'unreadable' | 'symlink' | 'file-limit' | 'parse-error';
  count: number;
  description: string;
}

export interface ScanCoverage {
  status: 'complete' | 'partial';
  profile: 'quick';
  rulePackVersion: string;
  filesDiscovered: number;
  filesScanned: number;
  filesSkipped: number;
  skipSummary: SkipSummary[];
  analyzers: AnalyzerCoverage[];
}

export interface SubAgentAsset {
  name: string;
  relativePath: string;
  hostFormat: 'claude-agent' | 'opencode-agent' | 'openclaw-agent' | 'generic-agent';
  model?: string;
  permissionMode?: string;
  tools: string[];
  disallowedTools: string[];
  delegatesTo: string[];
  riskFlags: string[];
  effectivePermissionMode?: string;
  effectiveTools?: string[];
  effectiveRiskFlags?: string[];
  inheritanceChain?: string[];
}

export interface ExtensionAsset {
  kind: 'mcp' | 'skill' | 'plugin';
  name: string;
  relativePath: string;
  discoveryOrigin: 'declared' | 'disk';
  auditStatus: 'scanned' | 'partial' | 'metadata-only' | 'not-scanned';
  notScannedReason?: string;
  scannedFileCount?: number;
  dependencyCount?: number;
  version?: string;
  source?: string;
  pinned: boolean;
  enabled: boolean;
  declaredPermissions: string[];
}

export interface ExcludedExtensionArea {
  relativePath: string;
  category: 'extensions-dir' | 'marketplace-cache';
  itemCount: number;
  reason: string;
}

export interface McpDeclarationLayer {
  relativePath: string;
  scope: 'project' | 'user' | 'host';
  enabled: boolean;
}

export interface McpReconciliationItem {
  serverName: string;
  status: 'matched' | 'declared-only' | 'undeclared-observed' | 'disabled-but-observed' | 'disabled' | 'approval-only';
  declaredIn?: string;
  declarations?: McpDeclarationLayer[];
  observedIn?: string;
  observedSource?: 'host-snapshot' | 'host-cli' | 'approval-record';
  probeScope?: 'project-workspace' | 'user-host' | 'host-global';
  observedTools: string[];
  toolMetadataInspectedCount?: number;
  observedResourcesCount?: number;
  observedPromptsCount?: number;
  note: string;
}

export interface AssetInventory {
  agents: SubAgentAsset[];
  extensions: ExtensionAsset[];
  excludedExtensionAreas?: ExcludedExtensionArea[];
  mcpReconciliation?: McpReconciliationItem[];
}

export interface ScanResult {
  id: string;
  target: TargetSummary;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  filesScanned: number;
  coverage: ScanCoverage;
  counts: RiskCounts;
  findings: Finding[];
  diff?: ScanDiffSummary;
  inventory?: AssetInventory;
}

export interface McpDisablePreview {
  planId: string;
  scanId: string;
  targetId: string;
  findingId: string;
  relativePath: string;
  serverName: string;
  commandOrUrl: string;
  impactedFindingCount: number;
  impactedRules: string[];
  summary: string;
}

export interface SarifExportPayload {
  sarifJson: string;
  suggestedFileName: string;
}

export interface SarifExportOutcome {
  exported: boolean;
}

export interface RemediationItem {
  findingId: string;
  title: string;
  relativePath: string;
  recipeId: string;
  serverName?: string;
  selector?: string;
}

export interface RemediationPlan {
  id: string;
  scanId: string;
  targetId: string;
  createdAt: string;
  items: RemediationItem[];
}

export interface RemediationTransaction {
  id: string;
  planId: string;
  targetId: string;
  createdAt: string;
  status: 'applied' | 'rolled_back' | 'failed';
  changedCount: number;
  message: string;
  rescan?: ScanResult;
}

export interface ScanProgressEvent {
  type: 'scan-progress';
  scanId: string;
  phase: 'discovering' | 'configuration' | 'skills' | 'mcp' | 'memory' | 'finalizing';
  percent: number;
  message: string;
}

export type DesktopEvent = ScanProgressEvent;

export interface FindingPreviewLine {
  lineNumber: number;
  text: string;
  highlighted: boolean;
}

export interface FindingPreview {
  findingId: string;
  relativePath: string;
  selector?: string;
  startLine: number;
  endLine: number;
  totalLines: number;
  truncated: boolean;
  redacted: boolean;
  lines: FindingPreviewLine[];
}

export interface ResolvedFindingPath {
  absolutePath: string;
}

export interface DesktopBridge {
  discoverTargets: () => Promise<TargetSummary[]>;
  chooseTarget: () => Promise<TargetSummary | null>;
  startScan: (targetId: string, options?: ScanOptions) => Promise<ScanResult>;
  exportSarif: (scanId: string) => Promise<SarifExportOutcome>;
  cancelActiveScan: () => Promise<void>;
  planSafeFixes: (scanId: string) => Promise<RemediationPlan>;
  planMcpDisable: (scanId: string, findingId: string) => Promise<McpDisablePreview>;
  applySafeFixes: (planId: string) => Promise<RemediationTransaction>;
  rollback: (transactionId: string) => Promise<RemediationTransaction>;
  listHistory: () => Promise<RemediationTransaction[]>;
  listScans: (targetId?: string) => Promise<ScanResult[]>;
  previewFinding: (scanId: string, findingId: string) => Promise<FindingPreview>;
  revealFindingInFolder: (scanId: string, findingId: string) => Promise<void>;
  onEvent: (listener: (event: DesktopEvent) => void) => () => void;
}

export type WorkerRequest =
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'discover' }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'register-target'; rootPath: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'scan'; targetId: string; options?: ScanOptions }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'export-sarif'; scanId: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'plan-fixes'; scanId: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'plan-mcp-disable'; scanId: string; findingId: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'preview-finding'; scanId: string; findingId: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'resolve-finding-path'; scanId: string; findingId: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'apply-fixes'; planId: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'rollback'; transactionId: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'history' }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'scan-history'; targetId?: string };

export type WorkerRequestInput = WorkerRequest extends infer Request
  ? Request extends WorkerRequest
    ? Omit<Request, 'requestId' | 'schemaVersion'>
    : never
  : never;

export type WorkerPayload =
  | TargetSummary
  | TargetSummary[]
  | ScanResult
  | ScanResult[]
  | SarifExportPayload
  | McpDisablePreview
  | FindingPreview
  | ResolvedFindingPath
  | RemediationPlan
  | RemediationTransaction
  | RemediationTransaction[];

export type WorkerMessage =
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; type: 'event'; requestId: string; event: DesktopEvent }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; type: 'response'; requestId: string; ok: true; payload: WorkerPayload }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; type: 'response'; requestId: string; ok: false; error: string };

export type WorkerMessageInput = WorkerMessage extends infer Message
  ? Message extends WorkerMessage
    ? Omit<Message, 'schemaVersion'>
    : never
  : never;
