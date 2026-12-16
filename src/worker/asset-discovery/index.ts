/** Offline metadata traversal, candidate recognition, and AI-BOM posture profiling. */
export { traverseDirectory, DEFAULT_TRAVERSAL_LIMITS } from './traversal';
export type { TraversalEntry, TraversalIssue, TraversalIssueReason, TraversalOptions, TraversalProgress, TraversalResult } from './traversal';

export { AssetRecognizer, AGENT_DISPLAY_NAMES, IDENTIFICATION_LIMITS, SUPPORTED_AGENT_IDS } from './identification';
export { discoverDirectoryAssets } from './directory-discovery';
export { ASSET_KIND_LABELS, assetDisplayGroup, formatIdentificationSummary } from './identification-summary';
export { assetDisplayPriority, assetUsage, isBackgroundAsset, summarizeAgentInstances, usageLabels } from './instance-summary';
export { traversalStatusLabel } from './traversal-summary';
export {
  ASSET_TIER_LABELS,
  assetExposureTier,
  buildAssetPostureProfile,
  formatAssetPostureMarkdown,
  formatAssetPostureTerminal,
} from './asset-profile';
export type { SupportedAgentId, AssetKind, IdentifiedAsset, IdentificationIssueReason, IdentificationIssue, IdentificationSummary, IdentificationOptions, DirectoryDiscoveryOptions, DirectoryDiscoveryResult } from './identification-types';
export type { AgentInstanceSummary, AssetUsage } from './instance-summary';
export type { AssetExposureTier, AssetPostureInstance, AssetPostureProfile, ScanStrategyRecommendation } from './asset-profile';
