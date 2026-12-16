import type { AssetKind, DirectoryDiscoveryResult, IdentifiedAsset } from './identification-types';
import { ASSET_KIND_LABELS } from './identification-summary';
import { isBackgroundAsset, summarizeAgentInstances, type AgentInstanceSummary } from './instance-summary';

export type AssetExposureTier =
  | 'tier1-execution'
  | 'tier2-instruction-extension'
  | 'tier3-data-supply-chain';

export const ASSET_TIER_LABELS: Record<AssetExposureTier, string> = {
  'tier1-execution': '一级 · 高敏执行层（配置 / Hook / MCP / 子代理 / 入口）',
  'tier2-instruction-extension': '二级 · 指令与扩展层（提示词规则 / Skill / 插件）',
  'tier3-data-supply-chain': '三级 · 数据与供应链层（记忆库 / 依赖清单 / 归档 / 目录线索）',
};

export interface ScanStrategyRecommendation {
  id: string;
  priority: 'high' | 'medium' | 'info';
  title: string;
  rationale: string;
  suggestedOption?: 'enableOsvSupplyChain' | 'includeInstalledExtensions' | 'probeLiveMcpState';
}

export interface AssetPostureInstance {
  id: string;
  agentId: AgentInstanceSummary['agentId'];
  agentName: string;
  rootPath: string;
  relativeRoot: string;
  installationStatus: 'unconfirmed';
  enabledStatus: 'unconfirmed';
  recommendedForScan: boolean;
  assetCount: number;
  candidateAssetCount: number;
  tierCounts: Record<AssetExposureTier, number>;
  kindCounts: Partial<Record<AssetKind, number>>;
  highRiskSignals: string[];
}

export interface AssetPostureProfile {
  schemaVersion: 'agentsec.asset-posture.v1';
  ruleVersion: string;
  rootPath: string;
  coverageStatus: 'completed' | 'partial';
  totals: {
    totalAssets: number;
    actionableAssets: number;
    filteredNoiseAssets: number;
    candidateInstances: number;
    recommendedScanTargets: number;
  };
  noiseBreakdown: {
    example: number;
    dependencyPackage: number;
    background: number;
    archive: number;
  };
  tierCounts: Record<AssetExposureTier, number>;
  kindCounts: Partial<Record<AssetKind, number>>;
  agentCounts: Record<string, number>;
  instances: AssetPostureInstance[];
  recommendations: ScanStrategyRecommendation[];
}

export function assetExposureTier(kind: AssetKind): AssetExposureTier {
  if (['configuration', 'hook', 'mcp', 'subagent', 'application-entry'].includes(kind)) {
    return 'tier1-execution';
  }
  if (['instruction', 'skill', 'plugin'].includes(kind)) {
    return 'tier2-instruction-extension';
  }
  return 'tier3-data-supply-chain';
}

const isNoiseAsset = (asset: IdentifiedAsset): 'example' | 'dependencyPackage' | 'background' | 'archive' | null => {
  if (asset.origin === 'example') return 'example';
  if (asset.origin === 'dependency-package') return 'dependencyPackage';
  if (asset.kind === 'archive' || asset.origin === 'archive') return 'archive';
  if (isBackgroundAsset(asset)) return 'background';
  return null;
};

const isStrongScanInstance = (
  instance: AgentInstanceSummary,
  assetById: ReadonlyMap<string, IdentifiedAsset>,
): boolean => {
  for (const assetId of instance.assetIds) {
    const asset = assetById.get(assetId);
    if (!asset || isBackgroundAsset(asset)) continue;
    if (
      (asset.confidence === 'high' || asset.confidence === 'medium')
      && ['configuration', 'mcp', 'hook', 'skill', 'instruction', 'subagent'].includes(asset.kind)
    ) {
      return true;
    }
  }
  return false;
};

const collectHighRiskSignals = (
  instance: AgentInstanceSummary,
  assetById: ReadonlyMap<string, IdentifiedAsset>,
): string[] => {
  const signals: string[] = [];
  const activeAssets = instance.assetIds
    .map((id) => assetById.get(id))
    .filter((asset): asset is IdentifiedAsset => !!asset && !isBackgroundAsset(asset));
  const hooks = activeAssets.filter((asset) => asset.kind === 'hook').length;
  const mcps = activeAssets.filter((asset) => asset.kind === 'mcp').length;
  const subagents = activeAssets.filter((asset) => asset.kind === 'subagent').length;
  const skills = activeAssets.filter((asset) => asset.kind === 'skill').length;
  const plugins = activeAssets.filter((asset) => asset.kind === 'plugin').length;
  const memories = activeAssets.filter((asset) => asset.kind === 'memory').length;

  if (hooks > 0) signals.push(`含 ${hooks} 处 Hook 自动执行声明`);
  if (mcps > 0) signals.push(`含 ${mcps} 处 MCP 服务配置`);
  if (subagents > 0) signals.push(`含 ${subagents} 处子代理权限定义`);
  if (skills > 0) signals.push(`含 ${skills} 个 Skill 技能扩展`);
  if (plugins > 0) signals.push(`含 ${plugins} 份插件清单`);
  if (memories > 0) signals.push(`含 ${memories} 项本地记忆资产`);
  return signals;
};

/**
 * Builds an AI-BOM asset posture profile and actionable scan recommendations
 * from bounded offline directory discovery output without elevating install or safety claims.
 */
export function buildAssetPostureProfile(result: DirectoryDiscoveryResult): AssetPostureProfile {
  const { traversal, identification } = result;
  const assets = identification.assets;
  const assetById = new Map(assets.map((asset) => [asset.id, asset]));

  const noiseBreakdown = {
    example: 0,
    dependencyPackage: 0,
    background: 0,
    archive: 0,
  };
  const tierCounts: Record<AssetExposureTier, number> = {
    'tier1-execution': 0,
    'tier2-instruction-extension': 0,
    'tier3-data-supply-chain': 0,
  };
  const kindCounts: Partial<Record<AssetKind, number>> = {};
  const agentCounts: Record<string, number> = {};
  const actionable: IdentifiedAsset[] = [];

  for (const asset of assets) {
    const noise = isNoiseAsset(asset);
    if (noise) {
      noiseBreakdown[noise] += 1;
      continue;
    }
    actionable.push(asset);
    tierCounts[assetExposureTier(asset.kind)] += 1;
    kindCounts[asset.kind] = (kindCounts[asset.kind] ?? 0) + 1;
    agentCounts[asset.agentName] = (agentCounts[asset.agentName] ?? 0) + 1;
  }

  const rawInstances = summarizeAgentInstances(assets);
  const instances: AssetPostureInstance[] = rawInstances.map((inst) => {
    const instTiers: Record<AssetExposureTier, number> = {
      'tier1-execution': 0,
      'tier2-instruction-extension': 0,
      'tier3-data-supply-chain': 0,
    };
    for (const id of inst.assetIds) {
      const asset = assetById.get(id);
      if (!asset || isBackgroundAsset(asset)) continue;
      instTiers[assetExposureTier(asset.kind)] += 1;
    }
    return {
      id: inst.id,
      agentId: inst.agentId,
      agentName: inst.agentName,
      rootPath: inst.rootPath,
      relativeRoot: inst.relativeRoot,
      installationStatus: 'unconfirmed',
      enabledStatus: 'unconfirmed',
      recommendedForScan: isStrongScanInstance(inst, assetById),
      assetCount: inst.assetCount,
      candidateAssetCount: inst.candidateAssetCount,
      tierCounts: instTiers,
      kindCounts: { ...inst.kindCounts },
      highRiskSignals: collectHighRiskSignals(inst, assetById),
    };
  });

  const filteredNoiseAssets =
    noiseBreakdown.example
    + noiseBreakdown.dependencyPackage
    + noiseBreakdown.background
    + noiseBreakdown.archive;
  const coverageStatus: 'completed' | 'partial' =
    traversal.status === 'completed' && identification.status === 'completed' ? 'completed' : 'partial';

  const recommendations: ScanStrategyRecommendation[] = [];
  const hookCount = kindCounts.hook ?? 0;
  const subagentCount = kindCounts.subagent ?? 0;
  const mcpCount = kindCounts.mcp ?? 0;
  const depCount = kindCounts['dependency-manifest'] ?? 0;
  const pluginCount = kindCounts.plugin ?? 0;
  const memoryCount = kindCounts.memory ?? 0;

  if (hookCount > 0 || subagentCount > 0) {
    recommendations.push({
      id: 'review-execution-hooks-subagents',
      priority: 'high',
      title: '优先审计高敏自动执行面（Hook 与子代理）',
      rationale: `共识别 ${hookCount} 处 Hook 声明、${subagentCount} 处子代理定义，建议优先核查自动触发命令、bypassPermissions 与通配工具权限。`,
    });
  }
  if (mcpCount > 0) {
    recommendations.push({
      id: 'audit-mcp-servers',
      priority: 'high',
      title: '核查 MCP 服务配置与运行态一致性',
      rationale: `共识别 ${mcpCount} 处 MCP 配置声明，建议检查动态包版本锁定、明文密钥与超时设置，并按需开启只读运行态核验。`,
      suggestedOption: 'probeLiveMcpState',
    });
  }
  if (depCount > 0) {
    recommendations.push({
      id: 'enable-osv-supply-chain',
      priority: 'medium',
      title: '建议开启 OSV.dev 第三方依赖漏洞（CVE）核查',
      rationale: `在 Agent 关联目录中发现 ${depCount} 份依赖清单（package.json / lockfile / requirements.txt / pyproject.toml），开启 OSV 扫描可覆盖供应链已知漏洞。`,
      suggestedOption: 'enableOsvSupplyChain',
    });
  }
  if (pluginCount > 0) {
    recommendations.push({
      id: 'scan-installed-extensions',
      priority: 'medium',
      title: '建议对已识别插件清单开启扩展源码深度扫描',
      rationale: `发现 ${pluginCount} 份插件/扩展清单，静态清点仅核对元数据，开启扩展包体扫描可进一步排查隐蔽命令执行与凭据读取。`,
      suggestedOption: 'includeInstalledExtensions',
    });
  }
  if (memoryCount > 0) {
    recommendations.push({
      id: 'inspect-local-memory',
      priority: 'medium',
      title: '将本地记忆文件/数据库纳入只读提示注入审查',
      rationale: `共识别 ${memoryCount} 项本地记忆资产（其中 SQLite 数据库在发现阶段未读取内容），建议通过主扫描器执行只读记忆投毒检查。`,
    });
  }
  if (coverageStatus === 'partial') {
    recommendations.push({
      id: 'review-partial-coverage',
      priority: 'medium',
      title: '本次目录发现存在未完全覆盖范围，需注意盲区',
      rationale: '遍历或识别过程触发了跳过（如符号链接/无权限）或预算限制，当前资产清册仅反映已处理范围，不代表未发现即不存在风险。',
    });
  }
  if (filteredNoiseAssets > 0) {
    recommendations.push({
      id: 'noise-filtered-summary',
      priority: 'info',
      title: '已自动分离背景噪音与非真实配置资产',
      rationale: `已自动过滤 ${filteredNoiseAssets} 项噪音（样例 ${noiseBreakdown.example} / 依赖包 ${noiseBreakdown.dependencyPackage} / 临时缓存与市场 ${noiseBreakdown.background} / 安装归档 ${noiseBreakdown.archive}），避免误计为可扫描智能体实例。`,
    });
  }

  return {
    schemaVersion: 'agentsec.asset-posture.v1',
    ruleVersion: identification.ruleVersion,
    rootPath: traversal.rootPath,
    coverageStatus,
    totals: {
      totalAssets: assets.length,
      actionableAssets: actionable.length,
      filteredNoiseAssets,
      candidateInstances: instances.length,
      recommendedScanTargets: instances.filter((inst) => inst.recommendedForScan).length,
    },
    noiseBreakdown,
    tierCounts,
    kindCounts,
    agentCounts,
    instances,
    recommendations,
  };
}

const priorityLabel: Record<ScanStrategyRecommendation['priority'], string> = {
  high: '高优先',
  medium: '建议',
  info: '说明',
};

export function formatAssetPostureTerminal(profile: AssetPostureProfile): string[] {
  const lines: string[] = [
    '\n【资产暴露面分级与扫描建议（AI-BOM 摘要）】',
    `有效纳管资产：${profile.totals.actionableAssets} 项（已过滤噪音 ${profile.totals.filteredNoiseAssets} 项）；推荐纳管扫描实例：${profile.totals.recommendedScanTargets} / ${profile.totals.candidateInstances} 个`,
    `  · ${ASSET_TIER_LABELS['tier1-execution']}：${profile.tierCounts['tier1-execution']} 项`,
    `  · ${ASSET_TIER_LABELS['tier2-instruction-extension']}：${profile.tierCounts['tier2-instruction-extension']} 项`,
    `  · ${ASSET_TIER_LABELS['tier3-data-supply-chain']}：${profile.tierCounts['tier3-data-supply-chain']} 项`,
  ];
  if (profile.recommendations.length > 0) {
    lines.push('扫描策略建议：');
    for (const rec of profile.recommendations) {
      lines.push(`  [${priorityLabel[rec.priority]}] ${rec.title} — ${rec.rationale}`);
    }
  }
  return lines;
}

export function formatAssetPostureMarkdown(profile: AssetPostureProfile): string {
  const lines: string[] = [
    '# AgentSec 静态安全扫描核心资产清册（AI-BOM）',
    '',
    `- **扫描根目录**：\`${profile.rootPath}\``,
    `- **规则版本**：\`${profile.ruleVersion}\`（Schema \`${profile.schemaVersion}\`）`,
    `- **覆盖状态**：${profile.coverageStatus === 'completed' ? '已完成本次选定范围' : '部分覆盖（存在跳过或预算限制）'}`,
    `- **资产统计**：总计 ${profile.totals.totalAssets} 项 · 有效核心资产 **${profile.totals.actionableAssets}** 项 · 已过滤噪音 **${profile.totals.filteredNoiseAssets}** 项`,
    `- **候选实例**：共 ${profile.totals.candidateInstances} 个（建议直接纳入安全扫描 **${profile.totals.recommendedScanTargets}** 个；安装与启用状态均为未确认）`,
    '',
    '## 一、核心资产暴露面分级',
    '',
    '| 风险层级 | 资产范围 | 有效资产数 |',
    '| :--- | :--- | ---: |',
    `| 一级 · 高敏执行层 | 配置、Hook 钩子、MCP、子代理、程序入口 | ${profile.tierCounts['tier1-execution']} |`,
    `| 二级 · 指令与扩展层 | 提示词规则指令、Skill 技能、插件清单 | ${profile.tierCounts['tier2-instruction-extension']} |`,
    `| 三级 · 数据与供应链层 | 本地记忆库、依赖清单、目录线索 | ${profile.tierCounts['tier3-data-supply-chain']} |`,
    '',
  ];

  const kindEntries = Object.entries(profile.kindCounts);
  if (kindEntries.length > 0) {
    lines.push('## 二、有效资产类型分布', '', '| 资产类型 | 数量 |', '| :--- | ---: |');
    for (const [kind, count] of kindEntries.sort((a, b) => (b[1] ?? 0) - (a[1] ?? 0))) {
      lines.push(`| ${ASSET_KIND_LABELS[kind] ?? kind} (\`${kind}\`) | ${count ?? 0} |`);
    }
    lines.push('');
  }

  lines.push('## 三、候选智能体实例清册', '');
  if (profile.instances.length === 0) {
    lines.push('_未发现符合条件的主配置实例（测试样例、依赖包与缓存目录已自动排除）。_', '');
  } else {
    lines.push('| 智能体 | 相对根路径 | 建议扫描 | 高敏执行层 | 指令/扩展层 | 数据/供应链层 | 关键暴露信号 |');
    lines.push('| :--- | :--- | :---: | ---: | ---: | ---: | :--- |');
    for (const inst of profile.instances) {
      lines.push(
        `| ${inst.agentName} | \`${inst.relativeRoot}\` | ${inst.recommendedForScan ? '是' : '仅观察'} | ${inst.tierCounts['tier1-execution']} | ${inst.tierCounts['tier2-instruction-extension']} | ${inst.tierCounts['tier3-data-supply-chain']} | ${inst.highRiskSignals.join('；') || '基础配置线索'} |`,
      );
    }
    lines.push('');
  }

  lines.push('## 四、噪音过滤明细', '');
  lines.push(`- 测试/样例资产（\`example\`）：${profile.noiseBreakdown.example} 项`);
  lines.push(`- 第三方依赖包资产（\`dependency-package\`）：${profile.noiseBreakdown.dependencyPackage} 项`);
  lines.push(`- 临时/缓存/插件市场资产（\`background\`）：${profile.noiseBreakdown.background} 项`);
  lines.push(`- 安装包与归档线索（\`archive\`）：${profile.noiseBreakdown.archive} 项`, '');

  if (profile.recommendations.length > 0) {
    lines.push('## 五、静态扫描策略建议', '');
    for (const rec of profile.recommendations) {
      const optNote = rec.suggestedOption ? `（关联策略项：\`${rec.suggestedOption}\`）` : '';
      lines.push(`- **[${priorityLabel[rec.priority]}] ${rec.title}**${optNote}：${rec.rationale}`);
    }
    lines.push('');
  }

  lines.push('> 说明：本清册由本地只读特征识别生成，不代表软件已安装、已启用或已完成漏洞判定，且不含任何敏感凭据原文。');
  return lines.join('\n');
}
