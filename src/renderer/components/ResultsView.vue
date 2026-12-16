<script setup lang="ts">
import {
  AlertTriangle,
  BarChart3,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  CircleAlert,
  Copy,
  CornerUpLeft,
  Cpu,
  Download,
  Eye,
  EyeOff,
  FileCode2,
  Fingerprint,
  FolderOpen,
  Info,
  Layers,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Wrench,
  X,
} from '@lucide/vue';
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import type { AnalyzerStatus, Finding, FindingPreview, LlmSemanticReview, ScanCategory, ScanResult, TrustScope } from '../../shared/contracts';
import type { FixClosureFeedback, HistoryTab } from '../composables/use-scanner';
import {
  computeSecurityScore,
  getSubstantiveIncompleteAnalyzers,
  getSubstantiveSkippedFileCount,
  hasSubstantiveCoverageGap,
  isFindingSuppressed,
  isPlatformNotApplicableDegradation,
  isStandaloneCapabilityNotice,
} from '../utils/score';

const props = defineProps<{
  result: ScanResult;
  suppressedIds: readonly string[];
  isHistoricalSnapshot?: boolean;
  busy: boolean;
  query: string;
  lastFixFeedback: FixClosureFeedback | null;
  loadPreview: (findingId: string) => Promise<FindingPreview | null>;
}>();

const emit = defineEmits<{
  fix: [];
  'open-batch-wizard': [];
  'undo-last-fix': [];
  'dismiss-feedback': [];
  'return-latest': [];
  'open-security-center': [tab: HistoryTab];
  'export-sarif': [];
  'toggle-suppress': [findingId: string];
  'trust-finding': [findingId: string, scope: TrustScope];
  'disable-mcp': [findingId: string];
  'remediate-finding': [findingId: string];
  'reveal-finding': [findingId: string];
}>();

const severityLabel: Record<Finding['severity'], string> = { high: '高风险', medium: '中风险', low: '低风险' };
const categoryLabel: Record<ScanCategory, string> = { configuration: '配置', skill: '技能', mcp: 'MCP', memory: '记忆', secret: '密钥' };
const recipeActionLabels: Record<string, string> = {
  'tighten-file-permissions': '收紧权限',
  'strip-unicode-poisoning': '清除隐写字符',
  'add-mcp-timeout': '补全超时保护',
  'harden-json-config': '加固配置',
  'harden-toml-config': '加固配置',
  'remove-dangerous-hook': '移除危险 Hook',
  'disable-mcp-server': '停用此 MCP',
  'quarantine-skill': '隔离此技能',
  'quarantine-file': '隔离此文件',
};
const recipeButtonLabel = (recipeId: string | undefined): string =>
  (recipeId ? recipeActionLabels[recipeId] : undefined) ?? '预览修复';
const findingFixabilityLabel = (finding: Finding): string => {
  if (finding.fixability === 'safe') return '可自动修复';
  if (finding.recipeId) return '支持预览修复';
  return finding.fixability === 'manual' ? '需手动处理' : '查看建议';
};
const analyzerStatusLabel: Record<AnalyzerStatus, string> = { completed: '已完成', degraded: '已降级', skipped: '未启用' };
const verdictLabel: Record<LlmSemanticReview['verdict'], string> = {
  confirmed: '本地模型判定：高置信真实风险',
  benign: '本地模型判定：疑似良性/防御性描述',
  uncertain: '本地模型判定：需人工复核',
};

const activeTab = ref<'findings' | 'diff' | 'inventory' | 'owasp' | 'engines'>('findings');
const inventoryAgents = computed(() => props.result.inventory?.agents ?? []);
const inventoryExtensions = computed(() => props.result.inventory?.extensions ?? []);
const inventoryDeclaredExtensions = computed(() =>
  inventoryExtensions.value.filter((ext) => ext.discoveryOrigin === 'declared'),
);
const inventoryDiskExtensions = computed(() =>
  inventoryExtensions.value.filter((ext) => ext.discoveryOrigin === 'disk'),
);
const excludedExtensionAreas = computed(() => props.result.inventory?.excludedExtensionAreas ?? []);
const mcpReconciliation = computed(() => props.result.inventory?.mcpReconciliation ?? []);
const inventoryTotal = computed(() => inventoryAgents.value.length + inventoryExtensions.value.length);
const hasInventoryArtifacts = computed(
  () => inventoryTotal.value > 0 || mcpReconciliation.value.length > 0 || excludedExtensionAreas.value.length > 0,
);
const hasDiffChanges = computed(() =>
  Boolean(
    props.result.diff
      && (props.result.diff.counts.new > 0
        || props.result.diff.counts.resolved > 0
        || props.result.diff.counts.unverified > 0),
  ),
);
const mcpReconcileLabel: Record<'matched' | 'declared-only' | 'undeclared-observed' | 'disabled-but-observed' | 'disabled' | 'approval-only', string> = {
  matched: '声明与运行态一致',
  'declared-only': '仅静态声明',
  'undeclared-observed': '未声明却加载',
  'disabled-but-observed': '停用但仍生效',
  disabled: '已停用',
  'approval-only': '仅审批残留',
};
const mcpReconcileTone: Record<'matched' | 'declared-only' | 'undeclared-observed' | 'disabled-but-observed' | 'disabled' | 'approval-only', string> = {
  matched: 'clean',
  'declared-only': 'medium',
  'undeclared-observed': 'medium',
  'disabled-but-observed': 'high',
  disabled: 'neutral',
  'approval-only': 'neutral',
};
const mcpSourceLabel: Record<'host-snapshot' | 'host-cli' | 'approval-record', string> = {
  'host-snapshot': '运行态快照',
  'host-cli': '宿主只读 CLI',
  'approval-record': '历史审批记录',
};
const mcpScopeLabel: Record<'project-workspace' | 'user-host' | 'host-global', string> = {
  'project-workspace': '项目工作区视角',
  'user-host': '用户级宿主视角',
  'host-global': '宿主全局视角',
};
const extensionKindLabel: Record<'mcp' | 'skill' | 'plugin', string> = {
  mcp: 'MCP 服务',
  skill: 'Skill 扩展',
  plugin: '插件',
};
const auditStatusLabel: Record<'scanned' | 'partial' | 'metadata-only' | 'not-scanned', string> = {
  scanned: '已扫描包体',
  partial: '部分已扫描',
  'metadata-only': '仅配置声明',
  'not-scanned': '未扫描包体',
};
const newFingerprintSet = computed(() => new Set(props.result.diff?.newFingerprints ?? []));
const isNewFinding = (finding: Finding): boolean =>
  Boolean(finding.fingerprint && newFingerprintSet.value.has(finding.fingerprint));
const severityFilter = ref<'all' | Finding['severity'] | 'fixable' | 'notices' | 'suppressed'>('all');
const categoryFilter = ref<'all' | ScanCategory>('all');
const owaspFilter = ref<string>('');
const inventorySubTab = ref<'all' | 'agents' | 'mcp' | 'extensions' | 'excluded'>('all');
const engineFilter = ref<'all' | 'findings' | 'incomplete'>('all');
const selectedFindingId = ref<string>('');
const expandedGroups = ref<Record<string, boolean>>({});
const activePreview = ref<FindingPreview | null>(null);
const previewCollapsed = ref(false);
const previewLoading = ref(false);
const copiedField = ref<string>('');
const trustMenuOpen = ref(false);
const trustMenuWrap = ref<HTMLElement | null>(null);
let previewRequestToken = 0;
let copyTimer: number | undefined;

const loadFindingPreview = async (findingId: string): Promise<void> => {
  const token = ++previewRequestToken;
  previewLoading.value = true;
  try {
    const preview = await props.loadPreview(findingId);
    if (token === previewRequestToken) {
      activePreview.value = preview;
    }
  } finally {
    if (token === previewRequestToken) {
      previewLoading.value = false;
    }
  }
};

watch(selectedFindingId, (nextId) => {
  activePreview.value = null;
  trustMenuOpen.value = false;
  if (nextId && !previewCollapsed.value && activeTab.value === 'findings') {
    void loadFindingPreview(nextId);
  }
});

const copyText = async (field: string, value: string): Promise<void> => {
  try {
    await navigator.clipboard.writeText(value);
    copiedField.value = field;
    if (copyTimer !== undefined) window.clearTimeout(copyTimer);
    copyTimer = window.setTimeout(() => {
      if (copiedField.value === field) copiedField.value = '';
    }, 1600);
  } catch {
    // Ignore clipboard failure in restricted contexts.
  }
};

const handleOutsidePointerDown = (event: PointerEvent): void => {
  if (!trustMenuOpen.value) return;
  const target = event.target as Node | null;
  if (target && trustMenuWrap.value && !trustMenuWrap.value.contains(target)) {
    trustMenuOpen.value = false;
  }
};

const handleTriageKeydown = (event: KeyboardEvent): void => {
  if (event.key === 'Escape' && trustMenuOpen.value) {
    trustMenuOpen.value = false;
    return;
  }
  if (activeTab.value !== 'findings' || filteredFindings.value.length === 0) return;
  const tag = (event.target as HTMLElement | null)?.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
  if (event.metaKey || event.ctrlKey || event.altKey) return;

  if (event.key === 'ArrowDown' || event.key === 'j') {
    event.preventDefault();
    const list = flatNavigableFindings.value;
    const idx = list.findIndex((f) => f.id === selectedFinding.value?.id);
    const next = list[(idx + 1) % list.length];
    if (next) {
      selectedFindingId.value = next.id;
      ensureGroupExpandedForFinding(next);
    }
  } else if (event.key === 'ArrowUp' || event.key === 'k') {
    event.preventDefault();
    const list = flatNavigableFindings.value;
    const idx = list.findIndex((f) => f.id === selectedFinding.value?.id);
    const prev = list[(idx - 1 + list.length) % list.length];
    if (prev) {
      selectedFindingId.value = prev.id;
      ensureGroupExpandedForFinding(prev);
    }
  }
};

onMounted(() => {
  window.addEventListener('pointerdown', handleOutsidePointerDown);
  window.addEventListener('keydown', handleTriageKeydown);
});

onBeforeUnmount(() => {
  window.removeEventListener('pointerdown', handleOutsidePointerDown);
  window.removeEventListener('keydown', handleTriageKeydown);
  if (copyTimer !== undefined) window.clearTimeout(copyTimer);
});

const toggleCodePreview = async (findingId: string): Promise<void> => {
  if (activePreview.value?.findingId === findingId && !previewCollapsed.value) {
    previewCollapsed.value = true;
    return;
  }
  previewCollapsed.value = false;
  if (activePreview.value?.findingId !== findingId) {
    await loadFindingPreview(findingId);
  }
};

const drillDownOwasp = (tag: string): void => {
  owaspFilter.value = tag;
  severityFilter.value = 'all';
  categoryFilter.value = 'all';
  activeTab.value = 'findings';
};

const OPTIONAL_ENHANCER_IDS = new Set([
  'supply-chain-osv',
  'ollama-semantic-review',
  'session-context-audit',
  'installed-extension-code',
]);

const isSuppressed = (findingId: string): boolean =>
  isFindingSuppressed(props.result.target.id, findingId, props.suppressedIds);
const isEmptyScan = computed(() => props.result.filesScanned === 0);
const coreAnalyzers = computed(() =>
  props.result.coverage.analyzers.filter(
    (item) => !OPTIONAL_ENHANCER_IDS.has(item.id) && !isPlatformNotApplicableDegradation(item),
  ),
);
const completedCoreAnalyzers = computed(() => coreAnalyzers.value.filter((item) => item.status === 'completed'));
const incompleteCoreAnalyzers = computed(() => getSubstantiveIncompleteAnalyzers(props.result));
const optionalSkippedAnalyzers = computed(() =>
  props.result.coverage.analyzers.filter((item) => OPTIONAL_ENHANCER_IDS.has(item.id) && item.status === 'skipped'),
);
const substantiveSkippedCount = computed(() => getSubstantiveSkippedFileCount(props.result));
const isPartialCoverage = computed(() => hasSubstantiveCoverageGap(props.result));

const activeFindings = computed(() =>
  props.result.findings.filter((f) => !isSuppressed(f.id)),
);
const capabilityNotices = computed(() =>
  activeFindings.value.filter((f) => isStandaloneCapabilityNotice(f, activeFindings.value)),
);
const riskFindings = computed(() =>
  activeFindings.value.filter((f) => !isStandaloneCapabilityNotice(f, activeFindings.value)),
);
const suppressedFindingsCount = computed(() =>
  props.result.findings.length - activeFindings.value.length,
);

const activeCounts = computed(() => ({
  high: riskFindings.value.filter((f) => f.severity === 'high').length,
  medium: riskFindings.value.filter((f) => f.severity === 'medium').length,
  low: riskFindings.value.filter((f) => f.severity === 'low').length,
  total: riskFindings.value.length,
  notices: capabilityNotices.value.length,
  safelyFixable: riskFindings.value.filter((f) => f.fixability === 'safe').length,
  actionable: riskFindings.value.filter((f) => Boolean(f.recipeId)).length,
}));

const isSkillScopedPath = (relativePath: string): boolean =>
  /(?:^|\/)(?:skills?|skill-src|buddy-skill-store)\/(?:\.[^/]+\/[^/]+|[^/.][^/]*)(?:\/|$)/i.test(relativePath);

const canFingerprintTrust = (finding: Finding): boolean =>
  Boolean(finding.evidence.relativePath) && !finding.evidence.relativePath.startsWith('[');

const securityScore = computed(() => computeSecurityScore(props.result, props.suppressedIds));

const scoreTone = computed<'clean' | 'medium' | 'high' | 'empty'>(() => {
  if (isEmptyScan.value) return 'empty';
  if (isPartialCoverage.value && (incompleteCoreAnalyzers.value.length > 0 || substantiveSkippedCount.value > 0)) {
    return securityScore.value < 60 ? 'high' : 'medium';
  }
  if (securityScore.value >= 85) return 'clean';
  if (securityScore.value >= 60) return 'medium';
  return 'high';
});

const scoreDashOffset = computed(() => {
  const circumference = 2 * Math.PI * 26;
  return circumference * (1 - securityScore.value / 100);
});

const durationLabel = computed(() =>
  props.result.durationMs < 1000
    ? `${props.result.durationMs} ms`
    : `${(props.result.durationMs / 1000).toFixed(2)} 秒`,
);

const headerTitle = computed(() => {
  if (isEmptyScan.value) return '未检测到可扫描的配置文件';
  if (activeCounts.value.total > 0) return `发现 ${activeCounts.value.total} 项安全风险`;
  if (activeCounts.value.notices > 0) return '未发现高危隐患';
  if (suppressedFindingsCount.value > 0 || (props.result.trustedSuppressedCount ?? 0) > 0) return '所有风险项均已处理或加入信任';
  return isPartialCoverage.value ? '已检查范围内未发现安全问题' : '本次扫描未发现安全问题';
});

const categoryCounts = computed(() => {
  const counts: Record<ScanCategory, number> = { configuration: 0, skill: 0, mcp: 0, memory: 0, secret: 0 };
  for (const f of riskFindings.value) counts[f.category] += 1;
  return counts;
});

const visibleCategories = computed(() =>
  (Object.entries(categoryLabel) as Array<[ScanCategory, string]>).filter(
    ([key]) => categoryCounts.value[key] > 0 || categoryFilter.value === key,
  ),
);

const filteredFindings = computed(() => {
  const query = props.query.trim().toLocaleLowerCase('zh-CN');
  const pool = severityFilter.value === 'suppressed'
    ? props.result.findings.filter((f) => isSuppressed(f.id))
    : severityFilter.value === 'notices'
      ? capabilityNotices.value
      : riskFindings.value;

  return pool.filter((finding) => {
    if (severityFilter.value === 'fixable' && !finding.recipeId) return false;
    if (['high', 'medium', 'low'].includes(severityFilter.value) && finding.severity !== severityFilter.value) return false;
    if (categoryFilter.value !== 'all' && finding.category !== categoryFilter.value) return false;
    if (owaspFilter.value && !(finding.standards ?? ['未映射标准']).includes(owaspFilter.value)) return false;
    if (!query) return true;
    return [
      finding.title,
      finding.explanation,
      finding.recommendation,
      finding.ruleId,
      finding.evidence.relativePath,
      finding.evidence.summary,
      ...(finding.standards ?? []),
      finding.llmReview?.rationale ?? '',
      severityLabel[finding.severity],
      categoryLabel[finding.category],
    ].some((value) => value.toLocaleLowerCase('zh-CN').includes(query));
  });
});

interface FindingGroup {
  key: string;
  label: string;
  subtitle: string;
  severity: Finding['severity'];
  hasFixable: boolean;
  hasNew: boolean;
  items: Finding[];
}

interface SeveritySection {
  severity: Finding['severity'];
  label: string;
  totalItems: number;
  groups: FindingGroup[];
}

const severityRank: Record<Finding['severity'], number> = { high: 3, medium: 2, low: 1 };

const buildGroupSubtitle = (items: readonly Finding[]): string => {
  if (items.length === 1 && items[0]) {
    const f = items[0];
    return f.evidence.selector ? `${f.evidence.relativePath} · ${f.evidence.selector}` : f.evidence.relativePath;
  }
  const uniquePaths = [...new Set(items.map((item) => item.evidence.relativePath).filter(Boolean))];
  if (uniquePaths.length === 1 && uniquePaths[0]) {
    return `${uniquePaths[0]} · ${items.length} 处`;
  }
  const firstPath = uniquePaths[0] ?? '';
  const shortName = firstPath.split('/').slice(-2).join('/');
  return shortName
    ? `${shortName} 等 ${uniquePaths.length} 个文件`
    : `涉及 ${items.length} 处位置`;
};

const groupedFindings = computed<FindingGroup[]>(() => {
  const map = new Map<string, Finding[]>();
  for (const f of filteredFindings.value) {
    const list = map.get(f.ruleId);
    if (list) list.push(f);
    else map.set(f.ruleId, [f]);
  }
  const groups: FindingGroup[] = [];
  for (const [key, items] of map.entries()) {
    const sortedItems = [...items].sort((a, b) => severityRank[b.severity] - severityRank[a.severity]);
    const lead = sortedItems[0]!;
    groups.push({
      key,
      label: lead.title,
      subtitle: buildGroupSubtitle(sortedItems),
      severity: lead.severity,
      hasFixable: sortedItems.some((item) => Boolean(item.recipeId)),
      hasNew: sortedItems.some((item) => isNewFinding(item)),
      items: sortedItems,
    });
  }
  return groups.sort((a, b) =>
    (severityRank[b.severity] - severityRank[a.severity])
    || (Number(b.hasFixable) - Number(a.hasFixable))
    || (b.items.length - a.items.length),
  );
});

const severitySections = computed<SeveritySection[]>(() => {
  const order: Finding['severity'][] = ['high', 'medium', 'low'];
  const sections: SeveritySection[] = [];
  for (const sev of order) {
    const groups = groupedFindings.value.filter((g) => g.severity === sev);
    if (groups.length === 0) continue;
    sections.push({
      severity: sev,
      label: severityLabel[sev],
      totalItems: groups.reduce((acc, g) => acc + g.items.length, 0),
      groups,
    });
  }
  return sections;
});

const collapsibleGroups = computed(() =>
  groupedFindings.value.filter((g) => g.items.length > 1),
);

const flatNavigableFindings = computed(() =>
  groupedFindings.value.flatMap((g) => g.items),
);

const ensureGroupExpandedForFinding = (finding: Finding): void => {
  const isMulti = collapsibleGroups.value.some((g) => g.key === finding.ruleId);
  if (isMulti && !expandedGroups.value[finding.ruleId]) {
    expandedGroups.value = { ...expandedGroups.value, [finding.ruleId]: true };
  }
};

const allGroupsCollapsed = computed(() =>
  collapsibleGroups.value.length > 0
  && collapsibleGroups.value.every((g) => !expandedGroups.value[g.key]),
);

const toggleAllGroups = (): void => {
  const expand = allGroupsCollapsed.value;
  const next: Record<string, boolean> = { ...expandedGroups.value };
  for (const g of collapsibleGroups.value) next[g.key] = expand;
  expandedGroups.value = next;
};

const filteredAnalyzers = computed(() => {
  const list = props.result.coverage.analyzers;
  if (engineFilter.value === 'findings') return list.filter((a) => a.findings > 0);
  if (engineFilter.value === 'incomplete') return list.filter((a) => a.status !== 'completed');
  return list;
});

const selectedFinding = computed(() =>
  flatNavigableFindings.value.find((f) => f.id === selectedFindingId.value) ?? flatNavigableFindings.value[0],
);

watch([() => props.result.id, flatNavigableFindings], () => {
  if (!flatNavigableFindings.value.some((f) => f.id === selectedFindingId.value)) {
    const first = flatNavigableFindings.value[0];
    selectedFindingId.value = first?.id ?? '';
    if (first) ensureGroupExpandedForFinding(first);
  }
}, { immediate: true });

const toggleGroupCollapse = (group: FindingGroup): void => {
  const willExpand = !expandedGroups.value[group.key];
  expandedGroups.value = { ...expandedGroups.value, [group.key]: willExpand };
  if (willExpand && !group.items.some((item) => item.id === selectedFinding.value?.id) && group.items[0]) {
    selectedFindingId.value = group.items[0].id;
  }
};

const owaspBreakdown = computed(() => {
  const counts = new Map<string, { tag: string; high: number; medium: number; low: number; total: number }>();
  for (const f of activeFindings.value) {
    for (const tag of f.standards ?? ['未映射标准']) {
      const entry = counts.get(tag) ?? { tag, high: 0, medium: 0, low: 0, total: 0 };
      entry[f.severity] += 1;
      entry.total += 1;
      counts.set(tag, entry);
    }
  }
  const list = [...counts.values()].sort((a, b) => b.total - a.total);
  const max = Math.max(1, ...list.map((i) => i.total));
    return list.map((item) => ({
      ...item,
      highPct: (item.high / max) * 100,
      mediumPct: (item.medium / max) * 100,
      lowPct: (item.low / max) * 100,
    }));
  });

watch(
  [hasDiffChanges, hasInventoryArtifacts, () => owaspBreakdown.value.length],
  ([diffOk, invOk, owaspLen]) => {
    if (activeTab.value === 'diff' && !diffOk) activeTab.value = 'findings';
    if (activeTab.value === 'inventory' && !invOk) activeTab.value = 'findings';
    if (activeTab.value === 'owasp' && owaspLen === 0) activeTab.value = 'findings';
  },
);
</script>

<template>
  <section class="results-view">
    <header class="results-hero">
      <div class="hero-score-block">
        <div class="score-ring-wrap" :class="scoreTone" :aria-label="`安全评分 ${securityScore}`">
          <svg viewBox="0 0 64 64" class="score-ring-svg">
            <circle class="score-ring-bg" cx="32" cy="32" r="26" />
            <circle
              class="score-ring-fg"
              cx="32"
              cy="32"
              r="26"
              :stroke-dasharray="2 * Math.PI * 26"
              :stroke-dashoffset="scoreDashOffset"
            />
          </svg>
          <span class="score-ring-num">{{ isEmptyScan ? '—' : securityScore }}</span>
        </div>
        <div>
          <div class="hero-title-row">
            <h1>{{ headerTitle }}</h1>
            <span class="mono-pill">{{ result.target.name }}</span>
          </div>
          <p class="hero-subtitle">
            已检查 {{ result.filesScanned }} / {{ result.coverage.filesDiscovered }} 个文件 · 耗时 {{ durationLabel }}<template v-if="activeCounts.notices > 0"> · <button type="button" class="inline-link-btn" @click="activeTab = 'findings'; severityFilter = 'notices'">另有 {{ activeCounts.notices }} 项常规联网提示</button></template><template v-if="(result.trustedSuppressedCount ?? 0) > 0"> · <button type="button" class="inline-link-btn" @click="emit('open-security-center', 'trust')">已信任跳过 {{ result.trustedSuppressedCount }} 项</button></template>
          </p>
        </div>
      </div>
      <div class="page-actions">
        <button
          v-if="isHistoricalSnapshot"
          class="primary-action"
          type="button"
          :disabled="busy"
          @click="emit('return-latest')"
        >
          <RotateCcw :size="15" />返回最新报告
        </button>
        <button
          v-else-if="activeCounts.actionable > 0"
          class="primary-action glow-btn"
          type="button"
          title="打开批量修复向导：安全修复默认勾选，涉及权限变更或隔离的操作需手动确认"
          :disabled="busy"
          @click="emit('open-batch-wizard')"
        >
          <Wrench :size="15" />一键修复向导 ({{ activeCounts.actionable }})
        </button>
        <button class="secondary-action" type="button" :disabled="busy" @click="emit('export-sarif')">
          <Download :size="15" />导出报告
        </button>
      </div>
    </header>

    <div v-if="isHistoricalSnapshot" class="coverage-notice">
      <Info :size="17" />
      <div>
        <b>当前正在浏览历史扫描快照（只读模式）</b>
        <span>为防止基于过期报告误改当前配置，历史快照已隐藏直接修改与信任按钮；如需执行修复请先返回最新报告或重新扫描。</span>
      </div>
      <button type="button" class="link-btn" @click="emit('return-latest')">返回最新报告</button>
    </div>

    <div v-if="lastFixFeedback && lastFixFeedback.targetId === result.target.id && !isHistoricalSnapshot" class="closure-banner" role="status">
      <ShieldCheck :size="19" />
      <div class="closure-banner-body">
        <b>
          修复完成并已重新扫描
          <span class="score-jump-pill">
            安全评分 {{ lastFixFeedback.beforeScore }} → {{ lastFixFeedback.afterScore }}
            <template v-if="lastFixFeedback.afterScore > lastFixFeedback.beforeScore"> (+{{ lastFixFeedback.afterScore - lastFixFeedback.beforeScore }})</template>
          </span>
        </b>
        <span>{{ lastFixFeedback.message }}<template v-if="lastFixFeedback.resolvedCount > 0"> 已确认解决 {{ lastFixFeedback.resolvedCount }} 项风险。</template></span>
      </div>
      <div class="closure-banner-actions">
        <button
          v-if="lastFixFeedback.canUndo"
          type="button"
          class="secondary-action compact-action"
          :disabled="busy"
          @click="emit('undo-last-fix')"
        >
          <CornerUpLeft :size="14" />一键撤回
        </button>
        <button
          type="button"
          class="link-btn"
          @click="emit('open-security-center', 'quarantine')"
        >
          查看隔离与信任
        </button>
        <button type="button" class="icon-ghost-btn" aria-label="关闭提示" @click="emit('dismiss-feedback')">
          <X :size="14" />
        </button>
      </div>
    </div>

    <div v-if="isEmptyScan" class="coverage-notice empty-scan-alert">
      <AlertTriangle :size="17" />
      <div>
        <b>目录为空或未发现相关配置文件（已检查 0 个文件）</b>
        <span>该目录未发现可供检查的配置文件、Skill 扩展、MCP 清单或记忆库，暂无法评估安全状态。</span>
      </div>
    </div>

    <div v-else-if="isPartialCoverage" class="coverage-notice">
      <CircleAlert :size="17" />
      <div>
        <b>
          本次为部分扫描：已跳过 {{ result.coverage.filesSkipped }} 个超大、非文本或超出上限的文件<template v-if="incompleteCoreAnalyzers.length > 0">，{{ incompleteCoreAnalyzers.length }} 项检测模块未完整执行</template>
        </b>
        <span>
          <template v-if="activeCounts.total === 0">因存在未检查范围，本次安全评分暂不显示满分；可点击右侧查看跳过文件分类与详情。</template>
          <template v-else>跳过项通常为缓存、二进制文件或体积过大的依赖文件；可点击右侧查看具体原因。</template>
        </span>
      </div>
      <button type="button" class="link-btn" @click="activeTab = activeTab === 'engines' ? 'findings' : 'engines'">
        {{ activeTab === 'engines' ? '返回风险清单' : '查看未检原因' }}
      </button>
    </div>

    <div class="risk-strip four-col">
      <button type="button" class="risk-metric-btn" :class="{ active: severityFilter === 'high' && activeTab === 'findings' }" @click="activeTab = 'findings'; severityFilter = severityFilter === 'high' ? 'all' : 'high'">
        <span class="risk-dot high" /><span>高风险</span><b>{{ activeCounts.high }}</b>
      </button>
      <button type="button" class="risk-metric-btn" :class="{ active: severityFilter === 'medium' && activeTab === 'findings' }" @click="activeTab = 'findings'; severityFilter = severityFilter === 'medium' ? 'all' : 'medium'">
        <span class="risk-dot medium" /><span>中风险</span><b>{{ activeCounts.medium }}</b>
      </button>
      <button type="button" class="risk-metric-btn" :class="{ active: severityFilter === 'low' && activeTab === 'findings' }" @click="activeTab = 'findings'; severityFilter = severityFilter === 'low' ? 'all' : 'low'">
        <span class="risk-dot low" /><span>低风险</span><b>{{ activeCounts.low }}</b>
      </button>
      <button
        type="button"
        class="risk-metric-btn"
        :class="{ active: severityFilter === 'suppressed' && activeTab === 'findings' }"
        @click="suppressedFindingsCount === 0 && (result.trustedSuppressedCount ?? 0) > 0 ? emit('open-security-center', 'trust') : (activeTab = 'findings', severityFilter = severityFilter === 'suppressed' ? 'all' : 'suppressed')"
      >
        <EyeOff :size="15" /><span>已信任/忽略</span><b>{{ suppressedFindingsCount + (result.trustedSuppressedCount ?? 0) }}</b>
      </button>
    </div>

    <div class="result-tabs-bar">
      <div class="result-tabs" role="tablist">
        <button type="button" class="result-tab" :class="{ active: activeTab === 'findings' }" @click="activeTab = 'findings'">
          <ShieldAlert :size="14" />风险清单 <span>{{ activeCounts.total }}</span>
        </button>
        <button v-if="hasDiffChanges && result.diff" type="button" class="result-tab" :class="{ active: activeTab === 'diff' }" @click="activeTab = 'diff'">
          <CheckCircle2 :size="14" />较上次变化 <span>+{{ result.diff.counts.new }} / -{{ result.diff.counts.resolved }}</span>
        </button>
        <button v-if="hasInventoryArtifacts" type="button" class="result-tab" :class="{ active: activeTab === 'inventory' }" @click="activeTab = 'inventory'">
          <Layers :size="14" />资产与权限 <span>{{ inventoryTotal }}</span>
        </button>
        <button v-if="owaspBreakdown.length > 0" type="button" class="result-tab" :class="{ active: activeTab === 'owasp' }" @click="activeTab = 'owasp'">
          <BarChart3 :size="14" />OWASP 合规分布 <span>{{ owaspBreakdown.length }}</span>
        </button>
        <button type="button" class="result-tab" :class="{ active: activeTab === 'engines' }" @click="activeTab = 'engines'">
          <Cpu :size="14" />检测引擎 <span>{{ result.coverage.analyzers.length }}</span>
        </button>
      </div>

      <div v-if="activeTab === 'findings'" class="triage-controls">
        <div class="chip-bar compact">
          <button type="button" class="filter-chip" :class="{ active: categoryFilter === 'all' && severityFilter !== 'fixable' && severityFilter !== 'notices' }" @click="categoryFilter = 'all'; if (severityFilter === 'fixable' || severityFilter === 'notices') severityFilter = 'all'">全部</button>
          <button
            v-if="activeCounts.actionable > 0"
            type="button"
            class="filter-chip"
            :class="{ active: severityFilter === 'fixable' }"
            @click="severityFilter = severityFilter === 'fixable' ? 'all' : 'fixable'"
          >
            可修复 ({{ activeCounts.actionable }})
          </button>
          <button
            v-if="activeCounts.notices > 0"
            type="button"
            class="filter-chip notice-chip"
            :class="{ active: severityFilter === 'notices' }"
            @click="severityFilter = severityFilter === 'notices' ? 'all' : 'notices'"
          >
            <Info :size="12" />联网提示 ({{ activeCounts.notices }})
          </button>
          <button
            v-if="owaspFilter"
            type="button"
            class="owasp-active-chip"
            title="点击清除 OWASP 标准筛选"
            @click="owaspFilter = ''"
          >
            {{ owaspFilter }} <X :size="12" />
          </button>
          <button
            v-for="[key, label] in visibleCategories"
            :key="key"
            type="button"
            class="filter-chip"
            :class="{ active: categoryFilter === key }"
            @click="categoryFilter = categoryFilter === key ? 'all' : key"
          >
            {{ label }} ({{ categoryCounts[key] }})
          </button>
        </div>
      </div>
    </div>

    <!-- Tab 1: Master-Detail Split Triage Console -->
    <div v-if="activeTab === 'findings'" class="triage-split-layout">
      <div class="triage-master-pane">
        <div class="triage-pane-head">
          <span>
            {{
              severityFilter === 'suppressed'
                ? '已隐藏列表'
                : severityFilter === 'notices'
                  ? '常规联网提示'
                  : '待处理风险'
            }}（{{ filteredFindings.length }}）
          </span>
          <div class="triage-pane-actions">
            <span v-if="filteredFindings.length > 1" class="kbd-hint" title="使用上下方向键或 J/K 快速切换风险项">
              <kbd>↑</kbd><kbd>↓</kbd>
            </span>
            <button
              v-if="collapsibleGroups.length > 0"
              type="button"
              class="link-btn"
              @click="toggleAllGroups"
            >
              {{ allGroupsCollapsed ? '全部展开' : '全部折叠' }}
            </button>
            <button
              v-if="severityFilter !== 'all' || categoryFilter !== 'all' || owaspFilter"
              type="button"
              class="link-btn"
              @click="severityFilter = 'all'; categoryFilter = 'all'; owaspFilter = ''"
            >
              重置筛选
            </button>
          </div>
        </div>

        <div v-if="filteredFindings.length === 0" class="triage-empty-pane">
          <AlertTriangle v-if="isEmptyScan" :size="26" />
          <CheckCircle2 v-else :size="26" />
          <b>{{ isEmptyScan ? '未检查到任何有效文件' : severityFilter === 'suppressed' ? '暂无已隐藏的风险项' : '当前筛选下无匹配风险' }}</b>
          <span>{{ isEmptyScan ? '目标目录为空或仅含临时缓存文件。' : '可切换上方筛选条件，或在「检测引擎」中查看完整检查明细。' }}</span>
        </div>

        <div v-else class="triage-group-list">
          <div v-for="section in severitySections" :key="section.severity" class="triage-severity-section">
            <div class="triage-section-head">
              <span class="risk-dot" :class="section.severity" />
              <span>{{ section.label }}</span>
              <span class="triage-section-count">{{ section.totalItems }}</span>
            </div>

            <div v-for="group in section.groups" :key="group.key" class="triage-group">
              <template v-if="group.items.length === 1 && group.items[0]">
                <button
                  type="button"
                  class="triage-item standalone"
                  :class="{ selected: selectedFinding?.id === group.items[0].id }"
                  @click="selectedFindingId = group.items[0].id"
                >
                  <span class="triage-item-body">
                    <b>{{ group.items[0].title }}</b>
                    <small>{{ group.subtitle }}</small>
                  </span>
                  <span class="triage-item-badges">
                    <span v-if="isNewFinding(group.items[0])" class="triage-new-dot">新</span>
                    <span v-if="group.items[0].recipeId" class="triage-fix-pill" title="支持可逆一键修复"><Wrench :size="11" />可修复</span>
                  </span>
                </button>
              </template>
              <template v-else>
                <button
                  type="button"
                  class="triage-group-header"
                  :class="{
                    expanded: Boolean(expandedGroups[group.key]),
                    'has-selected': !expandedGroups[group.key] && group.items.some((item) => item.id === selectedFinding?.id),
                  }"
                  @click="toggleGroupCollapse(group)"
                >
                  <span class="triage-item-body">
                    <b>{{ group.label }}</b>
                    <small>{{ group.subtitle }}</small>
                  </span>
                  <span class="triage-item-badges">
                    <span v-if="group.hasNew" class="triage-new-dot">新</span>
                    <span v-if="group.hasFixable" class="triage-fix-badge" title="含可一键修复项"><Wrench :size="11" /></span>
                    <span class="group-count-pill">
                      {{ group.items.length }} 处
                      <ChevronDown v-if="expandedGroups[group.key]" :size="13" />
                      <ChevronRight v-else :size="13" />
                    </span>
                  </span>
                </button>
                <div v-if="expandedGroups[group.key]" class="triage-group-items">
                  <button
                    v-for="finding in group.items"
                    :key="finding.id"
                    type="button"
                    class="triage-item nested"
                    :class="{ selected: selectedFinding?.id === finding.id }"
                    @click="selectedFindingId = finding.id"
                  >
                    <FileCode2 :size="13" class="nested-file-icon" />
                    <span class="triage-item-body">
                      <b>{{ finding.evidence.relativePath }}</b>
                      <small v-if="finding.evidence.selector">{{ finding.evidence.selector }}</small>
                    </span>
                    <span class="triage-item-badges">
                      <span v-if="isNewFinding(finding)" class="triage-new-dot">新</span>
                      <span v-if="finding.recipeId" class="triage-fix-badge" title="支持可逆一键修复"><Wrench :size="11" /></span>
                    </span>
                  </button>
                </div>
              </template>
            </div>
          </div>
        </div>
      </div>

      <aside class="triage-detail-pane">
        <Transition name="detail-fade" mode="out-in">
          <div v-if="selectedFinding" :key="selectedFinding.id" class="inspector-card">
            <div class="inspector-top">
              <div class="inspector-badges">
                <span class="severity-label" :class="selectedFinding.severity">{{ severityLabel[selectedFinding.severity] }}</span>
                <span v-if="isNewFinding(selectedFinding)" class="kind-tag diff-new-tag">本次新增</span>
                <span class="kind-tag">{{ categoryLabel[selectedFinding.category] }}</span>
                <span class="kind-tag" :class="{ 'remediation-ready-tag': Boolean(selectedFinding.recipeId) }">{{ findingFixabilityLabel(selectedFinding) }}</span>
                <code class="rule-inline-code">{{ selectedFinding.ruleId }}</code>
                <button
                  type="button"
                  class="copy-mini-btn"
                  :class="{ copied: copiedField === 'ruleId' }"
                  title="复制规则 ID"
                  @click="copyText('ruleId', selectedFinding.ruleId)"
                >
                  <Check v-if="copiedField === 'ruleId'" :size="11" />
                  <Copy v-else :size="11" />
                  {{ copiedField === 'ruleId' ? '已复制' : '复制' }}
                </button>
              </div>
              <div v-if="!isHistoricalSnapshot" class="inspector-actions">
                <button
                  v-if="selectedFinding.recipeId && !isSuppressed(selectedFinding.id)"
                  type="button"
                  class="primary-action compact-action"
                  :disabled="busy"
                  @click="emit('remediate-finding', selectedFinding.id)"
                >
                  <Wrench :size="14" />{{ recipeButtonLabel(selectedFinding.recipeId) }}
                </button>

                <button
                  v-if="isSuppressed(selectedFinding.id)"
                  type="button"
                  class="suppress-btn restored"
                  @click="emit('toggle-suppress', selectedFinding.id)"
                >
                  <Eye :size="14" />恢复关注
                </button>

                <div v-else ref="trustMenuWrap" class="trust-dropdown-wrap">
                  <button
                    type="button"
                    class="trust-menu-trigger"
                    :aria-expanded="trustMenuOpen"
                    aria-haspopup="menu"
                    :disabled="busy"
                    @click="trustMenuOpen = !trustMenuOpen"
                  >
                    <ShieldCheck :size="14" />信任 / 忽略 <ChevronDown :size="13" />
                  </button>
                  <div v-if="trustMenuOpen" class="trust-dropdown-menu" role="menu">
                    <button
                      v-if="canFingerprintTrust(selectedFinding)"
                      type="button"
                      class="trust-dropdown-item"
                      role="menuitem"
                      @click="trustMenuOpen = false; emit('trust-finding', selectedFinding.id, 'finding')"
                    >
                      <Fingerprint :size="15" />
                      <span>
                        <b>按指纹信任此项</b>
                        <small>文件未变更前不再提醒，被篡改自动恢复检查</small>
                      </span>
                    </button>
                    <button
                      v-if="canFingerprintTrust(selectedFinding) && isSkillScopedPath(selectedFinding.evidence.relativePath)"
                      type="button"
                      class="trust-dropdown-item"
                      role="menuitem"
                      @click="trustMenuOpen = false; emit('trust-finding', selectedFinding.id, 'skill')"
                    >
                      <ShieldCheck :size="15" />
                      <span>
                        <b>信任整个技能目录</b>
                        <small>整包指纹放行，上游更新或改动后自动重检</small>
                      </span>
                    </button>
                    <button
                      type="button"
                      class="trust-dropdown-item muted-item"
                      role="menuitem"
                      @click="trustMenuOpen = false; emit('toggle-suppress', selectedFinding.id)"
                    >
                      <EyeOff :size="15" />
                      <span>
                        <b>仅临时隐藏</b>
                        <small>仅在当前页面收起，可随时在“已信任/忽略”恢复</small>
                      </span>
                    </button>
                  </div>
                </div>
              </div>
            </div>

            <h2 class="inspector-title">{{ selectedFinding.title }}</h2>
            <p class="inspector-explain">{{ selectedFinding.explanation }}</p>

            <div class="inspector-section">
              <div class="inspector-section-head">
                <span class="inspector-label">位置与证据</span>
                <div class="evidence-tools">
                  <button
                    type="button"
                    class="evidence-tool-btn"
                    :disabled="previewLoading"
                    @click="toggleCodePreview(selectedFinding.id)"
                  >
                    <FileCode2 :size="13" />
                    {{ previewLoading ? '读取中…' : (!previewCollapsed && activePreview?.findingId === selectedFinding.id) ? '收起文件上下文' : '展开文件上下文' }}
                  </button>
                  <button
                    type="button"
                    class="evidence-tool-btn"
                    @click="emit('reveal-finding', selectedFinding.id)"
                  >
                    <FolderOpen :size="13" />在文件夹中定位
                  </button>
                </div>
              </div>
              <dl class="inspector-meta-grid">
                <dt>文件路径</dt>
                <dd class="meta-value-inline">
                  <span>{{ selectedFinding.evidence.relativePath }}</span>
                  <button
                    type="button"
                    class="copy-mini-btn"
                    :class="{ copied: copiedField === 'path' }"
                    @click="copyText('path', selectedFinding.evidence.relativePath)"
                  >
                    <Check v-if="copiedField === 'path'" :size="11" />
                    <Copy v-else :size="11" />
                    {{ copiedField === 'path' ? '已复制' : '复制路径' }}
                  </button>
                </dd>
                <dt v-if="selectedFinding.evidence.selector">命中位置</dt><dd v-if="selectedFinding.evidence.selector">{{ selectedFinding.evidence.selector }}</dd>
                <dt>风险摘要</dt><dd>{{ selectedFinding.evidence.summary }}</dd>
              </dl>

              <div v-if="!previewCollapsed && activePreview && activePreview.findingId === selectedFinding.id" class="code-preview-box">
                <div class="code-preview-head">
                  <span>文件上下文（第 {{ activePreview.startLine }}–{{ activePreview.endLine }} 行 / 共 {{ activePreview.totalLines }} 行）</span>
                  <span v-if="activePreview.redacted" class="kind-tag">敏感信息已脱敏</span>
                </div>
                <div class="code-preview-lines" role="region" aria-label="告警原文上下文">
                  <div
                    v-for="line in activePreview.lines"
                    :key="line.lineNumber"
                    class="code-preview-line"
                    :class="{ highlighted: line.highlighted }"
                  >
                    <span class="code-line-no">{{ line.lineNumber }}</span>
                    <code class="code-line-text">{{ line.text || ' ' }}</code>
                  </div>
                </div>
              </div>
            </div>

            <div class="inspector-section">
              <span class="inspector-label">修复建议</span>
              <p class="inspector-rec">{{ selectedFinding.recommendation }}</p>
            </div>

            <div v-if="selectedFinding.standards?.length" class="inspector-section">
              <span class="inspector-label">对应安全标准</span>
              <div class="standard-tags">
                <span v-for="tag in selectedFinding.standards" :key="tag" class="standard-pill">{{ tag }}</span>
              </div>
            </div>

            <div v-if="selectedFinding.llmReview" class="llm-review-box" :class="selectedFinding.llmReview.verdict">
              <b>{{ verdictLabel[selectedFinding.llmReview.verdict] }}（{{ selectedFinding.llmReview.model }}）</b>
              <span>{{ selectedFinding.llmReview.rationale }}</span>
            </div>
          </div>

          <div v-else key="empty-detail" class="inspector-empty">
            <CheckCircle2 :size="28" />
            <b>选择左侧任意风险项查看详情</b>
            <span>右侧面板将展示具体文件位置、修复建议及一键处理操作。</span>
          </div>
        </Transition>
      </aside>
    </div>

    <!-- Tab 1.5: Baseline 4-State Diff View -->
    <div v-else-if="activeTab === 'diff' && result.diff" class="engine-matrix-panel">
      <div class="section-toolbar">
        <div>
          <h2>较上次扫描变化</h2>
          <span>新增 {{ result.diff.counts.new }} · 持续存在 {{ result.diff.counts.persisting }} · 已解决 {{ result.diff.counts.resolved }} · 未覆盖 {{ result.diff.counts.unverified }}</span>
        </div>
        <span class="mono-cell">对比基准：{{ new Intl.DateTimeFormat('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }).format(new Date(result.diff.previousCompletedAt)) }}</span>
      </div>

      <div v-if="result.diff.resolved.length === 0 && result.diff.unverified.length === 0" class="table-empty">
        <CheckCircle2 :size="22" />
        <span><b>本次扫描无已消失的历史告警</b><small>新增 {{ result.diff.counts.new }} 项，持续存在 {{ result.diff.counts.persisting }} 项。</small></span>
      </div>

      <template v-else>
        <div v-if="result.diff.resolved.length > 0" class="diff-section-block">
          <h3 class="diff-section-title resolved">已确认解决（{{ result.diff.resolved.length }}）</h3>
          <div v-for="item in result.diff.resolved" :key="item.fingerprint" class="diff-item-row">
            <span class="posture-badge clean">已解决</span>
            <span class="diff-item-main">
              <b>{{ item.title }}</b>
              <small>{{ item.relativePath }}<template v-if="item.selector"> · {{ item.selector }}</template></small>
            </span>
            <code class="rule-inline-code">{{ item.ruleId }}</code>
          </div>
        </div>

        <div v-if="result.diff.unverified.length > 0" class="diff-section-block">
          <h3 class="diff-section-title unverified">本次未覆盖（{{ result.diff.unverified.length }} · 不计入已修复）</h3>
          <div v-for="item in result.diff.unverified" :key="item.fingerprint" class="diff-item-row">
            <span class="posture-badge medium">未覆盖</span>
            <span class="diff-item-main">
              <b>{{ item.title }}</b>
              <small>{{ item.relativePath }} · {{ item.reason ?? '本次扫描未完整覆盖原告警范围。' }}</small>
            </span>
            <code class="rule-inline-code">{{ item.ruleId }}</code>
          </div>
        </div>
      </template>
    </div>

    <!-- Tab 1.8: Sub-Agent & Extension Asset Inventory -->
    <div v-else-if="activeTab === 'inventory'" class="engine-matrix-panel">
      <div class="section-toolbar">
        <div>
          <h2>应用资产与权限清单</h2>
          <span>子代理 {{ inventoryAgents.length }} 项 · MCP 核验 {{ mcpReconciliation.length }} 项 · 扩展与技能 {{ inventoryExtensions.length }} 项</span>
        </div>
        <span class="mono-cell">自动区分配置声明与本地已扫描文件</span>
      </div>

      <div class="inventory-subtabs" role="tablist" aria-label="台账子分类">
        <button type="button" class="filter-chip" :class="{ active: inventorySubTab === 'all' }" @click="inventorySubTab = 'all'">
          全部 ({{ inventoryTotal + mcpReconciliation.length + excludedExtensionAreas.length }})
        </button>
        <button v-if="inventoryAgents.length > 0" type="button" class="filter-chip" :class="{ active: inventorySubTab === 'agents' }" @click="inventorySubTab = 'agents'">
          子代理权限 ({{ inventoryAgents.length }})
        </button>
        <button v-if="mcpReconciliation.length > 0" type="button" class="filter-chip" :class="{ active: inventorySubTab === 'mcp' }" @click="inventorySubTab = 'mcp'">
          MCP 对账 ({{ mcpReconciliation.length }})
        </button>
        <button v-if="inventoryExtensions.length > 0" type="button" class="filter-chip" :class="{ active: inventorySubTab === 'extensions' }" @click="inventorySubTab = 'extensions'">
          扩展与 Skill ({{ inventoryExtensions.length }})
        </button>
        <button v-if="excludedExtensionAreas.length > 0" type="button" class="filter-chip" :class="{ active: inventorySubTab === 'excluded' }" @click="inventorySubTab = 'excluded'">
          未扫区域 ({{ excludedExtensionAreas.length }})
        </button>
      </div>

      <div v-if="(inventorySubTab === 'all' || inventorySubTab === 'agents') && inventoryAgents.length > 0" class="diff-section-block">
        <h3 class="diff-section-title">子代理身份、工具与委托权限（{{ inventoryAgents.length }}）</h3>
        <div class="inventory-card-grid">
          <article v-for="agent in inventoryAgents" :key="`${agent.relativePath}:${agent.name}`" class="inventory-card">
            <div class="inventory-card-head">
              <div class="inventory-card-title">
                <b>{{ agent.name }}</b>
                <span class="kind-tag">{{ agent.hostFormat }}</span>
              </div>
              <span class="posture-badge" :class="(agent.effectiveRiskFlags?.length ?? agent.riskFlags.length) > 0 ? 'high' : 'clean'">
                {{ (agent.effectiveRiskFlags?.length ? agent.effectiveRiskFlags : agent.riskFlags).length > 0 ? (agent.effectiveRiskFlags?.length ? agent.effectiveRiskFlags : agent.riskFlags).join(' · ') : '权限正常' }}
              </span>
            </div>
            <span class="inventory-card-path">{{ agent.relativePath }}</span>
            <div class="inventory-pill-row">
              <span v-if="agent.model" class="mono-pill">{{ agent.model }}</span>
              <span class="kind-tag">权限模式：{{ agent.effectivePermissionMode ?? agent.permissionMode ?? '默认' }}</span>
              <span class="kind-tag">{{ (agent.effectiveTools?.length ?? agent.tools.length) }} 有效工具</span>
              <span v-if="agent.delegatesTo.length > 0" class="kind-tag">委托 → {{ agent.delegatesTo.join(', ') }}</span>
            </div>
            <p v-if="(agent.effectiveTools?.length ? agent.effectiveTools : agent.tools).length > 0" class="inventory-note">
              工具集：{{ (agent.effectiveTools?.length ? agent.effectiveTools : agent.tools).join(', ') }}
            </p>
            <p v-if="agent.inheritanceChain && agent.inheritanceChain.length > 0" class="inventory-note">
              权限组合链：{{ agent.inheritanceChain.join('；') }}
            </p>
          </article>
        </div>
      </div>

      <div v-if="(inventorySubTab === 'all' || inventorySubTab === 'mcp') && mcpReconciliation.length > 0" class="diff-section-block">
        <h3 class="diff-section-title">MCP 静态声明 vs 实际加载核验（{{ mcpReconciliation.length }}）</h3>
        <div class="inventory-card-grid">
          <article v-for="item in mcpReconciliation" :key="`reconcile:${item.serverName}`" class="inventory-card">
            <div class="inventory-card-head">
              <div class="inventory-card-title">
                <b>{{ item.serverName }}</b>
                <span class="kind-tag">{{ item.observedSource ? mcpSourceLabel[item.observedSource] : '静态配置' }}</span>
              </div>
              <span class="posture-badge" :class="mcpReconcileTone[item.status]">
                {{ mcpReconcileLabel[item.status] }}
              </span>
            </div>
            <span v-if="item.declaredIn || item.observedIn" class="inventory-card-path">
              <template v-if="item.declarations && item.declarations.length > 1">{{ item.declarations.map((d) => `${d.relativePath}[${d.scope}/${d.enabled ? '启用' : '停用'}]`).join(' | ') }}</template>
              <template v-else-if="item.declaredIn">声明：{{ item.declaredIn }}</template>
              <template v-if="item.observedIn"> · 观测：{{ item.observedIn }}</template>
            </span>
            <div class="inventory-pill-row">
              <span v-if="item.probeScope" class="kind-tag">{{ mcpScopeLabel[item.probeScope] }}</span>
              <span v-if="item.observedTools.length > 0" class="mono-pill">{{ item.observedTools.length }} Tools</span>
              <span v-if="item.observedResourcesCount" class="kind-tag">{{ item.observedResourcesCount }} Resources</span>
              <span v-if="item.observedPromptsCount" class="kind-tag">{{ item.observedPromptsCount }} Prompts</span>
            </div>
            <p class="inventory-note">{{ item.note }}</p>
          </article>
        </div>
      </div>

      <div v-if="(inventorySubTab === 'all' || inventorySubTab === 'extensions') && inventoryDeclaredExtensions.length > 0" class="diff-section-block">
        <h3 class="diff-section-title">配置与清单声明的扩展（{{ inventoryDeclaredExtensions.length }}）</h3>
        <div class="inventory-card-grid">
          <article v-for="ext in inventoryDeclaredExtensions" :key="`declared:${ext.kind}:${ext.relativePath}:${ext.name}`" class="inventory-card">
            <div class="inventory-card-head">
              <div class="inventory-card-title">
                <b>{{ ext.name }}</b>
                <span v-if="ext.version" class="mono-cell">v{{ ext.version }}</span>
              </div>
              <span class="posture-badge" :class="!ext.enabled ? 'neutral' : ext.pinned ? 'clean' : 'medium'">
                {{ !ext.enabled ? '已停用' : ext.pinned ? '来源已锁定' : '未锁定版本' }}
              </span>
            </div>
            <span class="inventory-card-path">{{ ext.relativePath }}</span>
            <div class="inventory-pill-row">
              <span class="kind-tag">{{ extensionKindLabel[ext.kind] }}</span>
              <span class="kind-tag">{{ auditStatusLabel[ext.auditStatus] }}</span>
              <span v-if="ext.source" class="kind-tag">{{ ext.source }}</span>
            </div>
            <p v-if="ext.declaredPermissions.length > 0 || ext.notScannedReason" class="inventory-note">
              <template v-if="ext.declaredPermissions.length > 0">声明权限：{{ ext.declaredPermissions.join(', ') }}</template>
              <template v-if="ext.notScannedReason">{{ ext.declaredPermissions.length > 0 ? ' · ' : '' }}{{ ext.notScannedReason }}</template>
            </p>
          </article>
        </div>
      </div>

      <div v-if="(inventorySubTab === 'all' || inventorySubTab === 'extensions') && inventoryDiskExtensions.length > 0" class="diff-section-block">
        <h3 class="diff-section-title">磁盘上发现的扩展资产（{{ inventoryDiskExtensions.length }}）</h3>
        <div class="inventory-card-grid">
          <article v-for="ext in inventoryDiskExtensions" :key="`disk:${ext.kind}:${ext.relativePath}:${ext.name}`" class="inventory-card">
            <div class="inventory-card-head">
              <div class="inventory-card-title">
                <b>{{ ext.name }}</b>
                <span v-if="ext.version" class="mono-cell">v{{ ext.version }}</span>
              </div>
              <span class="posture-badge" :class="ext.auditStatus === 'scanned' ? 'clean' : 'medium'">
                {{ auditStatusLabel[ext.auditStatus] }}
              </span>
            </div>
            <span class="inventory-card-path">{{ ext.relativePath }}</span>
            <div class="inventory-pill-row">
              <span class="kind-tag">{{ extensionKindLabel[ext.kind] }}</span>
              <span class="kind-tag">{{ ext.pinned ? '版本已锁定' : '未锁定版本' }}</span>
              <span v-if="ext.scannedFileCount !== undefined" class="mono-pill">已扫 {{ ext.scannedFileCount }} 文件</span>
              <span v-if="ext.dependencyCount !== undefined" class="kind-tag">{{ ext.dependencyCount }} 依赖</span>
            </div>
            <p v-if="ext.notScannedReason" class="inventory-note">{{ ext.notScannedReason }}</p>
          </article>
        </div>
      </div>

      <div v-if="(inventorySubTab === 'all' || inventorySubTab === 'excluded') && excludedExtensionAreas.length > 0" class="diff-section-block">
        <h3 class="diff-section-title">未扫描的扩展与市场缓存目录（{{ excludedExtensionAreas.length }}）</h3>
        <div v-for="area in excludedExtensionAreas" :key="area.relativePath" class="diff-item-row">
          <span class="posture-badge" :class="area.category === 'extensions-dir' ? 'medium' : 'neutral'">
            {{ area.category === 'extensions-dir' ? '仅盘点未扫源码' : '市场缓存已跳过' }}
          </span>
          <span class="diff-item-main">
            <b>{{ area.relativePath }} <small>({{ area.itemCount }} 项)</small></b>
            <small>{{ area.reason }}</small>
          </span>
          <span class="kind-tag">{{ area.category === 'extensions-dir' ? '宿主扩展目录' : '缓存目录' }}</span>
        </div>
      </div>
    </div>

    <!-- Tab 2: OWASP Top 10 Distribution Chart -->
    <div v-else-if="activeTab === 'owasp'" class="chart-card owasp-chart-panel">
      <div class="chart-card-head">
        <div>
          <h2><BarChart3 :size="15" />OWASP 安全标准分布</h2>
          <span>点击任意标准条目即可回到「风险清单」筛选对应告警</span>
        </div>
        <div class="chart-legend">
          <span><i class="legend-dot high" />高风险</span>
          <span><i class="legend-dot medium" />中风险</span>
          <span><i class="legend-dot low" />低风险</span>
        </div>
      </div>

      <div v-if="owaspBreakdown.length === 0" class="table-empty">
        <CheckCircle2 :size="22" />
        <span><b>当前无命中的 OWASP 风险类别</b><small>所有已检查范围未发现高/中/低危标准违规。</small></span>
      </div>

      <div v-else class="stacked-bar-list">
        <button
          v-for="row in owaspBreakdown"
          :key="row.tag"
          type="button"
          class="stacked-bar-row"
          :title="`点击筛选 ${row.tag} 相关告警`"
          @click="drillDownOwasp(row.tag)"
        >
          <span class="stacked-bar-label wide">{{ row.tag }}</span>
          <span class="stacked-bar-track">
            <span v-if="row.high > 0" class="bar-seg high" :style="{ width: `${row.highPct}%` }" />
            <span v-if="row.medium > 0" class="bar-seg medium" :style="{ width: `${row.mediumPct}%` }" />
            <span v-if="row.low > 0" class="bar-seg low" :style="{ width: `${row.lowPct}%` }" />
          </span>
          <span class="stacked-bar-value"><b>{{ row.total }}</b></span>
        </button>
      </div>
    </div>

    <!-- Tab 3: 21-Analyzer Transparency Matrix -->
    <div v-else class="engine-matrix-panel">
      <div class="section-toolbar">
        <div>
          <h2>检测引擎明细</h2>
          <span>核心完成 {{ completedCoreAnalyzers.length }}/{{ coreAnalyzers.length }} 项 · 受限/跳过 {{ incompleteCoreAnalyzers.length }} 项 · 未启用高级项 {{ optionalSkippedAnalyzers.length }} 项</span>
        </div>
        <div class="engine-filter-bar">
          <div class="chip-bar compact">
            <button type="button" class="filter-chip" :class="{ active: engineFilter === 'all' }" @click="engineFilter = 'all'">
              全部 ({{ result.coverage.analyzers.length }})
            </button>
            <button type="button" class="filter-chip" :class="{ active: engineFilter === 'findings' }" @click="engineFilter = 'findings'">
              有检出 ({{ result.coverage.analyzers.filter((a) => a.findings > 0).length }})
            </button>
            <button type="button" class="filter-chip" :class="{ active: engineFilter === 'incomplete' }" @click="engineFilter = 'incomplete'">
              降级/跳过 ({{ result.coverage.analyzers.filter((a) => a.status !== 'completed').length }})
            </button>
          </div>
          <span class="mono-cell">耗时 {{ durationLabel }}</span>
        </div>
      </div>
      <div class="engine-table-head">
        <span>分析引擎</span>
        <span>状态</span>
        <span>已检 / 发现对象</span>
        <span>检出风险</span>
        <span>执行说明</span>
      </div>
      <div v-if="filteredAnalyzers.length === 0" class="table-empty">
        <CheckCircle2 :size="20" />
        <span><b>当前筛选下无匹配分析引擎</b><small>点击“全部”可查看完整 21 项分析流水线状态。</small></span>
      </div>
      <div v-for="analyzer in filteredAnalyzers" :key="analyzer.id" class="engine-table-row">
        <span class="engine-name-cell"><b>{{ analyzer.label }}</b><small>{{ analyzer.id }}</small></span>
        <span><span class="analyzer-state-pill" :class="analyzer.status">{{ analyzerStatusLabel[analyzer.status] }}</span></span>
        <span class="mono-cell">{{ analyzer.objectsScanned }} / {{ analyzer.objectsDiscovered }}</span>
        <span class="mono-cell">{{ analyzer.findings }}</span>
        <span class="engine-reason-cell">{{ analyzer.reason ?? '已完整执行' }}</span>
      </div>

      <div v-if="result.coverage.skipSummary.length > 0" class="skip-summary-block">
        <h3>跳过文件分类统计（共 {{ result.coverage.filesSkipped }} 项）</h3>
        <div class="skip-chips">
          <div v-for="item in result.coverage.skipSummary" :key="item.reason" class="skip-chip">
            <b>{{ item.count }} 项</b>
            <span>{{ item.description }}</span>
          </div>
        </div>
      </div>
    </div>
  </section>
</template>
