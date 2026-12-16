<script setup lang="ts">
import {
  Activity,
  ArrowUpDown,
  BarChart3,
  BotOff,
  CheckCircle2,
  Cpu,
  Database,
  FileText,
  FolderCog,
  FolderPlus,
  Globe,
  HardDrive,
  Layers,
  Network,
  RefreshCw,
  ScanLine,
  ScanSearch,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Wrench,
  X,
} from '@lucide/vue';
import { computed, ref } from 'vue';
import type { ScanOptions, ScanResult, TargetSummary } from '../../shared/contracts';
import { computeSecurityScore, hasSubstantiveCoverageGap, summarizeEffectiveRisks } from '../utils/score';

const props = defineProps<{
  targets: TargetSummary[];
  resultsByTarget: Readonly<Record<string, ScanResult>>;
  suppressedIds?: readonly string[];
  options: {
    enableOsvSupplyChain: boolean;
    enableOllamaReview: boolean;
    includeSessionContext: boolean;
    probeLiveMcpState: boolean;
    includeInstalledExtensions: boolean;
  };
  configOpen: boolean;
  busy: boolean;
  completed: boolean;
  query: string;
}>();

const emit = defineEmits<{
  scan: [];
  'scan-all': [];
  'scan-unscanned': [];
  choose: [];
  'open-config': [];
  'close-config': [];
  'update-option': [key: keyof ScanOptions, value: boolean];
  'quick-scan': [targetId: string];
  'view-report': [targetId: string];
}>();

const SUPPORTED_HOSTS_PREVIEW = [
  'Claude Code',
  'Cursor',
  'OpenAI Codex',
  'OpenClaw',
  'Windsurf',
  'Antigravity',
  'Gemini CLI',
  'MCP Servers',
];

const KIND_LABELS: Record<string, string> = {
  'OpenClaw Agent': 'OpenClaw 智能体',
  'Claude Desktop Agent': '桌面智能体',
  'Claude Code Agent': '编程智能体',
  'Cursor Agent': '编程智能体',
  'Project Workspace': '项目工作区',
  'Generic Agent': '通用智能体',
  'Local Agent': '通用智能体',
};
const targetKindLabel = (kind: string): string => KIND_LABELS[kind] ?? kind;

type GroupFilter = 'all' | 'coding' | 'desktop' | 'project' | 'ecosystem' | 'risky';
type SortField = 'risk' | 'name' | 'files';
const activeGroup = ref<GroupFilter>('all');
const sortField = ref<SortField>('risk');
const sortDesc = ref(true);

const toggleSort = (field: SortField): void => {
  if (sortField.value === field) {
    sortDesc.value = !sortDesc.value;
  } else {
    sortField.value = field;
    sortDesc.value = field !== 'name';
  }
};

const classifyGroup = (kind: string): 'coding' | 'desktop' | 'project' | 'ecosystem' => {
  const label = targetKindLabel(kind);
  if (kind === 'Project Workspace' || label.includes('项目工作区')) return 'project';
  if (label.includes('编程') || label.includes('命令行')) return 'coding';
  if (label.includes('桌面') || label.includes('IDE') || label.includes('OpenClaw') || label.includes('浏览器')) return 'desktop';
  return 'ecosystem';
};

const groupCounts = computed(() => {
  const counts = { coding: 0, desktop: 0, project: 0, ecosystem: 0 };
  for (const target of props.targets) {
    counts[classifyGroup(target.kind)] += 1;
  }
  return counts;
});

const enabledOptionCount = computed(() =>
  [
    props.options.enableOsvSupplyChain,
    props.options.enableOllamaReview,
    props.options.includeSessionContext,
    props.options.probeLiveMcpState,
    props.options.includeInstalledExtensions,
  ].filter(Boolean).length,
);

const effectiveForTarget = (targetId: string) => {
  const res = props.resultsByTarget[targetId];
  return res ? summarizeEffectiveRisks(res, props.suppressedIds ?? []) : undefined;
};

const scoreForTarget = (targetId: string): number | undefined => {
  const res = props.resultsByTarget[targetId];
  if (!res || res.filesScanned === 0) return undefined;
  return computeSecurityScore(res, props.suppressedIds ?? []);
};

const scoreToneFor = (score: number): 'clean' | 'medium' | 'high' =>
  score >= 85 ? 'clean' : score >= 60 ? 'medium' : 'high';

const filteredTargets = computed(() => {
  const q = props.query.trim().toLocaleLowerCase('zh-CN');
  const list = props.targets.filter((target) => {
    const label = targetKindLabel(target.kind);
    if (activeGroup.value === 'risky') {
      const effective = effectiveForTarget(target.id);
      if (!effective || effective.total === 0) return false;
    } else if (activeGroup.value !== 'all' && classifyGroup(target.kind) !== activeGroup.value) {
      return false;
    }
    if (!q) return true;
    return [target.name, label, target.adapterId ?? '', target.detectedVersion ?? '']
      .some((v) => v.toLocaleLowerCase('zh-CN').includes(q));
  });

  const dir = sortDesc.value ? -1 : 1;
  return [...list].sort((a, b) => {
    if (sortField.value === 'name') {
      return a.name.localeCompare(b.name, 'zh-CN') * dir;
    }
    if (sortField.value === 'files') {
      const filesA = props.resultsByTarget[a.id]?.filesScanned ?? -1;
      const filesB = props.resultsByTarget[b.id]?.filesScanned ?? -1;
      return (filesA - filesB) * dir;
    }
    const effA = effectiveForTarget(a.id);
    const effB = effectiveForTarget(b.id);
    const highDiff = (effA?.high ?? -1) - (effB?.high ?? -1);
    if (highDiff !== 0) return highDiff * dir;
    const totalDiff = (effA?.total ?? -1) - (effB?.total ?? -1);
    if (totalDiff !== 0) return totalDiff * dir;
    return a.name.localeCompare(b.name, 'zh-CN');
  });
});

const postureStats = computed(() => {
  let scanned = 0;
  let riskyAgents = 0;
  let highFindings = 0;
  let totalFindings = 0;
  let actionableFixes = 0;
  let scoreSum = 0;
  let scoredCount = 0;
  for (const t of props.targets) {
    const res = props.resultsByTarget[t.id];
    if (!res) continue;
    scanned += 1;
    const effective = summarizeEffectiveRisks(res, props.suppressedIds ?? []);
    if (effective.total > 0) riskyAgents += 1;
    highFindings += effective.high;
    totalFindings += effective.total;
    actionableFixes += res.findings.filter((f) => Boolean(f.recipeId)).length;
    if (res.filesScanned > 0) {
      scoreSum += computeSecurityScore(res, props.suppressedIds ?? []);
      scoredCount += 1;
    }
  }
  const avgScore = scoredCount > 0 ? Math.round(scoreSum / scoredCount) : null;
  const unscannedCount = Math.max(0, props.targets.length - scanned);
  return { scanned, unscannedCount, riskyAgents, highFindings, totalFindings, actionableFixes, avgScore };
});

const visibleGroupChips = computed(() => {
  const items: Array<{ key: 'coding' | 'desktop' | 'project' | 'ecosystem'; label: string; count: number }> = [
    { key: 'coding', label: '编程与 CLI 智能体', count: groupCounts.value.coding },
    { key: 'desktop', label: '桌面与 IDE 宿主', count: groupCounts.value.desktop },
    { key: 'project', label: '项目工作区', count: groupCounts.value.project },
    { key: 'ecosystem', label: 'Skill 与 MCP 生态', count: groupCounts.value.ecosystem },
  ];
  return items.filter((item) => item.count > 0 || activeGroup.value === item.key);
});

const riskDistributionBars = computed(() => {
  const rows = props.targets
    .map((t) => {
      const result = props.resultsByTarget[t.id];
      const effective = result ? summarizeEffectiveRisks(result, props.suppressedIds ?? []) : undefined;
      return { target: t, result, effective };
    })
    .filter((entry): entry is { target: TargetSummary; result: ScanResult; effective: NonNullable<typeof entry.effective> } =>
      Boolean(entry.result && entry.effective && entry.effective.total > 0),
    )
    .sort((a, b) => (b.effective.high - a.effective.high) || (b.effective.total - a.effective.total))
    .slice(0, 6);
  const maxTotal = Math.max(1, ...rows.map((r) => r.effective.total));
  return rows.map((row) => ({
    id: row.target.id,
    name: row.target.name,
    high: row.effective.high,
    medium: row.effective.medium,
    low: row.effective.low,
    total: row.effective.total,
    highPct: (row.effective.high / maxTotal) * 100,
    mediumPct: (row.effective.medium / maxTotal) * 100,
    lowPct: (row.effective.low / maxTotal) * 100,
  }));
});
</script>

<template>
  <section class="discovery-view">
    <header class="page-header discovery-page-header">
      <div>
        <h1>本机 AI 智能体扫描</h1>
        <p>自动识别已安装的 AI 应用与扩展，扫描完成后可在「风险与修复」中一键处理安全隐患。</p>
      </div>
      <div class="page-actions">
        <button class="secondary-action" type="button" :disabled="busy" @click="emit('choose')">
          <FolderPlus :size="15" />添加目录
        </button>
        <button class="secondary-action" type="button" :disabled="busy" @click="emit('open-config')">
          <Settings2 :size="15" />扫描设置<template v-if="enabledOptionCount > 0"> ({{ enabledOptionCount }})</template>
        </button>
        <button v-if="completed && !busy" class="secondary-action" type="button" @click="emit('scan')">
          <RefreshCw :size="15" />重新识别
        </button>
        <button
          v-if="completed && postureStats.scanned > 0 && postureStats.unscannedCount > 0"
          class="secondary-action"
          type="button"
          :disabled="busy"
          @click="emit('scan-unscanned')"
        >
          <ScanLine :size="15" />扫描未检项 ({{ postureStats.unscannedCount }})
        </button>
        <button v-if="completed && targets.length > 0" class="primary-action glow-btn" type="button" :disabled="busy" @click="emit('scan-all')">
          <Layers :size="15" />全部扫描 ({{ targets.length }})
        </button>
      </div>
    </header>

    <section v-if="busy || !completed" class="discovery-radar-stage" :class="{ active: busy }" aria-label="智能体扫描">
      <div class="radar-ambient" aria-hidden="true" />
      <div class="radar-wrap" aria-hidden="true">
        <div class="radar-surface" :class="{ active: busy }">
          <span class="radar-axis horizontal" />
          <span class="radar-axis vertical" />
          <span class="radar-sweep" />
          <span class="radar-ping ping-one" />
          <span class="radar-ping ping-two" />
          <span class="radar-ping ping-three" />
          <span class="radar-origin"><ScanSearch :size="24" /></span>
        </div>
        <span v-if="busy" class="radar-orbit orbit-one" />
        <span v-if="busy" class="radar-orbit orbit-two" />
      </div>

      <div class="radar-copy" :role="busy ? 'status' : undefined" aria-live="polite">
        <h2>{{ busy ? '正在识别本机已安装的 AI 应用' : '扫描本机已安装的 AI 智能体' }}</h2>
        <p>{{ busy ? '正在检查常见 AI 编程工具、桌面客户端、Skill 扩展与 MCP 服务目录…' : '自动识别本机 AI 工具的配置、Skill 扩展与 MCP 服务，全程不读取您的对话记录与密钥。' }}</p>
      </div>

      <button v-if="!busy" class="primary-action glow-btn radar-action" type="button" @click="emit('scan')">
        <ScanSearch :size="17" />开始扫描本机智能体
      </button>

      <div class="radar-host-chips" aria-label="支持自动识别的典型智能体">
        <span v-for="host in SUPPORTED_HOSTS_PREVIEW" :key="host" class="radar-host-chip">{{ host }}</span>
      </div>

      <div class="radar-privacy"><CheckCircle2 :size="14" /><span>全部检测均在本地完成，不上传任何隐私数据</span></div>
    </section>

    <template v-else>
      <div class="posture-kpi-grid four-col">
        <div
          class="kpi-card"
          :class="postureStats.avgScore === null ? 'accent' : scoreToneFor(postureStats.avgScore) === 'clean' ? 'success' : scoreToneFor(postureStats.avgScore) === 'medium' ? 'warning' : 'danger'"
        >
          <div class="kpi-head-row">
            <span>综合安全评分</span>
            <span class="kpi-icon-chip"><Activity :size="14" /></span>
          </div>
          <strong>
            {{ postureStats.avgScore === null ? '—' : postureStats.avgScore }}
            <small v-if="postureStats.avgScore !== null">/ 100</small>
          </strong>
          <p>{{ postureStats.avgScore === null ? '完成任意扫描后自动计算评分' : postureStats.avgScore >= 85 ? '整体安全状况良好' : '建议优先处理高风险问题' }}</p>
        </div>

        <div class="kpi-card accent">
          <div class="kpi-head-row">
            <span>已扫描应用</span>
            <span class="kpi-icon-chip"><ShieldCheck :size="14" /></span>
          </div>
          <strong>{{ postureStats.scanned }} <small>/ {{ targets.length }}</small></strong>
          <p>{{ postureStats.scanned === 0 ? '可点击单项“开始扫描”或右上角“全部扫描”' : `已覆盖 ${Math.round((postureStats.scanned / Math.max(targets.length, 1)) * 100)}% 已识别应用` }}</p>
        </div>

        <div class="kpi-card" :class="{ danger: postureStats.highFindings > 0 }">
          <div class="kpi-head-row">
            <span>待处理高风险</span>
            <span class="kpi-icon-chip"><ShieldAlert :size="14" /></span>
          </div>
          <strong>{{ postureStats.highFindings }} <small>项</small></strong>
          <p>共发现 {{ postureStats.totalFindings }} 项风险（涉及 {{ postureStats.riskyAgents }} 个应用）</p>
        </div>

        <div class="kpi-card" :class="{ success: postureStats.actionableFixes > 0 }">
          <div class="kpi-head-row">
            <span>可自动修复</span>
            <span class="kpi-icon-chip"><Wrench :size="14" /></span>
          </div>
          <strong>{{ postureStats.actionableFixes }} <small>项</small></strong>
          <p>{{ postureStats.actionableFixes > 0 ? '支持变更预览、自动备份与一键撤回' : '发现可自动修复项后将在此汇总' }}</p>
        </div>
      </div>

      <section v-if="riskDistributionBars.length > 1" class="chart-card">
        <div class="chart-card-head">
          <div>
            <h2><BarChart3 :size="15" />各应用风险分布</h2>
            <span>点击任意条目即可查看详细报告并修复</span>
          </div>
          <div class="chart-legend">
            <span><i class="legend-dot high" />高风险</span>
            <span><i class="legend-dot medium" />中风险</span>
            <span><i class="legend-dot low" />低风险</span>
          </div>
        </div>
        <div class="stacked-bar-list">
          <button
            v-for="bar in riskDistributionBars"
            :key="bar.id"
            type="button"
            class="stacked-bar-row"
            @click="emit('view-report', bar.id)"
          >
            <span class="stacked-bar-label">{{ bar.name }}</span>
            <span class="stacked-bar-track">
              <span v-if="bar.high > 0" class="bar-seg high" :style="{ width: `${bar.highPct}%` }" />
              <span v-if="bar.medium > 0" class="bar-seg medium" :style="{ width: `${bar.mediumPct}%` }" />
              <span v-if="bar.low > 0" class="bar-seg low" :style="{ width: `${bar.lowPct}%` }" />
            </span>
            <span class="stacked-bar-value"><b>{{ bar.total }}</b><small v-if="bar.high > 0">({{ bar.high }}高)</small></span>
          </button>
        </div>
      </section>

      <section class="discovery-results-panel" aria-label="智能体发现结果">
        <div v-if="targets.length > 1 || activeGroup !== 'all'" class="discovery-toolbar">
          <div class="chip-bar" role="tablist" aria-label="资产分类筛选">
            <button type="button" class="filter-chip" :class="{ active: activeGroup === 'all' }" @click="activeGroup = 'all'">
              全部 ({{ targets.length }})
            </button>
            <button
              v-for="chip in visibleGroupChips"
              :key="chip.key"
              type="button"
              class="filter-chip"
              :class="{ active: activeGroup === chip.key }"
              @click="activeGroup = chip.key"
            >
              {{ chip.label }} ({{ chip.count }})
            </button>
            <button v-if="postureStats.riskyAgents > 0" type="button" class="filter-chip danger" :class="{ active: activeGroup === 'risky' }" @click="activeGroup = 'risky'">
              存在风险 ({{ postureStats.riskyAgents }})
            </button>
          </div>
          <span class="toolbar-meta">共 {{ filteredTargets.length }} 个应用</span>
        </div>

        <div v-if="targets.length === 0" class="discovery-state empty-result">
          <span class="discovery-state-icon"><BotOff :size="27" /></span>
          <div><b>未自动发现已安装的 AI 应用</b><span>您可以点击「添加目录」手动选择项目或智能体配置目录进行扫描。</span></div>
          <button class="secondary-action" type="button" @click="emit('choose')">添加目录</button>
        </div>

        <div v-else-if="filteredTargets.length === 0" class="table-empty">
          <span><b>当前筛选条件下暂无匹配应用</b><small>请切换上方分类标签或清空搜索关键词。</small></span>
        </div>

        <div v-else class="discovery-table" role="table" aria-label="已发现智能体">
          <div class="discovery-table-head upgraded" role="row">
            <button type="button" class="sort-header-btn" :class="{ active: sortField === 'risk' }" @click="toggleSort('risk')">
              安全评分 <ArrowUpDown :size="12" />
            </button>
            <button type="button" class="sort-header-btn" :class="{ active: sortField === 'name' }" @click="toggleSort('name')">
              应用名称 <ArrowUpDown :size="12" />
            </button>
            <span>类型与版本</span>
            <span>风险统计</span>
            <button type="button" class="sort-header-btn" :class="{ active: sortField === 'files' }" @click="toggleSort('files')">
              扫描范围 <ArrowUpDown :size="12" />
            </button>
            <span>操作</span>
          </div>
          <div
            v-for="(target, index) in filteredTargets"
            :key="target.id"
            class="discovery-table-row upgraded stagger-row"
            :class="{ clickable: Boolean(resultsByTarget[target.id]) }"
            :style="{ '--stagger': `${Math.min(index, 12) * 24}ms` }"
            role="row"
            @click="resultsByTarget[target.id] && emit('view-report', target.id)"
          >
            <span>
              <template v-if="resultsByTarget[target.id]">
                <span v-if="resultsByTarget[target.id]!.filesScanned === 0" class="posture-badge neutral">无有效文件</span>
                <span v-else-if="scoreForTarget(target.id) !== undefined" class="score-mini-badge" :class="scoreToneFor(scoreForTarget(target.id)!)">
                  {{ scoreForTarget(target.id) }} 分
                </span>
                <span v-else class="posture-badge clean"><CheckCircle2 :size="12" />未见异常</span>
              </template>
              <span v-else class="asset-state"><span class="status-dot" />未扫描</span>
            </span>

            <span class="asset-name">
              <span class="asset-icon"><HardDrive :size="15" /></span>
              <b>{{ target.name }}</b>
            </span>

            <span class="kind-version-cell">
              <span class="kind-tag">{{ targetKindLabel(target.kind) }}</span>
              <span v-if="target.detectedVersion" class="version-inline">v{{ target.detectedVersion }}</span>
            </span>

            <span>
              <template v-if="resultsByTarget[target.id] && effectiveForTarget(target.id)">
                <div v-if="effectiveForTarget(target.id)!.total > 0" class="sev-mini-pills">
                  <span v-if="effectiveForTarget(target.id)!.high > 0" class="sev-mini-pill high">{{ effectiveForTarget(target.id)!.high }}高</span>
                  <span v-if="effectiveForTarget(target.id)!.medium > 0" class="sev-mini-pill medium">{{ effectiveForTarget(target.id)!.medium }}中</span>
                  <span v-if="effectiveForTarget(target.id)!.low > 0" class="sev-mini-pill low">{{ effectiveForTarget(target.id)!.low }}低</span>
                </div>
                <span v-else-if="hasSubstantiveCoverageGap(resultsByTarget[target.id]!)" class="posture-badge medium">部分覆盖</span>
                <span v-else-if="resultsByTarget[target.id]!.filesScanned === 0" class="mono-cell">—</span>
                <span v-else class="posture-badge clean"><CheckCircle2 :size="11" />0 风险</span>
              </template>
              <span v-else class="mono-cell">—</span>
            </span>

            <span class="mono-cell">
              <template v-if="resultsByTarget[target.id]">
                {{ resultsByTarget[target.id]!.filesScanned }} 文件 · {{ resultsByTarget[target.id]!.durationMs }}ms
              </template>
              <template v-else>—</template>
            </span>

            <span class="row-actions-group" @click.stop>
              <template v-if="resultsByTarget[target.id]">
                <button
                  :class="(effectiveForTarget(target.id)?.total ?? 0) > 0 ? 'primary-action compact-action' : 'row-action'"
                  type="button"
                  @click="emit('view-report', target.id)"
                >
                  <Wrench v-if="(effectiveForTarget(target.id)?.total ?? 0) > 0" :size="13" />
                  <FileText v-else :size="13" />
                  {{ (effectiveForTarget(target.id)?.total ?? 0) > 0 ? `去修复 (${effectiveForTarget(target.id)!.total})` : '查看报告' }}
                </button>
                <button class="row-action" type="button" :aria-label="`重新扫描 ${target.name}`" @click="emit('quick-scan', target.id)">
                  <ScanLine :size="13" />重扫
                </button>
              </template>
              <button
                v-else
                class="primary-action compact-action"
                type="button"
                :aria-label="`开始扫描 ${target.name}`"
                @click="emit('quick-scan', target.id)"
              >
                <ScanLine :size="13" />开始扫描
              </button>
            </span>
          </div>
        </div>
      </section>
    </template>

    <!-- Scan Settings Modal -->
    <div
      v-if="configOpen"
      class="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="扫描设置"
      @click.self="emit('close-config')"
    >
      <div class="modal-card wide">
        <div class="modal-head">
          <h2>高级扫描设置</h2>
          <button type="button" class="icon-ghost-btn" aria-label="关闭" @click="emit('close-config')"><X :size="16" /></button>
        </div>
        <p class="modal-summary">基础安全检测默认全部开启且完全离线运行；以下高级项默认关闭，按需开启后对后续扫描生效。</p>

        <div class="side-option-list">
          <label class="option-card">
            <Globe :size="18" />
            <div>
              <b>第三方依赖漏洞查询（需联网）</b>
              <span>通过 OSV.dev 核对依赖包是否存在已知公开漏洞，结果本地缓存 24 小时</span>
            </div>
            <input
              type="checkbox"
              :checked="options.enableOsvSupplyChain"
              :disabled="busy"
              @change="emit('update-option', 'enableOsvSupplyChain', ($event.target as HTMLInputElement).checked)"
            />
          </label>
          <label class="option-card">
            <Cpu :size="18" />
            <div>
              <b>本地 Ollama 语义复核</b>
              <span>仅连接本机 127.0.0.1:11434，对疑似提示词注入告警进行脱敏复查以减少误报</span>
            </div>
            <input
              type="checkbox"
              :checked="options.enableOllamaReview"
              :disabled="busy"
              @change="emit('update-option', 'enableOllamaReview', ($event.target as HTMLInputElement).checked)"
            />
          </label>
          <label class="option-card">
            <Database :size="18" />
            <div>
              <b>近期会话记录抽样检查</b>
              <span>按需抽样检查本地会话历史中的敏感信息泄露风险（最多 200 个文件，结果自动脱敏）</span>
            </div>
            <input
              type="checkbox"
              :checked="options.includeSessionContext"
              :disabled="busy"
              @change="emit('update-option', 'includeSessionContext', ($event.target as HTMLInputElement).checked)"
            />
          </label>
          <label class="option-card">
            <Network :size="18" />
            <div>
              <b>MCP 实际加载状态核验</b>
              <span>通过只读命令核对应用实际加载的 MCP 服务清单，不会启动任何第三方服务</span>
            </div>
            <input
              type="checkbox"
              :checked="options.probeLiveMcpState"
              :disabled="busy"
              @change="emit('update-option', 'probeLiveMcpState', ($event.target as HTMLInputElement).checked)"
            />
          </label>
          <label class="option-card">
            <FolderCog :size="18" />
            <div>
              <b>已安装插件源码深度检查</b>
              <span>抽样扫描本地插件目录中的代码文件（最多 300 个），识别窃取凭据或异常执行行为</span>
            </div>
            <input
              type="checkbox"
              :checked="options.includeInstalledExtensions"
              :disabled="busy"
              @change="emit('update-option', 'includeInstalledExtensions', ($event.target as HTMLInputElement).checked)"
            />
          </label>
        </div>

        <div class="modal-actions">
          <button type="button" class="primary-action" @click="emit('close-config')">保存设置</button>
        </div>
      </div>
    </div>
  </section>
</template>
