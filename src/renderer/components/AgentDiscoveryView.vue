<script setup lang="ts">
import { BarChart3, BotOff, CheckCircle2, FileText, FolderPlus, HardDrive, Layers, RefreshCw, ScanLine, ScanSearch, Settings2, ShieldAlert } from '@lucide/vue';
import { computed, ref } from 'vue';
import type { ScanResult, TargetSummary } from '../../shared/contracts';

const props = defineProps<{
  targets: TargetSummary[];
  resultsByTarget: Readonly<Record<string, ScanResult>>;
  busy: boolean;
  completed: boolean;
  query: string;
}>();

const emit = defineEmits<{
  scan: [];
  'scan-all': [];
  choose: [];
  inspect: [targetId: string];
  'quick-scan': [targetId: string];
  'view-report': [targetId: string];
}>();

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
const activeGroup = ref<GroupFilter>('all');

const classifyGroup = (kind: string): 'coding' | 'desktop' | 'project' | 'ecosystem' => {
  const label = targetKindLabel(kind);
  if (kind === 'Project Workspace' || label.includes('项目工作区')) return 'project';
  if (label.includes('编程') || label.includes('命令行')) return 'coding';
  if (label.includes('桌面') || label.includes('IDE') || label.includes('OpenClaw') || label.includes('浏览器')) return 'desktop';
  return 'ecosystem';
};

const projectWorkspaceCount = computed(() =>
  props.targets.filter((target) => classifyGroup(target.kind) === 'project').length,
);

const filteredTargets = computed(() => {
  const q = props.query.trim().toLocaleLowerCase('zh-CN');
  return props.targets.filter((target) => {
    const label = targetKindLabel(target.kind);
    if (activeGroup.value === 'risky') {
      const r = props.resultsByTarget[target.id];
      if (!r || r.counts.total === 0) return false;
    } else if (activeGroup.value !== 'all' && classifyGroup(target.kind) !== activeGroup.value) {
      return false;
    }
    if (!q) return true;
    return [target.name, label, target.adapterId ?? '', target.detectedVersion ?? '']
      .some((v) => v.toLocaleLowerCase('zh-CN').includes(q));
  });
});

const postureStats = computed(() => {
  let scanned = 0;
  let riskyAgents = 0;
  let highFindings = 0;
  let totalFindings = 0;
  for (const t of props.targets) {
    const res = props.resultsByTarget[t.id];
    if (!res) continue;
    scanned += 1;
    if (res.counts.total > 0) riskyAgents += 1;
    highFindings += res.counts.high;
    totalFindings += res.counts.total;
  }
  return { scanned, riskyAgents, highFindings, totalFindings };
});

const riskDistributionBars = computed(() => {
  const rows = props.targets
    .map((t) => ({ target: t, result: props.resultsByTarget[t.id] }))
    .filter((entry): entry is { target: TargetSummary; result: ScanResult } => Boolean(entry.result && entry.result.counts.total > 0))
    .sort((a, b) => (b.result.counts.high - a.result.counts.high) || (b.result.counts.total - a.result.counts.total))
    .slice(0, 6);
  const maxTotal = Math.max(1, ...rows.map((r) => r.result.counts.total));
  return rows.map((row) => ({
    id: row.target.id,
    name: row.target.name,
    high: row.result.counts.high,
    medium: row.result.counts.medium,
    low: row.result.counts.low,
    total: row.result.counts.total,
    highPct: (row.result.counts.high / maxTotal) * 100,
    mediumPct: (row.result.counts.medium / maxTotal) * 100,
    lowPct: (row.result.counts.low / maxTotal) * 100,
  }));
});
</script>

<template>
  <section class="discovery-view">
    <header class="page-header discovery-page-header">
      <div>
        <h1>本机智能体资产发现</h1>
        <p>自动识别本机 AI 编程智能体、桌面宿主、MCP 服务与共享 Skill 目录，支持一键全机静态与深度体检。</p>
      </div>
      <div class="page-actions">
        <button class="secondary-action" type="button" :disabled="busy" @click="emit('choose')">
          <FolderPlus :size="15" />添加项目/目录
        </button>
        <button v-if="completed && !busy" class="secondary-action" type="button" @click="emit('scan')">
          <RefreshCw :size="15" />重新发现
        </button>
        <button v-if="completed && targets.length > 0" class="primary-action glow-btn" type="button" :disabled="busy" @click="emit('scan-all')">
          <Layers :size="15" />一键全机体检 ({{ targets.length }})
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
        <span class="radar-eyebrow">LOCAL AGENT ASSET DISCOVERY</span>
        <h2>{{ busy ? '正在检索这台电脑的智能体资产' : '发现本机已安装的 AI 智能体' }}</h2>
        <p>{{ busy ? '正在核验 38 类智能体适配器与目录指纹，自动剔除空壳卸载残留目录…' : '仅探测有效配置、扩展Skill与 MCP 宿主目录，发现阶段不读取任何聊天内容或密钥。' }}</p>
      </div>

      <button v-if="!busy" class="primary-action glow-btn radar-action" type="button" @click="emit('scan')">
        <ScanSearch :size="17" />开始扫描本机智能体
      </button>

      <div class="radar-privacy"><CheckCircle2 :size="14" /><span>纯本地元数据探测 · 自动发现用户宿主与项目工作区 · 25 项静态引擎待命</span></div>
    </section>

    <template v-else>
      <div class="posture-kpi-grid">
        <div class="kpi-card">
          <span>有效智能体资产</span>
          <strong>{{ targets.length }} <small>个</small></strong>
          <p>均含可审计配置、Skill 或 MCP 文件</p>
        </div>
        <div class="kpi-card accent">
          <span>本次已体检覆盖</span>
          <strong>{{ postureStats.scanned }} <small>/ {{ targets.length }}</small></strong>
          <p>{{ postureStats.scanned === 0 ? '点击右上角“一键全机体检”批量扫描' : `已完成 ${Math.round((postureStats.scanned / Math.max(targets.length, 1)) * 100)}% 资产巡检` }}</p>
        </div>
        <div class="kpi-card" :class="{ danger: postureStats.highFindings > 0 }">
          <span>累计检出高危风险</span>
          <strong>{{ postureStats.highFindings }} <small>项</small></strong>
          <p>共发现 {{ postureStats.totalFindings }} 项安全问题（涉及 {{ postureStats.riskyAgents }} 个对象）</p>
        </div>
      </div>

      <section v-if="riskDistributionBars.length > 0" class="chart-card">
        <div class="chart-card-head">
          <div>
            <h2><BarChart3 :size="15" />各智能体风险分布排行</h2>
            <span>点击任意条形即可进入对应智能体的分栏研判报告</span>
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
        <div class="discovery-toolbar">
          <div class="chip-bar" role="tablist" aria-label="资产分类筛选">
            <button type="button" class="filter-chip" :class="{ active: activeGroup === 'all' }" @click="activeGroup = 'all'">
              全部 ({{ targets.length }})
            </button>
            <button type="button" class="filter-chip" :class="{ active: activeGroup === 'coding' }" @click="activeGroup = 'coding'">
              编程与 CLI 智能体
            </button>
            <button type="button" class="filter-chip" :class="{ active: activeGroup === 'desktop' }" @click="activeGroup = 'desktop'">
              桌面与 IDE 宿主
            </button>
            <button type="button" class="filter-chip" :class="{ active: activeGroup === 'project' }" @click="activeGroup = 'project'">
              项目工作区 ({{ projectWorkspaceCount }})
            </button>
            <button type="button" class="filter-chip" :class="{ active: activeGroup === 'ecosystem' }" @click="activeGroup = 'ecosystem'">
              Skill 与 MCP 生态
            </button>
            <button v-if="postureStats.riskyAgents > 0" type="button" class="filter-chip danger" :class="{ active: activeGroup === 'risky' }" @click="activeGroup = 'risky'">
              存在风险 ({{ postureStats.riskyAgents }})
            </button>
          </div>
          <span class="toolbar-meta">显示 {{ filteredTargets.length }} 个对象</span>
        </div>

        <div v-if="targets.length === 0" class="discovery-state empty-result">
          <span class="discovery-state-icon"><BotOff :size="27" /></span>
          <div><b>未发现包含有效资产的已知智能体</b><span>可以手动添加一个自定义智能体数据目录进行扫描。</span></div>
          <button class="secondary-action" type="button" @click="emit('choose')">添加目录</button>
        </div>

        <div v-else-if="filteredTargets.length === 0" class="table-empty">
          <span><b>当前分类或搜索条件下无匹配智能体</b><small>请切换上方分类标签或清空顶部搜索关键词。</small></span>
        </div>

        <div v-else class="discovery-table" role="table" aria-label="已发现智能体">
          <div class="discovery-table-head" role="row">
            <span>安全状态</span>
            <span>智能体名称</span>
            <span>类别</span>
            <span>版本</span>
            <span>扫描覆盖</span>
            <span>操作</span>
          </div>
          <div
            v-for="(target, index) in filteredTargets"
            :key="target.id"
            class="discovery-table-row stagger-row"
            :style="{ '--stagger': `${Math.min(index, 12) * 24}ms` }"
            role="row"
          >
            <span>
              <template v-if="resultsByTarget[target.id]">
                <span v-if="resultsByTarget[target.id]!.filesScanned === 0" class="posture-badge neutral">无有效文件</span>
                <span v-else-if="resultsByTarget[target.id]!.counts.high > 0" class="posture-badge high">
                  <ShieldAlert :size="12" />{{ resultsByTarget[target.id]!.counts.high }} 高危
                </span>
                <span v-else-if="resultsByTarget[target.id]!.counts.total > 0" class="posture-badge medium">
                  {{ resultsByTarget[target.id]!.counts.total }} 风险
                </span>
                <span v-else-if="resultsByTarget[target.id]!.coverage.status === 'partial'" class="posture-badge medium">
                  部分覆盖
                </span>
                <span v-else class="posture-badge clean"><CheckCircle2 :size="12" />未见异常</span>
              </template>
              <span v-else class="asset-state"><span class="status-dot" />待体检</span>
            </span>

            <span class="asset-name">
              <span class="asset-icon"><HardDrive :size="15" /></span>
              <b>{{ target.name }}</b>
            </span>

            <span><span class="kind-tag">{{ targetKindLabel(target.kind) }}</span></span>
            <span class="mono-cell">{{ target.detectedVersion ?? '—' }}</span>
            <span class="mono-cell">
              <template v-if="resultsByTarget[target.id]">
                {{ resultsByTarget[target.id]!.filesScanned }} 文件 · {{ resultsByTarget[target.id]!.durationMs }}ms<template v-if="resultsByTarget[target.id]!.coverage.status === 'partial'"> · 部分覆盖</template>
              </template>
              <template v-else>—</template>
            </span>

            <span class="row-actions-group">
              <button v-if="resultsByTarget[target.id]" class="row-action" type="button" @click="emit('view-report', target.id)">
                <FileText :size="13" />报告
              </button>
              <button class="row-action" type="button" :aria-label="`立即扫描 ${target.name}`" @click="emit('quick-scan', target.id)">
                <ScanLine :size="13" />{{ resultsByTarget[target.id] ? '重扫' : '扫描' }}
              </button>
              <button class="icon-ghost-btn" type="button" title="配置增强扫描选项" @click="emit('inspect', target.id)">
                <Settings2 :size="14" />
              </button>
            </span>
          </div>
        </div>
      </section>
    </template>
  </section>
</template>
