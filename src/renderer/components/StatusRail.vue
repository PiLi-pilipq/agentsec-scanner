<script setup lang="ts">
import { Check, Clock3, ScanSearch, ShieldAlert } from '@lucide/vue';
import { computed, ref } from 'vue';
import type { ScanResult, TargetSummary } from '../../shared/contracts';
import { hasSubstantiveCoverageGap, summarizeEffectiveRisks } from '../utils/score';
import AgentAvatar from './AgentAvatar.vue';

const props = defineProps<{
  targets: TargetSummary[];
  resultsByTarget: Readonly<Record<string, ScanResult>>;
  suppressedIds?: readonly string[];
  selectedTargetId: string;
  activeView: string;
  quarantineCount?: number;
}>();

const emit = defineEmits<{
  select: [targetId: string];
  discover: [];
  security: [];
  history: [];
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

const onlyRisky = ref(false);

const scannedTargets = computed(() =>
  props.targets
    .filter((t) => Boolean(props.resultsByTarget[t.id]))
    .sort((a, b) => {
      const effA = summarizeEffectiveRisks(props.resultsByTarget[a.id]!, props.suppressedIds ?? []);
      const effB = summarizeEffectiveRisks(props.resultsByTarget[b.id]!, props.suppressedIds ?? []);
      return (effB.high - effA.high) || (effB.total - effA.total) || a.name.localeCompare(b.name, 'zh-CN');
    }),
);

const riskyScannedCount = computed(() =>
  scannedTargets.value.filter((t) => {
    const res = props.resultsByTarget[t.id];
    return Boolean(res && summarizeEffectiveRisks(res, props.suppressedIds ?? []).total > 0);
  }).length,
);

const displayedScannedTargets = computed(() => {
  if (!onlyRisky.value) return scannedTargets.value;
  return scannedTargets.value.filter((t) => {
    const res = props.resultsByTarget[t.id];
    return Boolean(res && summarizeEffectiveRisks(res, props.suppressedIds ?? []).total > 0);
  });
});

const totalPendingRisks = computed(() => {
  let sum = 0;
  for (const t of scannedTargets.value) {
    const res = props.resultsByTarget[t.id];
    if (res) sum += summarizeEffectiveRisks(res, props.suppressedIds ?? []).total;
  }
  return sum;
});

const totalHighRisks = computed(() => {
  let sum = 0;
  for (const t of scannedTargets.value) {
    const res = props.resultsByTarget[t.id];
    if (res) sum += summarizeEffectiveRisks(res, props.suppressedIds ?? []).high;
  }
  return sum;
});

const badgeForTarget = (targetId: string): { text: string; tone: 'high' | 'medium' | 'clean' | 'empty' } | undefined => {
  const res = props.resultsByTarget[targetId];
  if (!res) return undefined;
  if (res.filesScanned === 0) return { text: '空', tone: 'empty' };
  const effective = summarizeEffectiveRisks(res, props.suppressedIds ?? []);
  if (effective.high > 0) return { text: `${effective.high} 高`, tone: 'high' };
  if (effective.total > 0) return { text: `${effective.total}`, tone: 'medium' };
  if (hasSubstantiveCoverageGap(res)) return { text: '部分', tone: 'empty' };
  return { text: '', tone: 'clean' };
};
</script>

<template>
  <aside class="status-rail">
    <nav class="primary-nav" aria-label="主要导航">
      <button class="nav-row" :class="{ active: ['discovery', 'scanning'].includes(activeView) }" type="button" @click="emit('discover')">
        <ScanSearch :size="16" /><span>总览与扫描</span>
      </button>
      <button class="nav-row" :class="{ active: activeView === 'results' }" type="button" @click="emit('security')">
        <ShieldAlert :size="16" />
        <span>风险与修复</span>
        <small v-if="totalPendingRisks > 0" class="nav-count-badge" :class="{ muted: totalHighRisks === 0 }">
          {{ totalHighRisks > 0 ? `${totalHighRisks} 高` : totalPendingRisks }}
        </small>
      </button>
      <button class="nav-row" :class="{ active: activeView === 'history' }" type="button" @click="emit('history')">
        <Clock3 :size="16" />
        <span>隔离与恢复</span>
        <small v-if="(quarantineCount ?? 0) > 0" class="nav-count-badge warn">{{ quarantineCount }}</small>
      </button>
    </nav>

    <template v-if="scannedTargets.length > 0">
      <div class="rail-divider" />
      <div class="rail-section-head">
        <p class="rail-label">已扫描应用 <span class="rail-label-num">{{ displayedScannedTargets.length }}</span></p>
        <button
          v-if="riskyScannedCount > 0 && riskyScannedCount < scannedTargets.length"
          type="button"
          class="rail-filter-toggle"
          :class="{ active: onlyRisky }"
          @click="onlyRisky = !onlyRisky"
        >
          {{ onlyRisky ? '显示全部' : '仅看风险' }}
        </button>
      </div>

      <nav class="target-nav" aria-label="已扫描应用列表">
        <button
          v-for="target in displayedScannedTargets"
          :key="target.id"
          class="target-row"
          :class="{ active: target.id === selectedTargetId && activeView === 'results' }"
          type="button"
          @click="emit('select', target.id)"
        >
          <AgentAvatar :name="target.name" :adapter-id="target.adapterId" size="xs" />
          <span class="target-row-text">
            <b>{{ target.name }}</b>
            <small>{{ targetKindLabel(target.kind) }}</small>
          </span>
          <span v-if="badgeForTarget(target.id)?.tone === 'clean'" class="rail-clean-dot" title="未见安全风险">
            <Check :size="12" />
          </span>
          <span v-else-if="badgeForTarget(target.id)" class="rail-risk-pill" :class="badgeForTarget(target.id)!.tone">
            {{ badgeForTarget(target.id)!.text }}
          </span>
        </button>
      </nav>
    </template>
  </aside>
</template>
