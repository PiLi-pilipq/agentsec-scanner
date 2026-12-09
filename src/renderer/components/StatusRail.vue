<script setup lang="ts">
import { Bot, Clock3, HardDrive, Plus, ScanSearch, ShieldCheck } from '@lucide/vue';
import { computed } from 'vue';
import type { ScanResult, TargetSummary } from '../../shared/contracts';

const props = defineProps<{
  targets: TargetSummary[];
  resultsByTarget: Readonly<Record<string, ScanResult>>;
  selectedTargetId: string;
  activeView: string;
}>();

const emit = defineEmits<{
  select: [targetId: string];
  choose: [];
  discover: [];
  security: [];
  history: [];
}>();

const KIND_LABELS: Record<string, string> = {
  'OpenClaw Agent': 'OpenClaw 智能体',
  'Claude Desktop Agent': '桌面智能体',
  'Claude Code Agent': '编程智能体',
  'Cursor Agent': '编程智能体',
  'Generic Agent': '通用智能体',
  'Local Agent': '通用智能体',
};
const targetKindLabel = (kind: string): string => KIND_LABELS[kind] ?? kind;

const scannedTotal = computed(() => props.targets.filter((t) => Boolean(props.resultsByTarget[t.id])).length);

const badgeForTarget = (targetId: string): { text: string; tone: 'high' | 'medium' | 'clean' | 'empty' } | undefined => {
  const res = props.resultsByTarget[targetId];
  if (!res) return undefined;
  if (res.filesScanned === 0) return { text: '0文件', tone: 'empty' };
  if (res.counts.high > 0) return { text: `${res.counts.high}高危`, tone: 'high' };
  if (res.counts.total > 0) return { text: `${res.counts.total}风险`, tone: 'medium' };
  if (res.coverage.status === 'partial') return { text: '部分覆盖', tone: 'medium' };
  return { text: '安全', tone: 'clean' };
};
</script>

<template>
  <aside class="status-rail">
    <div class="rail-profile">
      <span class="profile-icon"><Bot :size="19" /></span>
      <b>本机安全中心</b>
      <span class="beta-pill">离线隔离</span>
    </div>

    <nav class="primary-nav" aria-label="主要导航">
      <button class="nav-row" :class="{ active: activeView === 'discovery' }" type="button" @click="emit('discover')">
        <ScanSearch :size="18" /><span>扫描智能体</span>
      </button>
      <button class="nav-row" :class="{ active: ['home', 'scanning', 'results'].includes(activeView) }" type="button" @click="emit('security')">
        <ShieldCheck :size="18" /><span>安全扫描</span>
      </button>
      <button class="nav-row" :class="{ active: activeView === 'history' }" type="button" @click="emit('history')">
        <Clock3 :size="18" /><span>修复记录</span>
      </button>
    </nav>

    <div class="rail-section-head">
      <p class="rail-label">本机智能体资产</p>
      <span v-if="targets.length > 0" class="rail-counter">{{ scannedTotal }}/{{ targets.length }} 已检</span>
    </div>

    <nav class="target-nav" aria-label="智能体列表">
      <button
        v-for="target in targets"
        :key="target.id"
        class="target-row"
        :class="{ active: target.id === selectedTargetId && ['home', 'scanning', 'results'].includes(activeView) }"
        type="button"
        @click="emit('select', target.id)"
      >
        <HardDrive :size="16" />
        <span>
          <b>{{ target.name }}</b>
          <small>{{ targetKindLabel(target.kind) }}</small>
        </span>
        <span v-if="badgeForTarget(target.id)" class="rail-risk-pill" :class="badgeForTarget(target.id)!.tone">
          {{ badgeForTarget(target.id)!.text }}
        </span>
        <span v-else class="target-status" :class="target.status" title="待扫描" />
      </button>
      <p v-if="targets.length === 0" class="rail-empty-hint">尚未扫描本机目录</p>
    </nav>

    <div class="rail-footer">
      <button class="add-target" type="button" @click="emit('choose')">
        <Plus :size="15" />手动添加目录
      </button>
    </div>
  </aside>
</template>
