<script setup lang="ts">
import { Clock3, CornerUpLeft, FileText, History, ShieldCheck } from '@lucide/vue';
import { computed, ref } from 'vue';
import type { RemediationTransaction, ScanResult } from '../../shared/contracts';

const props = defineProps<{
  history: RemediationTransaction[];
  scanHistory: ScanResult[];
  busy: boolean;
  query: string;
}>();

const emit = defineEmits<{
  rollback: [transactionId: string];
  'open-scan': [result: ScanResult];
}>();

const activeTab = ref<'remediations' | 'scans'>('remediations');

const formatTime = (value: string): string =>
  new Intl.DateTimeFormat('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }).format(new Date(value));

const statusLabel: Record<RemediationTransaction['status'], string> = {
  applied: '已应用',
  rolled_back: '已回滚',
  failed: '失败',
};

const filteredHistory = computed(() => {
  const query = props.query.trim().toLocaleLowerCase('zh-CN');
  if (!query) return props.history;
  return props.history.filter((item) =>
    [item.message, item.id, statusLabel[item.status]].some((value) => value.toLocaleLowerCase('zh-CN').includes(query)),
  );
});

const filteredScans = computed(() => {
  const query = props.query.trim().toLocaleLowerCase('zh-CN');
  if (!query) return props.scanHistory;
  return props.scanHistory.filter((item) =>
    [item.target.name, item.target.kind, item.id, item.coverage.status].some((value) =>
      value.toLocaleLowerCase('zh-CN').includes(query),
    ),
  );
});
</script>

<template>
  <section class="history-view">
    <header class="page-header">
      <div class="result-title">
        <span class="result-symbol clean"><History :size="23" /></span>
        <div>
          <h1>修复与扫描记录</h1>
          <p>查看可逆修复回滚记录，或对比同智能体的历史扫描变化。</p>
        </div>
      </div>
    </header>

    <div class="history-summary">
      <div><span>修复事务</span><p><b>{{ history.length }}</b><small> 次</small></p></div>
      <div><span>可一键回滚</span><p><b>{{ history.filter((item) => item.status === 'applied').length }}</b><small> 次</small></p></div>
      <div><span>已保存扫描</span><p><b>{{ scanHistory.length }}</b><small> 份</small></p></div>
      <div><ShieldCheck :size="20" /><span><b>本地持久化</b><small>记录仅留存本机</small></span></div>
    </div>

    <div class="result-tabs-bar">
      <div class="result-tabs" role="tablist">
        <button type="button" class="result-tab" :class="{ active: activeTab === 'remediations' }" @click="activeTab = 'remediations'">
          <CornerUpLeft :size="14" />修复与回滚记录 <span>{{ history.length }}</span>
        </button>
        <button type="button" class="result-tab" :class="{ active: activeTab === 'scans' }" @click="activeTab = 'scans'">
          <FileText :size="14" />历史扫描对比 <span>{{ scanHistory.length }}</span>
        </button>
      </div>
    </div>

    <div v-if="activeTab === 'remediations'" class="history-table">
      <div class="section-toolbar">
        <div><h2>修复事务列表</h2><span>{{ filteredHistory.length }} 项</span></div>
        <span v-if="query" class="filter-note">已按“{{ query }}”筛选</span>
      </div>
      <div class="history-table-head"><span>时间</span><span>操作</span><span>变更</span><span>状态</span><span>处理</span></div>
      <div v-if="history.length === 0" class="table-empty"><ShieldCheck :size="24" /><span><b>暂无修复记录</b><small>扫描不会在未经确认时修改任何配置文件。</small></span></div>
      <div v-else-if="filteredHistory.length === 0" class="table-empty"><span><b>没有匹配的修复记录</b><small>请调整顶部搜索内容。</small></span></div>
      <template v-else>
        <article v-for="item in filteredHistory" :key="item.id" class="history-row">
          <span class="history-time"><Clock3 :size="17" />{{ formatTime(item.createdAt) }}</span>
          <span class="history-message"><b>{{ item.message }}</b><small>编号 {{ item.id.slice(-8) }}</small></span>
          <span>{{ item.changedCount }} 项</span>
          <span class="transaction-state" :class="item.status">{{ statusLabel[item.status] }}</span>
          <button v-if="item.status === 'applied'" class="row-action" type="button" :disabled="busy" @click="emit('rollback', item.id)">
            <CornerUpLeft :size="16" />恢复原配置
          </button>
          <span v-else>—</span>
        </article>
      </template>
    </div>

    <div v-else class="history-table">
      <div class="section-toolbar">
        <div><h2>历史扫描记录（最近 40 份）</h2><span>{{ filteredScans.length }} 份</span></div>
        <span v-if="query" class="filter-note">已按“{{ query }}”筛选</span>
      </div>
      <div class="history-table-head"><span>时间</span><span>智能体与覆盖</span><span>检出风险</span><span>较上次变化</span><span>操作</span></div>
      <div v-if="scanHistory.length === 0" class="table-empty"><FileText :size="24" /><span><b>暂无历史扫描记录</b><small>完成任意一次扫描后将自动保存在本地。</small></span></div>
      <div v-else-if="filteredScans.length === 0" class="table-empty"><span><b>没有匹配的扫描记录</b><small>请调整顶部搜索内容。</small></span></div>
      <template v-else>
        <article v-for="scan in filteredScans" :key="scan.id" class="history-row">
          <span class="history-time"><Clock3 :size="17" />{{ formatTime(scan.completedAt) }}</span>
          <span class="history-message">
            <b>{{ scan.target.name }}</b>
            <small>{{ scan.filesScanned }} 文件 · {{ scan.coverage.status === 'partial' ? '部分覆盖' : '完整覆盖' }}</small>
          </span>
          <span>{{ scan.counts.total }} 项（高危 {{ scan.counts.high }}）</span>
          <span class="mono-cell">
            <template v-if="scan.diff">
              +{{ scan.diff.counts.new }} / -{{ scan.diff.counts.resolved }}<template v-if="scan.diff.counts.unverified > 0"> / ?{{ scan.diff.counts.unverified }}</template>
            </template>
            <template v-else>首次基线</template>
          </span>
          <button class="row-action" type="button" @click="emit('open-scan', scan)">
            <FileText :size="15" />查看报告
          </button>
        </article>
      </template>
    </div>
  </section>
</template>
