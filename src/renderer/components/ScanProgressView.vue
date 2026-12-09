<script setup lang="ts">
import { CheckCircle2, Clock3, Cpu, Database, FileCheck2, FolderSearch, LockKeyhole, Network, Settings2 } from '@lucide/vue';
import type { ScanProgressEvent, TargetSummary } from '../../shared/contracts';
import type { BatchScanState } from '../composables/use-scanner';

defineProps<{
  progress: ScanProgressEvent;
  target: TargetSummary | undefined;
  batch?: BatchScanState;
}>();
const emit = defineEmits<{ cancel: [] }>();

const stages = [
  { label: '范围清点', detail: '优先级 BFS 遍历、资产过滤与依赖清单提取', icon: FolderSearch, threshold: 15 },
  { label: '配置与权限', detail: 'TOML/JSONC 语义、沙箱与免审批策略检查', icon: Settings2, threshold: 40 },
  { label: 'Skill 与数据流', detail: '提示注入、Unicode 隐写、最小权限偏差与污点流', icon: Cpu, threshold: 68 },
  { label: 'MCP 与记忆库', detail: 'MCP 工具投毒、Rug-Pull 漂移与 SQLite 只读检查', icon: Network, threshold: 88 },
  { label: '深度插件与关联', detail: 'Ed25519 签名 YARA / 跨文件 AST 与毒性攻击链关联', icon: FileCheck2, threshold: 100 },
];

const stageState = (percent: number, index: number): 'done' | 'active' | 'pending' => {
  const threshold = stages[index]?.threshold ?? 100;
  const previous = index === 0 ? 0 : stages[index - 1]?.threshold ?? 0;
  if (percent >= threshold) return 'done';
  if (percent >= previous) return 'active';
  return 'pending';
};
</script>

<template>
  <section class="scan-view">
    <header class="page-header">
      <div>
        <h1>{{ batch?.active ? '正在执行全机批量体检' : '正在执行静态与深度扫描' }}</h1>
        <p>
          <template v-if="batch?.active">
            当前进度 {{ batch.currentIndex }} / {{ batch.total }} · {{ batch.currentTargetName || target?.name || '智能体' }}
          </template>
          <template v-else>
            {{ target?.name ?? '智能体' }} · 21 项分析引擎并行流水线
          </template>
        </p>
      </div>
      <div class="page-actions">
        <span class="running-pill"><span class="status-dot busy" />{{ batch?.active ? `批量 ${batch.currentIndex}/${batch.total}` : '扫描中' }}</span>
        <button class="secondary-action" type="button" @click="emit('cancel')">取消扫描</button>
      </div>
    </header>

    <div class="scan-summary">
      <div class="progress-number"><span>总体进度</span><p><b>{{ progress.percent }}</b><small>%</small></p></div>
      <div class="progress-status">
        <span>当前执行阶段</span>
        <b>{{ progress.message }}</b>
        <small>独立 Sidecar Worker 只读分析中，不会中断正在使用的智能体。</small>
      </div>
    </div>

    <div class="progress-track" role="progressbar" :aria-label="`扫描进度 ${progress.percent}%`" :aria-valuenow="progress.percent" aria-valuemin="0" aria-valuemax="100">
      <span :style="{ width: `${progress.percent}%` }" />
    </div>

    <div class="scan-task-panel">
      <div class="scan-task-head"><span>流水线阶段</span><span>核心检查能力</span><span>状态</span></div>
      <div v-for="(stage, index) in stages" :key="stage.label" class="scan-task-row" :class="stageState(progress.percent, index)">
        <span class="task-name"><component :is="stage.icon" :size="17" /><b>{{ stage.label }}</b></span>
        <span>{{ stage.detail }}</span>
        <span class="task-state">
          <CheckCircle2 v-if="stageState(progress.percent, index) === 'done'" :size="16" />
          <span v-else-if="stageState(progress.percent, index) === 'active'" class="status-dot busy" />
          <Clock3 v-else :size="15" />
          {{ stageState(progress.percent, index) === 'done' ? '已完成' : stageState(progress.percent, index) === 'active' ? '进行中' : '等待' }}
        </span>
      </div>
    </div>

    <div class="local-lock">
      <LockKeyhole :size="17" />
      <span>
        <b>本地隔离只读执行 · 零密钥落盘</b>
        <small>Ed25519 验签深度插件在受限子进程运行；发现的任何凭据仅返回脱敏摘要与行号。</small>
      </span>
      <span class="lock-badge"><Database :size="13" />SQLite 只读</span>
    </div>
  </section>
</template>
