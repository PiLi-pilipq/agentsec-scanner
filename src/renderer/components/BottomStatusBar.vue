<script setup lang="ts">
import { Database, RotateCcw, ShieldCheck } from '@lucide/vue';
import { QUICK_RULE_PACK_VERSION } from '../../shared/contracts';

defineProps<{
  busy: boolean;
  targetCount?: number;
  scannedCount?: number;
  enabledOptionCount?: number;
}>();
</script>

<template>
  <footer class="bottom-bar">
    <div class="engine-state">
      <span class="status-dot" :class="{ busy }" />
      <b>{{ busy ? '正在执行安全扫描…' : 'AST + ONNX 引擎就绪' }}</b>
    </div>
    <div class="runtime-stats">
      <span v-if="(targetCount ?? 0) > 0">
        <ShieldCheck :size="13" />已扫描 {{ scannedCount ?? 0 }} / {{ targetCount }} 个应用
      </span>
      <span><Database :size="13" />规则库 {{ QUICK_RULE_PACK_VERSION.replace('agentsec.quick.', 'v') }}</span>
      <span><RotateCcw :size="13" />本地运行 · 修改前自动备份</span>
      <span v-if="(enabledOptionCount ?? 0) > 0" class="telemetry-pill enhanced">
        已开启 {{ enabledOptionCount }} 项高级检测
      </span>
    </div>
  </footer>
</template>
