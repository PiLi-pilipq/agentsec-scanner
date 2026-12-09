<script setup lang="ts">
import { Cpu, HardDrive, LockKeyhole, ShieldCheck } from '@lucide/vue';

defineProps<{ busy: boolean; targetCount: number; scannedCount?: number }>();
</script>

<template>
  <footer class="bottom-bar">
    <div class="engine-state">
      <span class="status-dot" :class="{ busy }" />
      <b>{{ busy ? 'Worker 扫描执行中' : 'Sidecar 引擎就绪' }}</b>
    </div>
    <div class="runtime-stats">
      <span><Cpu :size="14" />21 项静态 + Ed25519 深度插件</span>
      <span><HardDrive :size="14" />已发现 {{ targetCount }} 个智能体</span>
      <span v-if="scannedCount !== undefined"><ShieldCheck :size="14" />本次会话已体检 {{ scannedCount }} 个</span>
      <span><LockKeyhole :size="14" />只读沙箱 · 原始密钥零落盘</span>
    </div>
  </footer>
</template>
