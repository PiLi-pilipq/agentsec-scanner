<script setup lang="ts">
import { computed } from 'vue';
import { resolveAgentBrand } from '../utils/agent-brand';

const props = withDefaults(defineProps<{
  name: string;
  adapterId?: string | undefined;
  size?: 'xs' | 'sm' | 'md' | 'lg';
}>(), {
  size: 'sm',
});

const brand = computed(() => resolveAgentBrand(props.name, props.adapterId));
</script>

<template>
  <span
    class="agent-avatar"
    :class="`size-${size}`"
    :style="{
      color: brand.accent,
      background: brand.tint,
      borderColor: brand.border,
    }"
    aria-hidden="true"
  >
    {{ brand.monogram }}
  </span>
</template>
