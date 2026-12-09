<script setup lang="ts">
import { Command, Moon, Search, ShieldCheck, Sun } from '@lucide/vue';
import { onBeforeUnmount, onMounted, ref } from 'vue';
import type { ThemeMode } from '../composables/use-scanner';

const props = defineProps<{
  modelValue: string;
  searchEnabled: boolean;
  searchPlaceholder: string;
  theme: ThemeMode;
}>();
const emit = defineEmits<{
  'update:modelValue': [value: string];
  home: [];
  'toggle-theme': [];
}>();
const searchInput = ref<HTMLInputElement>();

const updateQuery = (event: Event): void => {
  emit('update:modelValue', (event.target as HTMLInputElement).value);
};

const focusShortcut = (event: KeyboardEvent): void => {
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k' && props.searchEnabled) {
    event.preventDefault();
    searchInput.value?.focus();
  }
};

onMounted(() => window.addEventListener('keydown', focusShortcut));
onBeforeUnmount(() => window.removeEventListener('keydown', focusShortcut));
</script>

<template>
  <header class="top-bar">
    <button class="top-brand" type="button" aria-label="AgentSec Scanner 首页" @click="emit('home')">
      <span class="top-brand-mark"><ShieldCheck :size="20" stroke-width="2.3" /></span>
      <span class="top-brand-name">agentsec</span>
      <span class="top-brand-product">scanner</span>
      <span class="beta-pill">PRO</span>
    </button>

    <label class="command-search" :class="{ disabled: !searchEnabled }">
      <Search :size="16" aria-hidden="true" />
      <input
        ref="searchInput"
        :value="modelValue"
        :disabled="!searchEnabled"
        :placeholder="searchPlaceholder"
        aria-label="搜索"
        @input="updateQuery"
      />
      <span class="shortcut"><Command :size="11" />K</span>
    </label>

    <div class="top-actions">
      <button
        class="theme-toggle-btn"
        type="button"
        :title="theme === 'dark' ? '切换浅色主题' : '切换深色安全控制台主题'"
        :aria-label="theme === 'dark' ? '切换浅色主题' : '切换深色主题'"
        @click="emit('toggle-theme')"
      >
        <Sun v-if="theme === 'dark'" :size="15" />
        <Moon v-else :size="15" />
        <span>{{ theme === 'dark' ? '浅色' : '深色' }}</span>
      </button>
      <span class="version-badge">v0.2.1</span>
    </div>
  </header>
</template>
