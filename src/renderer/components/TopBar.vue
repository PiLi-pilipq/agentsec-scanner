<script setup lang="ts">
import { Monitor, Moon, Search, SlidersHorizontal, Sun, X } from '@lucide/vue';
import { onBeforeUnmount, onMounted, ref } from 'vue';
import type { ThemeMode } from '../composables/use-scanner';

const props = defineProps<{
  modelValue: string;
  pageTitle: string;
  searchEnabled: boolean;
  searchPlaceholder: string;
  theme: ThemeMode;
  enabledOptionCount?: number;
}>();
const emit = defineEmits<{
  'update:modelValue': [value: string];
  'set-theme': [mode: ThemeMode];
  'open-config': [];
}>();
const searchInput = ref<HTMLInputElement>();

const updateQuery = (event: Event): void => {
  emit('update:modelValue', (event.target as HTMLInputElement).value);
};

const clearQuery = (): void => {
  emit('update:modelValue', '');
  searchInput.value?.focus();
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
    <div class="top-strip-left">
      <span class="top-strip-title">{{ pageTitle }}</span>
      <button
        type="button"
        class="policy-status-pill"
        :class="{ enhanced: (enabledOptionCount ?? 0) > 0 }"
        :title="(enabledOptionCount ?? 0) > 0 ? `已开启 ${enabledOptionCount} 项高级检测，点击配置扫描策略` : '当前为纯本地离线只读模式，点击配置高级检测'"
        @click="emit('open-config')"
      >
        <SlidersHorizontal v-if="(enabledOptionCount ?? 0) > 0" :size="12" />
        <span v-else class="live-shield-dot" aria-hidden="true" />
        <span>{{ (enabledOptionCount ?? 0) > 0 ? `增强扫描 (${enabledOptionCount})` : '离线保护中' }}</span>
      </button>
    </div>

    <div class="top-strip-right">
      <label v-if="searchEnabled" class="command-search">
        <Search :size="14" aria-hidden="true" />
        <input
          ref="searchInput"
          :value="modelValue"
          :placeholder="searchPlaceholder"
          aria-label="搜索"
          @input="updateQuery"
        />
        <button
          v-if="modelValue"
          type="button"
          class="search-clear-btn"
          aria-label="清空搜索"
          @click.prevent="clearQuery"
        >
          <X :size="13" />
        </button>
      </label>

      <div class="theme-segment" role="group" aria-label="外观主题">
        <button
          type="button"
          class="theme-seg-btn"
          :class="{ active: theme === 'light' }"
          title="浅色外观"
          aria-label="浅色外观"
          @click="emit('set-theme', 'light')"
        >
          <Sun :size="13" />
        </button>
        <button
          type="button"
          class="theme-seg-btn"
          :class="{ active: theme === 'system' }"
          title="跟随系统外观"
          aria-label="跟随系统外观"
          @click="emit('set-theme', 'system')"
        >
          <Monitor :size="13" />
        </button>
        <button
          type="button"
          class="theme-seg-btn"
          :class="{ active: theme === 'dark' }"
          title="深色外观"
          aria-label="深色外观"
          @click="emit('set-theme', 'dark')"
        >
          <Moon :size="13" />
        </button>
      </div>
    </div>
  </header>
</template>
