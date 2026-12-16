<script setup lang="ts">
import { Command, LockKeyhole, Moon, Search, ShieldCheck, SlidersHorizontal, Sun, X } from '@lucide/vue';
import { computed, onBeforeUnmount, onMounted, ref } from 'vue';
import type { ThemeMode } from '../composables/use-scanner';

const props = defineProps<{
  modelValue: string;
  searchEnabled: boolean;
  searchPlaceholder: string;
  theme: ThemeMode;
  enabledOptionCount?: number;
}>();
const emit = defineEmits<{
  'update:modelValue': [value: string];
  home: [];
  'toggle-theme': [];
  'open-config': [];
}>();
const searchInput = ref<HTMLInputElement>();
const isMac = computed(() => /mac/i.test(navigator.platform || navigator.userAgent));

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
    <button class="top-brand" type="button" aria-label="AgentSec Scanner 首页" @click="emit('home')">
      <span class="top-brand-mark"><ShieldCheck :size="20" stroke-width="2.3" /></span>
      <span class="top-brand-name">AgentSec</span>
      <span class="top-brand-product">Scanner</span>
    </button>

    <label class="command-search" :class="{ disabled: !searchEnabled }">
      <Search :size="15" aria-hidden="true" />
      <input
        ref="searchInput"
        :value="modelValue"
        :disabled="!searchEnabled"
        :placeholder="searchPlaceholder"
        aria-label="搜索"
        @input="updateQuery"
      />
      <button
        v-if="modelValue && searchEnabled"
        type="button"
        class="search-clear-btn"
        aria-label="清空搜索"
        @click.prevent="clearQuery"
      >
        <X :size="13" />
      </button>
      <span class="shortcut">
        <template v-if="isMac"><Command :size="11" />K</template>
        <template v-else>Ctrl K</template>
      </span>
    </label>

    <div class="top-actions">
      <button
        type="button"
        class="policy-status-pill"
        :class="{ enhanced: (enabledOptionCount ?? 0) > 0 }"
        :title="(enabledOptionCount ?? 0) > 0 ? `已开启 ${enabledOptionCount} 项高级扫描，点击调整` : '当前为本地离线模式，点击可配置高级扫描项'"
        @click="emit('open-config')"
      >
        <SlidersHorizontal v-if="(enabledOptionCount ?? 0) > 0" :size="13" />
        <LockKeyhole v-else :size="13" />
        <span>{{ (enabledOptionCount ?? 0) > 0 ? `增强扫描 (${enabledOptionCount})` : '离线模式' }}</span>
      </button>
      <button
        class="theme-toggle-btn"
        type="button"
        :title="theme === 'dark' ? '切换浅色外观' : '切换深色外观'"
        :aria-label="theme === 'dark' ? '切换浅色外观' : '切换深色外观'"
        @click="emit('toggle-theme')"
      >
        <Sun v-if="theme === 'dark'" :size="14" />
        <Moon v-else :size="14" />
        <span>{{ theme === 'dark' ? '浅色' : '深色' }}</span>
      </button>
      <span class="version-badge">v0.2.1</span>
    </div>
  </header>
</template>
