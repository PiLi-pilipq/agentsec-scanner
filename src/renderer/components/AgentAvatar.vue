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
const svgSize = computed(() => (props.size === 'xs' ? 12 : props.size === 'sm' ? 14 : props.size === 'lg' ? 20 : 16));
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
    <!-- Claude asterisk spark -->
    <svg v-if="brand.glyph === 'claude'" :width="svgSize" :height="svgSize" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round">
      <path d="M12 3v18M4.2 7.5l15.6 9M19.8 7.5l-15.6 9" />
    </svg>

    <!-- OpenAI / Codex geometric knot -->
    <svg v-else-if="brand.glyph === 'openai'" :width="svgSize" :height="svgSize" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
      <circle cx="12" cy="12" r="3.4" />
      <path d="M12 3.5a5 5 0 0 1 4.4 7.3M20 12a5 5 0 0 1-7.3 4.4M12 20.5a5 5 0 0 1-4.4-7.3M4 12a5 5 0 0 1 7.3-4.4" />
    </svg>

    <!-- GitHub Copilot silhouette -->
    <svg v-else-if="brand.glyph === 'copilot'" :width="svgSize" :height="svgSize" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
      <path d="M9 19c-4.3 1.4-4.3-2.5-6-3m12 5v-3.5c0-1 .1-1.4-.5-2 2.8-.3 5.5-1.4 5.5-6a4.6 4.6 0 0 0-1.3-3.2 4.2 4.2 0 0 0-.1-3.2s-1.1-.3-3.5 1.3a12.3 12.3 0 0 0-6.2 0C6.5 2.8 5.4 3.1 5.4 3.1a4.2 4.2 0 0 0-.1 3.2A4.6 4.6 0 0 0 4 9.5c0 4.6 2.7 5.7 5.5 6-.6.6-.6 1.2-.5 2V21" />
    </svg>

    <!-- Cursor geometric pointer -->
    <svg v-else-if="brand.glyph === 'cursor'" :width="svgSize" :height="svgSize" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <path d="M5 4l14 6.5-6.2 2.3L10.5 19 5 4z" />
    </svg>

    <!-- VS Code folded ribbon -->
    <svg v-else-if="brand.glyph === 'vscode'" :width="svgSize" :height="svgSize" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <path d="M17 3l4 2v14l-4 2-12-9 12-9z" />
      <path d="M5 12l-2-1.5v3L5 12z" />
    </svg>

    <!-- Gemini / Antigravity 4-point star -->
    <svg v-else-if="brand.glyph === 'gemini'" :width="svgSize" :height="svgSize" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round">
      <path d="M12 2.5C12.8 8.2 15.8 11.2 21.5 12c-5.7.8-8.7 3.8-9.5 9.5-.8-5.7-3.8-8.7-9.5-9.5 5.7-.8 8.7-3.8 9.5-9.5z" />
    </svg>

    <!-- Windsurf wave -->
    <svg v-else-if="brand.glyph === 'windsurf'" :width="svgSize" :height="svgSize" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <path d="M3 16c2.5-3.5 5-3.5 7.5 0s5 3.5 7.5 0l3-4" />
      <path d="M4 10c2.5-3 5-3 7.5 0s4.5 3 7 0" />
    </svg>

    <!-- WorkBuddy geometric W box -->
    <svg v-else-if="brand.glyph === 'workbuddy'" :width="svgSize" :height="svgSize" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <rect x="3.5" y="3.5" width="17" height="17" rx="4" />
      <path d="M7.5 9.2l1.8 5.6 2.7-4.2 2.7 4.2 1.8-5.6" />
    </svg>

    <!-- CodeBuddy code brackets -->
    <svg v-else-if="brand.glyph === 'codebuddy'" :width="svgSize" :height="svgSize" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
      <path d="M9 7l-5 5 5 5M15 7l5 5-5 5" />
    </svg>

    <!-- CC Switch toggle -->
    <svg v-else-if="brand.glyph === 'ccswitch'" :width="svgSize" :height="svgSize" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <rect x="3" y="6.5" width="18" height="11" rx="5.5" />
      <circle cx="15" cy="12" r="2.7" />
    </svg>

    <!-- Shared Agent Skills layers -->
    <svg v-else-if="brand.glyph === 'skills'" :width="svgSize" :height="svgSize" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <path d="M12 3l9 4.5-9 4.5-9-4.5L12 3z" />
      <path d="M3 12.5l9 4.5 9-4.5M3 17l9 4.5 9-4.5" />
    </svg>

    <!-- Cherry Studio twin berry -->
    <svg v-else-if="brand.glyph === 'cherry'" :width="svgSize" :height="svgSize" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <circle cx="8" cy="16.5" r="3.5" />
      <circle cx="16.5" cy="15.5" r="3.5" />
      <path d="M8.5 13C9.5 8 12.5 5 15 4c-.5 3.5.5 6.5 1.5 8" />
    </svg>

    <!-- OpenClaw terminal claw -->
    <svg v-else-if="brand.glyph === 'openclaw'" :width="svgSize" :height="svgSize" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <path d="M5 19L19 5M11 4l-7 7M20 13l-7 7" />
    </svg>

    <!-- Ollama / Local LLM core -->
    <svg v-else-if="brand.glyph === 'ollama'" :width="svgSize" :height="svgSize" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <rect x="5" y="5" width="14" height="14" rx="3" />
      <circle cx="9.5" cy="11" r="1" fill="currentColor" />
      <circle cx="14.5" cy="11" r="1" fill="currentColor" />
      <path d="M9.5 15h5" />
    </svg>

    <!-- Project workspace folder -->
    <svg v-else-if="brand.glyph === 'workspace'" :width="svgSize" :height="svgSize" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z" />
    </svg>

    <template v-else>{{ brand.monogram }}</template>
  </span>
</template>
