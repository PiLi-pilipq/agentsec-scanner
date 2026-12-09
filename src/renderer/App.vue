<script setup lang="ts">
import { AlertCircle, CheckCircle2, X } from '@lucide/vue';
import { computed, ref, watch } from 'vue';
import AgentDiscoveryView from './components/AgentDiscoveryView.vue';
import BottomStatusBar from './components/BottomStatusBar.vue';
import HistoryView from './components/HistoryView.vue';
import HomeView from './components/HomeView.vue';
import ResultsView from './components/ResultsView.vue';
import ScanProgressView from './components/ScanProgressView.vue';
import StatusRail from './components/StatusRail.vue';
import TopBar from './components/TopBar.vue';
import { useScanner } from './composables/use-scanner';

const scanner = useScanner();
const searchQuery = ref('');
const searchEnabled = computed(() => ['discovery', 'results', 'history'].includes(scanner.view.value));
const searchPlaceholder = computed(() => scanner.view.value === 'results'
  ? '搜索风险标题、规则 ID、OWASP 标签或路径…'
  : scanner.view.value === 'history'
    ? '搜索修复事务记录…'
    : scanner.view.value === 'discovery'
      ? '筛选本机智能体名称或类型…'
      : '安全扫描完成后可搜索结果');

const scannedCount = computed(() => Object.keys(scanner.resultsByTarget).length);

watch(scanner.view, () => { searchQuery.value = ''; });
</script>

<template>
  <div class="app-shell">
    <TopBar
      v-model="searchQuery"
      :search-enabled="searchEnabled"
      :search-placeholder="searchPlaceholder"
      :theme="scanner.theme.value"
      @home="scanner.showDiscovery"
      @toggle-theme="scanner.toggleTheme"
    />
    <StatusRail
      :targets="scanner.targets.value"
      :results-by-target="scanner.resultsByTarget"
      :selected-target-id="scanner.selectedTargetId.value"
      :active-view="scanner.view.value"
      @select="(id) => scanner.showSecurity(id)"
      @choose="scanner.chooseTarget"
      @discover="scanner.showDiscovery"
      @security="() => scanner.showSecurity(undefined, true)"
      @history="scanner.showHistory"
    />
    <main class="workspace">
      <Transition name="toast-slide">
        <div v-if="scanner.error.value" class="toast error" role="alert">
          <AlertCircle :size="17" />
          <span>{{ scanner.error.value }}</span>
          <button aria-label="关闭错误提示" @click="scanner.error.value = ''"><X :size="15" /></button>
        </div>
      </Transition>
      <Transition name="toast-slide">
        <div v-if="scanner.notice.value" class="toast success" role="status">
          <CheckCircle2 :size="17" />
          <span>{{ scanner.notice.value }}</span>
          <button aria-label="关闭成功提示" @click="scanner.notice.value = ''"><X :size="15" /></button>
        </div>
      </Transition>

      <Transition name="view-fade" mode="out-in">
        <AgentDiscoveryView
          v-if="scanner.view.value === 'discovery'"
          key="discovery"
          :targets="scanner.targets.value"
          :results-by-target="scanner.resultsByTarget"
          :busy="scanner.busy.value"
          :completed="scanner.discoveryCompleted.value"
          :query="searchQuery"
          @scan="scanner.discoverAgents"
          @scan-all="scanner.scanAllTargets"
          @choose="scanner.chooseTarget"
          @inspect="(id) => scanner.showSecurity(id, true)"
          @quick-scan="(id) => scanner.startScan(id)"
          @view-report="(id) => scanner.showSecurity(id, false)"
        />
        <HomeView
          v-else-if="scanner.view.value === 'home'"
          key="home"
          :target="scanner.selectedTarget.value"
          :targets="scanner.targets.value"
          :results-by-target="scanner.resultsByTarget"
          :busy="scanner.busy.value"
          :options="scanner.scanOptions"
          @scan="() => scanner.startScan()"
          @scan-all="scanner.scanAllTargets"
          @choose="scanner.chooseTarget"
          @select-report="(id) => scanner.showSecurity(id, false)"
          @update-option="(key, val) => { scanner.scanOptions[key] = val; }"
        />
        <ScanProgressView
          v-else-if="scanner.view.value === 'scanning'"
          key="scanning"
          :progress="scanner.progress.value"
          :target="scanner.selectedTarget.value"
          :batch="scanner.batchState"
          @cancel="scanner.cancelScan"
        />
        <ResultsView
          v-else-if="scanner.view.value === 'results' && scanner.scanResult.value"
          :key="`results-${scanner.scanResult.value.id}`"
          :result="scanner.scanResult.value"
          :suppressed-ids="scanner.suppressedIds.value"
          :busy="scanner.busy.value"
          :query="searchQuery"
          :load-preview="scanner.previewFinding"
          @fix="scanner.applySafeFixes"
          @rescan="() => scanner.startScan()"
          @configure="scanner.showScanConfig"
          @export-sarif="scanner.exportSarif"
          @toggle-suppress="scanner.toggleSuppressFinding"
          @disable-mcp="scanner.requestMcpDisable"
          @reveal-finding="scanner.revealFindingInFolder"
        />
        <HistoryView
          v-else-if="scanner.view.value === 'history'"
          key="history"
          :history="scanner.history.value"
          :scan-history="scanner.scanHistory.value"
          :busy="scanner.busy.value"
          :query="searchQuery"
          @rollback="scanner.rollback"
          @open-scan="scanner.openHistoricalScan"
        />
      </Transition>

      <div v-if="scanner.pendingMcpDisable.value" class="modal-backdrop" role="dialog" aria-modal="true" aria-label="确认停用 MCP 服务">
        <div class="modal-card">
          <div class="modal-head">
            <h2>确认停用 MCP 服务：{{ scanner.pendingMcpDisable.value.serverName }}</h2>
            <button type="button" class="icon-ghost-btn" aria-label="关闭" @click="scanner.cancelMcpDisable"><X :size="16" /></button>
          </div>
          <p class="modal-summary">{{ scanner.pendingMcpDisable.value.summary }}</p>
          <dl class="inspector-meta-grid">
            <dt>配置文件</dt><dd>{{ scanner.pendingMcpDisable.value.relativePath }}</dd>
            <dt>启动命令 / 地址</dt><dd>{{ scanner.pendingMcpDisable.value.commandOrUrl }}</dd>
            <dt>关联告警</dt><dd>{{ scanner.pendingMcpDisable.value.impactedFindingCount }} 项（{{ scanner.pendingMcpDisable.value.impactedRules.join(', ') }}）</dd>
          </dl>
          <div class="modal-actions">
            <button type="button" class="secondary-action" :disabled="scanner.busy.value" @click="scanner.cancelMcpDisable">取消</button>
            <button type="button" class="primary-action" :disabled="scanner.busy.value" @click="scanner.confirmMcpDisable">
              {{ scanner.busy.value ? '正在停用并复扫…' : '确认停用并自动复扫' }}
            </button>
          </div>
        </div>
      </div>
    </main>
    <BottomStatusBar :busy="scanner.busy.value" :target-count="scanner.targets.value.length" :scanned-count="scannedCount" />
  </div>
</template>
