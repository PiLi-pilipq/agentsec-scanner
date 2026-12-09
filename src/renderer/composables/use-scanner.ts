import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue';

import type {
  FindingPreview,
  McpDisablePreview,
  RemediationTransaction,
  ScanOptions,
  ScanProgressEvent,
  ScanResult,
  TargetSummary,
} from '../../shared/contracts';
import { demoBridge } from '../demo-bridge';

export type AppView = 'discovery' | 'home' | 'scanning' | 'results' | 'history';
export type ThemeMode = 'dark' | 'light';

export interface BatchScanState {
  active: boolean;
  currentIndex: number;
  total: number;
  currentTargetName: string;
}

const MIN_SINGLE_SCAN_VISUAL_MS = 650;
const THEME_STORAGE_KEY = 'agentsec:theme';
const SUPPRESSED_STORAGE_KEY = 'agentsec:suppressed-findings';

const loadInitialTheme = (): ThemeMode => {
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    // Ignore storage errors in restricted environments.
  }
  return 'dark';
};

const loadSuppressedIds = (): string[] => {
  try {
    const raw = window.localStorage.getItem(SUPPRESSED_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === 'string') : [];
  } catch {
    return [];
  }
};

export function useScanner() {
  const bridge = window.agentsec ?? demoBridge;
  const view = ref<AppView>('discovery');
  const theme = ref<ThemeMode>(loadInitialTheme());
  const suppressedIds = ref<string[]>(loadSuppressedIds());
  const targets = ref<TargetSummary[]>([]);
  const selectedTargetId = ref('');
  const discoveryCompleted = ref(false);
  const scanResult = ref<ScanResult>();
  const resultsByTarget = reactive<Record<string, ScanResult>>({});
  const scanOptions = reactive<{
    enableOsvSupplyChain: boolean;
    enableOllamaReview: boolean;
    includeSessionContext: boolean;
    probeLiveMcpState: boolean;
    includeInstalledExtensions: boolean;
  }>({
    enableOsvSupplyChain: false,
    enableOllamaReview: false,
    includeSessionContext: false,
    probeLiveMcpState: false,
    includeInstalledExtensions: false,
  });
  const batchState = reactive<BatchScanState>({
    active: false,
    currentIndex: 0,
    total: 0,
    currentTargetName: '',
  });
  const progress = ref<ScanProgressEvent>({ type: 'scan-progress', scanId: '', phase: 'discovering', percent: 0, message: '准备开始' });
  const history = ref<RemediationTransaction[]>([]);
  const scanHistory = ref<ScanResult[]>([]);
  const pendingMcpDisable = ref<McpDisablePreview | null>(null);
  const busy = ref(false);
  const error = ref('');
  const notice = ref('');
  let batchCancelled = false;
  let unsubscribe: (() => void) | undefined;

  const selectedTarget = computed(() => targets.value.find((item) => item.id === selectedTargetId.value));

  const updateTargetTimestamp = (targetId: string, lastScanAt?: string): void => {
    if (!lastScanAt) return;
    const idx = targets.value.findIndex((item) => item.id === targetId);
    if (idx >= 0 && targets.value[idx]) {
      targets.value[idx] = { ...targets.value[idx]!, lastScanAt };
    }
  };

  const discoverAgents = async (): Promise<void> => {
    const feedbackStartedAt = Date.now();
    const completeVisualFeedback = async (): Promise<void> => {
      const remainingFeedback = 750 - (Date.now() - feedbackStartedAt);
      if (remainingFeedback > 0) await new Promise<void>((resolve) => window.setTimeout(resolve, remainingFeedback));
    };
    busy.value = true;
    error.value = '';
    notice.value = '';
    view.value = 'discovery';
    try {
      const discovered = await bridge.discoverTargets();
      await completeVisualFeedback();
      // WorkerStateStore is the single source of truth for merging valid manual targets
      // and pruning deleted directories; do not re-inject stale session targets here.
      const merged = new Map(discovered.map((item) => [item.id, {
        ...item,
        ...(resultsByTarget[item.id]?.target.lastScanAt ? { lastScanAt: resultsByTarget[item.id]!.target.lastScanAt } : {}),
      }]));
      targets.value = [...merged.values()];
      for (const cachedId of Object.keys(resultsByTarget)) {
        if (!merged.has(cachedId)) delete resultsByTarget[cachedId];
      }
      if (!targets.value.some((item) => item.id === selectedTargetId.value)) {
        selectedTargetId.value = targets.value[0]?.id ?? '';
      }
      discoveryCompleted.value = true;
    } catch (reason) {
      await completeVisualFeedback();
      error.value = toMessage(reason);
    } finally {
      busy.value = false;
    }
  };

  const chooseTarget = async (): Promise<void> => {
    error.value = '';
    try {
      const chosen = await bridge.chooseTarget();
      if (!chosen) return;
      if (!targets.value.some((item) => item.id === chosen.id)) targets.value.push(chosen);
      selectedTargetId.value = chosen.id;
      discoveryCompleted.value = true;
      view.value = 'discovery';
      notice.value = `已添加 ${chosen.name}。`;
    } catch (reason) {
      error.value = toMessage(reason);
    }
  };

  const showDiscovery = (): void => {
    error.value = '';
    view.value = 'discovery';
  };

  const showSecurity = (targetId?: string, forceConfigView = false): void => {
    if (targetId) selectedTargetId.value = targetId;
    if (!selectedTargetId.value && targets.value[0]) selectedTargetId.value = targets.value[0].id;
    if (!selectedTargetId.value) {
      notice.value = '请先扫描或添加一个智能体。';
      view.value = 'discovery';
      return;
    }
    error.value = '';
    const existing = resultsByTarget[selectedTargetId.value];
    if (existing && !forceConfigView) {
      scanResult.value = existing;
      view.value = 'results';
    } else {
      view.value = 'home';
    }
  };

  const showScanConfig = (): void => {
    showSecurity(selectedTargetId.value, true);
  };

  const startScan = async (overrideTargetId?: string): Promise<void> => {
    const activeId = overrideTargetId ?? selectedTargetId.value;
    if (!activeId) return;
    selectedTargetId.value = activeId;
    const startedAt = Date.now();
    busy.value = true;
    error.value = '';
    notice.value = '';
    batchState.active = false;
    progress.value = { type: 'scan-progress', scanId: '', phase: 'discovering', percent: 4, message: '正在初始化本地隔离扫描进程' };
    view.value = 'scanning';
    try {
      const result = await bridge.startScan(activeId, {
        enableOsvSupplyChain: scanOptions.enableOsvSupplyChain,
        enableOllamaReview: scanOptions.enableOllamaReview,
        includeSessionContext: scanOptions.includeSessionContext,
        probeLiveMcpState: scanOptions.probeLiveMcpState,
        includeInstalledExtensions: scanOptions.includeInstalledExtensions,
      });
      const elapsed = Date.now() - startedAt;
      if (elapsed < MIN_SINGLE_SCAN_VISUAL_MS) {
        progress.value = { type: 'scan-progress', scanId: result.id, phase: 'finalizing', percent: 100, message: '已完成全部 21 项静态与深度分析校验' };
        await new Promise<void>((resolve) => window.setTimeout(resolve, MIN_SINGLE_SCAN_VISUAL_MS - elapsed));
      }
      resultsByTarget[activeId] = result;
      updateTargetTimestamp(activeId, result.target.lastScanAt);
      scanResult.value = result;
      view.value = 'results';
    } catch (reason) {
      const message = toMessage(reason);
      if (message.includes('取消')) notice.value = '扫描已取消。';
      else error.value = message;
      view.value = 'home';
    } finally {
      busy.value = false;
    }
  };

  const scanAllTargets = async (): Promise<void> => {
    if (targets.value.length === 0 || busy.value) return;
    busy.value = true;
    batchCancelled = false;
    error.value = '';
    notice.value = '';
    batchState.active = true;
    batchState.total = targets.value.length;
    batchState.currentIndex = 0;
    view.value = 'scanning';

    let scannedTargets = 0;
    let totalFindings = 0;
    let totalHigh = 0;

    try {
      for (const [idx, target] of targets.value.entries()) {
        if (batchCancelled) break;
        batchState.currentIndex = idx + 1;
        batchState.currentTargetName = target.name;
        selectedTargetId.value = target.id;
        progress.value = {
          type: 'scan-progress',
          scanId: '',
          phase: 'discovering',
          percent: Math.max(5, Math.round((idx / targets.value.length) * 100)),
          message: `正在体检 (${idx + 1}/${targets.value.length})：${target.name}`,
        };
        const result = await bridge.startScan(target.id, {
          enableOsvSupplyChain: scanOptions.enableOsvSupplyChain,
          enableOllamaReview: scanOptions.enableOllamaReview,
          includeSessionContext: scanOptions.includeSessionContext,
        probeLiveMcpState: scanOptions.probeLiveMcpState,
        includeInstalledExtensions: scanOptions.includeInstalledExtensions,
        });
        resultsByTarget[target.id] = result;
        updateTargetTimestamp(target.id, result.target.lastScanAt);
        scanResult.value = result;
        scannedTargets += 1;
        totalFindings += result.counts.total;
        totalHigh += result.counts.high;
      }
      if (!batchCancelled) {
        notice.value = `全机体检完成：已扫描 ${scannedTargets} 个智能体，累计发现 ${totalFindings} 项问题（高风险 ${totalHigh} 项）。`;
        view.value = 'discovery';
      }
    } catch (reason) {
      const message = toMessage(reason);
      if (batchCancelled || message.includes('取消')) notice.value = `批量体检已中止（已完成 ${scannedTargets} 个智能体）。`;
      else error.value = message;
      view.value = 'discovery';
    } finally {
      batchState.active = false;
      busy.value = false;
    }
  };

  const exportSarif = async (): Promise<void> => {
    if (!scanResult.value) return;
    error.value = '';
    try {
      const outcome = await bridge.exportSarif(scanResult.value.id);
      if (outcome.exported) notice.value = '已导出 SARIF 2.1.0 标准扫描报告。';
    } catch (reason) {
      error.value = toMessage(reason);
    }
  };

  const applySafeFixes = async (): Promise<void> => {
    if (!scanResult.value) return;
    busy.value = true;
    error.value = '';
    try {
      const plan = await bridge.planSafeFixes(scanResult.value.id);
      const transaction = await bridge.applySafeFixes(plan.id);
      const resolvedCount = transaction.rescan?.diff?.counts.resolved ?? 0;
      notice.value = `${transaction.message}已自动复扫 ${transaction.rescan?.filesScanned ?? 0} 个文件${resolvedCount > 0 ? `，确认已解决 ${resolvedCount} 项风险` : ''}。`;
      if (transaction.rescan) {
        scanResult.value = transaction.rescan;
        resultsByTarget[transaction.rescan.target.id] = transaction.rescan;
      }
    } catch (reason) {
      error.value = toMessage(reason);
    } finally {
      busy.value = false;
    }
  };

  const requestMcpDisable = async (findingId: string): Promise<void> => {
    if (!scanResult.value || busy.value) return;
    error.value = '';
    try {
      pendingMcpDisable.value = await bridge.planMcpDisable(scanResult.value.id, findingId);
    } catch (reason) {
      error.value = toMessage(reason);
    }
  };

  const cancelMcpDisable = (): void => {
    pendingMcpDisable.value = null;
  };

  const confirmMcpDisable = async (): Promise<void> => {
    const preview = pendingMcpDisable.value;
    if (!preview || busy.value) return;
    busy.value = true;
    error.value = '';
    try {
      const transaction = await bridge.applySafeFixes(preview.planId);
      pendingMcpDisable.value = null;
      const resolvedCount = transaction.rescan?.diff?.counts.resolved ?? 0;
      notice.value = `${transaction.message}${resolvedCount > 0 ? ` 复扫已确认解决 ${resolvedCount} 项关联风险。` : ''}`;
      if (transaction.rescan) {
        scanResult.value = transaction.rescan;
        resultsByTarget[transaction.rescan.target.id] = transaction.rescan;
        updateTargetTimestamp(transaction.rescan.target.id, transaction.rescan.target.lastScanAt);
      }
    } catch (reason) {
      error.value = toMessage(reason);
    } finally {
      busy.value = false;
    }
  };

  const openHistoricalScan = (result: ScanResult): void => {
    selectedTargetId.value = result.target.id;
    scanResult.value = result;
    view.value = 'results';
  };

  const previewFinding = async (findingId: string): Promise<FindingPreview | null> => {
    if (!scanResult.value) return null;
    error.value = '';
    try {
      return await bridge.previewFinding(scanResult.value.id, findingId);
    } catch (reason) {
      error.value = toMessage(reason);
      return null;
    }
  };

  const revealFindingInFolder = async (findingId: string): Promise<void> => {
    if (!scanResult.value) return;
    error.value = '';
    try {
      await bridge.revealFindingInFolder(scanResult.value.id, findingId);
      notice.value = '已在系统文件管理器中定位该文档。';
    } catch (reason) {
      error.value = toMessage(reason);
    }
  };

  const cancelScan = async (): Promise<void> => {
    if (view.value !== 'scanning') return;
    batchCancelled = true;
    try {
      await bridge.cancelActiveScan();
      notice.value = '扫描已取消。';
      view.value = batchState.active ? 'discovery' : 'home';
    } catch (reason) {
      error.value = toMessage(reason);
    } finally {
      batchState.active = false;
      busy.value = false;
    }
  };

  const showHistory = async (): Promise<void> => {
    error.value = '';
    try {
      const [txList, scansList] = await Promise.all([
        bridge.listHistory(),
        bridge.listScans(),
      ]);
      history.value = txList;
      scanHistory.value = scansList;
      view.value = 'history';
    } catch (reason) {
      error.value = toMessage(reason);
    }
  };

  const rollback = async (transactionId: string): Promise<void> => {
    busy.value = true;
    error.value = '';
    try {
      const rolledBack = await bridge.rollback(transactionId);
      const [txList, scansList] = await Promise.all([
        bridge.listHistory(),
        bridge.listScans(),
      ]);
      history.value = txList;
      scanHistory.value = scansList;
      if (rolledBack.rescan) {
        resultsByTarget[rolledBack.rescan.target.id] = rolledBack.rescan;
        if (scanResult.value?.target.id === rolledBack.rescan.target.id) {
          scanResult.value = rolledBack.rescan;
        }
      }
      notice.value = `${rolledBack.message}${rolledBack.rescan ? ' 已自动复扫确认状态。' : ''}`;
    } catch (reason) {
      error.value = toMessage(reason);
    } finally {
      busy.value = false;
    }
  };

  const applyThemeToDom = (mode: ThemeMode): void => {
    document.documentElement.dataset.theme = mode;
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, mode);
    } catch {
      // Ignore storage failure.
    }
  };

  const toggleTheme = (): void => {
    theme.value = theme.value === 'dark' ? 'light' : 'dark';
    applyThemeToDom(theme.value);
  };

  const toggleSuppressFinding = (findingId: string): void => {
    const exists = suppressedIds.value.includes(findingId);
    suppressedIds.value = exists
      ? suppressedIds.value.filter((id) => id !== findingId)
      : [...suppressedIds.value, findingId];
    try {
      window.localStorage.setItem(SUPPRESSED_STORAGE_KEY, JSON.stringify(suppressedIds.value));
    } catch {
      // Ignore storage failure.
    }
    notice.value = exists ? '已恢复对该风险项的关注。' : '已将该项标记为本地忽略（可随时恢复）。';
  };

  onMounted(() => {
    applyThemeToDom(theme.value);
    unsubscribe = bridge.onEvent((event) => {
      if (event.type === 'scan-progress') {
        if (batchState.active) {
          const base = ((batchState.currentIndex - 1) / Math.max(batchState.total, 1)) * 100;
          const slice = event.percent / Math.max(batchState.total, 1);
          progress.value = {
            ...event,
            percent: Math.min(99, Math.round(base + slice)),
            message: `[${batchState.currentIndex}/${batchState.total} ${batchState.currentTargetName}] ${event.message}`,
          };
        } else {
          progress.value = event;
        }
      }
    });
  });
  onBeforeUnmount(() => unsubscribe?.());

  return {
    view,
    theme,
    suppressedIds,
    targets,
    selectedTargetId,
    selectedTarget,
    discoveryCompleted,
    scanResult,
    resultsByTarget,
    scanOptions,
    batchState,
    progress,
    history,
    scanHistory,
    pendingMcpDisable,
    busy,
    error,
    notice,
    toggleTheme,
    toggleSuppressFinding,
    discoverAgents,
    chooseTarget,
    showDiscovery,
    showSecurity,
    showScanConfig,
    startScan,
    scanAllTargets,
    exportSarif,
    cancelScan,
    applySafeFixes,
    requestMcpDisable,
    cancelMcpDisable,
    confirmMcpDisable,
    openHistoricalScan,
    previewFinding,
    revealFindingInFolder,
    showHistory,
    rollback,
  };
}

const toMessage = (reason: unknown): string => reason instanceof Error ? reason.message : '操作未完成，请稍后重试。';
