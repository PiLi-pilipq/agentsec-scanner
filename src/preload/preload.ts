import { contextBridge, ipcRenderer } from 'electron';

import type { DesktopBridge, DesktopEvent } from '../shared/contracts';

const bridge: DesktopBridge = {
  discoverTargets: () => ipcRenderer.invoke('agentsec:discover'),
  chooseTarget: () => ipcRenderer.invoke('agentsec:choose-target'),
  startScan: (targetId, options) => ipcRenderer.invoke('agentsec:scan', targetId, options),
  exportSarif: (scanId) => ipcRenderer.invoke('agentsec:export-sarif', scanId),
  cancelActiveScan: () => ipcRenderer.invoke('agentsec:cancel-scan'),
  planSafeFixes: (scanId) => ipcRenderer.invoke('agentsec:plan-fixes', scanId),
  planMcpDisable: (scanId, findingId) => ipcRenderer.invoke('agentsec:plan-mcp-disable', scanId, findingId),
  applySafeFixes: (planId) => ipcRenderer.invoke('agentsec:apply-fixes', planId),
  rollback: (transactionId) => ipcRenderer.invoke('agentsec:rollback', transactionId),
  listHistory: () => ipcRenderer.invoke('agentsec:history'),
  listScans: (targetId) => ipcRenderer.invoke('agentsec:scan-history', targetId),
  previewFinding: (scanId, findingId) => ipcRenderer.invoke('agentsec:preview-finding', scanId, findingId),
  revealFindingInFolder: (scanId, findingId) => ipcRenderer.invoke('agentsec:reveal-finding', scanId, findingId),
  onEvent: (listener) => {
    const handler = (_event: Electron.IpcRendererEvent, payload: DesktopEvent): void => listener(payload);
    ipcRenderer.on('agentsec:event', handler);
    return () => ipcRenderer.removeListener('agentsec:event', handler);
  },
};

contextBridge.exposeInMainWorld('agentsec', bridge);
