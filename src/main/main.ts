import { writeFile } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

import { app, BrowserWindow, dialog, ipcMain, shell, type IpcMainInvokeEvent } from 'electron';

import type {
  FindingPreview,
  McpDisablePreview,
  RemediationPlan,
  RemediationTransaction,
  ResolvedFindingPath,
  SarifExportOutcome,
  SarifExportPayload,
  ScanResult,
  TargetSummary,
} from '../shared/contracts';
import { findingIdSchema, planIdSchema, scanIdSchema, scanOptionsSchema, targetIdSchema, transactionIdSchema } from '../shared/schemas';
import { WorkerClient } from './worker-client';

const CHANNELS = {
  discover: 'agentsec:discover',
  choose: 'agentsec:choose-target',
  scan: 'agentsec:scan',
  exportSarif: 'agentsec:export-sarif',
  cancel: 'agentsec:cancel-scan',
  plan: 'agentsec:plan-fixes',
  planMcpDisable: 'agentsec:plan-mcp-disable',
  previewFinding: 'agentsec:preview-finding',
  revealFinding: 'agentsec:reveal-finding',
  apply: 'agentsec:apply-fixes',
  rollback: 'agentsec:rollback',
  history: 'agentsec:history',
  scanHistory: 'agentsec:scan-history',
  event: 'agentsec:event',
} as const;

let mainWindow: BrowserWindow | undefined;
let workerClient: WorkerClient | undefined;

const packagedRendererUrl = (): string =>
  pathToFileURL(path.join(__dirname, `../renderer/${MAIN_WINDOW_VITE_NAME}/index.html`)).href;

const isTrustedSender = (event: IpcMainInvokeEvent): boolean => {
  const senderUrl = event.senderFrame?.url;
  if (!senderUrl) return false;
  if (MAIN_WINDOW_VITE_DEV_SERVER_URL) return senderUrl.startsWith(MAIN_WINDOW_VITE_DEV_SERVER_URL);
  const expected = packagedRendererUrl();
  return senderUrl === expected || senderUrl.startsWith(`${expected}#`);
};

const assertTrusted = (event: IpcMainInvokeEvent): void => {
  if (!isTrustedSender(event)) throw new Error('已拒绝来自非受信任界面的请求。');
};

const worker = (): WorkerClient => {
  if (!workerClient) throw new Error('扫描服务尚未就绪。');
  return workerClient;
};

const registerIpc = (): void => {
  ipcMain.handle(CHANNELS.discover, async (event): Promise<TargetSummary[]> => {
    assertTrusted(event);
    return worker().request<TargetSummary[]>({ operation: 'discover' });
  });
  ipcMain.handle(CHANNELS.choose, async (event): Promise<TargetSummary | null> => {
    assertTrusted(event);
    const options: Electron.OpenDialogOptions = {
      title: '选择智能体数据目录',
      properties: ['openDirectory'],
      buttonLabel: '安全检查此目录',
    };
    const result = mainWindow
      ? await dialog.showOpenDialog(mainWindow, options)
      : await dialog.showOpenDialog(options);
    const rootPath = result.filePaths[0];
    if (result.canceled || !rootPath) return null;
    return worker().request<TargetSummary>({ operation: 'register-target', rootPath });
  });
  ipcMain.handle(CHANNELS.scan, async (event, rawTargetId: unknown, rawOptions?: unknown): Promise<ScanResult> => {
    assertTrusted(event);
    const targetId = targetIdSchema.parse(rawTargetId);
    const options = rawOptions === undefined ? undefined : scanOptionsSchema.parse(rawOptions);
    return worker().request<ScanResult>({ operation: 'scan', targetId, ...(options ? { options } : {}) });
  });
  ipcMain.handle(CHANNELS.exportSarif, async (event, rawScanId: unknown): Promise<SarifExportOutcome> => {
    assertTrusted(event);
    const scanId = scanIdSchema.parse(rawScanId);
    const payload = await worker().request<SarifExportPayload>({ operation: 'export-sarif', scanId });
    const saveOptions: Electron.SaveDialogOptions = {
      title: '导出 SARIF 2.1.0 安全扫描报告',
      defaultPath: payload.suggestedFileName,
      buttonLabel: '导出报告',
      filters: [
        { name: 'SARIF 报告', extensions: ['sarif', 'json'] },
      ],
    };
    const dialogResult = mainWindow
      ? await dialog.showSaveDialog(mainWindow, saveOptions)
      : await dialog.showSaveDialog(saveOptions);
    if (dialogResult.canceled || !dialogResult.filePath) {
      return { exported: false };
    }
    await writeFile(dialogResult.filePath, payload.sarifJson, 'utf8');
    return { exported: true };
  });
  ipcMain.handle(CHANNELS.cancel, async (event): Promise<void> => {
    assertTrusted(event);
    worker().stop('扫描已取消。');
  });
  ipcMain.handle(CHANNELS.plan, async (event, rawScanId: unknown): Promise<RemediationPlan> => {
    assertTrusted(event);
    const scanId = scanIdSchema.parse(rawScanId);
    return worker().request<RemediationPlan>({ operation: 'plan-fixes', scanId });
  });
  ipcMain.handle(CHANNELS.planMcpDisable, async (event, rawScanId: unknown, rawFindingId: unknown): Promise<McpDisablePreview> => {
    assertTrusted(event);
    const scanId = scanIdSchema.parse(rawScanId);
    const findingId = findingIdSchema.parse(rawFindingId);
    return worker().request<McpDisablePreview>({ operation: 'plan-mcp-disable', scanId, findingId });
  });
  ipcMain.handle(CHANNELS.previewFinding, async (event, rawScanId: unknown, rawFindingId: unknown): Promise<FindingPreview> => {
    assertTrusted(event);
    const scanId = scanIdSchema.parse(rawScanId);
    const findingId = findingIdSchema.parse(rawFindingId);
    return worker().request<FindingPreview>({ operation: 'preview-finding', scanId, findingId });
  });
  ipcMain.handle(CHANNELS.revealFinding, async (event, rawScanId: unknown, rawFindingId: unknown): Promise<void> => {
    assertTrusted(event);
    const scanId = scanIdSchema.parse(rawScanId);
    const findingId = findingIdSchema.parse(rawFindingId);
    const resolved = await worker().request<ResolvedFindingPath>({ operation: 'resolve-finding-path', scanId, findingId });
    shell.showItemInFolder(resolved.absolutePath);
  });
  ipcMain.handle(CHANNELS.apply, async (event, rawPlanId: unknown): Promise<RemediationTransaction> => {
    assertTrusted(event);
    const planId = planIdSchema.parse(rawPlanId);
    return worker().request<RemediationTransaction>({ operation: 'apply-fixes', planId });
  });
  ipcMain.handle(CHANNELS.rollback, async (event, rawTransactionId: unknown): Promise<RemediationTransaction> => {
    assertTrusted(event);
    const transactionId = transactionIdSchema.parse(rawTransactionId);
    return worker().request<RemediationTransaction>({ operation: 'rollback', transactionId });
  });
  ipcMain.handle(CHANNELS.history, async (event): Promise<RemediationTransaction[]> => {
    assertTrusted(event);
    return worker().request<RemediationTransaction[]>({ operation: 'history' });
  });
  ipcMain.handle(CHANNELS.scanHistory, async (event, rawTargetId?: unknown): Promise<ScanResult[]> => {
    assertTrusted(event);
    const targetId = rawTargetId === undefined ? undefined : targetIdSchema.parse(rawTargetId);
    return worker().request<ScanResult[]>({ operation: 'scan-history', ...(targetId ? { targetId } : {}) });
  });
};

const createWindow = async (): Promise<void> => {
  mainWindow = new BrowserWindow({
    width: 1220,
    height: 780,
    minWidth: 960,
    minHeight: 640,
    backgroundColor: '#090d16',
    show: false,
    title: 'AgentSec Scanner',
    ...(process.platform === 'darwin' ? {
      titleBarStyle: 'hiddenInset' as const,
      trafficLightPosition: { x: 15, y: 20 },
    } : {}),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
    },
  });

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith('https://agentsec.example/')) void shell.openExternal(url);
    return { action: 'deny' };
  });
  mainWindow.webContents.on('will-navigate', (event, url) => {
    const trusted = MAIN_WINDOW_VITE_DEV_SERVER_URL
      ? url.startsWith(MAIN_WINDOW_VITE_DEV_SERVER_URL)
      : url === packagedRendererUrl() || url.startsWith(`${packagedRendererUrl()}#`);
    if (!trusted) event.preventDefault();
  });
  mainWindow.once('ready-to-show', () => mainWindow?.show());

  if (MAIN_WINDOW_VITE_DEV_SERVER_URL) {
    await mainWindow.loadURL(MAIN_WINDOW_VITE_DEV_SERVER_URL);
  } else {
    await mainWindow.loadFile(path.join(__dirname, `../renderer/${MAIN_WINDOW_VITE_NAME}/index.html`));
  }
};

app.whenReady().then(async () => {
  const distWorkerRoot = app.isPackaged
    ? path.join(process.resourcesPath, 'dist-worker')
    : path.join(app.getAppPath(), 'dist-worker');
  const workerPath = path.join(distWorkerRoot, 'worker.cjs');
  const deepPluginManifestPath = path.join(distWorkerRoot, 'deep-plugin', 'manifest.json');
  workerClient = new WorkerClient(
    workerPath,
    path.join(app.getPath('userData'), 'scanner-data'),
    (event) => mainWindow?.webContents.send(CHANNELS.event, event),
    deepPluginManifestPath,
  );
  registerIpc();
  await createWindow();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) void createWindow();
  });
}).catch((error: unknown) => {
  console.error(error);
  app.quit();
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});

app.on('before-quit', () => workerClient?.stop());
