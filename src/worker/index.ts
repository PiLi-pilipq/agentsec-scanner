import { createInterface } from 'node:readline';
import path from 'node:path';

import type {
  RemediationTransaction,
  ScanProgressEvent,
  WorkerMessage,
  WorkerMessageInput,
  WorkerRequest,
} from '../shared/contracts';
import { WORKER_SCHEMA_VERSION } from '../shared/contracts';
import { workerRequestSchema } from '../shared/schemas';
import { discoverTargets, registerTarget, type InternalTarget } from './discovery';
import { buildFindingPreview, resolveSafeFindingPath } from './finding-inspector';
import { RemediationStore } from './remediation';
import { buildSarifReport } from './sarif';
import { scanTarget } from './scanner';
import { WorkerStateStore } from './state-store';

const dataDirectory = process.env.AGENTSEC_DATA_DIR ?? path.join(process.cwd(), '.agentsec-data');
const remediation = new RemediationStore(dataDirectory);
const stateStore = new WorkerStateStore(dataDirectory);
const ready = Promise.all([remediation.initialize(), stateStore.initialize()]);

const send = (message: WorkerMessageInput): void => {
  const versioned = { ...message, schemaVersion: WORKER_SCHEMA_VERSION } satisfies WorkerMessage;
  process.stdout.write(`${JSON.stringify(versioned)}\n`);
};

const requireTarget = (targetId: string): InternalTarget => {
  const target = stateStore.getTarget(targetId);
  if (!target) throw new Error('未找到该智能体，请重新检测。');
  return target;
};

const handle = async (request: WorkerRequest): Promise<void> => {
  await ready;
  let payload;
  switch (request.operation) {
    case 'discover': {
      const found = await discoverTargets();
      const merged = await stateStore.mergeDiscoveredTargets(found, (rootPath) => registerTarget(rootPath));
      payload = merged.map((target) => target.summary);
      break;
    }
    case 'register-target': {
      const target = await registerTarget(request.rootPath);
      await stateStore.registerManualTarget(target);
      payload = target.summary;
      break;
    }
    case 'scan': {
      const emit = (event: ScanProgressEvent): void =>
        send({ type: 'event', requestId: request.requestId, event });
      const target = requireTarget(request.targetId);
      const previousScan = stateStore.getLatestScanForTarget(target.summary.id);
      const result = await scanTarget(target, emit, request.options, previousScan);
      await stateStore.saveScan(result);
      payload = result;
      break;
    }
    case 'export-sarif': {
      const scan = stateStore.getScan(request.scanId);
      if (!scan) throw new Error('扫描结果已失效，请重新扫描后再导出 SARIF。');
      payload = buildSarifReport(scan);
      break;
    }
    case 'plan-fixes': {
      const scan = stateStore.getScan(request.scanId);
      if (!scan) throw new Error('扫描结果已失效，请重新扫描。');
      payload = remediation.createPlan(scan);
      break;
    }
    case 'plan-mcp-disable': {
      const scan = stateStore.getScan(request.scanId);
      if (!scan) throw new Error('扫描结果已失效，请重新扫描。');
      payload = await remediation.createMcpDisablePlan(scan, request.findingId, requireTarget(scan.target.id));
      break;
    }
    case 'preview-finding': {
      const scan = stateStore.getScan(request.scanId);
      if (!scan) throw new Error('扫描结果已失效，请重新扫描。');
      payload = await buildFindingPreview(scan, request.findingId, requireTarget(scan.target.id));
      break;
    }
    case 'resolve-finding-path': {
      const scan = stateStore.getScan(request.scanId);
      if (!scan) throw new Error('扫描结果已失效，请重新扫描。');
      const finding = scan.findings.find((item) => item.id === request.findingId);
      if (!finding) throw new Error('未找到该告警记录。');
      const absolutePath = await resolveSafeFindingPath(requireTarget(scan.target.id), finding.evidence.relativePath);
      payload = { absolutePath };
      break;
    }
    case 'apply-fixes': {
      const plan = remediation.getPlan(request.planId);
      if (!plan) throw new Error('修复计划已失效，请重新扫描。');
      const target = requireTarget(plan.targetId);
      const previousScan = stateStore.getLatestScanForTarget(plan.targetId);
      const transaction = await remediation.apply(request.planId, target);
      if (transaction.status === 'applied') {
        const rescan = await scanTarget(
          target,
          (event) => send({ type: 'event', requestId: request.requestId, event }),
          undefined,
          previousScan,
        );
        await stateStore.saveScan(rescan);
        payload = { ...transaction, rescan } satisfies RemediationTransaction;
      } else {
        payload = transaction;
      }
      break;
    }
    case 'rollback': {
      const transaction = remediation.list().find((item) => item.id === request.transactionId);
      if (!transaction) throw new Error('未找到可回滚的修复记录。');
      const target = requireTarget(transaction.targetId);
      const previousScan = stateStore.getLatestScanForTarget(transaction.targetId);
      const rolledBack = await remediation.rollback(request.transactionId, target);
      const rescan = await scanTarget(
        target,
        (event) => send({ type: 'event', requestId: request.requestId, event }),
        undefined,
        previousScan,
      );
      await stateStore.saveScan(rescan);
      payload = { ...rolledBack, rescan } satisfies RemediationTransaction;
      break;
    }
    case 'history':
      payload = remediation.list();
      break;
    case 'scan-history':
      payload = stateStore.listScans(request.targetId);
      break;
  }
  send({ type: 'response', requestId: request.requestId, ok: true, payload });
};

const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
input.on('line', (line) => {
  void (async () => {
    let requestId = 'unknown';
    try {
      const raw: unknown = JSON.parse(line);
      const parsed = workerRequestSchema.parse(raw) as WorkerRequest;
      requestId = parsed.requestId;
      await handle(parsed);
    } catch (error) {
      send({
        type: 'response',
        requestId,
        ok: false,
        error: error instanceof Error ? error.message : '扫描工作进程发生未知错误。',
      });
    }
  })();
});
