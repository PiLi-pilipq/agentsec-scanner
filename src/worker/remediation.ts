import { createHash, randomUUID } from 'node:crypto';
import { chmod, lstat, mkdir, readFile, realpath, writeFile } from 'node:fs/promises';
import path from 'node:path';

import type {
  McpDisablePreview,
  RemediationPlan,
  RemediationTransaction,
  ScanResult,
} from '../shared/contracts';
import type { InternalTarget } from './discovery';

interface ChmodChangeRecord {
  kind?: 'chmod';
  relativePath: string;
  previousMode: number;
  contentHash: string;
}

interface FileBackupChangeRecord {
  kind: 'file-backup';
  relativePath: string;
  backupPath: string;
  afterHash: string;
  serverName: string;
}

type ChangeRecord = ChmodChangeRecord | FileBackupChangeRecord;

interface StoredTransaction extends RemediationTransaction {
  changes: ChangeRecord[];
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const digestBuffer = (buf: Buffer): string =>
  createHash('sha256').update(buf).digest('hex');

const digestFile = async (filePath: string): Promise<string> =>
  digestBuffer(await readFile(filePath));

const resolveInside = async (rootPath: string, relativePath: string): Promise<string> => {
  const resolved = path.resolve(rootPath, relativePath);
  const normalizedRoot = `${path.resolve(rootPath)}${path.sep}`;
  if (!`${resolved}${path.sep}`.startsWith(normalizedRoot)) {
    throw new Error('修复目标超出智能体目录，已拒绝操作。');
  }
  const [canonicalRoot, canonicalTarget] = await Promise.all([realpath(rootPath), realpath(resolved)]);
  if (!`${canonicalTarget}${path.sep}`.startsWith(`${canonicalRoot}${path.sep}`)) {
    throw new Error('修复目标通过符号链接超出智能体目录，已拒绝操作。');
  }
  return canonicalTarget;
};

export const extractMcpServerName = (selector: string | undefined): string | undefined => {
  if (!selector) return undefined;
  const match = /^mcpServers\.([^.]+)\./.exec(selector);
  return match?.[1];
};

const locateMcpServerObject = (
  root: Record<string, unknown>,
  serverName: string,
): Record<string, unknown> | undefined => {
  for (const mapKey of ['mcpServers', 'mcp_servers', 'context_servers'] as const) {
    const mapObj = root[mapKey];
    if (isRecord(mapObj) && isRecord(mapObj[serverName])) {
      return mapObj[serverName] as Record<string, unknown>;
    }
  }

  if (isRecord(root.servers) && isRecord(root.servers[serverName])) {
    return root.servers[serverName] as Record<string, unknown>;
  }
  if (Array.isArray(root.servers)) {
    for (let i = 0; i < root.servers.length; i += 1) {
      const entry = root.servers[i];
      if (!isRecord(entry)) continue;
      const label = String(entry.name ?? entry.url ?? `server-${i}`);
      if (label === serverName) return entry;
    }
  }

  if (isRecord(root.mcp)) {
    const mcpObj = root.mcp;
    if (isRecord(mcpObj.servers) && isRecord(mcpObj.servers[serverName])) {
      return mcpObj.servers[serverName] as Record<string, unknown>;
    }
    if (Array.isArray(mcpObj.servers)) {
      for (let i = 0; i < mcpObj.servers.length; i += 1) {
        const entry = mcpObj.servers[i];
        if (!isRecord(entry)) continue;
        const label = String(entry.name ?? entry.url ?? `server-${i}`);
        if (label === serverName) return entry;
      }
    }
    if (isRecord(mcpObj[serverName])) {
      return mcpObj[serverName] as Record<string, unknown>;
    }
  }

  if (serverName.startsWith('project:') && serverName.includes('/') && isRecord(root.projects)) {
    const slashIdx = serverName.indexOf('/');
    const label = serverName.slice('project:'.length, slashIdx);
    const subName = serverName.slice(slashIdx + 1);
    for (const [projectKey, projectVal] of Object.entries(root.projects)) {
      if (!isRecord(projectVal)) continue;
      const base = path.basename(projectKey.replaceAll('\\', '/')) || 'project';
      if (base !== label) continue;
      if (isRecord(projectVal.mcpServers) && isRecord(projectVal.mcpServers[subName])) {
        return projectVal.mcpServers[subName] as Record<string, unknown>;
      }
    }
  }

  return undefined;
};

const summarizeMcpEndpoint = (server: Record<string, unknown>): string => {
  const command = typeof server.command === 'string' ? server.command.trim() : '';
  const args = Array.isArray(server.args)
    ? server.args.map((item) => String(item)).filter(Boolean).slice(0, 3)
    : [];
  if (command) {
    return [command, ...args].join(' ').slice(0, 180);
  }
  const rawUrl = String(server.url ?? server.serverUrl ?? server.httpUrl ?? '').trim();
  if (rawUrl) {
    try {
      const parsed = new URL(rawUrl);
      return `${parsed.protocol}//${parsed.host}${parsed.pathname}`.slice(0, 180);
    } catch {
      return rawUrl.slice(0, 180);
    }
  }
  return '（未声明启动命令或远端地址）';
};

export class RemediationStore {
  private readonly plans = new Map<string, RemediationPlan>();
  private readonly transactions = new Map<string, StoredTransaction>();

  public constructor(private readonly dataDirectory: string) {}

  public async initialize(): Promise<void> {
    try {
      const source = path.join(this.dataDirectory, 'remediation-history.json');
      const saved = JSON.parse(await readFile(source, 'utf8')) as StoredTransaction[];
      for (const transaction of saved) this.transactions.set(transaction.id, transaction);
    } catch {
      // A missing or unreadable history file must not prevent a scan from starting.
    }
  }

  public getPlan(planId: string): RemediationPlan | undefined {
    return this.plans.get(planId);
  }

  public createPlan(scan: ScanResult): RemediationPlan {
    const plan: RemediationPlan = {
      id: `plan_${randomUUID()}`,
      scanId: scan.id,
      targetId: scan.target.id,
      createdAt: new Date().toISOString(),
      items: scan.findings
        .filter((finding) => finding.fixability === 'safe' && finding.recipeId)
        .map((finding) => ({
          findingId: finding.id,
          title: finding.title,
          relativePath: finding.evidence.relativePath,
          recipeId: finding.recipeId ?? '',
        })),
    };
    this.plans.set(plan.id, plan);
    return plan;
  }

  public async createMcpDisablePlan(
    scan: ScanResult,
    findingId: string,
    target: InternalTarget,
  ): Promise<McpDisablePreview> {
    const finding = scan.findings.find((item) => item.id === findingId);
    if (!finding) throw new Error('未找到对应的告警项，请重新扫描后再试。');
    if (finding.recipeId !== 'disable-mcp-server') {
      throw new Error('该告警当前不支持自动停用 MCP 操作。');
    }
    const serverName = extractMcpServerName(finding.evidence.selector);
    if (!serverName) {
      throw new Error('无法从告警证据中定位具体的 MCP 服务名称。');
    }
    if (!finding.evidence.relativePath.toLowerCase().endsWith('.json')) {
      throw new Error('当前仅支持修改标准 JSON 格式的 MCP 配置文件。');
    }

    const filePath = await resolveInside(target.rootPath, finding.evidence.relativePath);
    const rawText = await readFile(filePath, 'utf8');
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      throw new Error('该配置文件包含非标准 JSON 语法（如注释或尾逗号），为避免破坏原格式已拒绝自动修改。');
    }
    if (!isRecord(parsed)) {
      throw new Error('MCP 配置文件根节点不是有效 JSON 对象。');
    }
    const serverObj = locateMcpServerObject(parsed, serverName);
    if (!serverObj) {
      throw new Error(`未在配置文件中找到名为“${serverName}”的 MCP 服务定义。`);
    }

    const relatedFindings = scan.findings.filter(
      (item) =>
        item.evidence.relativePath === finding.evidence.relativePath
        && extractMcpServerName(item.evidence.selector) === serverName,
    );
    const impactedRules = [...new Set(relatedFindings.map((item) => item.ruleId))];
    const commandOrUrl = summarizeMcpEndpoint(serverObj);

    const plan: RemediationPlan = {
      id: `plan_${randomUUID()}`,
      scanId: scan.id,
      targetId: target.summary.id,
      createdAt: new Date().toISOString(),
      items: [
        {
          findingId: finding.id,
          title: `停用 MCP 服务：${serverName}`,
          relativePath: finding.evidence.relativePath,
          recipeId: 'disable-mcp-server',
          serverName,
          ...(finding.evidence.selector ? { selector: finding.evidence.selector } : {}),
        },
      ],
    };
    this.plans.set(plan.id, plan);

    return {
      planId: plan.id,
      scanId: scan.id,
      targetId: target.summary.id,
      findingId: finding.id,
      relativePath: finding.evidence.relativePath,
      serverName,
      commandOrUrl,
      impactedFindingCount: relatedFindings.length,
      impactedRules,
      summary: `将在 ${finding.evidence.relativePath} 中为 MCP 服务“${serverName}”写入 disabled: true（保留原配置备份，可随时一键恢复）。停用后该 MCP 提供的工具将暂停加载，预计可消除 ${relatedFindings.length} 条关联风险。`,
    };
  }

  public async apply(
    planId: string,
    target: InternalTarget,
  ): Promise<RemediationTransaction> {
    const plan = this.plans.get(planId);
    if (!plan || plan.targetId !== target.summary.id) throw new Error('修复计划已失效，请重新扫描。');
    const changes: ChangeRecord[] = [];
    const transaction: StoredTransaction = {
      id: `tx_${randomUUID()}`,
      planId,
      targetId: target.summary.id,
      createdAt: new Date().toISOString(),
      status: 'applied',
      changedCount: 0,
      message: plan.items.length === 0 ? '没有可执行的修复项。' : '安全修复已完成。',
      changes,
    };

    try {
      const disabledServers: string[] = [];
      for (let idx = 0; idx < plan.items.length; idx += 1) {
        const item = plan.items[idx]!;
        if (item.recipeId === 'tighten-file-permissions') {
          const filePath = await resolveInside(target.rootPath, item.relativePath);
          const stats = await lstat(filePath);
          changes.push({
            kind: 'chmod',
            relativePath: item.relativePath,
            previousMode: stats.mode & 0o777,
            contentHash: await digestFile(filePath),
          });
          await chmod(filePath, 0o600);
        } else if (item.recipeId === 'disable-mcp-server') {
          const serverName = item.serverName ?? extractMcpServerName(item.selector);
          if (!serverName) throw new Error('缺少待停用的 MCP 服务名称。');
          const filePath = await resolveInside(target.rootPath, item.relativePath);
          const originalBytes = await readFile(filePath);
          let parsed: unknown;
          try {
            parsed = JSON.parse(originalBytes.toString('utf8'));
          } catch {
            throw new Error('目标 MCP 配置文件无法解析为标准 JSON，已中止修改。');
          }
          if (!isRecord(parsed)) throw new Error('目标 MCP 配置文件格式无效。');
          const serverObj = locateMcpServerObject(parsed, serverName);
          if (!serverObj) throw new Error(`未在配置文件中找到 MCP 服务“${serverName}”。`);

          const backupDir = path.join(this.dataDirectory, 'remediation-backups');
          await mkdir(backupDir, { recursive: true, mode: 0o700 });
          const backupPath = path.join(backupDir, `${transaction.id}-${idx}.json`);
          await writeFile(backupPath, originalBytes, { mode: 0o600 });

          serverObj.disabled = true;
          if ('enabled' in serverObj) serverObj.enabled = false;
          const updatedBytes = Buffer.from(`${JSON.stringify(parsed, null, 2)}\n`, 'utf8');
          await writeFile(filePath, updatedBytes);

          changes.push({
            kind: 'file-backup',
            relativePath: item.relativePath,
            backupPath,
            afterHash: digestBuffer(updatedBytes),
            serverName,
          });
          disabledServers.push(serverName);
        }
      }
      transaction.changedCount = changes.length;
      if (disabledServers.length > 0) {
        transaction.message = `已停用 MCP 服务：${disabledServers.join('、')}（原配置已备份，支持一键恢复）。`;
      }
    } catch (error) {
      for (const change of [...changes].reverse()) {
        if (change.kind === 'file-backup') {
          await Promise.all([
            resolveInside(target.rootPath, change.relativePath),
            readFile(change.backupPath),
          ])
            .then(([filePath, originalBytes]) => writeFile(filePath, originalBytes))
            .catch(() => undefined);
        } else {
          await resolveInside(target.rootPath, change.relativePath)
            .then((filePath) => chmod(filePath, change.previousMode))
            .catch(() => undefined);
        }
      }
      transaction.status = 'failed';
      transaction.message = error instanceof Error ? error.message : '修复失败。';
    }

    this.transactions.set(transaction.id, transaction);
    await this.persist();
    return this.publicTransaction(transaction);
  }

  public async rollback(transactionId: string, target: InternalTarget): Promise<RemediationTransaction> {
    const original = this.transactions.get(transactionId);
    if (!original || original.targetId !== target.summary.id) throw new Error('未找到可回滚的修复记录。');
    if (original.status !== 'applied') throw new Error('该修复记录当前不可回滚。');

    for (const change of original.changes) {
      const filePath = await resolveInside(target.rootPath, change.relativePath);
      const expectedHash = change.kind === 'file-backup' ? change.afterHash : change.contentHash;
      if (await digestFile(filePath) !== expectedHash) {
        throw new Error('目标文件在修复后已发生变化，为避免覆盖新内容，已停止回滚。');
      }
    }

    const restoredServers: string[] = [];
    for (const change of [...original.changes].reverse()) {
      const filePath = await resolveInside(target.rootPath, change.relativePath);
      if (change.kind === 'file-backup') {
        const backupBytes = await readFile(change.backupPath);
        await writeFile(filePath, backupBytes);
        restoredServers.push(change.serverName);
      } else {
        await chmod(filePath, change.previousMode);
      }
    }
    original.status = 'rolled_back';
    original.message = restoredServers.length > 0
      ? `已恢复 MCP 服务配置：${restoredServers.join('、')}。`
      : '修复已回滚，原文件权限已恢复。';
    await this.persist();
    return this.publicTransaction(original);
  }

  public list(): RemediationTransaction[] {
    return [...this.transactions.values()]
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((item) => this.publicTransaction(item));
  }

  private publicTransaction(item: StoredTransaction): RemediationTransaction {
    const { changes: _privateChanges, ...safe } = item;
    return safe;
  }

  private async persist(): Promise<void> {
    await mkdir(this.dataDirectory, { recursive: true });
    const destination = path.join(this.dataDirectory, 'remediation-history.json');
    await writeFile(destination, JSON.stringify([...this.transactions.values()], null, 2), { mode: 0o600 });
  }
}
