import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import type { ScanResult } from '../src/shared/contracts';
import type { InternalTarget } from '../src/worker/discovery';
import { buildFindingPreview, redactPreviewLine } from '../src/worker/finding-inspector';
import { scanTarget } from '../src/worker/scanner';
import {
  evaluateWindowsAclRisk,
  inspectWindowsFileAcl,
  parseIcaclsOutput,
} from '../src/worker/windows-acl';

const temporaryDirectories: string[] = [];

afterEach(async () => {
  for (const dir of temporaryDirectories.splice(0)) {
    await rm(dir, { recursive: true, force: true });
  }
});

describe('Windows ACL static permissions auditing', () => {
  it('flags Everyone write/full control as high severity and BUILTIN\\Users read as medium severity', () => {
    const filePath = 'D:\\my folder\\agent\\openclaw.json';
    const writeOutput = [
      `${filePath} Everyone:(I)(F)`,
      '                              NT AUTHORITY\\SYSTEM:(I)(F)',
      '                              BUILTIN\\Administrators:(I)(F)',
      '',
      'Successfully processed 1 files; Failed processing 0 files',
    ].join('\r\n');

    const writeEntries = parseIcaclsOutput(writeOutput, filePath);
    expect(writeEntries).toHaveLength(3);
    const writeRisk = evaluateWindowsAclRisk(writeEntries);
    expect(writeRisk.overbroad).toBe(true);
    expect(writeRisk.severity).toBe('high');
    expect(writeRisk.riskyEntries).toHaveLength(1);
    expect(writeRisk.summary).toContain('Everyone');

    const readOutput = [
      `${filePath} BUILTIN\\Users:(I)(RX)`,
      '                              NT AUTHORITY\\SYSTEM:(I)(F)',
    ].join('\r\n');
    const readRisk = evaluateWindowsAclRisk(parseIcaclsOutput(readOutput, filePath));
    expect(readRisk.overbroad).toBe(true);
    expect(readRisk.severity).toBe('medium');
    expect(readRisk.summary).toContain('BUILTIN\\Users');
  });

  it('supports Chinese Windows principals and canonical SIDs while ignoring DENY and inherit-only ACEs', () => {
    const filePath = 'C:\\Users\\demo\\.claude\\settings.json';
    const zhOutput = [
      `${filePath} NT AUTHORITY\\经过身份验证的用户:(I)(M)`,
      '                              所有人:(DENY)(F)',
      '                              *S-1-5-32-545:(IO)(RX)',
      '                              已成功处理 1 个文件; 处理失败 0 个文件',
    ].join('\r\n');

    const entries = parseIcaclsOutput(zhOutput, filePath);
    const risk = evaluateWindowsAclRisk(entries);
    expect(risk.overbroad).toBe(true);
    expect(risk.severity).toBe('high');
    expect(risk.riskyEntries).toHaveLength(1);
    expect(risk.riskyEntries[0]?.principal).toContain('经过身份验证的用户');

    const sidOutput = `${filePath} *S-1-1-0:(R)\r\n`;
    const sidRisk = evaluateWindowsAclRisk(parseIcaclsOutput(sidOutput, filePath));
    expect(sidRisk.overbroad).toBe(true);
    expect(sidRisk.severity).toBe('medium');
  });

  it('passes safe user-scoped Windows ACLs without false positives', () => {
    const filePath = 'C:\\Users\\lenovo\\.codex\\config.toml';
    const safeOutput = [
      `${filePath} NT AUTHORITY\\SYSTEM:(I)(F)`,
      '                              BUILTIN\\Administrators:(I)(F)',
      '                              WORKSTATION\\lenovo:(I)(F)',
      '                              Everyone:(DENY)(R)',
      '                              BUILTIN\\Users:(N)',
    ].join('\r\n');

    const risk = evaluateWindowsAclRisk(parseIcaclsOutput(safeOutput, filePath));
    expect(risk.overbroad).toBe(false);
    expect(risk.riskyEntries).toEqual([]);
  });

  it.runIf(process.platform === 'win32')('runs read-only Windows ACL check end-to-end without degrading the analyzer', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'agentsec-win-acl-'));
    temporaryDirectories.push(root);
    const cfgPath = path.join(root, 'config.json');
    await writeFile(cfgPath, JSON.stringify({ gateway: { bind: '127.0.0.1' } }), 'utf8');

    const aclResult = await inspectWindowsFileAcl(cfgPath);
    expect(aclResult.status).toBe('ok');

    const target: InternalTarget = {
      rootPath: root,
      summary: { id: 'win-acl-target', name: 'Win ACL Target', kind: 'Local Agent', status: 'ready' },
    };
    const scan = await scanTarget(target, () => undefined);
    const permAnalyzer = scan.coverage.analyzers.find((item) => item.id === 'filesystem-permissions');
    expect(permAnalyzer?.status).toBe('completed');
    expect(permAnalyzer?.objectsScanned).toBeGreaterThanOrEqual(1);
  });
});

describe('finding-inspector secret redaction hardening', () => {
  it('redacts long JWT id_token, JWE refresh_token, Bearer headers, and provider keys while keeping placeholders', () => {
    const longJwt = `eyJhbGciOiJSUzI1NiIsImtpZCI6IjEyMzQ1NiJ9.${'eyJzdWIiOiJ1c2VyLTEyMyIsImVtYWlsIjoidGVzdEBleGFtcGxlLmNvbSJ9'.repeat(8)}.SIGNATURE_PART_XYZ987654321`;
    const jweRefresh = 'eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..LYvXfjzGX-Lu0_92SbWgysi_zXQ_D6nxFfFwELCzsvxWp5tYyxd';

    const idLine = redactPreviewLine(`  "id_token": "${longJwt}",`);
    expect(idLine.redacted).toBe(true);
    expect(idLine.text).toContain('eyJ***[已脱敏]');
    expect(idLine.text).not.toContain('SIGNATURE_PART');
    expect(idLine.text).not.toContain('eyJzdWI');

    const refreshLine = redactPreviewLine(`  "refresh_token": "${jweRefresh}",`);
    expect(refreshLine.redacted).toBe(true);
    expect(refreshLine.text).toContain('eyJ***[已脱敏]');
    expect(refreshLine.text).not.toContain('LYvXfjzGX');

    const bearerLine = redactPreviewLine('Authorization: Bearer super_secret_bearer_token_9876543210');
    expect(bearerLine.redacted).toBe(true);
    expect(bearerLine.text).not.toContain('9876543210');

    const googleKey = redactPreviewLine('GOOGLE_KEY=AIzaSyD-ExampleFakeKeyValue1234567890');
    expect(googleKey.redacted).toBe(true);
    expect(googleKey.text).not.toContain('1234567890');

    const placeholder = redactPreviewLine('  "api_key": "${env:OPENAI_API_KEY}", "OPENAI_API_KEY": null');
    expect(placeholder.redacted).toBe(false);
    expect(placeholder.text).toContain('${env:OPENAI_API_KEY}');
  });

  it('redacts full auth.json tokens and PEM private key blocks inside buildFindingPreview without leaking clipped tails', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'agentsec-preview-redact-'));
    temporaryDirectories.push(root);
    const authDir = path.join(root, 'creds');
    await mkdir(authDir, { recursive: true });

    const longIdJwt = `eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.${'A'.repeat(450)}.SECRET_TAIL_9999`;
    const refreshJwe = 'eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..SECRET_REFRESH_BODY_8888';
    const authContent = [
      '{',
      '  "auth_mode": "chatgpt",',
      '  "OPENAI_API_KEY": null,',
      '  "tokens": {',
      `    "id_token": "${longIdJwt}",`,
      '    "access_token": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.ACCESS_TAIL_7777",',
      `    "refresh_token": "${refreshJwe}"`,
      '  }',
      '}',
    ].join('\n');
    await writeFile(path.join(authDir, 'auth.json'), authContent, 'utf8');

    const pemContent = [
      '-----BEGIN RSA PRIVATE KEY-----',
      'MIIEowIBAAKCAQEASECRETKEYBODYLINE1111111111111111111111111111111',
      'MIIEowIBAAKCAQEASECRETKEYBODYLINE2222222222222222222222222222222',
      '-----END RSA PRIVATE KEY-----',
    ].join('\n');
    await writeFile(path.join(authDir, 'id_rsa.pem'), pemContent, 'utf8');

    const target: InternalTarget = {
      rootPath: root,
      summary: { id: 'preview-target', name: 'Preview Target', kind: 'Local Agent', status: 'ready' },
    };

    const makeScan = (findingId: string, relativePath: string, selector: string): ScanResult => ({
      id: 'scan_preview_test',
      target: target.summary,
      startedAt: new Date().toISOString(),
      completedAt: new Date().toISOString(),
      durationMs: 10,
      filesScanned: 2,
      coverage: {
        status: 'complete',
        profile: 'quick',
        rulePackVersion: 'agentsec.quick.test',
        filesDiscovered: 2,
        filesScanned: 2,
        filesSkipped: 0,
        skipSummary: [],
        analyzers: [],
      },
      counts: { high: 1, medium: 0, low: 0, total: 1, safelyFixable: 0 },
      findings: [{
        id: findingId,
        ruleId: 'SECRET_HARDCODED_VALUE',
        severity: 'high',
        category: 'secret',
        title: 'Secret found',
        explanation: 'Secret found',
        recommendation: 'Remove secret',
        fixability: 'manual',
        evidence: { relativePath, selector, summary: 'Secret found' },
      }],
    });

    const authPreview = await buildFindingPreview(
      makeScan('f_auth', 'creds/auth.json', 'line:6'),
      'f_auth',
      target,
    );
    const renderedAuth = authPreview.lines.map((l) => l.text).join('\n');
    expect(authPreview.redacted).toBe(true);
    expect(renderedAuth).not.toContain('SECRET_TAIL_9999');
    expect(renderedAuth).not.toContain('ACCESS_TAIL_7777');
    expect(renderedAuth).not.toContain('SECRET_REFRESH_BODY_8888');
    expect(renderedAuth).not.toContain('A'.repeat(40));
    expect(renderedAuth).toContain('"OPENAI_API_KEY": null');

    const pemPreview = await buildFindingPreview(
      makeScan('f_pem', 'creds/id_rsa.pem', 'line:2'),
      'f_pem',
      target,
    );
    const renderedPem = pemPreview.lines.map((l) => l.text).join('\n');
    expect(pemPreview.redacted).toBe(true);
    expect(renderedPem).toContain('-----BEGIN RSA PRIVATE KEY-----');
    expect(renderedPem).toContain('***[私钥内容已脱敏]***');
    expect(renderedPem).not.toContain('SECRETKEYBODYLINE1');
    expect(renderedPem).not.toContain('SECRETKEYBODYLINE2');
  });
});
