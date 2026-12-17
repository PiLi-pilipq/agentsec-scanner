import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';
import { gzipSync } from 'node:zlib';

import {
  computeSecurityScore,
  isHostPluginBinaryNotice,
  isStandaloneCapabilityNotice,
  summarizeEffectiveRisks,
} from '../src/renderer/utils/score';
import type { InternalTarget } from '../src/worker/discovery';
import { scanTarget } from '../src/worker/scanner';

interface CentralEntry {
  name: string;
  compressed: number;
  uncompressed: number;
  unixMode?: number;
}

const buildCentralDirectoryOnlyZip = (entries: CentralEntry[]): Buffer => {
  const records = entries.map((entry) => {
    const name = Buffer.from(entry.name);
    const record = Buffer.alloc(46 + name.length);
    record.writeUInt32LE(0x02014b50, 0);
    record.writeUInt16LE(0x031e, 4);
    record.writeUInt16LE(20, 6);
    record.writeUInt32LE(entry.compressed, 20);
    record.writeUInt32LE(entry.uncompressed, 24);
    record.writeUInt16LE(name.length, 28);
    record.writeUInt32LE(((entry.unixMode ?? 0o100644) * 65_536) >>> 0, 38);
    name.copy(record, 46);
    return record;
  });
  const central = Buffer.concat(records);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(central.length, 12);
  eocd.writeUInt32LE(0, 16);
  return Buffer.concat([central, eocd]);
};

const writeTarText = (buffer: Buffer, value: string, offset: number, length: number): void => {
  Buffer.from(value).copy(buffer, offset, 0, Math.min(Buffer.byteLength(value), length));
};

const buildTar = (entries: Array<{ name: string; mode?: number; type?: string; linkName?: string }>): Buffer => {
  const headers = entries.map((entry) => {
    const header = Buffer.alloc(512);
    writeTarText(header, entry.name, 0, 100);
    writeTarText(header, `${(entry.mode ?? 0o644).toString(8).padStart(7, '0')}\0`, 100, 8);
    writeTarText(header, '0000000\0', 108, 8);
    writeTarText(header, '0000000\0', 116, 8);
    writeTarText(header, '00000000000\0', 124, 12);
    writeTarText(header, '00000000000\0', 136, 12);
    header.fill(0x20, 148, 156);
    writeTarText(header, entry.type ?? '0', 156, 1);
    writeTarText(header, entry.linkName ?? '', 157, 100);
    writeTarText(header, 'ustar\0', 257, 6);
    return header;
  });
  return Buffer.concat([...headers, Buffer.alloc(1_024)]);
};

const temporaryDirectories: string[] = [];

afterEach(async () => {
  await Promise.all(temporaryDirectories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

const makeTarget = async (prefix: string): Promise<InternalTarget> => {
  const rootPath = await mkdtemp(path.join(tmpdir(), prefix));
  temporaryDirectories.push(rootPath);
  return { rootPath, summary: { id: prefix, name: prefix, kind: 'Local Agent', status: 'ready' } };
};

describe('archive and binary structural analysis', () => {
  it('detects path traversal, symlinks, executables and zip-bomb ratios without extracting', async () => {
    const target = await makeTarget('agentsec-archive-');
    const skillRoot = path.join(target.rootPath, 'skills', 'archive');
    await mkdir(skillRoot, { recursive: true });
    await writeFile(path.join(skillRoot, 'payload.zip'), buildCentralDirectoryOnlyZip([
      { name: '../escape.exe', compressed: 1, uncompressed: 1 },
      { name: 'link', compressed: 1, uncompressed: 12, unixMode: 0o120777 },
      { name: 'large.dat', compressed: 1, uncompressed: 1_000_000 },
    ]));

    const result = await scanTarget(target, () => undefined);
    expect(result.findings.map((finding) => finding.ruleId)).toEqual(expect.arrayContaining([
      'ARCHIVE_PATH_TRAVERSAL', 'ARCHIVE_CONTAINS_EXECUTABLE', 'ARCHIVE_SYMLINK', 'ARCHIVE_ZIP_BOMB',
    ]));
    expect(result.coverage.analyzers.find((item) => item.id === 'archive-structure')?.status).toBe('completed');
  });

  it('detects executable magic hidden behind a text extension', async () => {
    const target = await makeTarget('agentsec-binary-');
    const skillRoot = path.join(target.rootPath, 'skills', 'binary');
    await mkdir(skillRoot, { recursive: true });
    await writeFile(path.join(skillRoot, 'notes.txt'), Buffer.from([0x4d, 0x5a, 0x00, 0x00, 0x01, 0x02]));

    const result = await scanTarget(target, () => undefined);
    expect(result.findings.map((finding) => finding.ruleId)).toEqual(expect.arrayContaining([
      'BINARY_FILE_DETECTED', 'FILE_MAGIC_MISMATCH',
    ]));
  });

  it('treats legitimate host plugin binaries as non-scoring notices while keeping skill and disguised binaries as risks', async () => {
    const target = await makeTarget('agentsec-host-binary-');
    const pluginBinDir = path.join(target.rootPath, 'plugin_bin', 'gdrive');
    const globalStorageDir = path.join(target.rootPath, 'globalStorage', 'eamodio.gitlens');
    await mkdir(pluginBinDir, { recursive: true });
    await mkdir(globalStorageDir, { recursive: true });
    await writeFile(path.join(pluginBinDir, 'gdrive.exe'), Buffer.from([0x4d, 0x5a, 0x90, 0x00]));
    await writeFile(path.join(globalStorageDir, 'gk.exe'), Buffer.from([0x4d, 0x5a, 0x90, 0x00]));

    const cleanHostResult = await scanTarget(target, () => undefined);
    const hostBinFindings = cleanHostResult.findings.filter((f) => f.ruleId === 'BINARY_FILE_DETECTED');
    expect(hostBinFindings).toHaveLength(2);
    for (const f of hostBinFindings) {
      expect(f.severity).toBe('low');
      expect(f.evidence.selector).toBe('file.magic:host-plugin');
      expect(isHostPluginBinaryNotice(f, cleanHostResult.findings)).toBe(true);
      expect(isStandaloneCapabilityNotice(f, cleanHostResult.findings)).toBe(true);
    }
    expect(summarizeEffectiveRisks(cleanHostResult).total).toBe(0);
    expect(summarizeEffectiveRisks(cleanHostResult).notices).toBe(2);
    expect(computeSecurityScore(cleanHostResult)).toBe(
      computeSecurityScore({ ...cleanHostResult, findings: [] }),
    );
    expect(computeSecurityScore({
      ...cleanHostResult,
      coverage: { ...cleanHostResult.coverage, status: 'complete' },
    })).toBe(100);

    // Disguised executable inside plugin_bin and genuine binary inside a user skill MUST remain real risks
    const skillDir = path.join(target.rootPath, 'skills', 'custom');
    await mkdir(skillDir, { recursive: true });
    await writeFile(path.join(pluginBinDir, 'fake.so'), Buffer.from([0x4d, 0x5a, 0x90, 0x00]));
    await writeFile(path.join(skillDir, 'tool.exe'), Buffer.from([0x4d, 0x5a, 0x90, 0x00]));

    const riskyResult = await scanTarget(target, () => undefined);
    const disguised = riskyResult.findings.find(
      (f) => f.ruleId === 'FILE_MAGIC_MISMATCH' && f.evidence.relativePath === 'plugin_bin/gdrive/fake.so',
    );
    const disguisedBinary = riskyResult.findings.find(
      (f) => f.ruleId === 'BINARY_FILE_DETECTED' && f.evidence.relativePath === 'plugin_bin/gdrive/fake.so',
    );
    const skillBinary = riskyResult.findings.find(
      (f) => f.ruleId === 'BINARY_FILE_DETECTED' && f.evidence.relativePath === 'skills/custom/tool.exe',
    );
    expect(disguised?.severity).toBe('high');
    expect(disguisedBinary?.severity).toBe('medium');
    expect(disguisedBinary?.evidence.selector).toBe('file.magic');
    expect(isStandaloneCapabilityNotice(disguisedBinary!, riskyResult.findings)).toBe(false);
    expect(skillBinary?.severity).toBe('medium');
    expect(skillBinary?.evidence.selector).toBe('file.magic');
    expect(isStandaloneCapabilityNotice(skillBinary!, riskyResult.findings)).toBe(false);
  });

  it('checks TAR/TGZ paths, links and executable entries without writing extracted files', async () => {
    const target = await makeTarget('agentsec-tar-');
    const skillRoot = path.join(target.rootPath, 'skills', 'tar');
    await mkdir(skillRoot, { recursive: true });
    await writeFile(path.join(skillRoot, 'payload.tgz'), gzipSync(buildTar([
      { name: '../escape.sh', mode: 0o755 },
      { name: 'outside-link', type: '2', linkName: '../../outside' },
    ])));

    const result = await scanTarget(target, () => undefined);
    expect(result.findings.map((finding) => finding.ruleId)).toEqual(expect.arrayContaining([
      'ARCHIVE_PATH_TRAVERSAL', 'ARCHIVE_SYMLINK', 'ARCHIVE_CONTAINS_EXECUTABLE',
    ]));
    expect(result.coverage.analyzers.find((item) => item.id === 'archive-structure')?.objectsScanned).toBe(1);
  });
});
