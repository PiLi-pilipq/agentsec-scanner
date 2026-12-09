import { createHash, verify } from 'node:crypto';
import { mkdir, readFile, realpath, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';

import { z } from 'zod';

import { BUILTIN_RULE_PACK, type TextRule } from './quick-rule-pack';

export const RULE_PACK_SCHEMA_VERSION = 'agentsec.rulepack.v1' as const;

// Release signing happens outside this repository; no matching private key is shipped.
const RULE_PACK_SIGNING_PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAnVXmBS7Qhj7ECdm2h/V4RqjeL7vAdWRsGoU6VNE530Y=
-----END PUBLIC KEY-----`;

const regexSchema = z.object({
  source: z.string().min(1).max(2_000),
  flags: z.string().regex(/^[imsu]*$/).default('i'),
});

const textRuleSchema = z.object({
  id: z.string().regex(/^[A-Z0-9][A-Z0-9_-]{2,159}$/),
  scope: z.enum(['skill', 'memory', 'mcp', 'any']),
  severity: z.enum(['high', 'medium', 'low']),
  category: z.enum(['configuration', 'skill', 'mcp', 'memory', 'secret']),
  title: z.string().min(1).max(240),
  explanation: z.string().min(1).max(2_000),
  recommendation: z.string().min(1).max(2_000),
  patterns: z.array(regexSchema).min(1).max(16),
  excludePatterns: z.array(regexSchema).max(16).optional(),
  evidence: z.string().min(1).max(1_000),
});

const rulePackSchema = z.object({
  schemaVersion: z.literal(RULE_PACK_SCHEMA_VERSION),
  id: z.string().regex(/^[a-z0-9][a-z0-9._-]{1,79}$/),
  version: z.string().min(1).max(80),
  mode: z.literal('overlay'),
  rules: z.array(textRuleSchema).min(1).max(2_000),
});

const unsignedManifestSchema = z.object({
  schemaVersion: z.literal(RULE_PACK_SCHEMA_VERSION),
  id: z.string().regex(/^[a-z0-9][a-z0-9._-]{1,79}$/),
  version: z.string().min(1).max(80),
  packFile: z.literal('rules.json'),
  packSha256: z.string().regex(/^[a-f0-9]{64}$/),
  channel: z.enum(['stable', 'beta']).default('stable'),
  rolloutPercent: z.number().int().min(0).max(100).default(100),
  issuedAt: z.string().datetime(),
});

const manifestSchema = unsignedManifestSchema.extend({
  signature: z.string().min(40).max(500),
});

type RulePackManifest = z.infer<typeof manifestSchema>;
type SerializedRulePack = z.infer<typeof rulePackSchema>;

export interface RulePackLoadOptions {
  manifestPath?: string;
  dataDirectory?: string;
  publicKey?: string;
  channel?: 'stable' | 'beta';
  installationId?: string;
}

export interface LoadedRulePack {
  id: string;
  version: string;
  rules: readonly TextRule[];
  source: 'builtin' | 'signed' | 'last-known-good';
  status: 'completed' | 'degraded';
  reason?: string;
}

interface VerifiedPack {
  manifest: RulePackManifest;
  pack: SerializedRulePack;
  rawManifest: string;
  rawPack: string;
}

export const canonicalRulePackManifest = (value: unknown): Buffer => {
  const manifest = unsignedManifestSchema.parse(value);
  return Buffer.from(JSON.stringify({
    schemaVersion: manifest.schemaVersion,
    id: manifest.id,
    version: manifest.version,
    packFile: manifest.packFile,
    packSha256: manifest.packSha256,
    channel: manifest.channel,
    rolloutPercent: manifest.rolloutPercent,
    issuedAt: manifest.issuedAt,
  }), 'utf8');
};

const compileRegex = (value: z.infer<typeof regexSchema>): RegExp => {
  try {
    return new RegExp(value.source, value.flags);
  } catch {
    throw new Error('规则包包含无法编译的正则表达式。');
  }
};

const compileRules = (pack: SerializedRulePack): TextRule[] => pack.rules.map((rule) => {
  const { patterns, excludePatterns, ...metadata } = rule;
  return {
    ...metadata,
    patterns: patterns.map(compileRegex),
    ...(excludePatterns ? { excludePatterns: excludePatterns.map(compileRegex) } : {}),
  };
});

const mergedRules = (overlay: readonly TextRule[]): TextRule[] => {
  const rules = new Map<string, TextRule>(BUILTIN_RULE_PACK.rules.map((rule) => [rule.id, rule]));
  for (const rule of overlay) rules.set(rule.id, rule);
  return [...rules.values()];
};

const containedFile = async (root: string, fileName: string): Promise<string> => {
  const candidate = await realpath(path.join(root, fileName));
  const prefix = root.endsWith(path.sep) ? root : `${root}${path.sep}`;
  if (!candidate.startsWith(prefix)) throw new Error('规则包文件越过清单目录。');
  return candidate;
};

const verifyPack = async (manifestPath: string, publicKey: string): Promise<VerifiedPack> => {
  const resolvedManifest = await realpath(manifestPath);
  const rawManifest = await readFile(resolvedManifest, 'utf8');
  const manifest = manifestSchema.parse(JSON.parse(rawManifest)) as RulePackManifest;
  if (!verify(null, canonicalRulePackManifest(manifest), publicKey, Buffer.from(manifest.signature, 'base64'))) {
    throw new Error('规则包签名无效。');
  }
  const packPath = await containedFile(path.dirname(resolvedManifest), manifest.packFile);
  const rawPack = await readFile(packPath, 'utf8');
  const digest = createHash('sha256').update(rawPack).digest('hex');
  if (digest !== manifest.packSha256) throw new Error('规则包完整性校验失败。');
  const pack = rulePackSchema.parse(JSON.parse(rawPack)) as SerializedRulePack;
  if (pack.id !== manifest.id || pack.version !== manifest.version) throw new Error('规则包与清单身份不一致。');
  compileRules(pack);
  return { manifest, pack, rawManifest, rawPack };
};

const rolloutSelected = (manifest: RulePackManifest, installationId: string): boolean => {
  if (manifest.rolloutPercent >= 100) return true;
  if (manifest.rolloutPercent <= 0) return false;
  const bucket = Number.parseInt(createHash('sha256').update(`${installationId}:${manifest.id}:${manifest.version}`).digest('hex').slice(0, 8), 16) % 100;
  return bucket < manifest.rolloutPercent;
};

const lastKnownGoodManifest = (dataDirectory: string): string =>
  path.join(dataDirectory, 'rule-packs', 'last-known-good', 'manifest.json');

const persistLastKnownGood = async (dataDirectory: string, verified: VerifiedPack): Promise<void> => {
  const directory = path.dirname(lastKnownGoodManifest(dataDirectory));
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const packTemporary = path.join(directory, 'rules.json.tmp');
  const manifestTemporary = path.join(directory, 'manifest.json.tmp');
  await writeFile(packTemporary, verified.rawPack, { mode: 0o600 });
  await rename(packTemporary, path.join(directory, 'rules.json'));
  await writeFile(manifestTemporary, verified.rawManifest, { mode: 0o600 });
  await rename(manifestTemporary, path.join(directory, 'manifest.json'));
};

const asLoaded = (
  verified: VerifiedPack,
  source: LoadedRulePack['source'],
  status: LoadedRulePack['status'] = 'completed',
  reason?: string,
): LoadedRulePack => ({
  id: verified.pack.id,
  version: verified.pack.version,
  rules: mergedRules(compileRules(verified.pack)),
  source,
  status,
  ...(reason ? { reason } : {}),
});

const builtin = (reason?: string): LoadedRulePack => ({
  id: BUILTIN_RULE_PACK.id,
  version: BUILTIN_RULE_PACK.version,
  rules: BUILTIN_RULE_PACK.rules,
  source: 'builtin',
  status: reason ? 'degraded' : 'completed',
  ...(reason ? { reason } : {}),
});

export async function loadRulePack(options: RulePackLoadOptions = {}): Promise<LoadedRulePack> {
  const publicKey = options.publicKey ?? RULE_PACK_SIGNING_PUBLIC_KEY;
  const dataDirectory = options.dataDirectory ?? process.env.AGENTSEC_DATA_DIR;
  const configuredManifest = options.manifestPath ?? process.env.AGENTSEC_RULE_PACK_MANIFEST;
  const channel = options.channel ?? (process.env.AGENTSEC_RULE_PACK_CHANNEL === 'beta' ? 'beta' : 'stable');
  const installationId = options.installationId ?? process.env.AGENTSEC_INSTALLATION_ID ?? dataDirectory ?? 'local-installation';
  let configuredFailure: string | undefined;

  if (configuredManifest) {
    try {
      const verified = await verifyPack(configuredManifest, publicKey);
      if (verified.manifest.channel !== channel) return builtin();
      if (!rolloutSelected(verified.manifest, installationId)) return builtin();
      if (dataDirectory) await persistLastKnownGood(dataDirectory, verified);
      return asLoaded(verified, 'signed');
    } catch (error) {
      configuredFailure = error instanceof Error ? error.message : '签名规则包加载失败。';
    }
  }

  if (dataDirectory) {
    try {
      const verified = await verifyPack(lastKnownGoodManifest(dataDirectory), publicKey);
      return asLoaded(
        verified,
        'last-known-good',
        configuredFailure ? 'degraded' : 'completed',
        configuredFailure ? `新规则包不可用，已回退到最近可信版本：${configuredFailure}` : undefined,
      );
    } catch {
      // A missing cache is normal for a fresh installation.
    }
  }
  return builtin(configuredFailure);
}
