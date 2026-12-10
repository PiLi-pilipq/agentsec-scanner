import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';

import type { AnalyzerStatus } from '../shared/contracts';
import type { StaticFindingDraft } from './advanced-static';

export interface DependencyCoordinate {
  ecosystem: 'npm' | 'PyPI';
  name: string;
  version: string;
  relativePath: string;
}

interface OsvVulnStub {
  id: string;
  summary?: string;
}

interface OsvCacheRecord {
  checkedAt: number;
  vulnIds: string[];
}

type OsvCacheMap = Record<string, OsvCacheRecord>;

export interface OsvScanOutcome {
  status: AnalyzerStatus;
  objectsDiscovered: number;
  objectsScanned: number;
  findings: StaticFindingDraft[];
  reason?: string;
}

const MAX_OSV_PACKAGES = 150;
const CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const SEMVER_CLEAN_RE = /^[~^=v\s]*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/;

interface OfflineCveAdvisory {
  ecosystem: 'npm' | 'PyPI';
  name: string;
  fixedVersion: string;
  id: string;
  severity: 'high' | 'medium' | 'low';
  summary: string;
}

const OFFLINE_CVE_ADVISORIES: readonly OfflineCveAdvisory[] = [
  { ecosystem: 'PyPI', name: 'jinja2', fixedVersion: '3.1.4', id: 'CVE-2024-34064', severity: 'medium', summary: 'Jinja2 xmlattr 过滤器存在 HTML 属性注入风险。' },
  { ecosystem: 'PyPI', name: 'requests', fixedVersion: '2.32.2', id: 'CVE-2024-35195', severity: 'medium', summary: 'Requests 复用会话时可能绕过 TLS 证书校验。' },
  { ecosystem: 'PyPI', name: 'urllib3', fixedVersion: '2.2.2', id: 'CVE-2024-37891', severity: 'medium', summary: 'urllib3 跨域重定向未剥离 Proxy-Authorization 凭据头。' },
  { ecosystem: 'PyPI', name: 'pyyaml', fixedVersion: '5.4', id: 'CVE-2020-14343', severity: 'high', summary: 'PyYAML full_load 存在反序列化任意代码执行漏洞。' },
  { ecosystem: 'PyPI', name: 'langchain-core', fixedVersion: '0.2.38', id: 'CVE-2024-46946', severity: 'high', summary: 'langchain-core 存在序列化注入与路径越界风险。' },
  { ecosystem: 'npm', name: 'lodash', fixedVersion: '4.17.21', id: 'CVE-2021-23337', severity: 'high', summary: 'lodash template 函数存在命令注入及原型污染漏洞。' },
  { ecosystem: 'npm', name: 'axios', fixedVersion: '1.7.4', id: 'CVE-2024-39338', severity: 'high', summary: 'axios 存在 SSRF 与凭据泄露风险。' },
  { ecosystem: 'npm', name: 'minimist', fixedVersion: '1.2.6', id: 'CVE-2021-44906', severity: 'high', summary: 'minimist 参数解析存在原型污染漏洞。' },
  { ecosystem: 'npm', name: 'jsonwebtoken', fixedVersion: '9.0.0', id: 'CVE-2022-23529', severity: 'high', summary: 'jsonwebtoken 密钥解析存在远程代码执行风险。' },
];

const compareVersions = (left: string, right: string): number => {
  const parts = (value: string): number[] =>
    value.split(/[-+]/)[0]!.split('.').map((segment) => Number.parseInt(segment, 10) || 0);
  const a = parts(left);
  const b = parts(right);
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    const diff = (a[i] ?? 0) - (b[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
};

const matchOfflineAdvisories = (coord: DependencyCoordinate): OfflineCveAdvisory[] =>
  OFFLINE_CVE_ADVISORIES.filter((item) =>
    item.ecosystem === coord.ecosystem
    && item.name === coord.name.toLowerCase()
    && compareVersions(coord.version, item.fixedVersion) < 0,
  );

export function extractDependenciesFromManifests(
  manifests: ReadonlyArray<{ relativePath: string; content: string }>,
): DependencyCoordinate[] {
  const seen = new Set<string>();
  const coords: DependencyCoordinate[] = [];

  const pushCoord = (ecosystem: 'npm' | 'PyPI', name: string, version: string, relativePath: string): void => {
    if (coords.length >= MAX_OSV_PACKAGES) return;
    const cleanName = name.trim();
    const cleanVersion = version.trim();
    if (!cleanName || !cleanVersion) return;
    const key = `${ecosystem}:${cleanName.toLowerCase()}@${cleanVersion}`;
    if (seen.has(key)) return;
    seen.add(key);
    coords.push({ ecosystem, name: cleanName, version: cleanVersion, relativePath });
  };

  for (const { relativePath, content } of manifests) {
    if (coords.length >= MAX_OSV_PACKAGES) break;
    const base = path.posix.basename(relativePath).toLowerCase();

    if (base === 'package-lock.json') {
      try {
        const lock = JSON.parse(content) as { packages?: Record<string, { version?: string }> };
        for (const [pkgPath, meta] of Object.entries(lock.packages ?? {})) {
          if (!pkgPath || !meta?.version) continue;
          const marker = 'node_modules/';
          const lastIdx = pkgPath.lastIndexOf(marker);
          if (lastIdx < 0) continue;
          const pkgName = pkgPath.slice(lastIdx + marker.length);
          if (pkgName && !pkgName.includes('node_modules')) {
            pushCoord('npm', pkgName, String(meta.version), relativePath);
          }
        }
      } catch {
        // Ignore invalid lockfile.
      }
    } else if (base === 'package.json') {
      try {
        const pkg = JSON.parse(content) as Record<string, unknown>;
        for (const section of ['dependencies', 'devDependencies', 'optionalDependencies'] as const) {
          const map = pkg[section];
          if (!map || typeof map !== 'object') continue;
          for (const [depName, rawSpec] of Object.entries(map as Record<string, unknown>)) {
            const match = SEMVER_CLEAN_RE.exec(String(rawSpec ?? '').trim());
            if (match?.[1]) pushCoord('npm', depName, match[1], relativePath);
          }
        }
      } catch {
        // Ignore invalid package.json.
      }
    } else if (base === 'requirements.txt') {
      for (const rawLine of content.split(/\r?\n/)) {
        const line = rawLine.split('#')[0]?.trim() ?? '';
        if (!line || line.startsWith('-')) continue;
        const match = /^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|~=)\s*([0-9][0-9A-Za-z_.*+-]*)/.exec(line);
        if (match?.[1] && match[2] && !match[2].includes('*')) {
          pushCoord('PyPI', match[1], match[2], relativePath);
        }
      }
    } else if (base === 'pyproject.toml') {
      const depRe = /["']([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*(?:==|~=)\s*([0-9][0-9A-Za-z_.+-]*)["']/g;
      for (const match of content.matchAll(depRe)) {
        if (match[1] && match[2] && !match[2].includes('*')) {
          pushCoord('PyPI', match[1], match[2], relativePath);
        }
      }
    } else if (base === 'uv.lock' || base === 'poetry.lock') {
      const blocks = content.split(/^\[\[package\]\]/m).slice(1);
      for (const block of blocks) {
        const nameMatch = /^\s*name\s*=\s*["']([^"']+)["']/m.exec(block);
        const verMatch = /^\s*version\s*=\s*["']([^"']+)["']/m.exec(block);
        if (nameMatch?.[1] && verMatch?.[1]) {
          pushCoord('PyPI', nameMatch[1], verMatch[1], relativePath);
        }
      }
    }
  }

  return coords;
}

const cacheKey = (coord: DependencyCoordinate): string =>
  `${coord.ecosystem}:${coord.name.toLowerCase()}@${coord.version}`;

async function loadCache(dataDirectory?: string): Promise<OsvCacheMap> {
  if (!dataDirectory) return {};
  try {
    return JSON.parse(await readFile(path.join(dataDirectory, 'osv-cache.json'), 'utf8')) as OsvCacheMap;
  } catch {
    return {};
  }
}

async function saveCache(dataDirectory: string | undefined, cache: OsvCacheMap): Promise<void> {
  if (!dataDirectory) return;
  try {
    await mkdir(dataDirectory, { recursive: true, mode: 0o700 });
    const target = path.join(dataDirectory, 'osv-cache.json');
    const tmp = `${target}.tmp`;
    await writeFile(tmp, JSON.stringify(cache, null, 2), { mode: 0o600 });
    await rename(tmp, target);
  } catch {
    // Non-fatal cache write failure.
  }
}

export async function runOsvSupplyChainScan(
  manifests: ReadonlyArray<{ relativePath: string; content: string }>,
  options: {
    enabled?: boolean;
    dataDirectory?: string;
    fetchImpl?: typeof fetch;
  } = {},
): Promise<OsvScanOutcome> {
  const packages = extractDependenciesFromManifests(manifests);
  if (!options.enabled) {
    return {
      status: 'skipped',
      objectsDiscovered: packages.length,
      objectsScanned: 0,
      findings: [],
      reason: '默认离线模式未开启 OSV.dev 联网依赖漏洞查询',
    };
  }

  if (packages.length === 0) {
    return {
      status: 'completed',
      objectsDiscovered: 0,
      objectsScanned: 0,
      findings: [],
    };
  }

  const now = Date.now();
  const cache = await loadCache(options.dataDirectory);
  const uncached: DependencyCoordinate[] = [];

  for (const coord of packages) {
    const entry = cache[cacheKey(coord)];
    if (!entry || now - entry.checkedAt > CACHE_TTL_MS) {
      uncached.push(coord);
    }
  }

  if (uncached.length > 0) {
    const doFetch = options.fetchImpl ?? globalThis.fetch;
    try {
      const response = await doFetch('https://api.osv.dev/v1/querybatch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          queries: uncached.map((coord) => ({
            package: { name: coord.name, ecosystem: coord.ecosystem },
            version: coord.version,
          })),
        }),
        signal: AbortSignal.timeout(8_000),
      });
      if (!response.ok) {
        throw new Error(`OSV.dev 返回状态码 ${response.status}`);
      }
      const payload = (await response.json()) as { results?: Array<{ vulns?: OsvVulnStub[] }> };
      const results = payload.results ?? [];
      uncached.forEach((coord, idx) => {
        const vulns = results[idx]?.vulns ?? [];
        cache[cacheKey(coord)] = {
          checkedAt: now,
          vulnIds: vulns.map((v) => String(v.id)).filter(Boolean),
        };
      });
      await saveCache(options.dataDirectory, cache);
    } catch (error) {
      const cachedFindings = buildFindingsFromCache(packages, cache);
      const cachedKeys = new Set(cachedFindings.map((f) => `${f.relativePath}:${f.selector}`));
      const fallbackFindings: StaticFindingDraft[] = [];
      for (const coord of uncached) {
        const advisories = matchOfflineAdvisories(coord);
        if (advisories.length === 0) continue;
        const selector = `${coord.ecosystem}:${coord.name}@${coord.version}`;
        if (cachedKeys.has(`${coord.relativePath}:${selector}`)) continue;
        const first = advisories[0]!;
        const ids = advisories.map((item) => item.id).join('、');
        fallbackFindings.push({
          ruleId: 'SUPPLY_CHAIN_OSV_VULNERABILITY',
          severity: advisories.some((item) => item.severity === 'high') ? 'high' : 'medium',
          category: 'skill',
          title: `扩展第三方依赖 ${coord.name}@${coord.version} 命中内置高危 CVE（${ids}）`,
          explanation: `${first.summary}（OSV.dev 离线降级，使用内置离线高危 CVE 规则检出）`,
          recommendation: `升级 ${coord.name} 至 ${first.fixedVersion} 或更高安全版本，并更新锁文件后复扫。`,
          relativePath: coord.relativePath,
          selector,
          summary: `离线回退规则命中 ${ids}（建议升级至 >= ${first.fixedVersion}）。`,
          fixability: 'manual',
        });
      }
      return {
        status: 'degraded',
        objectsDiscovered: packages.length,
        objectsScanned: packages.length,
        findings: [...cachedFindings, ...fallbackFindings],
        reason: `OSV.dev 漏洞库查询未完成，已自动回退内置离线高危 CVE 检查：${error instanceof Error ? error.message : '网络不可用'}`,
      };
    }
  }

  return {
    status: 'completed',
    objectsDiscovered: packages.length,
    objectsScanned: packages.length,
    findings: buildFindingsFromCache(packages, cache),
  };
}

function buildFindingsFromCache(
  packages: readonly DependencyCoordinate[],
  cache: OsvCacheMap,
): StaticFindingDraft[] {
  const findings: StaticFindingDraft[] = [];
  for (const coord of packages) {
    const entry = cache[cacheKey(coord)];
    if (!entry || entry.vulnIds.length === 0) continue;
    const previewIds = entry.vulnIds.slice(0, 5).join('、');
    const hasCveOrGhsa = entry.vulnIds.some((id) => id.startsWith('CVE-') || id.startsWith('GHSA-') || id.startsWith('PYSEC-'));
    findings.push({
      ruleId: 'SUPPLY_CHAIN_OSV_VULNERABILITY',
      severity: hasCveOrGhsa ? 'high' : 'medium',
      category: 'skill',
      title: `扩展第三方依赖 ${coord.name}@${coord.version} 命中已知公开漏洞`,
      explanation: `OSV.dev 漏洞库显示 ${coord.ecosystem} 包 ${coord.name}@${coord.version} 存在 ${entry.vulnIds.length} 个公开安全公告（如 ${previewIds}）。`,
      recommendation: `升级 ${coord.name} 到已修复该漏洞的安全版本，或停用依赖该组件的 Skill / MCP 服务。`,
      relativePath: coord.relativePath,
      selector: `${coord.ecosystem}:${coord.name}@${coord.version}`,
      summary: `OSV.dev 命中 ${entry.vulnIds.length} 个漏洞编号：${previewIds}。`,
      fixability: 'manual',
    });
  }
  return findings;
}
