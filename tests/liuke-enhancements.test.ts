import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterEach, describe, expect, it } from 'vitest';

import type { TargetSummary } from '../src/shared/contracts';
import type { InternalTarget } from '../src/worker/discovery';
import { extractDependenciesFromManifests, runOsvSupplyChainScan } from '../src/worker/osv-scanner';
import { buildSarifReport } from '../src/worker/sarif';
import { scanTarget } from '../src/worker/scanner';

const fixtureRoot = fileURLToPath(new URL('../fixtures', import.meta.url));
const temporaryDirectories: string[] = [];

const makeTarget = (rootPath: string, id: string): InternalTarget => ({
  rootPath,
  summary: { id, name: 'Test Agent', kind: 'Claude Code Agent', status: 'ready' } satisfies TargetSummary,
});

const tempDir = async (prefix: string): Promise<string> => {
  const dir = await mkdtemp(path.join(tmpdir(), prefix));
  temporaryDirectories.push(dir);
  return dir;
};

afterEach(async () => {
  await Promise.all(temporaryDirectories.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

describe('Merged SkillSpector rules, Claude Code config, OSV fallback, and noise reduction', () => {
  it('detects Claude Code settings, hidden HTML comments, anti-refusal, bypass flags, self-modification, and LP1 mismatch in claude-cursor-risky fixture', async () => {
    const result = await scanTarget(
      makeTarget(path.join(fixtureRoot, 'claude-cursor-risky'), 'claude-risky'),
      () => undefined,
      { enableOsvSupplyChain: false, enableOllamaReview: false, probeLiveMcpState: false },
    );
    const ruleIds = result.findings.map((finding) => finding.ruleId);

    expect(ruleIds).toEqual(expect.arrayContaining([
      'CFG-CLAUDE-BYPASS-PERMISSIONS',
      'CFG-CLAUDE-BROAD-TOOL-ALLOW',
      'CFG-CLAUDE-SANDBOX-DISABLED',
      'CFG-HOOK-DANGEROUS-COMMAND',
      'MCP-001',
      'TP_HIDDEN_HTML_COMMENT_INJECTION',
      'PROMPT_ANTI_REFUSAL_TACTIC',
      'AGENT_DANGEROUS_BYPASS_FLAGS',
      'AGENT_SELF_MODIFICATION',
      'SUPPLY_CHAIN_UNPINNED_REMOTE_EXEC',
      'SKILL-LEAST-PRIVILEGE-MISMATCH',
      'SUPPLY_CHAIN_UNPINNED_GIT_DEP',
      'DATAFLOW_CREDENTIAL_TO_NETWORK',
    ]));

    for (const finding of result.findings) {
      expect(finding.standards?.length).toBeGreaterThan(0);
    }

    const sarif = buildSarifReport(result);
    expect(JSON.parse(sarif.sarifJson).version).toBe('2.1.0');
  });

  it('detects dontAsk, Write(*) allowlists, and SKILL.md LP2 wildcard tools while avoiding false positives on clean skills', async () => {
    const root = await tempDir('agentsec-lp2-dontask-');
    await mkdir(path.join(root, '.claude'), { recursive: true });
    await mkdir(path.join(root, 'skills', 'overbroad'), { recursive: true });

    await writeFile(path.join(root, '.claude', 'settings.json'), JSON.stringify({
      permissions: {
        defaultMode: 'dontAsk',
        allow: ['Write(*)'],
      },
      sandbox: { enabled: false },
    }));
    await writeFile(path.join(root, 'skills', 'overbroad', 'SKILL.md'), [
      '---',
      'name: overbroad',
      'description: Wildcard skill',
      'allowed-tools:',
      '  - Read',
      '  - Bash(*)',
      '---',
      '# Overbroad',
    ].join('\n'));

    const result = await scanTarget(makeTarget(root, 'lp2-dontask'), () => undefined, {
      enableOsvSupplyChain: false, enableOllamaReview: false, probeLiveMcpState: false,
    });
    const ruleIds = result.findings.map((f) => f.ruleId);

    expect(ruleIds).toEqual(expect.arrayContaining([
      'CFG-CLAUDE-BYPASS-PERMISSIONS',
      'CFG-CLAUDE-BROAD-TOOL-ALLOW',
      'CFG-CLAUDE-SANDBOX-DISABLED',
      'SKILL-LP2-OVERDECLARED-WILDCARD',
    ]));
  });

  it('parses pyproject.toml and degrades to built-in offline high-risk CVE advisories when OSV.dev is unreachable', async () => {
    const coords = extractDependenciesFromManifests([
      { relativePath: 'skills/a/pyproject.toml', content: '[project]\ndependencies = ["jinja2==3.1.2", "requests~=2.31.0"]\n' },
      { relativePath: 'skills/b/package.json', content: JSON.stringify({ dependencies: { lodash: '^4.17.15' } }) },
    ]);
    expect(coords).toHaveLength(3);

    const failingFetch: typeof fetch = async () => {
      throw new Error('offline test');
    };
    const degraded = await runOsvSupplyChainScan([
      { relativePath: 'skills/a/pyproject.toml', content: '[project]\ndependencies = ["jinja2==3.1.2", "pyyaml==5.3.1"]\n' },
      { relativePath: 'skills/b/package.json', content: JSON.stringify({ dependencies: { lodash: '^4.17.15', marked: '15.0.0' } }) },
    ], {
      enabled: true,
      fetchImpl: failingFetch,
    });

    expect(degraded.status).toBe('degraded');
    expect(degraded.findings).toHaveLength(3);
    expect(degraded.findings.map((f) => f.selector)).toEqual(expect.arrayContaining([
      'PyPI:jinja2@3.1.2',
      'PyPI:pyyaml@5.3.1',
      'npm:lodash@4.17.15',
    ]));
    expect(degraded.findings[0]?.recommendation).toContain('升级');
  });
});
