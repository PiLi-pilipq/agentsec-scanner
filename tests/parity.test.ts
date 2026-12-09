import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterEach, describe, expect, it } from 'vitest';

import type { InternalTarget } from '../src/worker/discovery';
import { scanTarget } from '../src/worker/scanner';

interface ParityCase {
  id: string;
  files: Record<string, string>;
  expectedRuleIds: string[];
}

const corpusPath = fileURLToPath(new URL('../fixtures/parity/legacy-core.json', import.meta.url));
const corpus = JSON.parse(await readFile(corpusPath, 'utf8')) as { source: string; cases: ParityCase[] };
const temporaryDirectories: string[] = [];

afterEach(async () => {
  await Promise.all(temporaryDirectories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

describe('legacy-to-local semantic parity corpus', () => {
  for (const parityCase of corpus.cases) {
    it(`retains core findings for ${parityCase.id}`, async () => {
      const root = await mkdtemp(path.join(tmpdir(), `agentsec-${parityCase.id}-`));
      temporaryDirectories.push(root);
      for (const [relativePath, content] of Object.entries(parityCase.files)) {
        const absolutePath = path.join(root, relativePath);
        await mkdir(path.dirname(absolutePath), { recursive: true });
        await writeFile(absolutePath, content);
      }
      const target: InternalTarget = {
        rootPath: root,
        summary: { id: parityCase.id, name: parityCase.id, kind: 'Local Agent', status: 'ready' },
      };

      const result = await scanTarget(target, () => undefined);
      const actualRuleIds = result.findings.map((finding) => finding.ruleId);
      expect(actualRuleIds).toEqual(expect.arrayContaining(parityCase.expectedRuleIds));
    });
  }
});
