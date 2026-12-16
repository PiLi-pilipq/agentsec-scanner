import { existsSync } from 'node:fs';
import { mkdir, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(scriptDir, '..');
const targetDir = path.join(repoRoot, 'models', 'prompt-injection-onnx');
const hfBase = (process.env.HF_ENDPOINT || 'https://huggingface.co').replace(/\/+$/, '');
const repoId = 'testsavantai/prompt-injection-defender-small-v0-onnx';

const FILES = [
  'config.json',
  'tokenizer.json',
  'tokenizer_config.json',
  'special_tokens_map.json',
  'model.onnx',
];

await mkdir(targetDir, { recursive: true });

for (const filename of FILES) {
  const dest = path.join(targetDir, filename);
  if (existsSync(dest)) {
    console.log(`[skip] ${filename} already exists.`);
    continue;
  }
  const url = `${hfBase}/${repoId}/resolve/main/${filename}`;
  console.log(`[download] ${url}`);
  const response = await fetch(url, { redirect: 'follow' });
  if (!response.ok) {
    throw new Error(`Failed to download ${filename} (HTTP ${response.status}). You can set HF_ENDPOINT=https://hf-mirror.com and retry.`);
  }
  const buffer = Buffer.from(await response.arrayBuffer());
  const tmpPath = `${dest}.tmp`;
  await writeFile(tmpPath, buffer);
  await rename(tmpPath, dest);
  const mb = (buffer.byteLength / (1024 * 1024)).toFixed(2);
  console.log(`[ok] ${filename} (${mb} MB)`);
}

console.log(`Offline ONNX prompt-injection model ready at: ${targetDir}`);
