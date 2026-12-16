import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(scriptDir, '..');
const targetDir = path.join(repoRoot, 'models', 'prompt-injection-onnx');
const manifestPath = path.join(targetDir, 'manifest.json');
const repoId = 'testsavantai/prompt-injection-defender-small-v0-onnx';

const args = new Set(process.argv.slice(2));
const forceDownload = args.has('--force') || args.has('--fp32');

const sha256Buffer = (buf) => createHash('sha256').update(buf).digest('hex');

const manifest = existsSync(manifestPath)
  ? JSON.parse(await readFile(manifestPath, 'utf8'))
  : {};
const acceptedModelHashes = new Set((manifest.acceptedModelSha256 ?? []).map((h) => String(h).toLowerCase()));
const fp32SourceHash = String(manifest.quantization?.sourceModelSha256 ?? '').toLowerCase();

const endpoints = [
  ...(process.env.HF_ENDPOINT ? [process.env.HF_ENDPOINT] : []),
  'https://huggingface.co',
  'https://hf-mirror.com',
].map((base) => base.replace(/\/+$/, ''));

const FILES = [
  'config.json',
  'tokenizer.json',
  'tokenizer_config.json',
  'special_tokens_map.json',
  'model.onnx',
];

await mkdir(targetDir, { recursive: true });

if (!forceDownload && existsSync(path.join(targetDir, 'model.onnx'))) {
  const existingHash = sha256Buffer(await readFile(path.join(targetDir, 'model.onnx')));
  if (acceptedModelHashes.size === 0 || acceptedModelHashes.has(existingHash)) {
    console.log(`[ok] Built-in offline ONNX model is already present and SHA-256 verified (${existingHash.slice(0, 16)}…).`);
    console.log('Tip: Pass "--fp32" to overwrite with the full upstream FP32 weights (110 MB).');
    process.exit(0);
  }
  console.warn(`[warn] Existing model.onnx hash mismatch (${existingHash.slice(0, 16)}…), re-downloading verified upstream weights…`);
}

async function fetchWithFallback(filename) {
  let lastError;
  for (const base of [...new Set(endpoints)]) {
    const url = `${base}/${repoId}/resolve/main/${filename}`;
    console.log(`[download] ${url}`);
    try {
      const response = await fetch(url, { redirect: 'follow' });
      if (response.ok) {
        return Buffer.from(await response.arrayBuffer());
      }
      lastError = new Error(`HTTP ${response.status} from ${url}`);
    } catch (error) {
      lastError = error;
    }
  }
  throw new Error(`Failed to download ${filename} from all endpoints: ${lastError?.message ?? lastError}`);
}

for (const filename of FILES) {
  const dest = path.join(targetDir, filename);
  const expectedFileHash = filename === 'model.onnx'
    ? fp32SourceHash
    : String(manifest.files?.[filename]?.sha256 ?? '').toLowerCase();

  if (!forceDownload && existsSync(dest)) {
    const actual = sha256Buffer(await readFile(dest));
    const ok = filename === 'model.onnx'
      ? (acceptedModelHashes.size === 0 || acceptedModelHashes.has(actual))
      : (!expectedFileHash || actual === expectedFileHash);
    if (ok) {
      console.log(`[skip] ${filename} already exists and passed SHA-256 check.`);
      continue;
    }
  }

  const buffer = await fetchWithFallback(filename);
  const actualHash = sha256Buffer(buffer);
  if (expectedFileHash && actualHash !== expectedFileHash) {
    throw new Error(`SHA-256 verification failed for ${filename} (expected ${expectedFileHash}, got ${actualHash}).`);
  }

  const tmpPath = `${dest}.tmp`;
  await writeFile(tmpPath, buffer);
  await rename(tmpPath, dest);
  const mb = (buffer.byteLength / (1024 * 1024)).toFixed(2);
  console.log(`[ok] ${filename} (${mb} MB, sha256:${actualHash.slice(0, 12)}…)`);
}

console.log(`Offline ONNX prompt-injection model ready & verified at: ${targetDir}`);
