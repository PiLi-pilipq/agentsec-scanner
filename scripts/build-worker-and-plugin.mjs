import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'vite';

const projectRoot = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(projectRoot, '..');

// Generate an ephemeral in-memory Ed25519 signing keypair for this build.
// The private key never touches disk or git; its public key is compiled into worker.cjs,
// binding worker.cjs and deep-plugin/manifest.json + deep-analyzer.cjs cryptographically.
const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

process.env.AGENTSEC_EPHEMERAL_ANALYZER_PUBKEY = publicKeyPem;

await build({
  root: repoRoot,
  configFile: path.join(repoRoot, 'vite.worker.config.mts'),
});

await build({
  root: repoRoot,
  configFile: path.join(repoRoot, 'vite.deep-plugin.config.mts'),
});

const pluginDir = path.join(repoRoot, 'dist-worker', 'deep-plugin');
const entrypointFile = path.join(pluginDir, 'deep-analyzer.cjs');
const entrypointSha256 = createHash('sha256').update(await readFile(entrypointFile)).digest('hex');

const unsignedManifest = {
  schemaVersion: 'agentsec.analyzer.v1',
  id: 'agentsec.builtin.deep-yara-ast',
  version: '0.2.1',
  runtime: 'node',
  entrypoint: 'deep-analyzer.cjs',
  entrypointSha256,
  capabilities: [
    'skill-yara',
    'skill-ast',
    'skill-dataflow',
    'skill-archive',
    'mcp-yara',
    'mcp-behavioral',
  ],
  timeoutMs: 60_000,
};

const canonicalBytes = Buffer.from(JSON.stringify(unsignedManifest), 'utf8');
const signature = sign(null, canonicalBytes, privateKey).toString('base64');

await writeFile(
  path.join(pluginDir, 'manifest.json'),
  JSON.stringify({ ...unsignedManifest, signature }, null, 2),
  'utf8',
);

console.log(`Signed built-in deep analyzer plugin (${entrypointSha256.slice(0, 16)}…).`);
