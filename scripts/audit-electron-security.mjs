import { readFile } from 'node:fs/promises';

const main = await readFile(new URL('../src/main/main.ts', import.meta.url), 'utf8');
const preload = await readFile(new URL('../src/preload/preload.ts', import.meta.url), 'utf8');
const html = await readFile(new URL('../index.html', import.meta.url), 'utf8');
const packageJson = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
const rendererConfig = await readFile(new URL('../vite.renderer.config.mts', import.meta.url), 'utf8');
const workerConfig = await readFile(new URL('../vite.worker.config.mts', import.meta.url), 'utf8');

const required = [
  [main.includes('contextIsolation: true'), 'contextIsolation must remain enabled'],
  [main.includes('nodeIntegration: false'), 'nodeIntegration must remain disabled'],
  [main.includes('sandbox: true'), 'renderer sandbox must remain enabled'],
  [main.includes("setWindowOpenHandler"), 'new-window requests must be intercepted'],
  [preload.includes('contextBridge.exposeInMainWorld'), 'preload must expose a narrow bridge'],
  [!preload.includes('ipcRenderer.send('), 'preload must not expose generic send behavior'],
  [html.includes('Content-Security-Policy'), 'renderer must define a CSP'],
  [packageJson.type !== 'module' || packageJson.main.endsWith('.cjs'), 'packaged CommonJS main must not be loaded as ESM'],
  [!rendererConfig.includes('outDir:'), 'Forge must control the renderer output directory'],
  [/noExternal:\s*\[[^\]]*'zod'/.test(workerConfig), 'worker runtime dependencies must be bundled into the sidecar'],
];

const failures = required.filter(([passed]) => !passed).map(([, message]) => message);
if (failures.length > 0) {
  console.error(`Electron security audit failed:\n- ${failures.join('\n- ')}`);
  process.exitCode = 1;
} else {
  console.log(`Electron security audit passed (${required.length} checks).`);
}
