import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

const projectRoot = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  ssr: {
    noExternal: ['web-tree-sitter'],
  },
  build: {
    ssr: path.resolve(projectRoot, 'src/deep-analyzer/index.ts'),
    target: 'node22',
    outDir: 'dist-worker/deep-plugin',
    emptyOutDir: true,
    sourcemap: false,
    minify: false,
    rollupOptions: {
      external: [/^node:/, 'onnxruntime-node'],
      output: {
        format: 'cjs',
        entryFileNames: 'deep-analyzer.cjs',
      },
    },
  },
});
