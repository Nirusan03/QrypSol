import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  // The editor provides this module, so the tests bring a small stand-in.
  resolve: { alias: { vscode: fileURLToPath(new URL('./tests/vscode.ts', import.meta.url)) } },
  test: { include: ['tests/**/*.test.ts'] },
});
