import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      '@': path.resolve(__dirname, 'src'),
    },
  },
  test: {
    environment: 'node',
    testTimeout: 20000,
    teardownTimeout: 3000,
    setupFiles: ['./vitest.setup.ts'],
    include: ['src/server/__tests__/**/*.test.ts', 'src/lib/__tests__/**/*.test.ts', 'src/components/**/__tests__/**/*.test.ts'],
  },
});
