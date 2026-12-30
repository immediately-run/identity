// vitest.config.ts — every test runs twice, in Node and in the Workers runtime, because both load
// this library and their WebCrypto isn't the same code.
import { cloudflareTest } from '@cloudflare/vitest-plugin';
import { defineConfig } from 'vitest/config';

const include = ['test/**/*.test.ts'];
export default defineConfig({
  test: {
    projects: [
      { test: { name: 'node', environment: 'node', include } },
      {
        plugins: [cloudflareTest({ miniflare: { compatibilityDate: '2026-11-01' } })],
        // This one loads the built package, which needs Node.
        test: { name: 'workers', include, exclude: ['test/package.test.ts'] },
      },
    ],
  },
});
