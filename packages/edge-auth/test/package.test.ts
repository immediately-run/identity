// The package as its users load it: by `import` in a Worker or Node, by `require` in the backend.
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { beforeAll, expect, it } from 'vitest';
import * as source from '../src/index.js';

const here = fileURLToPath(new URL('..', import.meta.url));
beforeAll(() => execFileSync(process.execPath, ['build.mjs'], { cwd: here, stdio: 'inherit' }), 60_000);

it('has the same exports in both formats', async () => {
  const cjs = createRequire(import.meta.url)('@immediately-run/edge-auth') as object;
  const esm = (await import('@immediately-run/edge-auth' as string)) as object;
  const names = Object.keys(source).sort();
  expect(Object.keys(cjs).sort()).toEqual(names);
  expect(Object.keys(esm).sort()).toEqual(names);
});
