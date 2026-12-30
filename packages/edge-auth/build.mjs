// build.mjs — one source, two module formats. Workers and ESM Node load dist/esm; the backend is
// CommonJS with classic resolution and loads dist/cjs. The code is the same and uses only
// WebCrypto, so neither build has anything of its own to get wrong.
import { execFileSync } from 'node:child_process';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('.', import.meta.url));
const tsc = createRequire(import.meta.url).resolve('typescript/bin/tsc');
rmSync(`${here}dist`, { recursive: true, force: true });
for (const [dir, type, extra] of [
  ['esm', 'module', []],
  ['cjs', 'commonjs', ['--module', 'commonjs', '--moduleResolution', 'node10', '--ignoreDeprecations', '5.0']],
]) {
  mkdirSync(`${here}dist/${dir}`, { recursive: true });
  writeFileSync(`${here}dist/${dir}/package.json`, `${JSON.stringify({ type })}\n`);
  execFileSync(process.execPath, [tsc, '-p', here, '--outDir', `${here}dist/${dir}`, ...extra], { stdio: 'inherit' });
}
