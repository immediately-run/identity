// vitest.config.ts — the tests run in the Workers runtime, against the Worker itself. Every key is
// made here for this run, so no deployment can ever trust one of them.
import { cloudflareTest } from '@cloudflare/vitest-plugin';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { defineConfig } from 'vitest/config';

function pair() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return { secret: JSON.stringify(privateKey.export({ format: 'jwk' })), public: publicKey.export({ format: 'jwk' }) };
}
const secret = () => randomBytes(32).toString('base64url');
const callers = ['backend', 'space-service', 'analysis', 'api'] as const;
const keys = Object.fromEntries(callers.map((c) => [c, pair()]));
const service = pair();

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: './wrangler.toml' },
      miniflare: {
        // Only for the tests: the ported ones use node:assert and node:crypto.
        compatibilityFlags: ['nodejs_compat', 'global_fetch_strictly_public'],
        bindings: {
          USER_SIGNING_KEY: pair().secret,
          SERVICE_SIGNING_KEY: service.secret,
          IDENTITY_CALL_KEY: secret(),
          SESSION_MAC_KEY: secret(),
          AUTH_STATE_SECRET: secret(),
          GITHUB_CLIENT_ID: 'github-client',
          GITHUB_CLIENT_SECRET: 'github-secret',
          GOOGLE_CLIENT_ID: 'google-client',
          GOOGLE_CLIENT_SECRET: 'google-secret',
          CALLER_KEYS: Object.fromEntries(callers.map((c) => [c, [keys[c]!.public]])),
          TEST_CALLER_SECRETS: Object.fromEntries(callers.map((c) => [c, keys[c]!.secret])),
          TEST_SERVICE_PUBLIC: service.public,
        },
      },
    }),
  ],
  test: { include: ['test/**/*.test.ts'] },
});
