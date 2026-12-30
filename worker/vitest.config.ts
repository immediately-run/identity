// vitest.config.ts — the tests run in the Workers runtime, against the Worker itself. Every key is
// made here for this run, so no deployment can ever trust one of them.
import { cloudflareTest } from '@cloudflare/vitest-plugin';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { Response } from 'miniflare';
import { defineConfig } from 'vitest/config';

function pair() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return { secret: JSON.stringify(privateKey.export({ format: 'jwk' })), public: publicKey.export({ format: 'jwk' }) };
}
const secret = () => randomBytes(32).toString('base64url');
const callers = ['backend', 'space-service', 'analysis', 'api', 'importer'] as const;
const keys = Object.fromEntries(callers.map((c) => [c, pair()]));
const service = pair();
const owner = generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' });
const sshString = (b: Buffer) => Buffer.concat([Buffer.from([0, 0, 0, b.length]), b]);
const ownerLine = `ssh-ed25519 ${Buffer.concat([sshString(Buffer.from('ssh-ed25519')), sshString(Buffer.from(owner.x!, 'base64url'))]).toString('base64')} owner`;
const access = generateKeyPairSync('rsa', { modulusLength: 2048 });

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: './wrangler.toml' },
      miniflare: {
        // Where the runtime's own `fetch` ends up. Most tests replace it.
        outboundService: () => new Response(null, { status: 302, headers: { Location: 'https://elsewhere.test/' } }),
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
          OWNER_KEYS: [ownerLine],
          TEST_OWNER_SECRET: JSON.stringify(owner),
          ACCESS: { issuer: 'https://team.access.test', audience: 'access-app', emails: ['owner@example.com'], keys: [{ ...access.publicKey.export({ format: 'jwk' }), kid: 'k1' }] },
          TEST_ACCESS_SECRET: JSON.stringify(access.privateKey.export({ format: 'jwk' })),
          TURNSTILE_SECRET: 'turnstile-secret',
        },
      },
    }),
  ],
  test: { include: ['test/**/*.test.ts'] },
});
