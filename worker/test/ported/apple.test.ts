// Ported from the backend's tests of the same module.
import { afterEach, beforeEach, test } from 'vitest';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import { __resetAppleKeyCache, AppleProvider } from '../../src/providers/apple';
import { AuthError, IdentityProvider } from '../../src/providers/types';

const REDIRECTS = ['https://immediately.run/auth/apple/callback'] as const;
const REGISTRATION = { clientId: 'run.immediately.signin', teamId: 'TEAM123456', keyId: 'KEY1234567' };
const NONCE = 'state-nonce';

// Real keys: the point of these tests is that the signatures verify, which a stubbed
// crypto layer would assert vacuously.
const team = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const P8 = team.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const apple = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const stranger = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwks = (kid: string, key = apple.publicKey) => ({
  keys: [{ ...key.export({ format: 'jwk' }), kid, alg: 'RS256' }],
});

const segment = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
const goodClaims = () => ({
  iss: 'https://appleid.apple.com',
  aud: REGISTRATION.clientId,
  exp: Math.floor(Date.now() / 1000) + 600,
  sub: '001999.abcdef.0123',
  nonce: NONCE,
  nonce_supported: true,
});
const idToken = (
  claims: Record<string, unknown> = {},
  { header = {}, key = apple.privateKey }: { header?: Record<string, unknown>; key?: crypto.KeyObject } = {},
) => {
  const input = `${segment({ alg: 'RS256', kid: 'K1', ...header })}.${segment({ ...goodClaims(), ...claims })}`;
  return `${input}.${crypto.sign('RSA-SHA256', Buffer.from(input), key).toString('base64url')}`;
};

let calls: Array<{ url: string; init?: RequestInit | undefined }>;
const realFetch = globalThis.fetch;
function stubFetch(handler: (url: string) => Response) {
  globalThis.fetch = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    calls.push({ url: String(input), init });
    return handler(String(input));
  }) as typeof fetch;
}
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

beforeEach(() => {
  calls = [];
  __resetAppleKeyCache();
});
afterEach(() => {
  globalThis.fetch = realFetch;
});

const provider = () => new AppleProvider(REGISTRATION, P8, REDIRECTS);
const identify = (token: string | undefined, nonce = NONCE) =>
  provider().fetchIdentity({ accessToken: 'tok', raw: null, idToken: token }, nonce);
const refusedFor = (reason: string) => (e: unknown) =>
  e instanceof AuthError && e.code === 'identity_fetch_failed' && (e.details as { reason?: string }).reason === reason;

// --- exchangeCode -----------------------------------------------------------

test('exchangeCode authenticates with an ES256 client secret Apple can verify', async () => {
  stubFetch(() => json({ access_token: 'a', id_token: 'i', refresh_token: 'r' }));
  await provider().exchangeCode({ code: 'the-code', verifier: 'v', redirectUri: REDIRECTS[0] });

  assert.equal(calls[0].url, 'https://appleid.apple.com/auth/token');
  const form = new URLSearchParams(String(calls[0].init!.body));
  assert.equal(form.get('grant_type'), 'authorization_code');
  assert.equal(form.get('code'), 'the-code');
  assert.equal(form.get('client_id'), REGISTRATION.clientId);
  assert.equal(form.get('redirect_uri'), REDIRECTS[0]);

  const [header, payload, signature] = form.get('client_secret')!.split('.');
  assert.deepEqual(JSON.parse(Buffer.from(header, 'base64url').toString()), {
    alg: 'ES256',
    kid: REGISTRATION.keyId,
    typ: 'JWT',
  });
  const claims = JSON.parse(Buffer.from(payload, 'base64url').toString());
  assert.equal(claims.iss, REGISTRATION.teamId);
  assert.equal(claims.sub, REGISTRATION.clientId);
  assert.equal(claims.aud, 'https://appleid.apple.com');
  assert.ok(claims.exp > claims.iat && claims.exp - claims.iat <= 15_777_000, 'within the lifetime Apple accepts');
  // The raw r||s encoding JWS requires. A DER signature (Node's default) fails here.
  assert.ok(
    crypto.verify(
      'sha256',
      Buffer.from(`${header}.${payload}`),
      { key: team.publicKey.export({ type: 'spki', format: 'pem' }), dsaEncoding: 'ieee-p1363' },
      Buffer.from(signature, 'base64url'),
    ),
  );
});

test('exchangeCode hands NO Apple token to the browser', async () => {
  // `raw` is what the callback returns as `providerToken`.
  stubFetch(() => json({ access_token: 'a', id_token: 'i', refresh_token: 'r' }));
  const result = await provider().exchangeCode({ code: 'c', redirectUri: REDIRECTS[0] });
  assert.equal(result.raw, null);
  assert.equal(result.idToken, 'i');
});

test('exchangeCode fails with the upstream error code, and never puts a token in the details', async () => {
  // `details` is logged by the route.
  stubFetch(() => json({ error: 'invalid_grant' }, 400));
  await assert.rejects(
    () => provider().exchangeCode({ code: 'c', redirectUri: REDIRECTS[0] }),
    (e: unknown) =>
      e instanceof AuthError &&
      e.code === 'code_exchange_failed' &&
      (e.details as { error?: string }).error === 'invalid_grant',
  );
  stubFetch(() => json({ access_token: 'live-token' })); // no id_token
  await assert.rejects(
    () => provider().exchangeCode({ code: 'c', redirectUri: REDIRECTS[0] }),
    (e: unknown) => e instanceof AuthError && !JSON.stringify(e.details).includes('live-token'),
  );
});

test('exchangeCode refuses without contacting Apple when unconfigured', async () => {
  stubFetch(() => assert.fail('must not be called'));
  await assert.rejects(
    () => new AppleProvider(undefined, P8, REDIRECTS).exchangeCode({ code: 'c', redirectUri: REDIRECTS[0] }),
    (e: unknown) => e instanceof AuthError && e.code === 'code_exchange_failed',
  );
});

// --- fetchIdentity: the ID token IS the identity, so every check is load-bearing ---

test('fetchIdentity returns the stable sub from a verified ID token, and no handle', async () => {
  stubFetch(() => json(jwks('K1')));
  assert.deepEqual(await identify(idToken({ email: 'someone@example.com' })), {
    providerUserId: '001999.abcdef.0123',
    login: '',
  });
  assert.equal(calls[0].url, 'https://appleid.apple.com/auth/keys');
});

test('fetchIdentity refuses a token signed by anyone but Apple', async () => {
  stubFetch(() => json(jwks('K1')));
  await assert.rejects(() => identify(idToken({}, { key: stranger.privateKey })), refusedFor('bad_signature'));
});

test('fetchIdentity refuses a token whose payload was altered after signing', async () => {
  stubFetch(() => json(jwks('K1')));
  const [header, , signature] = idToken().split('.');
  const forged = `${header}.${segment({ ...goodClaims(), sub: 'someone-else' })}.${signature}`;
  await assert.rejects(() => identify(forged), refusedFor('bad_signature'));
});

test('fetchIdentity never lets the token choose its algorithm', async () => {
  stubFetch(() => json(jwks('K1')));
  for (const alg of ['none', 'HS256', 'ES256']) {
    await assert.rejects(() => identify(idToken({}, { header: { alg } })), refusedFor('unexpected_algorithm'));
  }
});

test('fetchIdentity checks issuer, audience, expiry, nonce and sub', async () => {
  stubFetch(() => json(jwks('K1')));
  const cases: Array<[Record<string, unknown>, string]> = [
    [{ iss: 'https://evil.example' }, 'wrong_issuer'],
    // A genuine Apple token, minted for a different app.
    [{ aud: 'com.someone.else' }, 'wrong_audience'],
    [{ exp: Math.floor(Date.now() / 1000) - 1 }, 'expired'],
    [{ exp: undefined }, 'expired'],
    [{ nonce: 'another-flow' }, 'nonce_mismatch'],
    [{ nonce: undefined }, 'nonce_mismatch'],
    [{ sub: undefined }, 'missing_sub'],
  ];
  for (const [claims, reason] of cases) {
    await assert.rejects(() => identify(idToken(claims)), refusedFor(reason), reason);
  }
  // An empty expected nonce must not match an absent or empty one.
  await assert.rejects(() => identify(idToken({ nonce: '' }), ''), refusedFor('nonce_mismatch'));
});

test('fetchIdentity refuses a missing or malformed token', async () => {
  stubFetch(() => assert.fail('no key lookup for an unreadable token'));
  await assert.rejects(() => identify(undefined), refusedFor('missing_id_token'));
  await assert.rejects(() => identify('not-a-jwt'), refusedFor('malformed_id_token'));
  await assert.rejects(() => identify('a.b.c'), refusedFor('malformed_id_token'));
});

test('signing keys are cached, and refetched when Apple rotates to a new kid', async () => {
  let current = 'K1';
  stubFetch(() => json(jwks(current)));
  await identify(idToken());
  await identify(idToken());
  assert.equal(calls.length, 1, 'the second sign-in uses the cached key');

  current = 'K2';
  await identify(idToken({}, { header: { kid: 'K2' } }));
  assert.equal(calls.length, 2, 'an unknown kid refetches');
  await assert.rejects(() => identify(idToken({}, { header: { kid: 'K9' } })), refusedFor('unknown_signing_key'));
});

test('fetchIdentity fails closed when Apple’s keys cannot be fetched', async () => {
  stubFetch(() => json({}, 503));
  await assert.rejects(() => identify(idToken()), refusedFor('keys_unavailable'));
});

// --- misc -------------------------------------------------------------------

test('a private key with literal \\n (a pasted env value) still works', async () => {
  assert.equal(
    (await new AppleProvider(REGISTRATION, P8.replace(/\n/g, '\\n'), REDIRECTS).publicClientConfig()).configured,
    true,
  );
});

test('publicClientConfig is configured only when an exchange could succeed, and leaks no key material', async () => {
  assert.deepEqual(await provider().publicClientConfig(), { configured: true, clientId: REGISTRATION.clientId });
  const rsaPem = apple.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  for (const p of [
    new AppleProvider(undefined, P8, REDIRECTS),
    new AppleProvider(REGISTRATION, undefined, REDIRECTS),
    new AppleProvider(REGISTRATION, 'a mangled paste', REDIRECTS),
    new AppleProvider(REGISTRATION, rsaPem, REDIRECTS), // a key, but not one that can sign ES256
  ]) {
    assert.deepEqual(await p.publicClientConfig(), { configured: false });
  }
});

test('slug, redirect list, and no handle lookup', async () => {
  const p: IdentityProvider = provider();
  assert.equal(p.slug, 'apple');
  assert.deepEqual(p.knownRedirectUris(), REDIRECTS);
  assert.equal(p.lookupByLogin, undefined);
});
