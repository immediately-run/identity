// Ported from the backend's tests of the same module.
import { test, beforeEach, afterEach } from 'vitest';
import assert from 'node:assert/strict';
import { GoogleProvider } from '../../src/providers/google';
import { AuthError, IdentityProvider } from '../../src/providers/types';

const REDIRECTS = ['https://immediately.run/auth/google/callback'] as const;

// Minimal Response stand-in covering exactly what google.ts reads (mirrors
// github.test.ts).
function fakeResponse(opts: { status?: number; ok?: boolean; json?: unknown }): Response {
  const status = opts.status ?? 200;
  return {
    ok: opts.ok ?? (status >= 200 && status < 300),
    status,
    json: async () => opts.json,
  } as unknown as Response;
}

let calls: Array<{ url: string; init?: RequestInit | undefined }>;
const realFetch = globalThis.fetch;

function stubFetch(handler: (url: string, init?: RequestInit) => Response) {
  globalThis.fetch = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const url = typeof input === 'string' ? input : String(input);
    calls.push({ url, init });
    return handler(url, init);
  }) as typeof fetch;
}

beforeEach(() => {
  calls = [];
});
afterEach(() => {
  globalThis.fetch = realFetch;
});

const provider = () => new GoogleProvider('client-id', 'client-secret', REDIRECTS);
const bodyParams = () => new URLSearchParams(String(calls[0].init!.body));

// --- exchangeCode -----------------------------------------------------------

test('exchangeCode returns accessToken + raw on success (hits the Google token endpoint)', async () => {
  const raw = { access_token: 'tok', token_type: 'Bearer', expires_in: 3599, id_token: 'jwt', scope: 'openid email' };
  stubFetch(() => fakeResponse({ json: raw }));
  const result = await provider().exchangeCode({ code: 'c', verifier: 'v', redirectUri: REDIRECTS[0] });
  assert.equal(result.accessToken, 'tok');
  assert.deepEqual(result.raw, raw);
  assert.equal(calls[0].url, 'https://oauth2.googleapis.com/token');
});

test('exchangeCode throws AuthError(code_exchange_failed) when no access_token', async () => {
  stubFetch(() => fakeResponse({ json: { error: 'invalid_grant' } }));
  await assert.rejects(
    () => provider().exchangeCode({ code: 'c', redirectUri: REDIRECTS[0] }),
    (e: unknown) => e instanceof AuthError && e.code === 'code_exchange_failed',
  );
});

test('exchangeCode sends a form-encoded body with grant_type + PKCE verifier + credentials', async () => {
  stubFetch(() => fakeResponse({ json: { access_token: 'tok' } }));
  await provider().exchangeCode({ code: 'abc', verifier: 'pkce-v', redirectUri: REDIRECTS[0] });
  const headers = calls[0].init!.headers as Record<string, string>;
  assert.equal(headers['Content-Type'], 'application/x-www-form-urlencoded');
  const body = bodyParams();
  assert.equal(body.get('grant_type'), 'authorization_code');
  assert.equal(body.get('code'), 'abc');
  assert.equal(body.get('code_verifier'), 'pkce-v');
  assert.equal(body.get('redirect_uri'), REDIRECTS[0]);
  assert.equal(body.get('client_id'), 'client-id');
  assert.equal(body.get('client_secret'), 'client-secret');
});

test('exchangeCode omits code_verifier when no PKCE verifier is supplied', async () => {
  stubFetch(() => fakeResponse({ json: { access_token: 'tok' } }));
  await provider().exchangeCode({ code: 'abc', redirectUri: REDIRECTS[0] });
  assert.equal(bodyParams().has('code_verifier'), false);
});

// --- fetchIdentity (server-fetched identity, §9) ----------------------------

test('fetchIdentity maps the stable `sub` to providerUserId and email to login', async () => {
  stubFetch(() =>
    fakeResponse({ json: { sub: '110248495921238986420', email: 'a@example.com', email_verified: true } }),
  );
  const id = await provider().fetchIdentity({ accessToken: 'tok', raw: null });
  assert.deepEqual(id, { providerUserId: '110248495921238986420', login: 'a@example.com' });
  // Identity is fetched from Google's UserInfo endpoint with the bearer token.
  assert.equal(calls[0].url, 'https://openidconnect.googleapis.com/v1/userinfo');
  assert.equal((calls[0].init!.headers as Record<string, string>).Authorization, 'Bearer tok');
});

test('fetchIdentity takes `sub` from the SERVER response, never a client-supplied value', async () => {
  // The only input is the access token; the returned id must come from the
  // server's response body — a caller cannot inject a `sub`. Here the server says
  // `real-sub`; that is what we get, regardless of any client intent.
  stubFetch(() => fakeResponse({ json: { sub: 'real-sub', email: 'real@example.com' } }));
  const id = await provider().fetchIdentity({ accessToken: 'tok', raw: null });
  assert.equal(id.providerUserId, 'real-sub');
});

test('fetchIdentity tolerates a missing email (login falls back to empty string)', async () => {
  stubFetch(() => fakeResponse({ json: { sub: 'sub-only' } }));
  const id = await provider().fetchIdentity({ accessToken: 'tok', raw: null });
  assert.deepEqual(id, { providerUserId: 'sub-only', login: '' });
});

test('fetchIdentity fails closed (identity_fetch_failed) when the response has no sub', async () => {
  stubFetch(() => fakeResponse({ json: { email: 'a@example.com' } }));
  await assert.rejects(
    () => provider().fetchIdentity({ accessToken: 'tok', raw: null }),
    (e: unknown) => e instanceof AuthError && e.code === 'identity_fetch_failed',
  );
});

test('fetchIdentity throws AuthError(identity_fetch_failed) on a non-ok response', async () => {
  stubFetch(() => fakeResponse({ status: 401, ok: false, json: {} }));
  await assert.rejects(
    () => provider().fetchIdentity({ accessToken: 'tok', raw: null }),
    (e: unknown) => e instanceof AuthError && e.code === 'identity_fetch_failed',
  );
});

// --- misc -------------------------------------------------------------------

test('slug is "google" and knownRedirectUris returns the configured list', async () => {
  const p = provider();
  assert.equal(p.slug, 'google');
  assert.deepEqual(p.knownRedirectUris(), REDIRECTS);
});

test('lookupByLogin is not implemented (no cheap public handle→account API)', async () => {
  // The invite-by-handle route treats an absent lookupByLogin as unknown_provider.
  const p: IdentityProvider = provider();
  assert.equal(p.lookupByLogin, undefined);
});
