// Ported from the backend's tests of the same module.
import { test, beforeEach, afterEach } from 'vitest';
import assert from 'node:assert/strict';
import { GithubProvider } from '../../src/providers/github';
import { GithubAppAuth } from '../../src/providers/githubApp';
import { AuthError } from '../../src/providers/types';

const REDIRECTS = ['https://immediately.run/auth/github/callback'] as const;

// Minimal Response stand-in covering exactly what github.ts reads.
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

const provider = () => new GithubProvider('client-id', 'client-secret', REDIRECTS);

// --- exchangeCode -----------------------------------------------------------

test('exchangeCode returns accessToken + raw on success', async () => {
  stubFetch(() => fakeResponse({ json: { access_token: 'tok', token_type: 'bearer', scope: 'repo' } }));
  const result = await provider().exchangeCode({
    code: 'c',
    state: 's',
    verifier: 'v',
    redirectUri: REDIRECTS[0],
  });
  assert.equal(result.accessToken, 'tok');
  assert.deepEqual(result.raw, { access_token: 'tok', token_type: 'bearer', scope: 'repo' });
  assert.equal(calls[0].url, 'https://github.com/login/oauth/access_token');
});

test('exchangeCode throws AuthError(code_exchange_failed) when no access_token', async () => {
  stubFetch(() => fakeResponse({ json: { error: 'bad_verification_code' } }));
  await assert.rejects(
    () => provider().exchangeCode({ code: 'c', redirectUri: REDIRECTS[0] }),
    (e: unknown) => e instanceof AuthError && e.code === 'code_exchange_failed',
  );
});

test('exchangeCode forwards the PKCE verifier and code in the body', async () => {
  stubFetch(() => fakeResponse({ json: { access_token: 'tok' } }));
  await provider().exchangeCode({ code: 'abc', verifier: 'pkce-v', redirectUri: REDIRECTS[0] });
  const body = JSON.parse(String(calls[0].init!.body));
  assert.equal(body.code, 'abc');
  assert.equal(body.code_verifier, 'pkce-v');
  assert.equal(body.redirect_uri, REDIRECTS[0]);
});

// --- fetchIdentity ----------------------------------------------------------

test('fetchIdentity maps the stable numeric id to providerUserId', async () => {
  stubFetch(() => fakeResponse({ json: { id: 4242, login: 'octocat' } }));
  const id = await provider().fetchIdentity({ accessToken: 'tok', raw: null });
  assert.deepEqual(id, { providerUserId: '4242', login: 'octocat' });
  assert.equal((calls[0].init!.headers as Record<string, string>).Authorization, 'Bearer tok');
});

test('fetchIdentity throws AuthError(identity_fetch_failed) on a non-ok response', async () => {
  stubFetch(() => fakeResponse({ status: 401, ok: false, json: {} }));
  await assert.rejects(
    () => provider().fetchIdentity({ accessToken: 'tok', raw: null }),
    (e: unknown) => e instanceof AuthError && e.code === 'identity_fetch_failed',
  );
});

// --- lookupByLogin ----------------------------------------------------------

test('lookupByLogin rejects an invalid login WITHOUT a network call', async () => {
  stubFetch(() => {
    throw new Error('should not be called');
  });
  assert.equal(await provider().lookupByLogin('bad login!'), null);
  assert.equal(await provider().lookupByLogin('a'.repeat(40)), null);
  assert.equal(calls.length, 0);
});

test('lookupByLogin builds the uid as `${slug}:${id}` on success', async () => {
  stubFetch(() => fakeResponse({ json: { id: 99, login: 'octocat', avatar_url: 'http://a/x.png' } }));
  const r = await provider().lookupByLogin('octocat');
  assert.deepEqual(r, { uid: 'github:99', login: 'octocat', avatarUrl: 'http://a/x.png' });
});

test('lookupByLogin returns null on 404', async () => {
  stubFetch(() => fakeResponse({ status: 404, ok: false, json: {} }));
  assert.equal(await provider().lookupByLogin('ghost'), null);
});

test('lookupByLogin throws lookup_rate_limited on 403/429', async () => {
  for (const status of [403, 429]) {
    stubFetch(() => fakeResponse({ status, ok: false, json: {} }));
    await assert.rejects(
      () => provider().lookupByLogin('octocat'),
      (e: unknown) => e instanceof AuthError && e.code === 'lookup_rate_limited',
      `status ${status}`,
    );
  }
});

test('lookupByLogin sends NO Authorization header when app auth is absent (anonymous)', async () => {
  stubFetch(() => fakeResponse({ json: { id: 1, login: 'octocat' } }));
  await provider().lookupByLogin('octocat');
  const headers = calls[0].init!.headers as Record<string, string>;
  assert.equal(headers.Authorization, undefined);
});

// A minimal GithubAppAuth stand-in: the provider only calls getInstallationToken().
function fakeAppAuth(impl: () => Promise<string>): GithubAppAuth {
  return { getInstallationToken: impl } as unknown as GithubAppAuth;
}

test('lookupByLogin authenticates with an installation-token Bearer when app auth is configured', async () => {
  stubFetch(() => fakeResponse({ json: { id: 1, login: 'octocat' } }));
  const p = new GithubProvider(
    'client-id',
    'client-secret',
    REDIRECTS,
    fakeAppAuth(async () => 'inst-token'),
  );
  await p.lookupByLogin('octocat');
  const headers = calls[0].init!.headers as Record<string, string>;
  assert.equal(headers.Authorization, 'Bearer inst-token');
  // Critically NOT Basic client creds — GitHub 401s those on /users/{login}.
  assert.ok(!String(headers.Authorization).startsWith('Basic '));
});

test('lookupByLogin falls back to an anonymous request when app auth fails', async () => {
  stubFetch(() => fakeResponse({ json: { id: 1, login: 'octocat' } }));
  const p = new GithubProvider(
    'client-id',
    'client-secret',
    REDIRECTS,
    fakeAppAuth(async () => {
      throw new AuthError('app_token_failed');
    }),
  );
  const r = await p.lookupByLogin('octocat');
  // Still resolves (the endpoint is public); just unauthenticated.
  assert.deepEqual(r, { uid: 'github:1', login: 'octocat', avatarUrl: undefined });
  const headers = calls[0].init!.headers as Record<string, string>;
  assert.equal(headers.Authorization, undefined);
});
