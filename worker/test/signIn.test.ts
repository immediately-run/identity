// signIn.test.ts — states, callbacks and the providers' own routes (IDENTITY_SPEC §3.2, §3.7).
import { describe, expect, it, vi } from 'vitest';
import { GoogleProvider } from '../src/providers/google';
import worker from '../src/worker';
import { signState, verifyState } from '../src/state';
import { Browser, claimsOf, env, freshWorld, MINUTE, ORIGIN, outside, pass, send, sha256, signedIn } from './lib/harness';

freshWorld();

describe('a state', () => {
  it('is for one of our own pages, and needs the browser’s mark', async () => {
    const browser = new Browser();
    const right = { redirect_uri: `${ORIGIN}/auth/google/callback`, binding: await sha256('x'), return: {} };
    expect((await browser.post('google/state', right)).status).toBe(200);
    expect(await browser.post('google/state', { ...right, redirect_uri: 'https://example.com/auth/google/callback' })).toMatchObject({ status: 400, body: { error: 'invalid_redirect_uri' } });
    expect(await browser.post('google/state', { ...right, binding: undefined })).toMatchObject({ status: 400, body: { error: 'invalid' } });
    expect(await browser.post('gitlab/state', right)).toMatchObject({ status: 400, body: { error: 'unknown_provider' } });
  });

  it('for a link or a connection needs a session, and carries its uid', async () => {
    for (const purpose of [{ link: true }, { connect: true }]) {
      expect(await (await new Browser().start('google:1', purpose)).reply).toMatchObject({ status: 401, body: { error: 'session-ended' } });
      const { body } = await (await signedIn('github:42')).start('google:1', purpose);
      expect(await verifyState(env.AUTH_STATE_SECRET, body.state, Date.now())).toMatchObject('link' in purpose ? { linkPrimaryUid: 'github:42' } : { connectUid: 'github:42' });
    }
  });

  it('is limited to 30 a minute for an address', async () => {
    const browser = new Browser();
    let last = 200;
    for (let i = 0; i < 31; i++) last = (await browser.start('google:1').catch(() => ({ reply: { status: 0 } }))).reply.status;
    expect(last).toBe(429);
    expect((await new Browser().start('google:1')).reply.status).toBe(200);
  });
});

describe('a callback', () => {
  it.each([
    ['another browser', { binding: 'somebody-else' }, 'state_binding_failed'],
    ['no mark', { binding: undefined }, 'state_binding_failed'],
    ['a made-up state', { state: 'a.b' }, 'invalid_state'],
    ['no state', { state: undefined }, 'invalid_state'],
    ['another page', { redirect_uri: 'https://example.com/' }, 'invalid_redirect_uri'],
    ['no code', { code: '' }, 'invalid'],
  ])('with %s uses no code and opens no session', async (_, change, error) => {
    const browser = new Browser();
    const { body } = await browser.start('google:1');
    expect(await browser.post('google/callback', { ...body, ...change })).toMatchObject({ status: 400, body: { error } });
    expect(browser.cookie).toBeNull();
    expect(outside.exchanged).toEqual([]);
  });

  it('refuses a state after ten minutes, and one for another provider', async () => {
    const browser = new Browser();
    const { body } = await browser.start('google:1');
    expect(await browser.post('github/callback', { ...body, redirect_uri: `${ORIGIN}/auth/github/callback` })).toMatchObject({ status: 400, body: { error: 'invalid_state' } });
    pass(10 * MINUTE + 1);
    expect(await browser.post('google/callback', body)).toMatchObject({ status: 400, body: { error: 'invalid_state' } });
  });

  it('tells the provider which flow it is, so that Apple’s token from another one is refused', async () => {
    const asked = vi.spyOn(GoogleProvider.prototype, 'fetchIdentity');
    const browser = new Browser();
    const { body } = await browser.start('google:1');
    await browser.post('google/callback', body);
    const { nonce } = (await verifyState(env.AUTH_STATE_SECRET, body.state, Date.now()))!;
    expect((asked.mock.calls[0] as unknown[])[1]).toBe(nonce);
  });

  it('counts made-up states apart from real ones', async () => {
    const browser = new Browser();
    const { body } = await browser.start('google:1');
    let last = 0;
    for (let i = 0; i < 31; i++) last = (await browser.post('google/callback', { ...body, state: 'made.up' })).status;
    expect(last).toBe(429);
    expect((await browser.post('google/callback', body)).status).toBe(200);
  });

  it('passes on that the provider refused the code', async () => {
    outside.other = (url) => (url.includes('oauth2') ? Response.json({ error: 'invalid_grant' }, { status: 400 }) : null) as Response;
    expect(await new Browser().signIn('google:1')).toMatchObject({ status: 502, body: { error: 'code_exchange_failed' } });
    outside.other = () => Promise.reject(new TypeError('network'));
    expect(await new Browser().signIn('google:1')).toMatchObject({ status: 503, body: { error: 'unavailable' } });
  });
});

describe('G-ID-21: connecting Drive', () => {
  const signedInAndLinked = async () => {
    const browser = await signedIn('github:42');
    await browser.link('google:117');
    return browser;
  };

  it('gives the token of Google and touches no session', async () => {
    const browser = await signedInAndLinked();
    const revoked = outside.revoked.length;
    const cookie = browser.cookie;
    const { sid } = claimsOf(await browser.token());
    const reply = await browser.connect('google:117');
    expect(reply).toMatchObject({ status: 200, body: { uid: 'github:42', providerToken: { access_token: 'at-117' } } });
    expect(reply.headers.get('Set-Cookie')).toBeNull();
    expect(browser.cookie).toBe(cookie);
    expect(claimsOf(await browser.token()).sid).toBe(sid);
    expect(outside.revoked).toHaveLength(revoked);
  });

  it('gives nothing for an account that isn’t the user’s', async () => {
    const browser = await signedInAndLinked();
    const reply = await browser.connect('google:666');
    expect(reply).toMatchObject({ status: 403, body: { error: 'wrong-account' } });
    expect(JSON.stringify(reply.body)).not.toContain('at-666');
    expect(await browser.isSignedIn()).toBe(true);
  });

  it('gives nothing without the live session of the user who asked, and uses no code', async () => {
    const browser = await signedInAndLinked();
    const { body } = await browser.start('google:117', { connect: true });
    const other = await signedIn('github:99');
    const before = outside.exchanged.length;
    expect(await other.post('google/callback', body)).toMatchObject({ status: 403, body: { error: 'forbidden' } });
    await browser.post('session/logout');
    expect(await browser.post('google/callback', body)).toMatchObject({ status: 401, body: { error: 'session-ended' } });
    expect(outside.exchanged.length).toBe(before);
  });

  it('takes no state that is for something else, and nothing else takes its state', async () => {
    const browser = await signedInAndLinked();
    const Authorization = `Bearer ${await browser.token()}`;
    const connect = (await browser.start('google:117', { connect: true })).body;
    const link = (await browser.start('google:118', { link: true })).body;
    const signIn = (await browser.start('google:118')).body;
    expect(await browser.post('google/callback', link)).toMatchObject({ status: 400, body: { error: 'invalid_state' } });
    for (const body of [connect, signIn]) expect(await browser.post('google/link', body, { Authorization })).toMatchObject({ status: 400, body: { error: 'invalid_state' } });
    expect((await browser.start('github:1', { connect: true })).reply.status).toBe(400);
    expect((await browser.start('google:1', { connect: true, link: true })).reply.status).toBe(400);
  });

  it('has a state that the backend’s own callback refuses', async () => {
    const input = { nonce: 'n', provider: 'google', return: { kind: 'home' } as const, now: Date.now() };
    // What the backend does (its state.ts): the HMAC of the payload alone.
    const accepts = async (state: string) => {
      const [text = '', mark = ''] = state.split('.');
      const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(env.AUTH_STATE_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      return mark === Buffer.from(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(text))).toString('base64url');
    };
    expect(await accepts(await signState(env.AUTH_STATE_SECRET, input))).toBe(true);
    expect(await accepts(await signState(env.AUTH_STATE_SECRET, { ...input, connectUid: 'github:42' }))).toBe(false);
  });
});

describe('renewing Google’s token', () => {
  const google = (status: number, body: unknown) => {
    const forms: string[] = [];
    outside.other = (url, init) => {
      if (!url.includes('oauth2.googleapis.com')) return null as unknown as Response;
      forms.push(String(init?.body));
      return Response.json(body, { status });
    };
    return forms;
  };

  it('returns only the short-lived token', async () => {
    const browser = await signedIn('google:1');
    const forms = google(200, { access_token: 'new', expires_in: 3599, scope: 's', refresh_token: 'rotated' });
    const reply = await browser.post('google/renew', { refresh_token: 'r' });
    expect(reply).toMatchObject({ status: 200, body: { access_token: 'new', expires_in: 3599, scope: 's' } });
    expect(reply.body.refresh_token).toBeUndefined();
    expect(new URLSearchParams(forms[0]).get('client_secret')).toBe('google-secret');
  });

  it('never asks Google for somebody who isn’t signed in, or with a token that can’t be right', async () => {
    const forms = google(200, { access_token: 'new' });
    expect((await new Browser().post('google/renew', { refresh_token: 'r' })).status).toBe(401);
    outside.other = null;
    const browser = await signedIn('google:1');
    const more = google(200, { access_token: 'new' });
    for (const refresh_token of [undefined, 7, '', 'x'.repeat(2_049)]) expect((await browser.post('google/renew', { refresh_token })).status).toBe(400);
    expect([...forms, ...more]).toEqual([]);
  });

  it('says that the user has to connect again only if Google says so', async () => {
    const browser = await signedIn('google:1');
    google(400, { error: 'invalid_grant' });
    expect(await browser.post('google/renew', { refresh_token: 'r' })).toMatchObject({ status: 409, body: { error: 'google_reauth_required' } });
    google(401, { error: 'invalid_client' });
    expect(await browser.post('google/renew', { refresh_token: 'r' })).toMatchObject({ status: 502, body: { error: 'renewal_failed' } });
  });

  it('is limited for each user', async () => {
    const browser = await signedIn('google:1');
    google(200, { access_token: 'new' });
    let last = 0;
    for (let i = 0; i < 21; i++) last = (await browser.post('google/renew', { refresh_token: 'r' })).status;
    expect(last).toBe(429);
  });
});

describe('what anybody may read', () => {
  const get = (path: string) => send(new Request(`${ORIGIN}/_identity/${path}`));

  it('the providers, with their client ids and nothing else', async () => {
    const response = await get('v1/providers');
    expect(await response.json()).toEqual({ providers: { github: { configured: true, clientId: 'github-client' }, google: { configured: true, clientId: 'google-client' }, apple: { configured: false } } });
    expect(response.headers.get('Cache-Control')).toBe('public, max-age=300');
  });

  it('the public keys, without a private part', async () => {
    const { keys } = (await (await get('.well-known/jwks.json')).json()) as { keys: Record<string, unknown>[] };
    expect(keys).toHaveLength(1);
    expect(Object.keys(keys[0]!).sort()).toEqual(['alg', 'crv', 'kid', 'kty', 'use', 'x', 'y']);
  });
});

it('an error that nobody expected is an outage, and its message stays out of the log', async () => {
  const errors = vi.spyOn(console, 'error').mockImplementation(() => {});
  const broken = { ...env, AUTH_STATE_SECRET: '' };
  const request = new Request(`${ORIGIN}/_identity/v1/google/callback`, { method: 'POST', headers: { Origin: ORIGIN, 'Content-Type': 'application/json' }, body: JSON.stringify({ code: 'c', state: 'a.bbbb', redirect_uri: `${ORIGIN}/auth/google/callback` }) });
  const response = await worker.fetch(request as never, broken);
  expect(response.status).toBe(503);
  expect(JSON.stringify(errors.mock.calls)).not.toContain('AUTH_STATE_SECRET');
});
