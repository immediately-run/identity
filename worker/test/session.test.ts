// session.test.ts — sessions, their cookie and their tokens (IDENTITY_SPEC §3.1-3.4, §4).
import { reset, runDurableObjectAlarm } from 'cloudflare:test';
import { keyRing, pinnedKeys, userVerifier } from '@immediately-run/edge-auth';
import { describe, expect, it, vi } from 'vitest';
import { revokeFirebase } from '../src/backend';
import { keysOf } from '../src/keys';
import { POLICY } from '../src/policy';
import { Browser, claimsOf, DAY, env, freshWorld, MINUTE, ORIGIN, outside, pass, SECOND, send, sha256, signedIn } from './lib/harness';

freshWorld();
const sessionStub = (uid: string) => env.SESSION.get(env.SESSION.idFromName(`public:${uid}`));

describe('a sign-in', () => {
  it('sets a cookie that only the browser’s own page can use, and gives the token of the provider', async () => {
    const browser = new Browser();
    const reply = await browser.signIn('github:42');
    expect(reply.status).toBe(200);
    expect(reply.body).toMatchObject({ provider: 'github', uid: 'github:42', login: 'user42', return: { kind: 'home' }, providerToken: { access_token: 'at-42' } });
    const cookie = reply.headers.get('Set-Cookie')!;
    expect(cookie).toMatch(/^__Host-ir_session=github:42\.[\w-]+\.[\w-]+\.[\w-]+; Max-Age=2592000; Secure; HttpOnly; SameSite=Strict; Path=\/$/);
    expect(reply.headers.get('Cache-Control')).toBe('no-store');
    expect(await browser.isSignedIn()).toBe(true);
  });

  it('ends the session that the browser had, also somebody else’s', async () => {
    const browser = await signedIn('google:1');
    const old = Object.assign(new Browser(), { cookie: browser.cookie });
    await browser.signIn('google:2');
    expect(await old.isSignedIn()).toBe(false);
    expect(await browser.isSignedIn()).toBe(true);
    expect(claimsOf(await browser.token()).sub).toBe('google:2');
  });

  it('fails while the links can’t be read', async () => {
    await reset();
    expect(await new Browser().signIn('google:1')).toMatchObject({ status: 503, body: { error: 'unavailable' } });
  });

  it('refuses an id that could be mistaken for something else', async () => {
    outside.other = (url) => (url.includes('userinfo') ? Response.json({ sub: 'a:b; Path=/' }) : null) as Response;
    expect(await new Browser().signIn('google:1')).toMatchObject({ status: 502, body: { error: 'identity_fetch_failed' } });
  });
});

describe('a session', () => {
  it('lasts 30 days after its last renewal', async () => {
    const browser = await signedIn('google:1');
    pass(30 * DAY - MINUTE);
    expect(await browser.isSignedIn()).toBe(true);
    pass(30 * DAY - MINUTE);
    expect(await browser.isSignedIn()).toBe(true);
    pass(30 * DAY);
    expect(await browser.isSignedIn()).toBe(false);
  });

  it('lasts at most 90 days', async () => {
    const browser = await signedIn('google:1');
    for (let day = 0; day < 89; day++) {
      pass(DAY + SECOND);
      expect(await browser.isSignedIn(), `day ${day}`).toBe(true);
    }
    pass(DAY);
    expect(await browser.isSignedIn()).toBe(false);
  });

  it('gets a new id after a day, with what is left of its time', async () => {
    const browser = await signedIn('google:1');
    const first = browser.cookie;
    pass(DAY);
    expect((await browser.post('token', { audience: 'api' })).headers.get('Set-Cookie')).toBeNull();
    pass(SECOND);
    expect((await browser.post('token', { audience: 'api' })).headers.get('Set-Cookie')).toContain('Max-Age=2592000;');
    expect(browser.cookie).not.toBe(first);
  });

  it('ends at the sign-out, and Firebase hears of it now and two minutes later', async () => {
    const browser = await signedIn('google:1');
    const copy = Object.assign(new Browser(), { cookie: browser.cookie });
    const reply = await browser.post('session/logout');
    expect(reply.status).toBe(204);
    expect(reply.headers.get('Set-Cookie')).toMatch(/^__Host-ir_session=; Max-Age=0;/);
    expect(await copy.isSignedIn()).toBe(false);
    await runDurableObjectAlarm(sessionStub('google:1') as never);
    expect(outside.revoked).toEqual(['google:1']);
    pass(2 * MINUTE);
    await runDurableObjectAlarm(sessionStub('google:1') as never);
    expect(outside.revoked).toEqual(['google:1', 'google:1']);
  });

  it('keeps telling Firebase until it hears', async () => {
    const browser = await signedIn('google:1');
    outside.backendDown = true;
    await browser.post('session/logout');
    await runDurableObjectAlarm(sessionStub('google:1') as never);
    expect(outside.revoked).toEqual([]);
    outside.backendDown = false;
    pass(5 * MINUTE);
    await runDurableObjectAlarm(sessionStub('google:1') as never);
    expect(outside.revoked).toEqual(['google:1', 'google:1']);
  });

  it('doesn’t take a missing address for the end of Firebase', async () => {
    await expect(revokeFirebase({ ...env, BACKEND_URL: '' }, 'google:1')).rejects.toThrow();
    await revokeFirebase({ ...env, BACKEND_URL: 'gone' }, 'google:1');
    expect(outside.revoked).toEqual([]);
  });

  it('signs out a browser without a session too', async () => {
    expect((await new Browser().post('session/logout')).status).toBe(204);
  });
});

describe('G-ID-6: the id of a session', () => {
  const twoTabs = (browser: Browser) => [0, 1].map(() => Object.assign(new Browser(), { cookie: browser.cookie }));

  it('is the same new one for two tabs that renew together', async () => {
    const browser = await signedIn('google:1');
    pass(DAY + SECOND);
    const tabs = twoTabs(browser);
    const replies = await Promise.all(tabs.map((tab) => tab.post('token', { audience: 'api' })));
    expect(replies.map((r) => r.status)).toEqual([200, 200]);
    expect(tabs[0]!.cookie).toBe(tabs[1]!.cookie);
    expect(tabs[0]!.cookie).not.toBe(browser.cookie);
    expect(await tabs[0]!.isSignedIn()).toBe(true);
  });

  it('works for 30 seconds after it was replaced, and then ends the session for everybody', async () => {
    const browser = await signedIn('google:1');
    pass(DAY + SECOND);
    const [late, current] = twoTabs(browser);
    await current!.token();
    const old = late!.cookie;
    pass(29 * SECOND);
    expect(await late!.isSignedIn()).toBe(true);
    expect(late!.cookie).toBe(current!.cookie);
    late!.cookie = old;
    pass(2 * SECOND);
    expect(await late!.isSignedIn()).toBe(false);
    expect(await current!.isSignedIn()).toBe(false);
  });

  it('ends the session also if it is from three renewals ago', async () => {
    const browser = await signedIn('google:1');
    const thief = Object.assign(new Browser(), { cookie: browser.cookie });
    for (let i = 0; i < 3; i++) {
      pass(DAY + SECOND);
      await browser.token();
    }
    expect(await thief.isSignedIn()).toBe(false);
    expect(await browser.isSignedIn()).toBe(false);
  });

  it('that nobody made ends nothing', async () => {
    const browser = await signedIn('google:1');
    const parts = browser.cookie!.split('.');
    for (const i of [1, 2, 3]) {
      const forged = parts.map((p, n) => (n === i ? p.split('').reverse().join('') : p)).join('.');
      expect(await Object.assign(new Browser(), { cookie: forged }).isSignedIn(), `part ${i}`).toBe(false);
    }
    const other = browser.cookie!.replace('google:1', 'google:2');
    expect(await Object.assign(new Browser(), { cookie: other }).isSignedIn()).toBe(false);
    expect(await Object.assign(new Browser(), { cookie: `${browser.cookie}; ${other}` }).isSignedIn()).toBe(false);
    expect(await browser.isSignedIn()).toBe(true);
  });

  describe('that the browser never got', () => {
    const lostAnswer = async () => {
      const browser = await signedIn('google:1');
      const before = browser.cookie;
      pass(DAY + SECOND);
      await browser.token();
      browser.cookie = before;
      pass(MINUTE);
      return browser;
    };

    it('ends the session, as the spec says now', async () => {
      expect(await (await lostAnswer()).isSignedIn()).toBe(false);
    });

    it('is sent again if the owner says so, as long as nobody used it', async () => {
      vi.spyOn(POLICY, 'resendUnusedId', 'get').mockReturnValue(true);
      const browser = await lostAnswer();
      const old = Object.assign(new Browser(), { cookie: browser.cookie });
      expect(await browser.isSignedIn()).toBe(true);
      expect(await browser.isSignedIn()).toBe(true); // Now the new id was used.
      expect(await old.isSignedIn()).toBe(false);
    });
  });
});

describe('a token', () => {
  it.each(['api', 'space-service', 'analysis'] as const)('for %s passes its verifier and no other', async (audience) => {
    const browser = await signedIn('github:42');
    const token = await browser.token(audience);
    const { userJwks } = await keysOf(env);
    const verifierFor = async (a: string) =>
      userVerifier({
        issuer: `${ORIGIN}/_identity`,
        audience: a as 'api',
        keys: pinnedKeys(await keyRing(userJwks)),
        now: Date.now,
        identity: { sessionLive: async () => true, ciVersion: async () => 1 },
      });
    for (const other of ['api', 'space-service', 'analysis']) {
      expect((await (await verifierFor(other)).verify(token)).ok, other).toBe(other === audience);
    }
    expect(claimsOf(token)).toMatchObject({ iss: `${ORIGIN}/_identity`, aud: audience, sub: 'github:42', tenant: 'public', provider: 'github', login: 'user42' });
  });

  it('lives ten minutes', async () => {
    const reply = await (await signedIn('google:1')).post('token', { audience: 'api' });
    const { iat, exp } = claimsOf(reply.body.token) as { iat: number; exp: number };
    expect(exp - iat).toBe(600);
    expect(reply.body.expiresAt).toBe(exp);
  });

  it('is never from before the end of another session of the user', async () => {
    const [a, b] = [await signedIn('google:1'), await signedIn('google:1')];
    const before = claimsOf(await b.token()).iat as number;
    await a.post('session/logout');
    expect(claimsOf(await b.token()).iat).toBe(before + 1);
  });

  it.each([['attest'], ['identity-internal'], ['https://example.com']])('is not for %s', async (audience) => {
    expect(await (await signedIn('google:1')).post('token', { audience })).toMatchObject({ status: 403, body: { error: 'forbidden' } });
  });

  it('is not given without an audience or a session', async () => {
    expect((await (await signedIn('google:1')).post('token', {})).status).toBe(400);
    expect(await new Browser().post('token', { audience: 'api' })).toMatchObject({ status: 401, body: { error: 'session-ended' } });
  });

  it('is limited to 60 a minute for a session', async () => {
    const browser = await signedIn('google:1');
    const statuses = [];
    for (let i = 0; i < 61; i++) statuses.push((await browser.post('token', { audience: 'api' })).status);
    expect(statuses.slice(0, 60).every((s) => s === 200)).toBe(true);
    expect(statuses[60]).toBe(429);
    expect(await (await signedIn('google:1')).isSignedIn()).toBe(true);
  });
});

describe('G-ID-5: a request', () => {
  const origins = ['https://sandbox.immediately.test', 'https://sandbox-m3.immediately.test', 'https://spaces.immediately.test', 'https://api.immediately.test', 'https://analysis.immediately.test', 'https://a.frames.test', 'https://staging.immediately.test', 'https://local.immediately.test', 'https://kiosk.test', 'http://immediately.test', 'null', null];
  const routes = ['token', 'session/logout', 'google/renew', 'links', 'accounts/provision', 'users/lookup', 'google/state', 'google/callback', 'google/link', 'google/unlink'];

  it('from another origin is refused on every route', async () => {
    const browser = await signedIn('google:1');
    for (const route of routes) {
      for (const origin of origins) {
        expect(await browser.post(route, { audience: 'api' }, { Origin: origin }), `${route} from ${origin}`).toMatchObject({ status: 403, body: { error: 'forbidden' } });
      }
    }
    expect(await browser.isSignedIn()).toBe(true);
  });

  it('that a form could send is refused', async () => {
    const browser = await signedIn('google:1');
    expect((await browser.post('session/logout', {}, { 'Content-Type': 'text/plain' })).status).toBe(403);
    expect(await browser.isSignedIn()).toBe(true);
  });

  it('on another hostname finds nothing', async () => {
    for (const host of ['sandbox.immediately.test', 'staging.immediately.test', 'immediately.test:8443']) {
      const response = await send(new Request(`https://${host}/_identity/v1/providers`));
      expect(response.status, host).toBe(404);
    }
  });

  it('gets no CORS header', async () => {
    const response = await send(new Request(`${ORIGIN}/_identity/v1/token`, { method: 'OPTIONS', headers: { Origin: 'https://kiosk.test', 'Access-Control-Request-Method': 'POST' } }));
    expect(response.status).toBe(404);
    expect([...response.headers.keys()].filter((h) => h.startsWith('access-control'))).toEqual([]);
  });

  it.each(['constructor', 'google', 'google/state/more', 'google/constructor', 'session', 'toString', 'google/toString'])('for %s finds nothing', async (path) => {
    expect((await new Browser().post(path)).status).toBe(404);
  });
});

it('G-ID-7: nothing secret is logged or given away', async () => {
  const logged: string[] = [];
  for (const level of ['log', 'info', 'warn', 'error', 'debug'] as const) vi.spyOn(console, level).mockImplementation((...args) => void logged.push(args.map((a) => (typeof a === 'string' ? a : JSON.stringify(a))).join(' ')));
  const browser = new Browser();
  const answers = [await browser.signIn('google:1')];
  const secrets = [browser.cookie!.split('.').at(-2)!, browser.cookie!.split('.').at(-1)!, 'at-1', 'code-1', browser.address, 'refresh-secret'];
  answers.push(await browser.post('token', { audience: 'api' }));
  secrets.push(answers[1]!.body.token);
  pass(DAY + SECOND);
  answers.push(await browser.post('token', { audience: 'api' }));
  secrets.push(browser.cookie!.split('.').at(-2)!, answers[2]!.body.token);
  outside.other = (url) => (url.includes('googleapis') ? new Response('broken refresh-secret', { status: 500 }) : null) as Response;
  answers.push(await browser.post('google/renew', { refresh_token: 'refresh-secret' }), await browser.signIn('google:1'));
  await browser.post('session/logout');

  expect(logged.join('\n')).toContain('identity:signed-in');
  for (const secret of secrets) expect(logged.join('\n'), secret).not.toContain(secret);
  const ids = [secrets[0]!, secrets[7]!];
  for (const answer of answers) {
    for (const id of ids) {
      expect(JSON.stringify(answer.body)).not.toContain(id);
      if (answer.body.token) expect(JSON.stringify(claimsOf(answer.body.token))).not.toContain(id);
      expect(JSON.stringify(answer.body)).not.toContain(await sha256(id));
    }
  }
});
