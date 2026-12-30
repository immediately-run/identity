// failures.test.ts — what a fault at a bad moment, or a flood of requests, must not do (R-ID-6, §3.5, §7.2).
import { runDurableObjectAlarm, runInDurableObject } from 'cloudflare:test';
import { describe, expect, it, vi } from 'vitest';
import { firestoreHasData, revokeFirebase, verifyFirebase } from '../src/backend';
import { directoryOf } from '../src/objects';
import { Outbox } from '../src/objects/outbox';
import { Browser, claimsOf, DAY, env, freshWorld, MINUTE, nowS, ORIGIN, outside, pass, program, real, SECOND, send, serviceToken, sha256, signedIn } from './lib/harness';

freshWorld();
type Stub = DurableObjectStub;
const directory = () => env.DIRECTORY.get(env.DIRECTORY.idFromName('public:directory')) as unknown as Stub;
const sessions = (uid: string) => env.SESSION.get(env.SESSION.idFromName(`public:${uid}`)) as unknown as Stub;
const alarm = (stub: Stub) => runDurableObjectAlarm(stub as never);

/** Replace a verb of this object. It gets the real one. */
type Verb = (...args: unknown[]) => unknown;
const change = (stub: Stub, name: string, by: (real: Verb) => Verb) =>
  runInDurableObject(stub, (object) => {
    const { verbs } = object as unknown as { verbs: Record<string, Verb> };
    verbs[name] = by(verbs[name]!);
  });

describe('the calls to others', () => {
  it('are ones that the real runtime makes, and follow no redirect', async () => {
    globalThis.fetch = real;
    // vitest.config.ts answers all of them with a redirect.
    for (const call of [revokeFirebase(env, 'google:1'), firestoreHasData(env, 'google:1'), verifyFirebase(env, 't')]) await expect(call).rejects.toThrow('with 302');
    const page = { method: 'POST', headers: { Origin: ORIGIN, 'Content-Type': 'application/json' } };
    const attest = async (path: string, body: unknown) => send(new Request(`${ORIGIN}/_attest/v1/${path}`, { ...page, body: JSON.stringify(body) }));
    const clientId = 'a-random-id-of-the-page';
    const { nonce } = (await (await attest('nonce', { clientId })).json()) as { nonce: string };
    expect((await attest('token', { turnstileToken: 'x', nonce, clientId })).status).toBe(503);
  });
});

describe('a fault', () => {
  it('during a link or an unlink never loses the order to end sessions', async () => {
    const first = await signedIn('github:42');
    await first.link('google:117');
    const second = await signedIn('google:117');
    await change(sessions('github:42'), 'endOpenedBy', () => () => new Promise(() => {}));
    const work = directoryOf(env).unlink('google:117', 'github:42').catch(() => 'broken off');
    await vi.waitFor(async () => expect(await runInDurableObject(directory(), (_, s) => s.storage.sql.exec('SELECT * FROM outbox').toArray())).toHaveLength(1));
    for (const stub of [directory(), sessions('github:42')]) await runInDurableObject(stub, (_, state) => state.abort('a deploy')).catch(() => {});
    expect(await work).toBe('broken off');
    expect(await alarm(directory())).toBe(true);
    expect([await first.isSignedIn(), await second.isSignedIn()]).toEqual([true, false]);
  });

  it('after the id was renewed doesn’t end the session', async () => {
    const browser = await signedIn('google:1');
    pass(DAY + SECOND);
    const sign = crypto.subtle.sign.bind(crypto.subtle);
    const broken = vi.spyOn(crypto.subtle, 'sign').mockImplementation((async (how: { name?: string }, ...rest: [CryptoKey, ArrayBuffer]) => {
      if (how.name === 'ECDSA') throw new Error('no such key');
      return sign(how as never, ...rest);
    }) as never);
    const reply = await browser.post('token', { audience: 'api' });
    expect([reply.status, reply.headers.get('Set-Cookie')]).toEqual([503, expect.stringContaining('__Host-ir_session=google:1.')]);
    broken.mockRestore();
    pass(MINUTE);
    expect(await browser.isSignedIn()).toBe(true);
  });

  it.each([
    ['the links can’t be read again', async () => {
      let calls = 0;
      await change(directory(), 'resolve', (resolve) => (uid) => {
        if (++calls === 2) throw new Error('down');
        return resolve(uid);
      });
    }],
    ['the session before can’t be ended', async () => {
      let calls = 0;
      await change(sessions('google:7'), 'end', (end) => (...args) => {
        if (++calls === 1) throw new Error('down');
        return end(...args);
      });
    }],
  ])('while migrating is no sign-out: %s', async (_, breakIt) => {
    outside.firebase.t = { uid: 'github:42', provider: 'github', providerUserId: null, login: 'x', authTime: nowS() };
    const browser = Object.assign(new Browser(), { cookie: (await signedIn('google:7')).cookie });
    await breakIt();
    expect((await browser.post('session/migrate', { idToken: 't' })).status).toBe(503);
    expect((await browser.post('session/migrate', { idToken: 't' })).status).toBe(200);
    await alarm(sessions('github:42'));
    expect(outside.revoked).not.toContain('github:42');
    expect(await runInDurableObject(sessions('github:42'), (_, s) => s.storage.sql.exec('SELECT sid FROM session').toArray())).toHaveLength(1);
  });

  it.each([
    ['our own token', () => Response.json({ error: 'forbidden' }, { status: 403 })],
    ['something in front of the backend', () => new Response('<html>Forbidden</html>', { status: 403 })],
  ])('is no sign-out if the refusal is of %s', async (_, answer) => {
    outside.other = (url) => (url.endsWith('/verify-firebase') ? answer() : (null as unknown as Response));
    expect(await new Browser().post('session/migrate', { idToken: 't' })).toMatchObject({ status: 503, body: { error: 'unavailable' } });
  });
});

it('two runs of the outbox never drop a call that was not made', async () => {
  const left = await runInDurableObject(directory(), async (_, state) => {
    let release = (): void => {};
    const gate = new Promise<void>((resolve) => (release = resolve));
    let first = true;
    const outbox = new Outbox<string>(state, async (body) => {
      if (body === 'B') throw new Error('down');
      if (first) {
        first = false;
        await gate;
      }
    });
    outbox.add('A', Date.now());
    const slow = outbox.run();
    await outbox.run();
    outbox.add('B', Date.now());
    await outbox.run();
    release();
    await slow;
    return state.storage.sql.exec('SELECT body FROM outbox').toArray();
  });
  expect(left).toEqual([{ body: '"B"' }]);
});

it('no token has an e-mail address in it', async () => {
  const browser = await signedIn('google:1');
  for (const audience of ['api', 'space-service', 'analysis']) {
    const claims = claimsOf(await browser.token(audience));
    expect(claims.login).toBe('');
    expect(JSON.stringify(claims)).not.toContain('@');
  }
});

describe('a flood', () => {
  const untilRefused = async (ask: () => Promise<{ status: number }>) => {
    for (let count = 0; count < 70; count++) if ((await ask()).status === 429) return count;
    return Infinity;
  };
  const attest = (address: string, cookie: string | null = null) => () =>
    send(new Request(`${ORIGIN}/_attest/v1/nonce`, { method: 'POST', headers: { Origin: ORIGIN, 'Content-Type': 'application/json', 'CF-Connecting-IP': address, ...(cookie ? { Cookie: cookie } : {}) }, body: '{"clientId":"a-random-id-of-the-page"}' }));

  it('stops at the limits of §3.5', async () => {
    const browser = await signedIn('github:42');
    outside.firebase.t = { uid: 'github:77', provider: 'github', providerUserId: null, login: 'x', authTime: nowS() };
    expect({
      approve: await untilRefused(() => browser.post('cli/approve', { codeChallenge: 'A'.repeat(43), redirectUri: 'http://127.0.0.1:5/callback', state: 's' })),
      cli: await untilRefused(() => program('cli/token', { code: 'A'.repeat(43) }, '203.0.113.1')),
      migrateByAddress: await untilRefused(() => new Browser().post('session/migrate', { idToken: 'none' }, { 'CF-Connecting-IP': '203.0.113.2' })),
      migrateByUid: await untilRefused(() => new Browser().post('session/migrate', { idToken: 't' })),
      attestByAddress: await untilRefused(attest('203.0.113.3')),
      attestByUid: await untilRefused(attest('203.0.113.4', browser.cookie)),
      junkForCi: await untilRefused(() => program('ci/token', { idToken: 'junk' }, '203.0.113.5')),
    }).toEqual({ approve: 5, cli: 10, migrateByAddress: 10, migrateByUid: 5, attestByAddress: 30, attestByUid: 20, junkForCi: Infinity });
  });

  it('of long bodies is stopped early, and the importer’s before a byte is read', async () => {
    const sending = (url: string, headers: Record<string, string>) => {
      const sent = { parts: 0 };
      const body = new ReadableStream({
        pull: (c) => (sent.parts++ < 40 ? c.enqueue(new Uint8Array(1024 * 1024).fill(97)) : c.close()),
      }, { highWaterMark: 0 });
      return { sent, reply: send(new Request(`${ORIGIN}/_identity/${url}`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body, duplex: 'half' } as RequestInit)) };
    };
    const page = sending('v1/token', { Origin: ORIGIN });
    expect((await page.reply).status).toBe(400);
    expect(page.sent.parts).toBeLessThan(5);
    const { token } = await serviceToken('backend', 'import-identity', 'public');
    for (const [headers, status] of [[{}, 401], [{ Authorization: 'Bearer x' }, 403], [{ Authorization: `Bearer ${token}` }, 403]] as const) {
      const importer = sending('internal/v1/import-identity', headers);
      expect((await importer.reply).status).toBe(status);
      expect(importer.sent.parts).toBeLessThan(5);
    }
  });

  it('of made-up codes leaves nothing behind', async () => {
    const code = 'B'.repeat(43);
    await program('cli/token', { code });
    const stub = env.ONCE.get(env.ONCE.idFromName(`public:cli:${await sha256(code)}`)) as unknown as Stub;
    expect(await alarm(stub)).toBe(true);
    expect(await runInDurableObject(stub, async (_, state) => (await state.storage.list()).size)).toBe(0);
  });
});
