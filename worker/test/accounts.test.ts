// accounts.test.ts — accounts and links (IDENTITY_SPEC §3.6, §7.2, §9.2). It has every case of the
// backend's accountLinking.test.ts.
import { reset, runDurableObjectAlarm, runInDurableObject } from 'cloudflare:test';
import { describe, expect, it, vi } from 'vitest';
import { linkIdentity } from '../src/accounts';
import { hashOf, newCookie, setCookie } from '../src/cookie';
import { directoryOf, sessionOf } from '../src/objects';
import { LOCK_MS, LOOKUPS_PER_HOUR, LOOKUPS_PER_USER_PER_HOUR } from '../src/objects/directory';
import { POLICY } from '../src/policy';
import { openSession } from '../src/signIn';
import { Browser, claimsOf, env, freshWorld, MINUTE, outside, pass, signedIn } from './lib/harness';

freshWorld();
const directory = () => directoryOf(env);
const uidOf = async (browser: Browser) => claimsOf(await browser.token()).sub;

describe('linking', () => {
  it('makes the second identity sign in to the first account', async () => {
    const browser = await signedIn('github:42');
    expect(await browser.link('google:117')).toMatchObject({ status: 200, body: { linked: true, secondaryUid: 'google:117', primaryUid: 'github:42' } });
    expect(await uidOf(await signedIn('google:117'))).toBe('github:42');
    expect((await browser.post('links', {}, { Authorization: `Bearer ${await browser.token()}` })).body).toEqual({
      primaryUid: 'github:42',
      links: [{ secondaryUid: 'google:117', createdAtMs: Date.now() }],
    });
  });

  it('refuses an identity that has data, here or in Firestore, and leaves no lock', async () => {
    const browser = await signedIn('github:42');
    outside.withData.add('google:117');
    expect(await browser.link('google:117')).toMatchObject({ status: 409, body: { error: 'link_conflict', reason: 'secondary_has_data' } });
    outside.withData.clear();
    expect((await browser.link('google:117')).status).toBe(200);
    await (await signedIn('google:118')).post('accounts/provision');
    expect(await browser.link('google:118')).toMatchObject({ status: 409, body: { error: 'link_conflict' } });
  });

  it('fails if Firestore can’t be asked, and leaves no lock', async () => {
    const browser = await signedIn('github:42');
    outside.backendDown = true;
    expect(await browser.link('google:117')).toMatchObject({ status: 503, body: { error: 'unavailable' } });
    outside.backendDown = false;
    expect((await browser.link('google:117')).status).toBe(200);
  });

  it('asks Firestore no more once nothing there counts', async () => {
    await directory().setPhase('complete', []);
    outside.withData.add('google:117');
    expect((await (await signedIn('github:42')).link('google:117')).status).toBe(200);
  });

  it('never takes an identity away from another account', async () => {
    await (await signedIn('github:42')).link('google:117');
    expect(await (await signedIn('github:99')).link('google:117')).toMatchObject({ status: 409, body: { error: 'link_already_bound' } });
  });

  it('may be repeated', async () => {
    const browser = await signedIn('github:42');
    await browser.link('google:117');
    expect((await browser.link('google:117')).status).toBe(200);
  });

  it('refuses an identity with itself', async () => {
    expect(await (await signedIn('github:42')).link('github:42')).toMatchObject({ status: 409, body: { error: 'invalid_link' } });
  });

  it('makes no chains, from either end', async () => {
    const a = await signedIn('github:1');
    await a.link('google:2');
    // google:2 has an account of its own for whoever still has an old session.
    await expect(linkIdentity(env, 'google:3', 'google:2')).rejects.toMatchObject({ status: 401 });
    await expect(linkIdentity(env, 'github:1', 'google:9')).rejects.toMatchObject({ status: 409, body: { error: 'link_conflict' } });
  });

  it('needs the api token of the same user, and a live session', async () => {
    const [browser, other] = [await signedIn('github:42'), await signedIn('github:99')];
    const { body } = await browser.start('google:117', { link: true });
    const link = (Authorization: string | null) => browser.post('google/link', body, { Authorization });
    expect(await link(null)).toMatchObject({ status: 401, body: { error: 'auth-required' } });
    expect(await link(`Bearer ${await browser.token('space-service')}`)).toMatchObject({ status: 403 });
    expect(await link(`Bearer ${await other.token()}`)).toMatchObject({ status: 403, body: { error: 'forbidden' } });
    const token = `Bearer ${await browser.token()}`;
    await browser.post('session/logout');
    expect(await link(token)).toMatchObject({ status: 401, body: { error: 'session-ended' } });
    expect(outside.exchanged).not.toContain('code-117');
  });

  it('needs a sign-in with the first identity lately, if the owner says so', async () => {
    const browser = await signedIn('github:42');
    await browser.link('google:117');
    vi.spyOn(POLICY, 'linkNeedsSignInWithinMs', 'get').mockReturnValue(10 * MINUTE);
    pass(9 * MINUTE);
    expect((await browser.link('google:118')).status).toBe(200);
    pass(2 * MINUTE);
    expect(await browser.link('google:119')).toMatchObject({ status: 403, body: { error: 'sign-in-again' } });
    expect(await (await signedIn('google:117')).link('google:119')).toMatchObject({ status: 403, body: { error: 'sign-in-again' } });
  });
});

describe('G-ID-9: a link and data', () => {
  it('never both, if they happen at once', async () => {
    for (let i = 0; i < 20; i++) {
      const second = `google:${i}`;
      const provision = () => directory().provision(second);
      const link = () => linkIdentity(env, second, 'github:42').then(() => 'linked', () => 'refused');
      const [a, b] = await Promise.all(i % 2 ? [provision(), link()] : [link(), provision()].reverse());
      const { exists, linkedTo } = (await directory().readAccount(second)) as { exists: boolean; linkedTo: string | null };
      expect(exists && linkedTo !== null, `${i}: ${a} ${b}`).toBe(false);
      expect(exists || linkedTo !== null).toBe(true);
    }
  });

  it('no data while Firestore is asked, and for a minute if that never ends', async () => {
    const lock = await directory().lock('google:117', 'github:42');
    expect(lock).toMatchObject({ askFirestore: true });
    const browser = await signedIn('google:117');
    expect(await browser.post('accounts/provision')).toMatchObject({ status: 409, body: { error: 'secondary_link_in_progress' } });
    expect(await directory().lock('google:117', 'github:99')).toBe('link_in_progress');
    pass(LOCK_MS);
    expect(await browser.post('accounts/provision')).toMatchObject({ status: 200, body: { provisioned: true, outcome: 'created' } });
    expect(await directory().link('google:117', 'github:42', (lock as { lock: string }).lock)).toBe('link_conflict');
  });

  it('no link with a lock that somebody else has by now', async () => {
    const { lock } = (await directory().lock('google:117', 'github:42')) as { lock: string };
    pass(LOCK_MS);
    await directory().lock('google:117', 'github:99');
    expect(await directory().link('google:117', 'github:42', lock)).toBe('lock-lost');
    await directory().unlock('google:117', lock);
    expect(await directory().lock('google:117', 'github:42')).toBe('link_in_progress');
  });

  it('no data for an identity that is linked', async () => {
    await (await signedIn('github:42')).link('google:117');
    expect(await directory().provision('google:117')).toBe('linked-away');
    // Such a session shouldn't exist. If one does, it ends here.
    const cookie = newCookie('google:117');
    const session = await sessionOf(env, 'google:117').open(cookie.sid, await hashOf(cookie), { provider: 'google', providerUserId: '117', login: '' });
    const browser = Object.assign(new Browser(), { cookie: (await setCookie(env, cookie, session.expiresAt)).split(';')[0]! });
    expect(await browser.isSignedIn()).toBe(true);
    expect(await browser.post('accounts/provision')).toMatchObject({ status: 401, body: { error: 'session-ended' } });
    expect(await browser.isSignedIn()).toBe(false);
  });
});

describe('unlinking', () => {
  it('gives the identity an account of its own again, which another can have', async () => {
    const browser = await signedIn('github:42');
    await browser.link('google:117');
    expect(await browser.unlink('google:117')).toMatchObject({ status: 200, body: { unlinked: true, secondaryUid: 'google:117' } });
    expect(await uidOf(await signedIn('google:117'))).toBe('google:117');
    expect((await (await signedIn('github:99')).link('google:117')).status).toBe(200);
  });

  it('is only for the account that has it, and doesn’t say whose it is', async () => {
    await (await signedIn('github:42')).link('google:117');
    const stranger = await signedIn('github:99');
    expect(await stranger.unlink('google:117')).toMatchObject({ status: 404, body: { error: 'not_linked' } });
    expect(await stranger.unlink('google:118')).toMatchObject({ status: 404, body: { error: 'not_linked' } });
    expect(await stranger.unlink('github:99')).toMatchObject({ status: 400, body: { error: 'cannot_unlink_primary' } });
  });
});

describe('G-ID-19: sessions', () => {
  it('of the second identity end when it is linked, in Firebase too', async () => {
    const second = await signedIn('google:117');
    const first = await signedIn('github:42');
    await first.link('google:117');
    expect(await second.isSignedIn()).toBe(false);
    expect(await first.isSignedIn()).toBe(true);
    await runDurableObjectAlarm(env.SESSION.get(env.SESSION.idFromName('public:google:117')) as never);
    expect(outside.revoked).toContain('google:117');
  });

  it('that the second identity opened end when it is unlinked, and no others', async () => {
    const first = await signedIn('github:42');
    await first.link('google:117');
    await first.link('google:118');
    const [second, third] = [await signedIn('google:117'), await signedIn('google:118')];
    await first.unlink('google:117');
    expect([await first.isSignedIn(), await second.isSignedIn(), await third.isSignedIn()]).toEqual([true, false, true]);
  });

  it('that don’t say who opened them end with any identity of that provider', async () => {
    const first = await signedIn('github:42');
    await first.link('google:117');
    const session = sessionOf(env, 'github:42');
    await session.open('sid-from-firebase-google', 'h', { provider: 'google', providerUserId: null, login: '' });
    await session.open('sid-from-firebase-github', 'h', { provider: 'github', providerUserId: null, login: '' });
    await first.unlink('google:117');
    expect((await session.status('sid-from-firebase-google')).live).toBe(false);
    expect((await session.status('sid-from-firebase-github')).live).toBe(true);
  });

  it.each([
    ['link', async (): Promise<void> => linkIdentity(env, 'google:117', 'github:42')],
    ['unlink', async (): Promise<void> => void (await directory().unlink('google:117', 'github:42'))],
  ] as const)('of a sign-in that a %s overtakes don’t stay', async (what, change) => {
    if (what === 'unlink') await linkIdentity(env, 'google:117', 'github:42');
    const uid: string = what === 'link' ? 'google:117' : 'github:42';
    // The change comes between the first look at the links and the new session.
    const real = env.SESSION.idFromName.bind(env.SESSION);
    let once = true;
    const slow: unknown = {
      ...env,
      SESSION: {
        idFromName: real,
        get: (id: DurableObjectId): unknown => {
          const stub = env.SESSION.get(id) as unknown as { call(m: string, s: unknown): Promise<unknown> };
          return {
            call: async (method: string, sealed: unknown): Promise<unknown> => {
              if (method === 'open' && once) {
                once = false;
                await change();
              }
              return stub.call(method, sealed);
            },
          };
        },
      },
    };
    await expect(openSession(slow as typeof env, { provider: 'google', providerUserId: '117', login: '', uid: 'google:117' })).rejects.toMatchObject({ status: 503 });
    expect(once).toBe(false);
    const left = await runInDurableObject(env.SESSION.get(env.SESSION.idFromName(`public:${uid}`)) as unknown as DurableObjectStub, (_, state) => state.storage.sql.exec('SELECT sid FROM session').toArray());
    expect(left).toEqual([]);
  });
});

describe('the directory', () => {
  it('says nothing before the import is done, and never goes back', async () => {
    await reset();
    expect(await directory().resolve('google:1')).toBe('unavailable');
    expect(await directory().provision('google:1')).toBe('unavailable');
    expect(await directory().lock('google:1', 'google:2')).toBe('unavailable');
    expect(await directory().setPhase('complete', [])).toMatchObject({ phase: 'importing' });
    expect(await directory().setPhase('switched', [])).toMatchObject({ phase: 'switched' });
    expect(await directory().setPhase('complete', [])).toMatchObject({ phase: 'complete' });
    expect(await directory().setPhase('switched', [])).toMatchObject({ phase: 'complete' });
    expect(await directory().resolve('google:1')).toEqual({ uid: 'google:1' });
  });

  it('records every change with a number and a mark that it is ours', async () => {
    const lines: Record<string, unknown>[] = [];
    vi.spyOn(console, 'log').mockImplementation((line: string) => void lines.push(JSON.parse(line)));
    await directory().provision('github:42');
    await directory().provision('github:42');
    await linkIdentity(env, 'google:117', 'github:42');
    await directory().unlink('google:117', 'github:42');
    const changes = lines.filter((l) => l.kind === 'identity:directory-changed');
    expect(changes.map(({ seq, change, uid, other }) => ({ seq, change, uid, other }))).toEqual([
      { seq: 1, change: 'account-created', uid: 'github:42', other: null },
      { seq: 2, change: 'linked', uid: 'github:42', other: 'google:117' },
      { seq: 3, change: 'unlinked', uid: 'github:42', other: 'google:117' },
    ]);
    expect(changes.every((c) => /^[\w-]{43}$/.test(String(c.mac)))).toBe(true);
  });
});

describe('looking up a handle', () => {
  const answerWith = (response: () => Response) => (outside.other = (url) => (url.startsWith('https://api.github.com/users/') ? response() : null) as Response);

  it('finds the uid', async () => {
    answerWith(() => Response.json({ id: 7, login: 'Octo', type: 'User' }));
    expect(await (await signedIn('google:1')).post('users/lookup', { provider: 'github', login: 'octo' })).toMatchObject({ status: 200, body: { uid: 'github:7', login: 'Octo' } });
  });

  it('says that there is nobody, and that GitHub has had enough', async () => {
    const browser = await signedIn('google:1');
    answerWith(() => new Response('{}', { status: 404 }));
    expect(await browser.post('users/lookup', { provider: 'github', login: 'octo' })).toMatchObject({ status: 404, body: { error: 'not_found' } });
    answerWith(() => new Response('{}', { status: 429 }));
    expect(await browser.post('users/lookup', { provider: 'github', login: 'octo' })).toMatchObject({ status: 429, body: { error: 'rate-limited' } });
  });

  it('is limited for one user and for all', async () => {
    const take = async (uid: string, times: number) => {
      const answers = [];
      for (let i = 0; i < times; i++) answers.push(directory().takeLookup(uid));
      return (await Promise.all(answers)).filter((a) => a.allowed).length;
    };
    expect(await take('github:1', LOOKUPS_PER_USER_PER_HOUR + 5)).toBe(LOOKUPS_PER_USER_PER_HOUR);
    const users = LOOKUPS_PER_HOUR / LOOKUPS_PER_USER_PER_HOUR;
    let all = LOOKUPS_PER_USER_PER_HOUR;
    for (let i = 2; i <= users + 1; i++) all += await take(`github:${i}`, LOOKUPS_PER_USER_PER_HOUR);
    expect(all).toBe(LOOKUPS_PER_HOUR);
    pass(60 * MINUTE);
    expect(await take('github:1', 1)).toBe(1);
  });
});
