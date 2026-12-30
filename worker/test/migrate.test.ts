// migrate.test.ts — somebody with a Firebase session gets one of ours (IDENTITY_SPEC §9.1, G-ID-10).
import { runDurableObjectAlarm, runInDurableObject } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import { linkIdentity } from '../src/accounts';
import { Browser, claimsOf, env, freshWorld, MINUTE, nowS, outside, pass, SECOND, signedIn } from './lib/harness';

freshWorld();
const alarm = (uid: string) => runDurableObjectAlarm(env.SESSION.get(env.SESSION.idFromName(`public:${uid}`)) as never);
const signedInToFirebase = (idToken: string, uid: string, more = {}) => (outside.firebase[idToken] = { uid, provider: 'google', providerUserId: null, login: 'a@example.com', authTime: nowS(), ...more });
const ended = { status: 401, body: { error: 'session-ended' } };

describe('migrating', () => {
  it('opens a session for the same uid, and says who signed in', async () => {
    signedInToFirebase('t', 'github:42');
    const browser = new Browser();
    expect(await browser.post('session/migrate', { idToken: 't' })).toMatchObject({ status: 200, body: { uid: 'github:42', provider: 'google', login: 'a@example.com' } });
    expect(claimsOf(await browser.token())).toMatchObject({ sub: 'github:42', provider: 'google', login: 'a@example.com' });
  });

  it('refuses what the backend refuses, such as a token from the bridge', async () => {
    expect(await new Browser().post('session/migrate', { idToken: 'bridged' })).toMatchObject(ended);
    expect((await new Browser().post('session/migrate', {})).status).toBe(400);
  });

  it('is no sign-out while the backend is down or answers nonsense', async () => {
    outside.backendDown = true;
    expect(await new Browser().post('session/migrate', { idToken: 't' })).toMatchObject({ status: 503, body: { error: 'unavailable' } });
    outside.backendDown = false;
    signedInToFirebase('t', 'github:42', { authTime: 'yesterday' });
    expect((await new Browser().post('session/migrate', { idToken: 't' })).status).toBe(503);
  });

  it('never brings an ended session back, however long somebody waits', async () => {
    signedInToFirebase('before', 'github:42');
    pass(MINUTE);
    await (await signedIn('github:42')).post('session/logout');
    const migrate = async (idToken: string) => new Browser().post('session/migrate', { idToken });
    expect(await migrate('before')).toMatchObject(ended);
    pass(SECOND);
    signedInToFirebase('after', 'github:42');
    expect(await migrate('after'), 'while Firebase hasn’t heard').toMatchObject(ended);
    await alarm('github:42');
    expect(await migrate('after'), 'while it has to hear again').toMatchObject(ended);
    pass(2 * MINUTE);
    await alarm('github:42');
    expect(await migrate('before')).toMatchObject(ended);
    expect((await migrate('after')).status).toBe(200);
  });

  it('refuses a uid that is linked to another one', async () => {
    signedInToFirebase('t', 'google:117');
    await linkIdentity(env, 'google:117', 'github:42');
    expect(await new Browser().post('session/migrate', { idToken: 't' })).toMatchObject(ended);
  });

  it('G-ID-19: leaves no session behind if the uid is linked at the same moment', async () => {
    for (let i = 0; i < 10; i++) {
      const uid = `google:${i}`;
      signedInToFirebase('t', uid, { authTime: nowS() + 1 });
      const browser = new Browser();
      await Promise.all([browser.post('session/migrate', { idToken: 't' }), linkIdentity(env, uid, 'github:42')]);
      if (browser.cookie) expect(await browser.isSignedIn(), uid).toBe(false);
      const left = await runInDurableObject(env.SESSION.get(env.SESSION.idFromName(`public:${uid}`)) as unknown as DurableObjectStub, (_, state) => state.storage.sql.exec('SELECT sid FROM session').toArray());
      expect(left, uid).toEqual([]);
    }
  });
});
