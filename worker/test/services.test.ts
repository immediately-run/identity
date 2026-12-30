// services.test.ts — what other services may ask identity (IDENTITY_SPEC §5).
import { exports } from 'cloudflare:workers';
import { Budget, keyRing, openAnswer } from '@immediately-run/edge-auth';
import { describe, expect, it } from 'vitest';
import { signState } from '../src/state';
import type { Internal } from '../src/worker';
import { askAs, claimsOf, env, freshWorld, outside, serviceCall, serviceToken, sha256, signedIn } from './lib/harness';

freshWorld();
const internal = (exports as unknown as { Internal: Pick<Internal, 'getKeys' | 'sessionLive' | 'readAccount' | 'provision'> }).Internal;
const open = async (reply: Awaited<ReturnType<Internal['sessionLive']>>, asked: Omit<Parameters<typeof openAnswer>[1], 'callee'>) => {
  if (!reply.ok) throw new Error(reply.error);
  return openAnswer(reply.answer, { callee: 'identity', ...asked }, await keyRing([env.TEST_SERVICE_PUBLIC]), Date.now, new Budget());
};

describe('over a binding', () => {
  it('getKeys gives the public keys', async () => {
    const keys = await internal.getKeys();
    expect(keys.map((k) => Object.keys(k).sort())).toEqual([['crv', 'kty', 'x', 'y']]);
  });

  it('sessionLive says whether a session is live, and nobody else can say it', async () => {
    const browser = await signedIn('google:1');
    const sid = claimsOf(await browser.token()).sid as string;
    const ask = async () => {
      const { token, jti } = await serviceToken('space-service', 'sessionLive', 'google:1', { sid });
      return open(await internal.sessionLive(token), { caller: 'space-service', act: 'sessionLive', on: 'google:1', sid, jti });
    };
    expect(await ask()).toEqual({ live: true, epoch: 0 });
    await browser.post('session/logout');
    expect(await ask()).toEqual({ live: false, epoch: Math.floor(Date.now() / 1000) });
  });

  it('a token works once, for its own verb, and only from a service that may', async () => {
    const { token } = await serviceToken('backend', 'readAccount', 'google:1');
    expect(await internal.sessionLive(token)).toEqual({ ok: false, error: 'forbidden' });
    expect((await internal.readAccount(token)).ok).toBe(true);
    expect((await internal.readAccount(token)).ok).toBe(false);
    expect(await internal.readAccount((await serviceToken('space-service', 'readAccount', 'google:1')).token)).toEqual({ ok: false, error: 'forbidden' });
    expect((await internal.readAccount('')).ok).toBe(false);
  });

  describe('provision', () => {
    const provision = async (on: string, userToken: string) => {
      const { token, jti } = await serviceToken('api', 'provision', on);
      return { reply: await internal.provision(token, userToken), jti };
    };

    it('makes the account of the user whose token it is', async () => {
      const { reply, jti } = await provision('google:1', await (await signedIn('google:1')).token());
      expect(await open(reply, { caller: 'api', act: 'provision', on: 'google:1', jti })).toEqual({ status: 200, body: { provisioned: true, outcome: 'created' } });
      expect(await askAs('backend', 'readAccount', 'google:1')).toEqual({ exists: true, links: [], linkedTo: null });
    });

    it('refuses the token of another user, for another service, or of an ended session', async () => {
      const browser = await signedIn('google:1');
      const token = await browser.token();
      expect((await provision('google:2', token)).reply).toEqual({ ok: false, error: 'forbidden' });
      expect((await provision('google:1', await browser.token('space-service'))).reply.ok).toBe(false);
      expect((await provision('google:1', '')).reply.ok).toBe(false);
      await browser.post('session/logout');
      expect((await provision('google:1', token)).reply).toEqual({ ok: false, error: 'forbidden' });
      expect(await askAs('backend', 'readAccount', 'google:1')).toMatchObject({ exists: false });
    });
  });
});

describe('over HTTP, for the backend', () => {
  it('refuses without a token of ours, about another uid than the token’s, and for a verb that isn’t there', async () => {
    const { token } = await serviceToken('backend', 'readAccount', 'google:1');
    expect(await serviceCall('nothing', 'readAccount', { on: 'google:1' })).toMatchObject({ status: 403 });
    expect(await serviceCall(token, 'readAccount', { on: 'google:2' })).toMatchObject({ status: 403, body: { error: 'forbidden' } });
    expect((await serviceCall(token, 'readAccount', {})).status).toBe(403);
    for (const act of ['endAll', 'constructor', 'provision']) {
      expect((await serviceCall((await serviceToken('backend', act, 'google:1')).token, act, { on: 'google:1' })).status, act).toBe(403);
    }
  });

  it('carries out what an old build asked the backend for, with the codes it knows', async () => {
    const ask = (act: string, request: Record<string, unknown> = {}) => askAs('backend', `proxy:${act}`, 'github:42', { request });
    expect(await ask('provision')).toEqual({ status: 200, body: { provisioned: true, outcome: 'created' } });

    // An old build gets its state from the backend, which signs with the same secret.
    const state = await signState(env.AUTH_STATE_SECRET, { nonce: 'n', provider: 'google', return: { kind: 'home' }, now: Date.now(), binding: await sha256('b'), linkPrimaryUid: 'github:42' });
    const body = { code: 'code-117', state, binding: 'b', redirect_uri: `${env.ORIGIN}/auth/google/callback`, verifier: 'v' };
    expect(await askAs('backend', 'proxy:link', 'github:99', { request: { provider: 'google', body } })).toEqual({ status: 403, body: { error: 'link_identity_mismatch' } });
    expect(outside.exchanged).toEqual([]);
    expect(await ask('link', { provider: 'google', body })).toMatchObject({ status: 200, body: { linked: true, secondaryUid: 'google:117' } });
    expect(await ask('links')).toMatchObject({ status: 200, body: { links: [{ secondaryUid: 'google:117' }] } });
    expect(await ask('unlink', { provider: 'google', body: { providerUserId: '117' } })).toMatchObject({ status: 200 });
    expect(await ask('unlink', { provider: 'google', body: { providerUserId: '117' } })).toEqual({ status: 404, body: { error: 'not_linked' } });
    outside.other = (url) => (url.includes('/users/') ? Response.json({ id: 7, login: 'Octo', type: 'User' }) : null) as Response;
    expect(await ask('lookup', { provider: 'github', login: 'octo' })).toMatchObject({ status: 200, body: { uid: 'github:7' } });
  });
});
