import { beforeAll, describe, expect, it } from 'vitest';
import { identityLiveness, Budget, isUid, keyRing, openAnswer, type Pairs, randomId, serviceVerifier, type ServiceVerifier, signAnswer, signingKey, signServiceToken, ask } from '../src/index.js';
import { newKey, now, nowS, serviceClaims, sign, T0, type TestKey, UID, userClaims, verifierFor, word } from './helpers.js';

let backend: TestKey, importer: TestKey, identity: TestKey, users: TestKey;
let pairs: Pairs;
let v: ServiceVerifier;
beforeAll(async () => {
  [backend, importer, identity, users] = await Promise.all([newKey(), newKey(), newKey(), newKey()]);
  const verifier = await verifierFor(users, 'space-service');
  pairs = {
    backend: {
      sessionLive: { on: isUid, sid: true },
      ciVersion: { on: 'nothing' },
      create: { on: isUid, user: { verifier, isOn: true } },
      roleOf: { on: (s) => /^sp_/.test(s), user: { verifier, isOn: false } },
    },
    importer: { abort: { on: isUid } },
  };
  v = serviceVerifier({ callee: 'space-service', pairs, keys: { backend: await keyRing([backend.publicJwk]), importer: await keyRing([importer.publicJwk]) }, now });
});
const from = (change: Record<string, unknown>, who = 'backend') => serviceClaims(who, 'space-service', change);

describe('a service token', () => {
  it('names its caller and its use', async () => {
    const claims = from({ act: 'sessionLive', on: UID, sid: randomId() });
    expect(await v.verify(await sign(backend, claims), { act: 'sessionLive', on: UID })).toEqual({
      ok: true,
      user: null,
      token: { caller: 'backend', act: 'sessionLive', on: UID, sid: claims.sid, jti: claims.jti, issuedAt: T0, expiresAt: T0 + 60_000, useId: `backend:${claims.jti}` },
    });
  });

  it('is what signServiceToken makes', async () => {
    const { token, jti } = await signServiceToken({ caller: 'backend', key: await signingKey(backend.privateJwk), now }, { callee: 'space-service', act: 'ciVersion' });
    expect(await v.verify(token, { act: 'ciVersion', on: null })).toMatchObject({ ok: true, token: { jti, on: null, sid: null } });
  });

  // G-ID-2, for §6.3.
  const live = { act: 'sessionLive', on: UID };
  const cases: Array<[string, () => Promise<unknown>, { act: string; on: string | null }, string]> = [
    ['no token', async () => undefined, live, 'auth-required'],
    ['a user token', async () => sign(users, userClaims()), live, 'auth-required'],
    ['lives 61 seconds', async () => sign(backend, from({ act: 'ciVersion', exp: nowS + 61 })), { act: 'ciVersion', on: null }, 'forbidden'],
    ['expired', async () => sign(backend, from({ act: 'ciVersion', iat: nowS - 60, exp: nowS })), { act: 'ciVersion', on: null }, 'auth-required'],
    ['a tenant', async () => sign(backend, from({ act: 'ciVersion', tenant: 'public' })), { act: 'ciVersion', on: null }, 'forbidden'],
    ['9 iss is not sub', async () => sign(backend, from({ act: 'ciVersion', sub: 'importer' })), { act: 'ciVersion', on: null }, 'forbidden'],
    ['9 another caller’s key', async () => sign(importer, from({ act: 'ciVersion' })), { act: 'ciVersion', on: null }, 'forbidden'],
    ['10 a verb of another caller', async () => sign(backend, from({ act: 'abort', on: UID })), { act: 'abort', on: UID }, 'forbidden'],
    ['10 a verb nobody has', async () => sign(backend, from({ act: 'constructor' })), { act: 'constructor', on: null }, 'forbidden'],
    ['10 on where nothing belongs', async () => sign(backend, from({ act: 'ciVersion', on: UID })), { act: 'ciVersion', on: UID }, 'forbidden'],
    ['10 no on', async () => sign(importer, from({ act: 'abort' }, 'importer')), { act: 'abort', on: null }, 'forbidden'],
    ['10 on of another kind', async () => sign(backend, from({ act: 'roleOf', on: UID })), { act: 'roleOf', on: UID }, 'forbidden'],
    ['no sid', async () => sign(backend, from({ act: 'sessionLive', on: UID })), live, 'forbidden'],
    ['a sid on another verb', async () => sign(backend, from({ act: 'ciVersion', sid: randomId() })), { act: 'ciVersion', on: null }, 'forbidden'],
    ['11 the call is another verb', async () => sign(backend, from({ act: 'ciVersion' })), { act: 'create', on: null }, 'forbidden'],
    ['11 the call is about somebody else', async () => sign(backend, from({ act: 'sessionLive', on: UID, sid: randomId() })), { act: 'sessionLive', on: 'github:1' }, 'forbidden'],
  ];
  it.each(cases)('is refused: %s', async (_, token, call, answer) => {
    expect(word(await v.verify(await token(), call))).toBe(answer);
  });

  it('can be the only argument of a call', async () => {
    const token = await sign(backend, from({ act: 'sessionLive', on: UID, sid: randomId() }));
    expect(await v.verify(token, { act: 'sessionLive', on: { from: 'token' } })).toMatchObject({ ok: true, token: { on: UID } });
  });

  it('needs the token of the user it acts for', async () => {
    const create = async (userToken: unknown, on = UID) => v.verify(await sign(backend, from({ act: 'create', on })), { act: 'create', on, userToken });
    expect(await create(await sign(users, userClaims()))).toMatchObject({ ok: true, user: { uid: UID } });
    expect(word(await create(undefined))).toBe('auth-required');
    expect(word(await create(await sign(users, userClaims({ aud: 'api' }))))).toBe('forbidden');
    expect(word(await create(await sign(users, userClaims({ sub: 'github:1' }))))).toBe('forbidden');
    // About a space, the callee decides whether it admits the user.
    const roleOf = await v.verify(await sign(backend, from({ act: 'roleOf', on: 'sp_1' })), { act: 'roleOf', on: 'sp_1', userToken: await sign(users, userClaims()) });
    expect(roleOf).toMatchObject({ ok: true, user: { uid: UID } });
  });

  it('gives the answer of the worse token', async () => {
    const expired = await sign(backend, from({ act: 'create', on: UID, iat: nowS - 60, exp: nowS }));
    const call = (userToken: unknown) => ({ act: 'create', on: UID, userToken });
    expect(word(await v.verify(expired, call(await sign(users, userClaims()))))).toBe('auth-required');
    expect(word(await v.verify(expired, call(await sign(users, userClaims({ tenant: 'acme' })))))).toBe('forbidden');
    expect(word(await v.verify(undefined, call('nonsense')))).toBe('forbidden');
  });

  it('can’t be set up with one key for two callers', async () => {
    const ring = await keyRing([backend.publicJwk]);
    expect(() => serviceVerifier({ callee: 'api', pairs: {}, keys: { backend: ring, importer: ring }, now })).toThrow('share a key');
  });
});

// G-ID-17.
describe('a signed answer', () => {
  const question = { callee: 'identity', caller: 'backend', act: 'sessionLive', on: UID, sid: randomId(), jti: randomId() } as const;
  const signer = async (key = identity) => ({ callee: 'identity' as const, key: await signingKey(key.privateJwk), now });
  const open = async (reply: string, at = T0) => openAnswer(reply, question, await keyRing([identity.publicJwk]), () => at, new Budget());

  it('is taken for the question it answers', async () => {
    expect(await open(await signAnswer(await signer(), question, { live: true }))).toEqual({ live: true });
  });

  it('may be longer than a token', async () => {
    const list = Array.from({ length: 200 }, (_, i) => `google:${i}`.padEnd(40, '0'));
    expect(await open(await signAnswer(await signer(), question, list))).toEqual(list);
  });

  it.each([
    ['another question', { jti: randomId() }],
    ['another service', { caller: 'api' as const }],
    ['another session', { sid: randomId() }],
    ['no session', { sid: null }],
    ['another user', { on: 'github:1' }],
    ['another verb', { act: 'readAccount' }],
  ])('is refused: about %s', async (_, change) => {
    await expect(open(await signAnswer(await signer(), { ...question, ...change }, { live: true }))).rejects.toThrow();
  });

  it('is refused from another key, when it is old, and when it is a token', async () => {
    await expect(open(await signAnswer(await signer(backend), question, 1))).rejects.toThrow();
    await expect(open(await signAnswer(await signer(), question, 1), T0 + 60_000)).rejects.toThrow();
    await expect(open(await sign(identity, { iss: 'identity', aud: 'backend', re: question.jti, act: question.act, on: UID, sid: question.sid, iat: nowS, exp: nowS + 60, answer: 1 }))).rejects.toThrow();
  });

  it('serves the questions about sessions and the allowlist', async () => {
    const identityVerifier = serviceVerifier({ callee: 'identity', pairs, keys: { backend: await keyRing([backend.publicJwk]) }, now });
    const answers: Record<string, unknown> = { sessionLive: { live: false, epoch: 3 }, ciVersion: { version: 9 } };
    const send = async (token: string) => {
      const act = JSON.parse(atob((token.split('.')[1] ?? '').replaceAll('-', '+').replaceAll('_', '/'))).act as string;
      const outcome = await identityVerifier.verify(token, { act, on: { from: 'token' } });
      if (!outcome.ok) throw new Error(outcome.error);
      return signAnswer(await signer(), outcome.token, answers[act]);
    };
    const self = { caller: 'backend' as const, key: await signingKey(backend.privateJwk), now };
    const callee = { keys: await keyRing([identity.publicJwk]), send };
    const l = identityLiveness(self, callee, () => new Budget());
    expect(await l.sessionLive(UID, randomId())).toBe(false);
    expect(await l.ciVersion()).toBe(9);
    answers.sessionLive = {};
    await expect(l.sessionLive(UID, randomId())).rejects.toThrow();
    await expect(ask(self, callee, { callee: 'identity', act: 'nothingLikeIt' }, new Budget())).rejects.toThrow('forbidden');
  });
});
