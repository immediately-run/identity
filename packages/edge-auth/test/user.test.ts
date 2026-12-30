import { beforeAll, describe, expect, it } from 'vitest';
import { Budget, keyRing, pinnedKeys, randomId, useUp } from '../src/index.js';
import { ciClaims, live, newKey, now, nowS, sign, T0, type TestKey, UID, userClaims, verifierFor, word } from './helpers.js';

let key: TestKey;
let stranger: TestKey;
beforeAll(async () => {
  [key, stranger] = await Promise.all([newKey(), newKey()]);
});

describe('a user token', () => {
  it('says who the user is', async () => {
    const v = await verifierFor(key, 'space-service');
    const claims = userClaims();
    expect(await v.verify(await sign(key, claims))).toEqual({
      ok: true,
      token: { uid: UID, tenant: 'public', sid: claims.sid, jti: claims.jti, roles: [], cli: false, ci: false, shown: { provider: 'github', login: 'octo' }, issuedAt: T0, expiresAt: T0 + 600_000, useId: null },
    });
  });

  // G-ID-2: each token is wrong in one thing only.
  const cases: Array<[string, () => Promise<unknown>, string]> = [
    ['1 no token', async () => undefined, 'auth-required'],
    ['1 an empty token', async () => '', 'auth-required'],
    ['2 not a string', async () => ({}), 'forbidden'],
    ['2 not three parts', async () => 'a.b', 'forbidden'],
    ['2 five parts', async () => `${await sign(key, userClaims())}.x.y`, 'forbidden'],
    ['2 over 4 KB', async () => sign(key, userClaims({ login: 'x'.repeat(4096) })), 'forbidden'],
    ['2 another typ', async () => sign(key, userClaims(), { typ: 'ir-answer+jwt' }), 'forbidden'],
    ['2 no kid', async () => sign(key, userClaims(), { kid: undefined }), 'forbidden'],
    ['2 a key in the header', async () => sign(key, userClaims(), { jwk: key.publicJwk }), 'forbidden'],
    ['2 a crit header', async () => sign(key, userClaims(), { crit: ['x'], x: 1 }), 'forbidden'],
    ['2 alg none', async () => { const [, b] = (await sign(key, userClaims())).split('.'); return `${btoa(JSON.stringify({ alg: 'none', typ: 'JWT', kid: key.kid })).replace(/=+$/, '')}.${b}.AAAA`; }, 'forbidden'],
    ['3 an unknown key', async () => sign(stranger, userClaims()), 'auth-required'],
    ['4 a stranger with our kid', async () => sign(stranger, userClaims(), { kid: key.kid }), 'forbidden'],
    ['4 changed claims', async () => { const [h, , s] = (await sign(key, userClaims())).split('.'); const [, b] = (await sign(key, userClaims({ sub: 'github:1' }))).split('.'); return `${h}.${b}.${s}`; }, 'forbidden'],
    ['5 another issuer', async () => sign(key, userClaims({ iss: 'https://staging.immediately.run' })), 'forbidden'],
    ['5 a list of audiences', async () => sign(key, userClaims({ aud: ['space-service'] })), 'forbidden'],
    ['6 claims that are no object', async () => sign(key, '[1]'), 'forbidden'],
    ...['sub', 'tenant', 'provider', 'login', 'sid', 'iat', 'exp', 'jti'].map((name): [string, () => Promise<unknown>, string] => [`6 no ${name}`, async () => sign(key, userClaims({ [name]: undefined })), 'forbidden']),
    ['6 an unknown claim', async () => sign(key, userClaims({ scope: 'read' })), 'forbidden'],
    ['6 sub is a number', async () => sign(key, userClaims({ sub: 42 })), 'forbidden'],
    ['6 a NUL in sub', async () => sign(key, userClaims({ sub: 'a\0b' })), 'forbidden'],
    ['6 a short jti', async () => sign(key, userClaims({ jti: 'abc' })), 'forbidden'],
    ['6 cli: false', async () => sign(key, userClaims({ cli: false })), 'forbidden'],
    ['6 an act, as a service token has', async () => sign(key, userClaims({ act: 'create' })), 'forbidden'],
    ['7 lives too long', async () => sign(key, userClaims({ exp: nowS + 601 })), 'forbidden'],
    ['7 comes from the future', async () => sign(key, userClaims({ iat: nowS + 31, exp: nowS + 100 })), 'forbidden'],
    ['7 half a second', async () => sign(key, userClaims({ iat: nowS + 0.5 })), 'forbidden'],
    ['8 expired just now', async () => sign(key, userClaims({ iat: nowS - 600, exp: nowS })), 'auth-required'],
    ['9 ci with a sid', async () => sign(key, ciClaims({ sid: randomId() })), 'forbidden'],
    ['9 ci with cli', async () => sign(key, ciClaims({ cli: true })), 'forbidden'],
    ['9 ci without a version', async () => sign(key, ciClaims({ ci_version: undefined })), 'forbidden'],
    ['9 a version without ci', async () => sign(key, userClaims({ ci_version: 7 })), 'forbidden'],
    ['10 roles for another audience than api', async () => sign(key, userClaims({ roles: ['operator'] })), 'forbidden'],
    ['11 another tenant', async () => sign(key, userClaims({ tenant: 'acme' })), 'forbidden'],
    ['11 wins over 8', async () => sign(key, userClaims({ tenant: 'acme', iat: nowS - 600, exp: nowS })), 'forbidden'],
  ];
  it.each(cases)('is refused: %s', async (_, token, answer) => {
    const v = await verifierFor(key, 'space-service', { identity: live });
    expect(word(await v.verify(await token()))).toBe(answer);
  });

  it('may come from 30 seconds ahead', async () => {
    const v = await verifierFor(key, 'space-service');
    expect(word(await v.verify(await sign(key, userClaims({ iat: nowS + 30, exp: nowS + 630 }))))).toBe('ok');
  });

  it('keeps roles apart: operator is for people, preauth for CI', async () => {
    const v = await verifierFor(key, 'api', { identity: live });
    const word_ = async (claims: object) => word(await v.verify(await sign(key, { ...claims, aud: 'api' })));
    expect(await word_(userClaims({ roles: ['operator'] }))).toBe('ok');
    expect(await word_(ciClaims({ roles: ['preauth'] }))).toBe('ok');
    expect(await word_(userClaims({ roles: ['preauth'] }))).toBe('forbidden');
    expect(await word_(ciClaims({ roles: ['operator'] }))).toBe('forbidden');
    expect(await word_(userClaims({ roles: [] }))).toBe('forbidden');
    expect(await word_(userClaims({ roles: 'operator' }))).toBe('forbidden');
  });

  it('is unavailable without a key', async () => {
    const v = await verifierFor(key, 'space-service', { keys: pinnedKeys(await keyRing([])) });
    expect(await v.verify(await sign(key, userClaims()))).toEqual({ ok: false, error: 'unavailable', retryAfter: 5 });
  });
});

describe('questions to identity', () => {
  const cli = (change = {}) => userClaims({ cli: true, exp: nowS + 900, ...change });

  it('asks about the session for the CLI and for roles, and for no other token', async () => {
    const asked: string[] = [];
    const identity = { ...live, sessionLive: async (uid: string, sid: string) => (asked.push(`${uid} ${sid}`), true) };
    const v = await verifierFor(key, 'api', { identity });
    const [plain, c, role] = [userClaims({ aud: 'api' }), cli({ aud: 'api' }), userClaims({ aud: 'api', roles: ['operator'] })];
    for (const claims of [plain, c, role]) expect(word(await v.verify(await sign(key, claims)))).toBe('ok');
    expect(asked).toEqual([`${UID} ${c.sid}`, `${UID} ${role.sid}`]);
  });

  it('refuses an ended session, and answers unavailable without an answer', async () => {
    const token = await sign(key, cli());
    const outcome = async (identity: Parameters<typeof verifierFor>[2]) => word(await (await verifierFor(key, 'space-service', identity)).verify(token));
    expect(await outcome({ identity: { ...live, sessionLive: async () => false } })).toBe('forbidden');
    expect(await outcome({ identity: { ...live, sessionLive: async () => { throw new Error('down'); } } })).toBe('unavailable');
    expect(await outcome({ identity: null })).toBe('unavailable');
    expect(await outcome({ identity: { ...live, sessionLive: async () => 'yes' as unknown as boolean } })).toBe('forbidden');
  });

  it('keeps an answer for 30 seconds, for this session only, and keeps no failure', async () => {
    let at = T0;
    let answer: boolean | null = null;
    let asked = 0;
    const identity = { ...live, sessionLive: async () => { asked++; if (answer === null) throw new Error('down'); return answer; } };
    const v = await verifierFor(key, 'space-service', { identity, now: () => at });
    const [a, b] = [await sign(key, cli()), await sign(key, cli())];
    expect(word(await v.verify(a))).toBe('unavailable');
    answer = true;
    expect(word(await v.verify(a))).toBe('ok');
    answer = false;
    at += 29_999;
    expect(word(await v.verify(a))).toBe('ok');
    expect(word(await v.verify(b))).toBe('forbidden');
    at += 1;
    expect(word(await v.verify(a))).toBe('forbidden');
    expect(asked).toBe(4);
  });

  it('refuses a CI token from before the current allowlist', async () => {
    const v = await verifierFor(key, 'space-service', { identity: live });
    expect(word(await v.verify(await sign(key, ciClaims({ ci_version: 6 }))))).toBe('forbidden');
    expect(word(await v.verify(await sign(key, ciClaims({ ci_version: 7 }))))).toBe('ok');
    const down = await verifierFor(key, 'space-service', { identity: { ...live, ciVersion: async () => { throw new Error('down'); } } });
    expect(word(await down.verify(await sign(key, ciClaims())))).toBe('unavailable');
  });

  it('never waits longer than the budget', async () => {
    const v = await verifierFor(key, 'space-service', { identity: { ...live, sessionLive: () => new Promise<boolean>(() => {}) } });
    const budget = new Budget(20);
    expect(word(await v.verify(await sign(key, cli()), budget))).toBe('unavailable');
    // Nothing is left for a second wait of the same call.
    await expect(budget.wait(async () => 1)).rejects.toThrow('the wait is over');
  });

  it('refuses a token that expired during the wait', async () => {
    let at = T0;
    const v = await verifierFor(key, 'space-service', { now: () => at, identity: { ...live, sessionLive: async () => { at += 900_000; return true; } } });
    expect(word(await v.verify(await sign(key, cli())))).toBe('auth-required');
  });
});

describe('using a token up', () => {
  const store = () => {
    const kept = new Map<string, number>();
    return { kept, use: async (id: string, until: number) => !kept.has(id) && (kept.set(id, until), true) };
  };

  it('works once for CI, and always for a person', async () => {
    const v = await verifierFor(key, 'space-service', { identity: live });
    const s = store();
    const ci = await v.verify(await sign(key, ciClaims()));
    const person = await v.verify(await sign(key, userClaims()));
    if (!ci.ok || !person.ok) throw new Error('refused');
    expect(word(await useUp(ci.token, s))).toBe('ok');
    expect(word(await useUp(ci.token, s))).toBe('forbidden');
    expect(word(await useUp(person.token, s))).toBe('ok');
    expect(word(await useUp(person.token, s))).toBe('ok');
    expect(s.kept.size).toBe(1);
    expect([...s.kept.values()][0]).toBeGreaterThanOrEqual(ci.token.expiresAt);
  });

  it('is unavailable when the store is', async () => {
    const token = { useId: 'ci:x', expiresAt: now() };
    expect(word(await useUp(token, { use: async () => { throw new Error('down'); } }))).toBe('unavailable');
    expect(word(await useUp(token, { use: () => new Promise<boolean>(() => {}) }, new Budget(10)))).toBe('unavailable');
  });
});
