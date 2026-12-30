import { describe, expect, it } from 'vitest';
import { boundKeys, Budget, keyRing, signingKey, worst, unavailable, FORBIDDEN, AUTH_REQUIRED, ATTEST_REQUIRED } from '../src/index.js';
import { newKey, T0 } from './helpers.js';

describe('keys', async () => {
  const [a, b, c, d] = await Promise.all([newKey(), newKey(), newKey(), newKey()]);

  it('computes the kid and ignores the one that is given', async () => {
    expect([...(await keyRing([{ ...a.publicJwk, kid: b.kid }])).keys()]).toEqual([a.kid]);
    expect((await signingKey(a.privateJwk)).kid).toBe(a.kid);
  });

  it('refuses a private key, a fourth key and another curve', async () => {
    await expect(keyRing([a.privateJwk])).rejects.toThrow('private');
    await expect(keyRing([a, b, c, d].map((k) => k.publicJwk))).rejects.toThrow('more than 3');
    await expect(keyRing([{ kty: 'EC', crv: 'P-384', x: 'a', y: 'b' }])).rejects.toThrow('P-256');
    await expect(signingKey(a.publicJwk)).rejects.toThrow('no private key');
  });

  function source() {
    const s = { at: T0, asked: 0, answer: [a.publicJwk] as unknown[] | null, keys: undefined as unknown as ReturnType<typeof boundKeys> };
    s.keys = boundKeys(async () => { s.asked++; if (!s.answer) throw new Error('down'); return s.answer; }, () => s.at);
    return { s, find: async (kid: string) => (await s.keys.find(kid, new Budget())).is };
  }

  it('from identity are kept for five minutes, and not one second longer in an outage', async () => {
    const { s, find } = source();
    expect(await find(a.kid)).toBe('known');
    s.answer = null;
    s.at += 5 * 60_000 - 1;
    expect(await find(a.kid)).toBe('known');
    expect(s.asked).toBe(1);
    s.at += 1;
    expect(await find(a.kid)).toBe('unavailable');
  });

  it('an unknown kid asks at most once a minute', async () => {
    const { s, find } = source();
    expect(await find(a.kid)).toBe('known');
    expect(await find(b.kid)).toBe('unavailable');
    expect(s.asked).toBe(1);
    s.answer = [a.publicJwk, b.publicJwk];
    s.at += 60_000;
    expect(await find(b.kid)).toBe('known');
    expect(await find(c.kid)).toBe('unavailable');
    expect(s.asked).toBe(2);
    s.at += 60_000;
    expect(await find(c.kid)).toBe('unknown');
  });

  it('a removed key stops within five minutes', async () => {
    const { s, find } = source();
    expect(await find(a.kid)).toBe('known');
    s.answer = [b.publicJwk];
    s.at += 5 * 60_000;
    expect(await find(a.kid)).toBe('unknown');
  });

  it('recovers within seconds of an outage at the start', async () => {
    const { s, find } = source();
    s.answer = null;
    expect(await find(a.kid)).toBe('unavailable');
    expect(await find(a.kid)).toBe('unavailable');
    expect(s.asked).toBe(1);
    s.answer = [a.publicJwk];
    s.at += 5_000;
    expect(await find(a.kid)).toBe('known');
  });
});

describe('several tokens', () => {
  it('give the answer of STORE_PORTABILITY §5.5.5', () => {
    expect(worst({ ok: true }, { ok: true })).toBeNull();
    expect(worst(AUTH_REQUIRED, FORBIDDEN, unavailable())).toBe(FORBIDDEN);
    expect(worst(AUTH_REQUIRED, unavailable(9), unavailable(3))).toEqual(unavailable(9));
    expect(worst(ATTEST_REQUIRED, AUTH_REQUIRED)).toBe(AUTH_REQUIRED);
  });
});
