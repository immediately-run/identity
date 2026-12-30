import { describe, expect, it } from 'vitest';
import { attestationVerifier, keyRing, pinnedKeys, randomId } from '../src/index.js';
import { ISS, newKey, now, nowS, sign, UID, word } from './helpers.js';

describe('an attestation token', async () => {
  const key = await newKey();
  const v = attestationVerifier({ issuer: ISS, keys: pinnedKeys(await keyRing([key.publicJwk])), now });
  const token = (change: Record<string, unknown> = {}) => sign(key, { iss: ISS, aud: 'attest', sub: UID, iat: nowS, exp: nowS + 600, jti: randomId(), ...change });
  const forUser = { anonymous: false, user: UID } as const;

  it('fits the user of the access token', async () => {
    expect(word(await v.verify(await token(), forUser))).toBe('ok');
    expect(word(await v.verify(await token({ sub: undefined }), forUser))).toBe('attest-required');
    expect(word(await v.verify(await token({ sub: 'github:1' }), forUser))).toBe('attest-required');
  });

  it('on an anonymous route, fits anybody but another user', async () => {
    const route = (user: string | null) => ({ anonymous: true, user }) as const;
    expect(word(await v.verify(await token(), route(null)))).toBe('ok');
    expect(word(await v.verify(await token({ sub: undefined }), route(null)))).toBe('ok');
    expect(word(await v.verify(await token({ sub: undefined }), route(UID)))).toBe('ok');
    expect(word(await v.verify(await token({ sub: 'github:1' }), route(UID)))).toBe('attest-required');
  });

  it.each([
    ['none', async () => undefined],
    ['nonsense', async () => 'a.b.c'],
    ['an unknown key', async () => sign(await newKey(), {})],
    ['expired', async () => token({ iat: nowS - 600, exp: nowS })],
    ['too long a life', async () => token({ exp: nowS + 601 })],
    ['a sid', async () => token({ sid: randomId() })],
    ['a tenant', async () => token({ tenant: 'public' })],
    ['another issuer', async () => token({ iss: 'https://evil.example' })],
  ])('always gives attest-required: %s', async (_, t) => {
    expect(word(await v.verify(await t(), forUser))).toBe('attest-required');
  });

  it('is unavailable when the keys are', async () => {
    const none = attestationVerifier({ issuer: ISS, keys: pinnedKeys(await keyRing([])), now });
    expect(word(await none.verify(await token(), forUser))).toBe('unavailable');
  });
});
