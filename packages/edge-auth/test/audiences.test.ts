// G-ID-1: a token for one audience is refused by every other verifier.
import { describe, expect, it } from 'vitest';
import { attestationVerifier, type Callee, keyRing, pinnedKeys, serviceVerifier } from '../src/index.js';
import { ISS, newKey, now, serviceClaims, sign, UID, userClaims, verifierFor, word } from './helpers.js';

const USERS = ['api', 'space-service', 'analysis', 'tenant:acme'] as const;
const CALLEES: Callee[] = ['identity', 'backend', 'api', 'space-service', 'analysis'];

describe('audiences', async () => {
  // One key for everything: only the audience can tell the tokens apart.
  const key = await newKey();
  const ring = await keyRing([key.publicJwk]);
  const attest = attestationVerifier({ issuer: ISS, keys: pinnedKeys(ring), now });
  const internal = (callee: Callee) => serviceVerifier({ callee, pairs: { importer: { x: { on: 'nothing' } } }, keys: { importer: ring }, now });
  const { sub, iat, exp, jti } = userClaims();

  const tokens: Array<[string, Record<string, unknown>]> = [
    ...USERS.map((aud): [string, Record<string, unknown>] => [aud, userClaims({ aud })]),
    ...CALLEES.map((c): [string, Record<string, unknown>] => [`${c}-internal`, serviceClaims('importer', c, { act: 'x' })]),
    ['attest', { iss: ISS, aud: 'attest', sub, iat, exp, jti }],
  ];
  const verifiers: Array<[string, (token: string) => Promise<string>]> = [
    ...USERS.map((aud): [string, (t: string) => Promise<string>] => [aud, async (t) => word(await (await verifierFor(key, aud)).verify(t))]),
    ...CALLEES.map((c): [string, (t: string) => Promise<string>] => [`${c}-internal`, async (t) => word(await internal(c).verify(t, { act: 'x', on: null }))]),
    ['attest', async (t) => word(await attest.verify(t, { anonymous: false, user: UID }))],
  ];

  for (const [aud, claims] of tokens) {
    it(`${aud} works in its own place only`, async () => {
      const token = await sign(key, claims);
      const got = Object.fromEntries(await Promise.all(verifiers.map(async ([name, verify]) => [name, await verify(token)])));
      const want = Object.fromEntries(verifiers.map(([name]) => [name, name === aud ? 'ok' : name === 'attest' ? 'attest-required' : 'forbidden']));
      expect(got).toEqual(want);
    });
  }

  it('no user verifier can be made for an internal or the attest audience', async () => {
    for (const aud of ['api-internal', 'attest', 'tenant:', '']) await expect(verifierFor(key, aud as 'api')).rejects.toThrow('audience');
  });
});
