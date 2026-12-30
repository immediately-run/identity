// helpers.ts — tokens made by another library (jose), so the verifier isn't tested against its own signer.
import { calculateJwkThumbprint, CompactSign, exportJWK, generateKeyPair, type JWK } from 'jose';
import { keyRing, pinnedKeys, randomId, userVerifier, type UserAudience, type UserVerifierConfig } from '../src/index.js';

export const ISS = 'https://immediately.run';
export const T0 = 1_800_000_000_000;
export const nowS = T0 / 1000;
export const now = () => T0;
export const UID = 'github:42';

export interface TestKey {
  kid: string;
  privateJwk: JWK;
  publicJwk: JWK;
}

export async function newKey(): Promise<TestKey> {
  const { privateKey } = await generateKeyPair('ES256', { extractable: true });
  const privateJwk = await exportJWK(privateKey);
  const { d: _, ...publicJwk } = privateJwk;
  return { kid: await calculateJwkThumbprint(publicJwk), privateJwk, publicJwk };
}

export async function sign(key: TestKey, claims: Record<string, unknown> | string, header: Record<string, unknown> = {}): Promise<string> {
  const head = { alg: 'ES256', typ: 'JWT', kid: key.kid, ...header };
  for (const k of Object.keys(head)) if ((head as Record<string, unknown>)[k] === undefined) delete (head as Record<string, unknown>)[k];
  const text = typeof claims === 'string' ? claims : JSON.stringify(claims);
  return new CompactSign(new TextEncoder().encode(text)).setProtectedHeader(head).sign(key.privateJwk, { crit: { x: true } });
}

/** `undefined` in `change` removes the claim. */
export const userClaims = (change: Record<string, unknown> = {}) => ({
  iss: ISS, aud: 'space-service', sub: UID, tenant: 'public', provider: 'github', login: 'octo', sid: randomId(), iat: nowS, exp: nowS + 600, jti: randomId(), ...change,
});
export const ciClaims = (change: Record<string, unknown> = {}) =>
  userClaims({ sid: undefined, provider: undefined, login: undefined, ci: true, ci_version: 7, exp: nowS + 900, ...change });

export const serviceClaims = (from: string, to: string, change: Record<string, unknown> = {}): Record<string, unknown> => ({
  iss: from, sub: from, aud: `${to}-internal`, iat: nowS, exp: nowS + 60, jti: randomId(), ...change,
});

export async function verifierFor(key: TestKey, audience: UserAudience, change: Partial<UserVerifierConfig> = {}) {
  return userVerifier({ issuer: ISS, audience, keys: pinnedKeys(await keyRing([key.publicJwk])), identity: null, now, ...change });
}

export const live = { sessionLive: async () => true, ciVersion: async () => 7 };
/** The outcome in one word. */
export const word = (o: { ok: true } | { ok: false; error: string } | null) => (o === null || o.ok ? 'ok' : o.error);
