// jwt.ts — rows 1 to 4 and 7 of IDENTITY_SPEC §6.1, which every token shares, and the signer that
// makes what they accept.
import type { Budget } from './budget.js';
import { encode, fromBase64Url, jsonObject, toBase64Url } from './bytes.js';
import type { KeySource, SigningKey } from './keys.js';
import { AUTH_REQUIRED, FORBIDDEN, type Outcome, unavailable } from './refusal.js';

export const MAX_TOKEN_BYTES = 4096;
/** `iat` may be this far ahead of the verifier's clock. Expiry has no such grace. */
export const MAX_AHEAD_S = 30;
const ES256 = { name: 'ECDSA', hash: 'SHA-256' } as const;

export type Claims = Record<string, unknown>;

/** Rows 1 to 4: there is a token, it is one of ours by its shape, and a known key signed it. */
export async function openJws(token: unknown, typ: string, keys: KeySource, budget: Budget, maxBytes: number = MAX_TOKEN_BYTES): Promise<Outcome<{ kid: string; claims: Claims }>> {
  if (token === undefined || token === null || token === '') return AUTH_REQUIRED;
  if (typeof token !== 'string' || token.length > maxBytes) return FORBIDDEN;
  const [head, body, mark, ...rest] = token.split('.');
  if (!head || !body || !mark || rest.length > 0) return FORBIDDEN;
  const headBytes = fromBase64Url(head);
  const header = headBytes && jsonObject(headBytes);
  // Exactly these three: a `crit`, `jwk`, `jku` or `x5u` is never one of ours.
  if (!header || header.alg !== 'ES256' || header.typ !== typ || typeof header.kid !== 'string' || Object.keys(header).length !== 3) return FORBIDDEN;
  const found = await keys.find(header.kid, budget);
  if (found.is === 'unavailable') return unavailable(found.retryAfter);
  if (found.is === 'unknown') return AUTH_REQUIRED;
  const signature = fromBase64Url(mark);
  if (!signature || signature.length !== 64) return FORBIDDEN;
  if (!(await crypto.subtle.verify(ES256, found.key, signature, encode(`${head}.${body}`)))) return FORBIDDEN;
  const bodyBytes = fromBase64Url(body);
  const claims = bodyBytes && jsonObject(bodyBytes);
  return claims ? { ok: true, kid: header.kid, claims } : FORBIDDEN;
}

/**
 * Whether the claims are exactly these: every required one is there, and no other but the optional
 * ones. The set is closed, so a verifier that is too old for a new claim refuses the token instead
 * of ignoring what may be a restriction. A new claim therefore reaches the verifiers first.
 */
export function onlyClaims(claims: Claims, required: readonly string[], optional: readonly string[] = []): boolean {
  return required.every((name) => claims[name] !== undefined) && Object.keys(claims).every((name) => required.includes(name) || optional.includes(name));
}

export interface Times {
  issuedAt: number;
  expiresAt: number;
}

/** Row 7: well-formed times, no longer apart than this kind may live, not from the future. In ms. */
export function timesOf(claims: Claims, maxLifeS: number, now: number): Times | null {
  const { iat, exp } = claims;
  if (!Number.isSafeInteger(iat) || !Number.isSafeInteger(exp)) return null;
  const [issued, expires] = [iat as number, exp as number];
  if (issued < 0 || expires <= issued || expires - issued > maxLifeS || issued * 1000 > now + MAX_AHEAD_S * 1000) return null;
  return { issuedAt: issued * 1000, expiresAt: expires * 1000 };
}

/** Row 8. A call that waited looks again, because a token can expire meanwhile. */
export const isExpired = (token: { expiresAt: number }, now: number): boolean => token.expiresAt <= now;

const JTI = /^[A-Za-z0-9_-]{22}$/;
/** 16 random bytes, base64url: a `jti` or a `sid`. */
export const isId = (x: unknown): x is string => typeof x === 'string' && JTI.test(x);

/** Any uid the stores accept. Its shape grants nothing, and CI's uids name no provider. */
export const isUid = (x: unknown): x is string => typeof x === 'string' && x.length > 0 && x.length <= 256 && !x.includes('\0') && x.isWellFormed();

export async function signJws(claims: Claims, typ: string, { kid, key }: SigningKey): Promise<string> {
  const text = `${toBase64Url(encode(JSON.stringify({ alg: 'ES256', typ, kid })))}.${toBase64Url(encode(JSON.stringify(claims)))}`;
  const signed = `${text}.${toBase64Url(new Uint8Array(await crypto.subtle.sign(ES256, key, encode(text))))}`;
  if (signed.length > MAX_TOKEN_BYTES && typ === 'JWT') throw new Error('the token is longer than a verifier accepts');
  return signed;
}
