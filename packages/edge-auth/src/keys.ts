// keys.ts — where a verifier gets its public keys (IDENTITY_SPEC §4.3): pinned in its
// configuration, or, in a Worker and only for users' tokens, from identity over a service binding.
// Never from a URL or from anything in the token.
import { encode, isObject, toBase64Url } from './bytes.js';
import type { Budget } from './budget.js';
import { RETRY_AFTER_S } from './refusal.js';

const P256 = { name: 'ECDSA', namedCurve: 'P-256' } as const;

/** Two keys at any time, three during an emergency rotation. */
export const MAX_KEYS = 3;
/** A Worker keeps identity's keys this long, and then accepts nothing without a new copy. */
export const KEYS_MAX_AGE_MS = 5 * 60_000;
/** An unknown `kid` makes a Worker ask for the current keys at most this often. */
export const UNKNOWN_KID_PAUSE_MS = 60_000;

export type KeyRing = ReadonlyMap<string, CryptoKey>;

export interface SigningKey {
  kid: string;
  key: CryptoKey;
}

/** `kid` is always computed from the key (RFC 7638), never taken from a label beside it. */
async function thumbprint(x: string, y: string): Promise<string> {
  const canonical = JSON.stringify({ crv: 'P-256', kty: 'EC', x, y });
  return toBase64Url(new Uint8Array(await crypto.subtle.digest('SHA-256', encode(canonical))));
}

function coordinates(jwk: unknown): { x: string; y: string; d?: string } {
  if (!isObject(jwk) || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
    throw new Error('not a P-256 key');
  }
  return { x: jwk.x, y: jwk.y, ...(typeof jwk.d === 'string' ? { d: jwk.d } : {}) };
}

/** Public JWKs as a ring. Throws on a private key: one in a verifier's configuration is a leak. */
export async function keyRing(jwks: readonly unknown[]): Promise<KeyRing> {
  if (jwks.length > MAX_KEYS) throw new Error(`more than ${MAX_KEYS} keys`);
  const ring = new Map<string, CryptoKey>();
  for (const jwk of jwks) {
    const { x, y, d } = coordinates(jwk);
    if (d !== undefined) throw new Error('a private key among the public ones');
    ring.set(await thumbprint(x, y), await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x, y }, P256, false, ['verify']));
  }
  return ring;
}

/** A private JWK as a key to sign with. */
export async function signingKey(jwk: unknown): Promise<SigningKey> {
  const { x, y, d } = coordinates(jwk);
  if (d === undefined) throw new Error('no private key');
  return { kid: await thumbprint(x, y), key: await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x, y, d }, P256, false, ['sign']) };
}

export type KeyAnswer =
  | { is: 'known'; key: CryptoKey }
  /** After asking for the current keys, where that is possible. */
  | { is: 'unknown' }
  | { is: 'unavailable'; retryAfter: number };

export interface KeySource {
  find(kid: string, budget: Budget): Promise<KeyAnswer>;
}

/** Keys in a configuration are all there are. With none, nothing can be checked. */
export function pinnedKeys(ring: KeyRing): KeySource {
  return {
    async find(kid) {
      if (ring.size === 0) return { is: 'unavailable', retryAfter: RETRY_AFTER_S };
      const key = ring.get(kid);
      return key ? { is: 'known', key } : { is: 'unknown' };
    },
  };
}

/**
 * Identity's keys through its service binding.
 *
 * Two calls never share one question: in a Worker, a promise belongs to the request that made it,
 * and waiting for another request's hangs. So calls that arrive while the first question is open
 * ask too, and the pause counts from the last answer.
 *
 * A question that fails doesn't start the long pause. That pause protects identity from somebody
 * who invents keys; after a failure there may be nothing to answer with, and a minute of refusals
 * for everybody would be worse than a question every few seconds.
 */
export function boundKeys(getKeys: () => Promise<readonly unknown[]>, now: () => number): KeySource {
  let ring: KeyRing | null = null;
  let askedAt = Number.NEGATIVE_INFINITY;
  let failedAt = Number.NEGATIVE_INFINITY;

  return {
    async find(kid, budget) {
      const at = now();
      const fresh = ring !== null && at - askedAt < KEYS_MAX_AGE_MS;
      const known = fresh ? ring?.get(kid) : undefined;
      if (known) return { is: 'known', key: known };
      const wait = Math.max(fresh ? askedAt + UNKNOWN_KID_PAUSE_MS - at : 0, failedAt + RETRY_AFTER_S * 1000 - at);
      if (wait > 0) return { is: 'unavailable', retryAfter: Math.ceil(wait / 1000) };
      try {
        const got = await budget.wait(async () => keyRing(await getKeys()));
        if (got.size === 0) throw new Error('identity has no keys');
        // An older question that is answered late must not bring a removed key back.
        if (at >= askedAt) {
          ring = got;
          askedAt = at;
        }
        const key = got.get(kid);
        return key ? { is: 'known', key } : { is: 'unknown' };
      } catch {
        failedAt = now();
        return { is: 'unavailable', retryAfter: RETRY_AFTER_S };
      }
    },
  };
}
