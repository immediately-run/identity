// attestation.ts — the sign that a real browser runs the page (IDENTITY_SPEC §6.4, §8). It gives
// no rights (R-ID-20): it is only ever an extra condition beside the access token.
import { Budget } from './budget.js';
import { isExpired, isId, isUid, onlyClaims, openJws, timesOf } from './jwt.js';
import type { KeySource } from './keys.js';
import { ATTEST_REQUIRED, type Outcome } from './refusal.js';

const LIFE_S = 10 * 60;

export interface AttestationToken {
  /** The session's user, if there was a session. */
  uid: string | null;
  /** A route takes the same `jti` at most 60 times a minute. The route counts. */
  jti: string;
  issuedAt: number;
  expiresAt: number;
}

/** What the route asks for. `user` is the uid of the access token that came too and is valid. */
export type AttestationRoute = { anonymous: false; user: string } | { anonymous: true; user: string | null };

export interface AttestationVerifier {
  /** `attest-required` for anything wrong, or `unavailable`. */
  verify(token: unknown, route: AttestationRoute, budget?: Budget): Promise<Outcome<{ token: AttestationToken }>>;
}

export function attestationVerifier({ issuer, keys, now }: { issuer: string; keys: KeySource; now: () => number }): AttestationVerifier {
  if (!issuer) throw new Error('a verifier needs its issuer');
  return {
    async verify(token, route, budget = new Budget()) {
      const opened = await openJws(token, 'JWT', keys, budget);
      if (!opened.ok) return opened.error === 'unavailable' ? opened : ATTEST_REQUIRED;
      const { claims } = opened;
      const { sub, jti } = claims;
      if (claims.iss !== issuer || claims.aud !== 'attest') return ATTEST_REQUIRED;
      if (!onlyClaims(claims, ['iss', 'aud', 'iat', 'exp', 'jti'], ['sub']) || !isId(jti) || (sub !== undefined && !isUid(sub))) return ATTEST_REQUIRED;
      const times = timesOf(claims, LIFE_S, now());
      if (!times || isExpired(times, now())) return ATTEST_REQUIRED;
      const uid = (sub as string | undefined) ?? null;
      const fits = route.anonymous ? route.user === null || uid === null || uid === route.user : uid === route.user;
      return fits ? { ok: true, token: { uid, jti, ...times } } : ATTEST_REQUIRED;
    },
  };
}
