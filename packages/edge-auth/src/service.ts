// service.ts — a call from one service to another (IDENTITY_SPEC §5.1, §5.2, §6.3).
import { Budget } from './budget.js';
import { randomId } from './bytes.js';
import { isExpired, isId, onlyClaims, openJws, signJws, timesOf } from './jwt.js';
import { type KeyRing, pinnedKeys, type SigningKey } from './keys.js';
import { AUTH_REQUIRED, FORBIDDEN, type Outcome, type Refusal, worst } from './refusal.js';
import type { UserToken, UserVerifier } from './user.js';

export type Callee = 'identity' | 'backend' | 'api' | 'space-service' | 'analysis';
export type Caller = Callee | 'importer' | 'backup';
const CALLEES: readonly string[] = ['identity', 'backend', 'api', 'space-service', 'analysis'];
const CALLERS: readonly string[] = [...CALLEES, 'importer', 'backup'];

export const SERVICE_LIFE_S = 60;

/** One row of the callee's part of §5.2. */
export interface Pair {
  /** What `on` may be, or `nothing` if the claim must be missing. */
  on: 'nothing' | ((value: string) => boolean);
  /** The token also names a session. Only `sessionLive` does. */
  sid?: true;
  /** The caller must pass on the user's own token, which this verifier checks. */
  user?: {
    verifier: UserVerifier;
    /** `on` is the user, so the user's token must be theirs. Otherwise the callee decides whether what `on` names admits them. */
    isOn: boolean;
  };
}
export type Pairs = { readonly [C in Caller]?: { readonly [act: string]: Pair } };

export interface ServiceToken {
  caller: Caller;
  act: string;
  on: string | null;
  sid: string | null;
  jti: string;
  issuedAt: number;
  expiresAt: number;
  /** It works once: hand the token to `useUp`. */
  useId: string;
}

export interface ServiceCall {
  act: string;
  /**
   * What the call is about, as the request says it; null if it is about nothing. A verb that takes
   * the token as its only argument has nothing to compare, and says `from-token`.
   */
  on: string | null | { from: 'token' };
  userToken?: unknown;
}

export interface ServiceVerifierConfig {
  callee: Callee;
  pairs: Pairs;
  /** Each caller's public keys, pinned here. */
  keys: { readonly [C in Caller]?: KeyRing };
  now: () => number;
}

export interface ServiceVerifier {
  /** `user` is there exactly if the row needs a user's token. */
  verify(token: unknown, call: ServiceCall, budget?: Budget): Promise<Outcome<{ token: ServiceToken; user: UserToken | null }>>;
}

const REQUIRED = ['iss', 'sub', 'aud', 'act', 'iat', 'exp', 'jti'];

export function serviceVerifier({ callee, pairs, keys, now }: ServiceVerifierConfig): ServiceVerifier {
  if (!CALLEES.includes(callee)) throw new Error(`${callee} is not called by services`);
  // One ring to look a key up in, and whose key each one is.
  const owner = new Map<string, string>();
  const all = new Map<string, CryptoKey>();
  for (const [caller, ring] of Object.entries(keys)) {
    if (!CALLERS.includes(caller)) throw new Error(`${caller} calls no service`);
    for (const [kid, key] of ring ?? []) {
      if (owner.has(kid)) throw new Error(`${caller} and ${owner.get(kid)} share a key`);
      owner.set(kid, caller);
      all.set(kid, key);
    }
  }
  const source = pinnedKeys(all);

  async function own(token: unknown, call: ServiceCall, budget: Budget): Promise<{ row: Pair | null; outcome: Outcome<{ token: ServiceToken }> }> {
    const refuse = (outcome: Refusal, row: Pair | null = null) => ({ row, outcome });
    const opened = await openJws(token, 'JWT', source, budget);
    if (!opened.ok) return refuse(opened);
    const { kid, claims } = opened;
    const { iss, sub, aud, act, on, sid, jti } = claims;
    if (aud !== `${callee}-internal` || !onlyClaims(claims, REQUIRED, ['on', 'sid']) || !isId(jti) || typeof act !== 'string') return refuse(FORBIDDEN);
    const times = timesOf(claims, SERVICE_LIFE_S, now());
    if (!times || typeof iss !== 'string' || iss !== sub || owner.get(kid) !== iss) return refuse(FORBIDDEN);
    const verbs = pairs[iss as Caller];
    const row = verbs && Object.hasOwn(verbs, act) ? verbs[act] : undefined;
    if (!row) return refuse(FORBIDDEN);
    if (row.on === 'nothing' ? on !== undefined : typeof on !== 'string' || !row.on(on)) return refuse(FORBIDDEN);
    if (row.sid ? !isId(sid) : sid !== undefined) return refuse(FORBIDDEN);
    const about = (on as string | undefined) ?? null;
    if (call.act !== act || (typeof call.on === 'object' && call.on !== null ? call.on.from !== 'token' : call.on !== about)) return refuse(FORBIDDEN);
    if (isExpired(times, now())) return refuse(AUTH_REQUIRED, row);
    return { row, outcome: { ok: true, token: { caller: iss as Caller, act, on: about, sid: (sid as string | undefined) ?? null, jti, ...times, useId: `${iss}:${jti}` } } };
  }

  return {
    async verify(token, call, budget = new Budget()) {
      const { row, outcome } = await own(token, call, budget);
      // Without a token the row isn't known, but the verb is: any caller's row says whether a user's token goes with it.
      const needs = row?.user ?? Object.values(pairs).find((verbs) => verbs && Object.hasOwn(verbs, call.act))?.[call.act]?.user;
      if (!needs || (!outcome.ok && outcome.error === 'forbidden')) return outcome.ok ? { ok: true, token: outcome.token, user: null } : outcome;
      const user = await needs.verifier.verify(call.userToken, budget);
      const refused = worst(outcome, user);
      if (refused || !outcome.ok || !user.ok) return refused ?? FORBIDDEN;
      if (needs.isOn && user.token.uid !== outcome.token.on) return FORBIDDEN;
      // The check of the user's token may have waited for identity.
      return isExpired(outcome.token, now()) ? AUTH_REQUIRED : { ok: true, token: outcome.token, user: user.token };
    },
  };
}

/** A new token for one attempt at one call. */
export async function signServiceToken(
  from: { caller: Caller; key: SigningKey; now: () => number },
  call: { callee: Callee; act: string; on?: string; sid?: string },
): Promise<{ token: string; jti: string }> {
  const iat = Math.floor(from.now() / 1000);
  const jti = randomId();
  const token = await signJws(
    {
      iss: from.caller,
      sub: from.caller,
      aud: `${call.callee}-internal`,
      act: call.act,
      ...(call.on === undefined ? {} : { on: call.on }),
      ...(call.sid === undefined ? {} : { sid: call.sid }),
      iat,
      exp: iat + SERVICE_LIFE_S,
      jti,
    },
    'JWT',
    from.key,
  );
  return { token, jti };
}
