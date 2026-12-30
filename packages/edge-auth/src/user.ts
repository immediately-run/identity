// user.ts — a user's access token (IDENTITY_SPEC §4.1, §6.2).
import { Budget } from './budget.js';
import { isExpired, isId, isUid, onlyClaims, openJws, timesOf, type Claims } from './jwt.js';
import type { KeySource } from './keys.js';
import { AUTH_REQUIRED, FORBIDDEN, type Outcome, type Refusal, unavailable } from './refusal.js';

export type UserAudience = 'api' | 'space-service' | 'analysis' | `tenant:${string}`;

const LIFE_S = 10 * 60;
/** The CLI's and CI's. */
const LONG_LIFE_S = 15 * 60;
const LIVENESS_MAX_AGE_MS = 30_000;
/** Sessions whose answer one verifier remembers. The oldest goes first. */
const LIVENESS_MAX_SESSIONS = 1_000;

/** What only identity knows about a token. A throw means that it gave no answer. */
export interface Liveness {
  sessionLive(uid: string, sid: string): Promise<boolean>;
  /** The version of the CI allowlist that identity holds. */
  ciVersion(): Promise<number>;
}

export interface UserToken {
  uid: string;
  tenant: string;
  sid: string | null;
  jti: string;
  roles: readonly string[];
  cli: boolean;
  ci: boolean;
  /** How this person signed in, for display. Decide nothing by it (R-ID-13). Null for CI. */
  shown: { provider: string; login: string } | null;
  issuedAt: number;
  expiresAt: number;
  /** Set for a CI token, which works once: hand the token to `useUp`. */
  useId: string | null;
}

export interface UserVerifierConfig {
  issuer: string;
  /** The one audience this service takes. */
  audience: UserAudience;
  keys: KeySource;
  /** Without one, a token that needs an answer from identity is `unavailable`. */
  identity: Liveness | null;
  now: () => number;
  /** The tenants that this service serves. */
  tenants?: readonly string[];
}

export interface UserVerifier {
  verify(token: unknown, budget?: Budget): Promise<Outcome<{ token: UserToken }>>;
}

const REQUIRED = ['iss', 'aud', 'sub', 'tenant', 'iat', 'exp', 'jti'];
const OPTIONAL = ['provider', 'login', 'sid', 'roles', 'cli', 'ci', 'ci_version'];
const isRoles = (x: unknown): x is string[] => Array.isArray(x) && x.length > 0 && new Set(x).size === x.length && x.every((r) => typeof r === 'string' && /^[a-z][a-z0-9-]{0,31}$/.test(r));

export function userVerifier(config: UserVerifierConfig): UserVerifier {
  const { issuer, audience, keys, identity, now, tenants = ['public'] } = config;
  if (!issuer) throw new Error('a verifier needs its issuer');
  if (!/^(api|space-service|analysis|tenant:[^:]+)$/.test(audience)) throw new Error(`${audience} is no audience of a user's token`);
  const answers = livenessCache(identity, now);

  return {
    async verify(token, budget = new Budget()) {
      const opened = await openJws(token, 'JWT', keys, budget);
      if (!opened.ok) return opened;
      const { claims } = opened;
      if (claims.iss !== issuer || claims.aud !== audience) return FORBIDDEN;
      const user = read(claims, now());
      if (!user || (user.roles.length > 0 && audience !== 'api') || !tenants.includes(user.tenant)) return FORBIDDEN;
      if (isExpired(user, now())) return AUTH_REQUIRED;
      const refused = await answers.check(user, claims.ci_version as number | undefined, budget);
      if (refused) return refused;
      // The answer may have taken a while.
      return isExpired(user, now()) ? AUTH_REQUIRED : { ok: true, token: user };
    },
  };
}

/** Rows 6, 7, 9 and 10, without the audience's part of 10. */
function read(claims: Claims, now: number): UserToken | null {
  if (!onlyClaims(claims, REQUIRED, OPTIONAL)) return null;
  const { sub, tenant, jti, sid, roles, cli, ci, ci_version, provider, login } = claims;
  if (!isUid(sub) || typeof tenant !== 'string' || !tenant || !isId(jti)) return null;
  if (cli !== undefined && cli !== true) return null;
  if (ci !== undefined && ci !== true) return null;
  if (roles !== undefined && !isRoles(roles)) return null;
  if (ci) {
    if (!Number.isSafeInteger(ci_version) || (ci_version as number) < 0) return null;
    if (sid !== undefined || cli !== undefined || provider !== undefined || login !== undefined) return null;
  } else if (!isId(sid) || ci_version !== undefined || typeof provider !== 'string' || !provider || typeof login !== 'string') {
    return null;
  }
  if (roles?.includes('operator') && ci) return null;
  if (roles?.includes('preauth') && !ci) return null;
  const times = timesOf(claims, cli || ci ? LONG_LIFE_S : LIFE_S, now);
  if (!times) return null;
  return {
    uid: sub,
    tenant,
    sid: ci ? null : (sid as string),
    jti,
    roles: roles ?? [],
    cli: cli === true,
    ci: ci === true,
    shown: ci ? null : { provider: provider as string, login: login as string },
    ...times,
    useId: ci ? `ci:${jti}` : null,
  };
}

/** Rows 12 and 13. An answer is kept for 30 seconds, whatever it says; a failure isn't kept. */
function livenessCache(identity: Liveness | null, now: () => number) {
  const sessions = new Map<string, { live: boolean; until: number }>();
  let allowlist: { version: number; until: number } | null = null;

  async function sessionLive(uid: string, sid: string, budget: Budget): Promise<boolean> {
    const key = `${sid}.${uid}`;
    const kept = sessions.get(key);
    if (kept && kept.until > now()) return kept.live;
    if (!identity) throw new Error('no identity to ask');
    const until = now() + LIVENESS_MAX_AGE_MS;
    const live = (await budget.wait(() => identity.sessionLive(uid, sid))) === true;
    // Two questions can cross. An ended session never comes back, so `false` stays.
    const other = sessions.get(key);
    if (other && other.until > now() && !other.live) return false;
    sessions.delete(key);
    sessions.set(key, { live, until });
    if (sessions.size > LIVENESS_MAX_SESSIONS) sessions.delete(sessions.keys().next().value as string);
    return live;
  }

  async function ciVersion(budget: Budget): Promise<number> {
    if (allowlist && allowlist.until > now()) return allowlist.version;
    if (!identity) throw new Error('no identity to ask');
    const until = now() + LIVENESS_MAX_AGE_MS;
    const version = await budget.wait(() => identity.ciVersion());
    if (!Number.isSafeInteger(version)) throw new Error('no version');
    // The version only goes up, so the higher of two crossing answers is the newer one.
    if (!allowlist || version >= allowlist.version) allowlist = { version, until };
    return allowlist.version;
  }

  return {
    async check(user: UserToken, version: number | undefined, budget: Budget): Promise<Refusal | null> {
      try {
        if (user.ci) return version !== undefined && version >= (await ciVersion(budget)) ? null : FORBIDDEN;
        if (!user.cli && user.roles.length === 0) return null;
        return user.sid !== null && (await sessionLive(user.uid, user.sid, budget)) ? null : FORBIDDEN;
      } catch {
        return unavailable();
      }
    },
  };
}
