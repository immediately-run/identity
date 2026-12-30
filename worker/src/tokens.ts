// tokens.ts — the access tokens that identity signs (IDENTITY_SPEC §4).
import { randomId, signJws } from '@immediately-run/edge-auth';
import { type Env, issuerOf, TENANT } from './env';
import { keysOf } from './keys';
import { rolesOf } from './objects';
import type { SessionInfo } from './objects/session';

/** What a session can ask for. `attest` has its own exchange, and nobody signs the others. */
export const AUDIENCES = ['api', 'space-service', 'analysis'] as const;
export type Audience = (typeof AUDIENCES)[number];
const LIFE_S = 10 * 60;
/** The CLI's and CI's. */
const LONG_LIFE_S = 15 * 60;

export interface Minted {
  token: string;
  /** Seconds. */
  expiresAt: number;
}

async function mint(env: Env, audience: Audience | 'attest', claims: Record<string, unknown>, iat: number, life = LIFE_S): Promise<Minted> {
  const exp = iat + life;
  const token = await signJws({ iss: issuerOf(env), aud: audience, ...claims, iat, exp, jti: randomId() }, 'JWT', (await keysOf(env)).user);
  return { token, expiresAt: exp };
}

/** `issuedAt` comes from the session's object, which knows when sessions of this uid have ended. */
export async function mintToken(env: Env, uid: string, session: SessionInfo, audience: Audience, issuedAt: number, { cli = false } = {}): Promise<Minted> {
  const roles = audience === 'api' && (await isOperator(env, uid)) ? { roles: ['operator'] } : {};
  // Other providers' logins are e-mail addresses, and none is ever in a token (§4.1).
  const login = session.provider === 'github' ? session.login : '';
  const who = { sub: uid, tenant: TENANT, sid: session.sid, provider: session.provider, login };
  return mint(env, audience, { ...who, ...roles, ...(cli ? { cli: true } : {}) }, issuedAt, cli ? LONG_LIFE_S : LIFE_S);
}

/** Without an answer the token has no role. Nobody else needs to wait for an operator's. */
async function isOperator(env: Env, uid: string): Promise<boolean> {
  try {
    return await rolesOf(env).isOperator(uid);
  } catch {
    console.error('the roles could not be read');
    return false;
  }
}

export async function mintCiToken(env: Env, row: { uid: string; roles: string[] }, version: number, audience: 'api' | 'space-service'): Promise<Minted> {
  const roles = audience === 'api' && row.roles.length > 0 ? { roles: row.roles } : {};
  return mint(env, audience, { sub: row.uid, tenant: TENANT, ci: true, ci_version: version, ...roles }, nowS(), LONG_LIFE_S);
}

/** The sign that a real browser runs the page (§8). `uid` if there is a session. */
export async function mintAttestation(env: Env, uid: string | null): Promise<Minted> {
  return mint(env, 'attest', uid === null ? {} : { sub: uid }, nowS());
}

const nowS = (): number => Math.floor(Date.now() / 1000);
