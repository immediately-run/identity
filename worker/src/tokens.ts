// tokens.ts — the access tokens that identity signs (IDENTITY_SPEC §4).
import { randomId, signJws } from '@immediately-run/edge-auth';
import { type Env, issuerOf, TENANT } from './env';
import { keysOf } from './keys';
import type { SessionInfo } from './objects/session';

/** What a session can ask for. `attest` has its own exchange, and nobody signs the others. */
export const AUDIENCES = ['api', 'space-service', 'analysis'] as const;
export type Audience = (typeof AUDIENCES)[number];
const LIFE_S = 10 * 60;

/** `issuedAt` comes from the session's object, which knows when sessions of this uid have ended. */
export async function mintToken(env: Env, uid: string, session: SessionInfo, audience: Audience, issuedAt: number): Promise<{ token: string; expiresAt: number }> {
  const expiresAt = issuedAt + LIFE_S;
  const token = await signJws(
    { iss: issuerOf(env), aud: audience, sub: uid, tenant: TENANT, sid: session.sid, provider: session.provider, login: session.login, iat: issuedAt, exp: expiresAt, jti: randomId() },
    'JWT',
    (await keysOf(env)).user,
  );
  return { token, expiresAt };
}
