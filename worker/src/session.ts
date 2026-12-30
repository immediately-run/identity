// session.ts — who is calling: the live session of a cookie, and the `api` token beside it.
import { pinnedKeys, type UserVerifier, userVerifier } from '@immediately-run/edge-auth';
import { hashOf, type OpenCookie, readCookie } from './cookie';
import { type Env, issuerOf } from './env';
import { bearerOf, orUnavailable, refuse } from './http';
import { keysOf } from './keys';
import { rolesOf, sessionOf } from './objects';
import type { SessionInfo } from './objects/session';

export interface Caller {
  uid: string;
  cookie: OpenCookie;
  session: SessionInfo;
}

export async function mustHaveSession(request: Request, env: Env): Promise<Caller> {
  const cookie = await readCookie(request, env);
  if (!cookie) throw refuse('session-ended');
  const session = await orUnavailable(sessionOf(env, cookie.uid).use(cookie.sid, await hashOf(cookie)));
  if (!session) throw refuse('session-ended');
  return { uid: cookie.uid, cookie, session };
}

/** Identity's own verifier for `api` tokens. It knows its keys and sessions without asking anybody. */
export async function apiTokens(env: Env): Promise<UserVerifier> {
  return userVerifier({
    issuer: issuerOf(env),
    audience: 'api',
    keys: pinnedKeys((await keysOf(env)).userRing),
    now: () => Date.now(),
    identity: {
      sessionLive: async (uid, sid) => (await sessionOf(env, uid).status(sid)).live,
      ciVersion: async () => (await rolesOf(env).ciAllowlist()).version,
    },
  });
}

/** Linking gives somebody rights, so it needs the token as well as the cookie, for the same uid. */
export async function mustHaveApiToken(request: Request, env: Env, uid: string): Promise<void> {
  const outcome = await (await apiTokens(env)).verify(bearerOf(request));
  if (!outcome.ok) throw refuse(outcome.error === 'attest-required' ? 'forbidden' : outcome.error);
  // A program that was let in for fifteen minutes must not add a way in that stays.
  if (outcome.token.uid !== uid || outcome.token.cli || outcome.token.ci) throw refuse('forbidden');
}
