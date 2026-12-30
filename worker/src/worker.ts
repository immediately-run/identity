// worker.ts — the identity Worker (IDENTITY_SPEC §2). `host` passes requests on to it over a
// service binding, and other Workers call `Internal`.
import { WorkerEntrypoint } from 'cloudflare:workers';
import type { Outcome, Refusal as Refused } from '@immediately-run/edge-auth';
import * as accounts from './accounts';
import { admin } from './admin';
import * as attest from './attest';
import * as ci from './ci';
import * as cli from './cli';
import { CLEAR_COOKIE, hashOf, nextOf, readCookie, setCookie } from './cookie';
import type { Env } from './env';
import { bearerOf, bodyOf, json, limit, mustBeJson, mustComeFromPage, orUnavailable, refusalResponse, refuse, Refusal } from './http';
import { keysOf, type PublicJwk } from './keys';
import { sessionOf } from './objects';
import { POLICY } from './policy';
import { GoogleProvider } from './providers/google';
import { getProvider, PROVIDERS } from './providers/registry';
import { AuthError, type PublicClientConfig } from './providers/types';
import { answer, mayImport } from './services';
import { type Caller, mustHaveApiToken, mustHaveSession } from './session';
import { callback, migrate, state } from './signIn';
import { AUDIENCES, type Audience, mintToken } from './tokens';

export { DirectoryObject } from './objects/directory';
export { LimiterObject } from './objects/limiter';
export { OnceObject } from './objects/once';
export { RolesObject } from './objects/roles';
export { SessionObject } from './objects/session';

/**
 * What other Workers call over their binding. The binding is only how the call gets here: any
 * Worker on the account could have one, so the service token decides.
 */
export class Internal extends WorkerEntrypoint<Env> {
  /** Public. This is where a Worker gets the keys for users' tokens (R-ID-4). */
  async getKeys(): Promise<PublicJwk[]> {
    return (await keysOf(this.env)).userJwks;
  }

  sessionLive(token: string): Promise<Outcome<{ answer: string }>> {
    return answer(this.env, token, { act: 'sessionLive', on: { from: 'token' } });
  }

  ciVersion(token: string): Promise<Outcome<{ answer: string }>> {
    return answer(this.env, token, { act: 'ciVersion', on: null });
  }

  readAccount(token: string): Promise<Outcome<{ answer: string }>> {
    return answer(this.env, token, { act: 'readAccount', on: { from: 'token' } });
  }

  /** For the API Worker, with the user's `api` token. */
  provision(token: string, userToken: string): Promise<Outcome<{ answer: string }>> {
    return answer(this.env, token, { act: 'provision', on: { from: 'token' }, userToken });
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      return await route(request, env);
    } catch (err) {
      if (err instanceof Refusal) return refusalResponse(err);
      // Its name and place, because its message may hold what somebody sent.
      console.error('identity failed', err instanceof Error ? `${err.name} ${err.stack?.split('\n')[1]?.trim() ?? ''}` : 'unknown');
      return refusalResponse(refuse('unavailable'));
    }
  },
} satisfies ExportedHandler<Env>;

async function route(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const notFound = json({ error: 'not-found' }, {}, 404);
  const attestation = { '/_attest/v1/nonce': attest.nonce, '/_attest/v1/token': attest.token }[url.pathname];
  if (attestation && request.method === 'POST' && [env.ORIGIN, ...env.KIOSK_ORIGINS].includes(url.origin)) {
    mustComeFromPage(request);
    return attestation(request, env);
  }
  // R-ID-3: `host` serves other hostnames too, and the rest is on none of them.
  if (url.host !== new URL(env.ORIGIN).host) return notFound;

  if (request.method === 'GET') {
    // None of these changes anything.
    if (url.pathname === '/_identity/v1/providers') return providers(env);
    if (url.pathname === '/_identity/.well-known/jwks.json') return jwks(env);
    if (url.pathname === '/_identity/v1/cli/authorize') return cli.authorize(request, env);
    return notFound;
  }
  if (request.method !== 'POST') return notFound;

  const internal = /^\/_identity\/internal\/v1\/([A-Za-z:-]+)$/.exec(url.pathname)?.[1];
  if (internal) return serviceCall(request, env, internal);

  const adminAct = /^\/_identity\/admin\/v1\/([a-z-]+)$/.exec(url.pathname)?.[1];
  if (adminAct) {
    mustBeJson(request);
    return admin(request, env, adminAct);
  }

  // Programs call these two. They have no origin, and no cookie is read.
  const program = { '/_identity/v1/cli/token': cli.token, '/_identity/v1/ci/token': ci.token }[url.pathname];
  if (program) {
    mustBeJson(request);
    return program(request, env);
  }

  const path = /^\/_identity\/v1\/([a-z/]+)$/.exec(url.pathname)?.[1];
  if (!path) return notFound;
  const handler = Object.hasOwn(ROUTES, path) ? ROUTES[path] : undefined;
  const [slug = '', act = '', ...rest] = path.split('/');
  const ofProvider = rest.length === 0 && Object.hasOwn(PROVIDER_ROUTES, act) ? PROVIDER_ROUTES[act] : undefined;
  if (!handler && !ofProvider) return notFound;
  mustComeFromPage(request);
  if (handler) return handler(request, env);
  return ofProvider ? ofProvider(request, env, slug) : notFound;
}

const PROVIDER_ROUTES: Record<string, (request: Request, env: Env, slug: string) => Promise<Response>> = {
  state,
  callback,

  async link(request, env, slug) {
    const caller = await mustHaveSession(request, env);
    await mustHaveApiToken(request, env, caller.uid);
    mustHaveSignedInLately(caller);
    return json(await accounts.link(env, caller.uid, slug, await bodyOf(request)));
  },

  async unlink(request, env, slug) {
    const { uid } = await mustHaveSession(request, env);
    await mustHaveApiToken(request, env, uid);
    return json(await accounts.unlink(env, uid, slug, await bodyOf(request)));
  },
};

const ROUTES: Record<string, (request: Request, env: Env) => Promise<Response>> = {
  token,
  'session/logout': logout,
  'session/migrate': migrate,
  'cli/approve': cli.approve,
  'google/renew': renewGoogle,

  async links(request, env) {
    const { uid } = await mustHaveSession(request, env);
    await mustHaveApiToken(request, env, uid);
    return json(await accounts.linksOf(env, uid));
  },

  async 'accounts/provision'(request, env) {
    const { uid, session } = await mustHaveSession(request, env);
    const made = await accounts.provision(env, uid);
    if (made !== 'linked-away') return json(made);
    // Nobody can sign in to this uid any more, so nothing may be saved under it.
    await orUnavailable(sessionOf(env, uid).end(session.sid, 'linked-away'));
    throw refuse('session-ended');
  },

  async 'users/lookup'(request, env) {
    const { uid } = await mustHaveSession(request, env);
    const { provider, login } = await bodyOf(request);
    return json(await accounts.lookup(env, uid, String(provider), login));
  },
};

/** The owner's answer to question 5 of IDENTITY_SPEC §17. */
function mustHaveSignedInLately({ uid, session }: Caller): void {
  const within = POLICY.linkNeedsSignInWithinMs;
  if (within === null) return;
  // A session from Firebase doesn't say when somebody last signed in.
  const byPrimary = session.providerUserId !== null && `${session.provider}:${session.providerUserId}` === uid;
  if (!byPrimary || Date.now() - session.beganAt > within) throw new Refusal(403, 'sign-in-again');
}

async function token(request: Request, env: Env): Promise<Response> {
  const { audience } = await bodyOf(request);
  if (typeof audience !== 'string') throw refuse('invalid');
  if (!(AUDIENCES as readonly string[]).includes(audience)) throw refuse('forbidden');
  const cookie = await readCookie(request, env);
  if (!cookie) throw refuse('session-ended');
  await limit(env, `token:${cookie.sid}`, 60);
  const next = await nextOf(env, cookie);
  // Before the id changes: a key that can't be read must stop this here.
  await orUnavailable(keysOf(env));
  const found = await orUnavailable(sessionOf(env, cookie.uid).renew(cookie.sid, await hashOf(cookie), await hashOf(next)));
  if (!found) throw refuse('session-ended');
  // From here on the browser needs the new cookie, also if there is no token: the old one ends the session soon.
  const headers: Record<string, string> = found.renewed ? { 'Set-Cookie': await setCookie(env, next, found.session.expiresAt) } : {};
  try {
    return json(await orUnavailable(mintToken(env, cookie.uid, found.session, audience as Audience, found.issuedAt)), headers);
  } catch (err) {
    if (err instanceof Refusal) Object.assign(err.headers, headers);
    throw err;
  }
}

async function logout(request: Request, env: Env): Promise<Response> {
  const cookie = await readCookie(request, env);
  // If the session can't be ended, the cookie stays, so that the user can try again.
  if (cookie) await orUnavailable(sessionOf(env, cookie.uid).end(cookie.sid, 'sign-out'));
  return new Response(null, { status: 204, headers: { 'Cache-Control': 'no-store', 'Set-Cookie': CLEAR_COOKIE } });
}

const MAX_REFRESH_TOKEN = 2_048;
/** GOOGLE_IDENTITY_AND_DRIVE_SPEC §4.6. The refresh token passes through, and is neither kept nor logged. */
async function renewGoogle(request: Request, env: Env): Promise<Response> {
  const { uid } = await mustHaveSession(request, env);
  const { refresh_token: refreshToken } = await bodyOf(request);
  if (typeof refreshToken !== 'string' || !refreshToken || refreshToken.length > MAX_REFRESH_TOKEN) throw refuse('invalid');
  const google = getProvider(env, 'google');
  if (!(google instanceof GoogleProvider) || !(await google.publicClientConfig()).configured) throw new Refusal(503, 'provider_not_configured');
  await limit(env, `google-renew:${uid}`, 20);
  try {
    const renewed = await google.renewAccessToken(refreshToken);
    // Not 401: the session is fine, only Google's consent is gone.
    if (!renewed) throw new Refusal(409, 'google_reauth_required');
    return json(renewed);
  } catch (err) {
    if (err instanceof Refusal) throw err;
    if (err instanceof AuthError) console.error('google token renewal failed', err.code, err.details);
    throw new Refusal(502, 'renewal_failed');
  }
}

async function providers(env: Env): Promise<Response> {
  const all: Record<string, PublicClientConfig> = {};
  for (const slug of PROVIDERS) all[slug] = (await getProvider(env, slug)?.publicClientConfig()) ?? { configured: false };
  return json({ providers: all }, { 'Cache-Control': 'public, max-age=300' });
}

/** For people to look at. No verifier trusts it, because it goes through `host` (R-ID-4). */
async function jwks(env: Env): Promise<Response> {
  const { userJwks, userRing } = await keysOf(env);
  const kids = [...userRing.keys()];
  return json({ keys: userJwks.map((jwk, i) => ({ ...jwk, kid: kids[i], alg: 'ES256', use: 'sig' })) }, { 'Cache-Control': 'public, max-age=300' });
}

/** The importer sends every account at once. An object takes 32 MiB in one call. */
const MAX_IMPORT_BYTES = 16 * 1024 * 1024;

async function serviceCall(request: Request, env: Env, act: string): Promise<Response> {
  mustBeJson(request);
  const token = bearerOf(request);
  if (!token) throw refuse('auth-required');
  const isImport = act.startsWith('import-');
  const allowed = isImport ? await mayImport(env, token, act) : null;
  if (allowed && !allowed.ok) throw refused(allowed);
  const { on = null, request: received, userToken } = await bodyOf(request, isImport ? MAX_IMPORT_BYTES : undefined);
  if (on !== null && typeof on !== 'string') throw refuse('invalid');
  const outcome = await answer(env, token, { act, on, userToken, request: received as Record<string, unknown> });
  if (outcome.ok) return json({ answer: outcome.answer });
  throw refused(outcome);
}

const refused = (no: Refused): Refusal => refuse(no.error === 'attest-required' ? 'forbidden' : no.error, no.error === 'unavailable' ? no.retryAfter : undefined);
