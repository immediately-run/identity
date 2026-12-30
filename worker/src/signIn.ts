// signIn.ts — `state` and `callback`: signing in, and connecting Google Drive (IDENTITY_SPEC §3.2, §3.7).
import { type FirebaseSignIn, RefusedByBackend, verifyFirebase } from './backend';
import { type OpenCookie, newCookie, hashOf, readCookie, setCookie } from './cookie';
import type { Env } from './env';
import { record } from './events';
import { addressOf, bodyOf, json, limit, orUnavailable, refuse, Refusal } from './http';
import { type Identity, identify, mustReturnTo, providerOf } from './oauth';
import { directoryOf, sessionOf } from './objects';
import type { SessionInfo } from './objects/session';
import { mustHaveSession } from './session';
import { bindingMatches, randomNonce, sanitizeReturn, signState, type StatePayload, verifyState } from './state';

export async function state(request: Request, env: Env, slug: string): Promise<Response> {
  const body = await bodyOf(request);
  const provider = providerOf(env, slug);
  mustReturnTo(provider, body.redirect_uri);
  await limit(env, `state:${await addressOf(request, env)}`, 30);
  const { binding, link, connect } = body;
  // The browser always proves that it is the one that started, so there is no use in a state without this.
  if (typeof binding !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(binding)) throw refuse('invalid');
  if ((link === true && connect === true) || (connect === true && slug !== 'google')) throw refuse('invalid');
  const uid = link === true || connect === true ? (await mustHaveSession(request, env)).uid : undefined;
  const returnTo = sanitizeReturn(body.return);
  const signed = await signState(env.AUTH_STATE_SECRET, {
    nonce: randomNonce(),
    provider: slug,
    return: 'kind' in returnTo ? returnTo : { ...returnTo, provider: slug },
    now: Date.now(),
    binding,
    ...(link === true ? { linkPrimaryUid: uid } : {}),
    ...(connect === true ? { connectUid: uid } : {}),
  });
  return json({ state: signed });
}

export async function callback(request: Request, env: Env, slug: string): Promise<Response> {
  const body = await bodyOf(request);
  const provider = providerOf(env, slug);
  const { code, verifier } = body;
  if (typeof code !== 'string' || !code) throw refuse('invalid');
  const redirectUri = mustReturnTo(provider, body.redirect_uri);

  const payload = await verifyState(env.AUTH_STATE_SECRET, body.state, Date.now());
  const usable = payload !== null && payload.provider === slug && payload.linkPrimaryUid === undefined;
  // Made-up states are counted apart, so that they can't use up what real sign-ins need.
  await limit(env, `${usable ? 'callback' : 'callback-bad'}:${await addressOf(request, env)}`, 30);
  if (!usable) throw new Refusal(400, 'invalid_state');
  if (!(await bindingMatches(payload, body.binding))) throw new Refusal(400, 'state_binding_failed');

  const input = { code, state: body.state as string, verifier, redirectUri };
  if (payload.connectUid !== undefined) return connectAccount(request, env, payload.connectUid, async () => identify(provider, input, payload.nonce), payload);

  const { identity, providerToken } = await identify(provider, input, payload.nonce);
  const { uid, cookie, session } = await openSession(env, identity);
  try {
    await endPrevious(request, env);
  } catch (err) {
    await sessionOf(env, uid).discard(session.sid).catch(() => {});
    throw err;
  }
  record({ kind: 'identity:signed-in', uid, sid: session.sid, provider: identity.provider });
  return json(
    { provider: slug, providerToken, uid, login: identity.login, return: payload.return, nonce: payload.nonce },
    { 'Set-Cookie': await setCookie(env, cookie, session.expiresAt) },
  );
}

/** Open a session for whoever this identity belongs to. */
export async function openSession(env: Env, identity: Identity): Promise<{ uid: string; cookie: OpenCookie; session: SessionInfo }> {
  const { uid } = await orUnavailable(directoryOf(env).resolve(identity.uid));
  const cookie = newCookie(uid);
  const session = await orUnavailable(sessionOf(env, uid).open(cookie.sid, await hashOf(cookie), { provider: identity.provider, providerUserId: identity.providerUserId, login: identity.login }));
  // A link or an unlink meanwhile has ended the sessions it knew of. It may not have known this one.
  const again = await directoryOf(env).resolve(identity.uid).catch(() => null);
  if (!again || again === 'unavailable' || again.uid !== uid) {
    await orUnavailable(sessionOf(env, uid).discard(cookie.sid));
    throw refuse('unavailable');
  }
  return { uid, cookie, session };
}

/** R-ID-21, §9.1: a session for somebody who is signed in to Firebase. */
export async function migrate(request: Request, env: Env): Promise<Response> {
  const { idToken } = await bodyOf(request);
  if (typeof idToken !== 'string' || !idToken) throw refuse('invalid');
  await limit(env, `migrate:${await addressOf(request, env)}`, 10);
  let by: FirebaseSignIn;
  try {
    by = await verifyFirebase(env, idToken);
  } catch (err) {
    throw refuse(err instanceof RefusedByBackend ? 'session-ended' : 'unavailable');
  }
  const { uid, provider, login } = by;
  await limit(env, `migrate:${uid}`, 5);
  const isLinkedAway = async () => (await orUnavailable(directoryOf(env).resolve(uid))).uid !== uid;
  if (await isLinkedAway()) throw refuse('session-ended');
  const cookie = newCookie(uid);
  const session = await orUnavailable(sessionOf(env, uid).migrate(cookie.sid, await hashOf(cookie), by, by.authTime));
  if (!session) throw refuse('session-ended');
  try {
    // Linked meanwhile: that ended the sessions of this uid that it knew of.
    if (await isLinkedAway()) throw refuse('session-ended');
    await endPrevious(request, env);
  } catch (err) {
    await sessionOf(env, uid).discard(cookie.sid).catch(() => {});
    throw err;
  }
  record({ kind: 'identity:migrated', uid, sid: session.sid, provider });
  return json({ uid, provider, login }, { 'Set-Cookie': await setCookie(env, cookie, session.expiresAt) });
}

/** The browser had a session, perhaps somebody else's. It gets another one now. */
async function endPrevious(request: Request, env: Env): Promise<void> {
  const old = await readCookie(request, env);
  if (old) await orUnavailable(sessionOf(env, old.uid).end(old.sid, 'another-sign-in'));
}

/** R-ID-25: connecting is not signing in. No cookie, and no session begins or ends. */
async function connectAccount(request: Request, env: Env, connectUid: string, useCode: () => ReturnType<typeof identify>, payload: StatePayload): Promise<Response> {
  const caller = await mustHaveSession(request, env);
  if (caller.uid !== connectUid) throw refuse('forbidden');
  const { identity, providerToken } = await useCode();
  const { uid } = await orUnavailable(directoryOf(env).resolve(identity.uid));
  if (uid !== caller.uid) throw refuse('wrong-account');
  record({ kind: 'identity:connected', uid, sid: caller.session.sid, provider: identity.provider });
  return json({ provider: identity.provider, providerToken, uid, login: identity.login, return: payload.return, nonce: payload.nonce });
}
