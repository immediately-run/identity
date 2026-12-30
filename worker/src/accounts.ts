// accounts.ts — provisioning, links and handles, for a signed-in user and for the backend's proxy
// calls alike (IDENTITY_SPEC §3.6). `uid` is always somebody who has proven to be that user.
import { firestoreHasData } from './backend';
import type { Env } from './env';
import { orUnavailable, refuse, Refusal } from './http';
import { directoryOf } from './objects';
import type { LinkRefusal } from './objects/directory';
import { identify, mustReturnTo, providerOf } from './oauth';
import { AuthError } from './providers/types';
import { bindingMatches, verifyState } from './state';

/** `linked-away` is for the caller: this uid has no account of its own any more. */
export async function provision(env: Env, uid: string): Promise<{ provisioned: true; outcome: 'created' | 'exists' } | 'linked-away'> {
  const outcome = await orUnavailable(directoryOf(env).provision(uid));
  if (outcome === 'linked-away') return outcome;
  if (outcome === 'locked') throw new Refusal(409, 'secondary_link_in_progress');
  return { provisioned: true, outcome };
}

export async function linksOf(env: Env, uid: string): Promise<unknown> {
  const { links } = await orUnavailable(directoryOf(env).readAccount(uid));
  return { primaryUid: uid, links };
}

export async function link(env: Env, primaryUid: string, slug: string, body: Record<string, unknown>): Promise<unknown> {
  const provider = providerOf(env, slug);
  const { code, state, verifier, redirect_uri, binding } = body;
  if (typeof code !== 'string' || !code) throw refuse('invalid');
  const redirectUri = mustReturnTo(provider, redirect_uri);
  const payload = await verifyState(env.AUTH_STATE_SECRET, state, Date.now());
  if (!payload || payload.provider !== provider.slug || payload.linkPrimaryUid === undefined) throw new Refusal(400, 'invalid_state');
  if (!(await bindingMatches(payload, binding))) throw new Refusal(400, 'link_binding_failed');
  // The state says who started this. A token only says who is here now.
  if (payload.linkPrimaryUid !== primaryUid) throw refuse('forbidden');

  const { identity } = await identify(provider, { code, state: state as string, verifier, redirectUri }, payload.nonce);
  const secondaryUid = identity.uid;
  await linkIdentity(env, secondaryUid, primaryUid);
  return { linked: true, secondaryUid, primaryUid, login: identity.login };
}

/** Steps 2 to 5 of §3.6. */
export async function linkIdentity(env: Env, secondaryUid: string, primaryUid: string): Promise<void> {
  const directory = directoryOf(env);
  const locked = await orUnavailable(directory.lock(secondaryUid, primaryUid));
  if (locked === 'linked') return;
  if (typeof locked === 'string') throw linkRefusal(locked);
  try {
    if (locked.askFirestore && (await orUnavailable(firestoreHasData(env, secondaryUid)))) throw linkRefusal('link_conflict');
    const outcome = await orUnavailable(directory.link(secondaryUid, primaryUid, locked.lock));
    if (outcome !== 'linked') throw linkRefusal(outcome);
  } catch (err) {
    // If this fails too, the lock ends by itself.
    await directory.unlock(secondaryUid, locked.lock).catch(() => {});
    throw err;
  }
}

function linkRefusal(why: LinkRefusal): Refusal {
  switch (why) {
    case 'link_conflict':
      return new Refusal(409, why, { reason: 'secondary_has_data' });
    case 'linked-away':
      // The session or token of a uid that was linked a moment ago.
      return refuse('session-ended');
    case 'lock-lost':
      return new Refusal(409, 'link_in_progress');
    default:
      return new Refusal(409, why);
  }
}

export async function unlink(env: Env, primaryUid: string, slug: string, body: Record<string, unknown>): Promise<unknown> {
  const provider = providerOf(env, slug);
  const { providerUserId } = body;
  if (typeof providerUserId !== 'string' || !providerUserId) throw refuse('invalid');
  const secondaryUid = `${provider.slug}:${providerUserId}`;
  if (secondaryUid === primaryUid) throw new Refusal(400, 'cannot_unlink_primary');
  if ((await orUnavailable(directoryOf(env).unlink(secondaryUid, primaryUid))) === 'not_linked') throw new Refusal(404, 'not_linked');
  return { unlinked: true, secondaryUid };
}

export async function lookup(env: Env, uid: string, slug: string, login: unknown): Promise<unknown> {
  const provider = providerOf(env, slug);
  if (!provider.lookupByLogin) throw new Refusal(400, 'unknown_provider');
  if (typeof login !== 'string' || !login) throw refuse('invalid');
  const quota = await orUnavailable(directoryOf(env).takeLookup(uid));
  if (!quota.allowed) throw refuse('rate-limited', quota.retryAfter);
  try {
    const found = await provider.lookupByLogin(login);
    if (!found) throw new Refusal(404, 'not_found');
    return found;
  } catch (err) {
    if (err instanceof Refusal) throw err;
    if (err instanceof AuthError && err.code === 'lookup_rate_limited') throw refuse('rate-limited', 60);
    if (err instanceof AuthError) throw new Refusal(502, err.code);
    throw refuse('unavailable');
  }
}
