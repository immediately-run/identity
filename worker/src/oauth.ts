// oauth.ts — what sign-in, linking and connecting share: which provider, and whose code this is.
import { Refusal, refuse } from './http';
import type { Env } from './env';
import { getProvider } from './providers/registry';
import { AuthError, type IdentityProvider } from './providers/types';

export function providerOf(env: Env, slug: unknown): IdentityProvider {
  const provider = typeof slug === 'string' ? getProvider(env, slug) : undefined;
  if (!provider) throw new Refusal(400, 'unknown_provider');
  return provider;
}

export function mustReturnTo(provider: IdentityProvider, uri: unknown): string {
  if (typeof uri !== 'string' || !provider.knownRedirectUris().includes(uri)) throw new Refusal(400, 'invalid_redirect_uri');
  return uri;
}

export interface Identity {
  provider: string;
  providerUserId: string;
  login: string;
  /** The identity's own uid. For a linked one, that isn't the uid it signs in to. */
  uid: string;
}

/** Use the provider's code. Every check that needs no code comes before this. */
export async function identify(
  provider: IdentityProvider,
  input: { code: string; state: string; verifier: unknown; redirectUri: string },
  nonce: string,
): Promise<{ identity: Identity; providerToken: unknown }> {
  try {
    const exchanged = await provider.exchangeCode({ ...input, verifier: typeof input.verifier === 'string' ? input.verifier : undefined });
    const { providerUserId, login } = await provider.fetchIdentity(exchanged, nonce);
    // It becomes part of a uid, a cookie and an object's name.
    if (!/^[A-Za-z0-9._-]{1,128}$/.test(providerUserId)) throw new AuthError('identity_fetch_failed', { reason: 'strange_id' });
    return { identity: { provider: provider.slug, providerUserId, login, uid: `${provider.slug}:${providerUserId}` }, providerToken: exchanged.raw };
  } catch (err) {
    if (err instanceof AuthError) {
      console.error('provider refused', provider.slug, err.code, err.details);
      throw new Refusal(502, err.code);
    }
    throw refuse('unavailable');
  }
}
