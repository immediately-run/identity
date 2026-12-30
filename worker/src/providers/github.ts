// github.ts — sign-in with GitHub. Ported from the backend (src/providers/github.ts).
import type { GithubAppAuth } from './githubApp';
import { AuthError, type ExchangeCodeInput, type ExchangeCodeResult, type IdentityProvider, PROVIDER_TIMEOUT_MS, type ProviderIdentity, type ProviderLookupResult, type PublicClientConfig } from './types';

const ACCESS_TOKEN_URL = 'https://github.com/login/oauth/access_token';
const USER_URL = 'https://api.github.com/user';
const USERS_URL = 'https://api.github.com/users';
const LOGIN_RE = /^[A-Za-z0-9-]{1,39}$/;

interface GithubUser {
  id: number;
  login: string;
  avatar_url?: string;
}

export class GithubProvider implements IdentityProvider {
  readonly slug = 'github';

  constructor(
    private readonly clientId: string | undefined,
    private readonly clientSecret: string | undefined,
    private readonly redirectUris: readonly string[],
    private readonly appAuth: GithubAppAuth | null = null,
  ) {}

  async exchangeCode({ code, state, verifier, redirectUri }: ExchangeCodeInput): Promise<ExchangeCodeResult> {
    const response = await fetch(ACCESS_TOKEN_URL, {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({ client_id: this.clientId, client_secret: this.clientSecret, state, code, code_verifier: verifier, redirect_uri: redirectUri }),
      signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
    });
    const raw = (await response.json()) as { access_token?: string; error?: string; error_description?: string };
    if (!raw.access_token) throw new AuthError('code_exchange_failed', { status: response.status, error: raw.error, error_description: raw.error_description });
    return { accessToken: raw.access_token, raw };
  }

  async fetchIdentity({ accessToken }: ExchangeCodeResult): Promise<ProviderIdentity> {
    const response = await fetch(USER_URL, {
      headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/vnd.github.v3+json', 'User-Agent': 'immediately-run-identity' },
      signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
    });
    if (!response.ok) throw new AuthError('identity_fetch_failed', { status: response.status });
    const user = (await response.json()) as GithubUser;
    if (!Number.isSafeInteger(user.id)) throw new AuthError('identity_fetch_failed', { reason: 'missing_id' });
    return { providerUserId: String(user.id), login: user.login };
  }

  async lookupByLogin(login: string): Promise<ProviderLookupResult | null> {
    if (!LOGIN_RE.test(login)) return null;
    const headers: Record<string, string> = { Accept: 'application/vnd.github.v3+json', 'User-Agent': 'immediately-run-identity' };
    if (this.appAuth) {
      try {
        headers.Authorization = `Bearer ${await this.appAuth.getInstallationToken(Date.now())}`;
      } catch (err) {
        // Without the App, GitHub still answers, but allows far fewer questions.
        const detail = err instanceof AuthError ? (err.details as { message?: string } | undefined) : undefined;
        console.warn('github app auth unavailable; falling back to anonymous user lookup:', err instanceof AuthError ? err.code : 'error', ...(detail?.message ? [detail.message] : []));
      }
    }
    const response = await fetch(`${USERS_URL}/${encodeURIComponent(login)}`, { headers, signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS) });
    if (response.status === 404) return null;
    if (response.status === 403 || response.status === 429) throw new AuthError('lookup_rate_limited', { status: response.status });
    if (!response.ok) throw new AuthError('lookup_failed', { status: response.status });
    const user = (await response.json()) as GithubUser;
    return { uid: `${this.slug}:${user.id}`, login: user.login, avatarUrl: user.avatar_url };
  }

  knownRedirectUris(): readonly string[] {
    return this.redirectUris;
  }

  async publicClientConfig(): Promise<PublicClientConfig> {
    return this.clientId && this.clientSecret ? { configured: true, clientId: this.clientId } : { configured: false };
  }
}
