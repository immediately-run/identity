// google.ts — sign-in with Google, and renewing a token for Drive. Ported from the backend
// (src/providers/google.ts).
import { AuthError, type ExchangeCodeInput, type ExchangeCodeResult, type IdentityProvider, PROVIDER_TIMEOUT_MS, type ProviderIdentity, type PublicClientConfig } from './types';

const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const USERINFO_URL = 'https://openidconnect.googleapis.com/v1/userinfo';
const FORM = { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' };

interface GoogleTokenResponse {
  access_token?: string;
  expires_in?: number;
  scope?: string;
  error?: string;
  error_description?: string;
}

export interface RenewedGoogleToken {
  access_token: string;
  expires_in?: number | undefined;
  scope?: string | undefined;
}

export class GoogleProvider implements IdentityProvider {
  readonly slug = 'google';

  constructor(
    private readonly clientId: string | undefined,
    private readonly clientSecret: string | undefined,
    private readonly redirectUris: readonly string[],
  ) {}

  async exchangeCode({ code, verifier, redirectUri }: ExchangeCodeInput): Promise<ExchangeCodeResult> {
    const form = new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: redirectUri });
    if (this.clientId) form.set('client_id', this.clientId);
    if (this.clientSecret) form.set('client_secret', this.clientSecret);
    if (verifier) form.set('code_verifier', verifier);
    const response = await fetch(TOKEN_URL, { method: 'POST', headers: FORM, body: form.toString(), signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS) });
    const raw = (await response.json()) as GoogleTokenResponse;
    if (!raw.access_token) throw new AuthError('code_exchange_failed', { status: response.status, error: raw.error, error_description: raw.error_description });
    return { accessToken: raw.access_token, raw };
  }

  /** Null if Google no longer accepts the refresh token. */
  async renewAccessToken(refreshToken: string): Promise<RenewedGoogleToken | null> {
    const response = await fetch(TOKEN_URL, {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: refreshToken, client_id: this.clientId ?? '', client_secret: this.clientSecret ?? '' }).toString(),
      signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
    });
    const raw = (await response.json()) as GoogleTokenResponse;
    // Google may send a new refresh token too. It stays here.
    if (raw.access_token) return { access_token: raw.access_token, expires_in: raw.expires_in, scope: raw.scope };
    // Only this one means that the user has to connect again. Others are ours or Google's fault.
    if (raw.error === 'invalid_grant') return null;
    throw new AuthError('token_renewal_failed', { status: response.status, error: raw.error });
  }

  async fetchIdentity({ accessToken }: ExchangeCodeResult): Promise<ProviderIdentity> {
    const response = await fetch(USERINFO_URL, { headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' }, signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS) });
    if (!response.ok) throw new AuthError('identity_fetch_failed', { status: response.status });
    const user = (await response.json()) as { sub?: string; email?: string };
    if (!user.sub) throw new AuthError('identity_fetch_failed', { reason: 'missing_sub' });
    return { providerUserId: user.sub, login: user.email ?? '' };
  }

  knownRedirectUris(): readonly string[] {
    return this.redirectUris;
  }

  async publicClientConfig(): Promise<PublicClientConfig> {
    return this.clientId && this.clientSecret ? { configured: true, clientId: this.clientId } : { configured: false };
  }
}
