// types.ts — what a sign-in provider does. Ported from the backend (src/providers/types.ts).

/** Who the provider says this is. */
export interface ProviderIdentity {
  /** The provider's immutable id, never a name that can change: it becomes part of the uid. */
  providerUserId: string;
  /** For display. Empty if the provider gives none (Apple). */
  login: string;
}

export interface ExchangeCodeInput {
  code: string;
  state?: string | undefined;
  verifier?: string | undefined;
  redirectUri: string;
}

export interface ExchangeCodeResult {
  accessToken: string;
  /** The provider's token answer, which the browser keeps. Null if it has no use for one (Apple). */
  raw: unknown;
  /** Only if the identity comes from it. Never sent to the browser. */
  idToken?: string;
}

export interface ProviderLookupResult {
  uid: string;
  login: string;
  avatarUrl?: string | undefined;
}

/** What the public `providers` route may say. Nothing that isn't public in the OAuth flow already. */
export interface PublicClientConfig {
  /** Whether a sign-in can be completed, which needs the secret too. */
  configured: boolean;
  clientId?: string;
}

export interface IdentityProvider {
  readonly slug: string;
  exchangeCode(input: ExchangeCodeInput): Promise<ExchangeCodeResult>;
  /** `nonce` is the state's: an ID token has to name it, which ties the code to this flow. */
  fetchIdentity(exchanged: ExchangeCodeResult, nonce: string): Promise<ProviderIdentity>;
  lookupByLogin?(login: string): Promise<ProviderLookupResult | null>;
  knownRedirectUris(): readonly string[];
  publicClientConfig(): Promise<PublicClientConfig>;
}

/** A provider's step failed. `details` are for the log, so they never hold a token. */
export class AuthError extends Error {
  readonly code: string;
  readonly details: unknown;
  constructor(code: string, details?: unknown) {
    super(code);
    this.name = 'AuthError';
    this.code = code;
    this.details = details;
  }
}

/** A provider that doesn't answer must not hold a request open. */
export const PROVIDER_TIMEOUT_MS = 10_000;
