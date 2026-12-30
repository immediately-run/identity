// apple.ts — Sign in with Apple (GOOGLE_IDENTITY_AND_DRIVE_SPEC §14). Ported from the backend
// (src/providers/apple.ts). It differs from the others in three things: the client secret is a JWT
// that we sign for each exchange, the identity is in the ID token, and the token's `nonce` does
// what PKCE does elsewhere, because Apple documents none.
import { encode, fromBase64Url, toBase64Url } from '@immediately-run/edge-auth';
import { pkcs8 } from '../pem';
import { AuthError, type ExchangeCodeInput, type ExchangeCodeResult, type IdentityProvider, PROVIDER_TIMEOUT_MS, type ProviderIdentity, type PublicClientConfig } from './types';

const ISSUER = 'https://appleid.apple.com';
const TOKEN_URL = `${ISSUER}/auth/token`;
const KEYS_URL = `${ISSUER}/auth/keys`;
const CLIENT_SECRET_TTL_SEC = 5 * 60;
const P256 = { name: 'ECDSA', namedCurve: 'P-256' } as const;
const RS256 = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' } as const;

/** The public identifiers of one registration with Apple. */
export interface AppleRegistration {
  /** The Services ID, Apple's client id. */
  clientId: string;
  teamId: string;
  /** Which key APPLE_PRIVATE_KEY is. */
  keyId: string;
}

type AppleJwk = JsonWebKey & { kid?: string };

async function parseSigningKey(pem: string | undefined): Promise<CryptoKey | undefined> {
  if (!pem) return undefined;
  try {
    return await crypto.subtle.importKey('pkcs8', pkcs8(pem), P256, false, ['sign']);
  } catch {
    return undefined;
  }
}

async function buildClientSecret(registration: AppleRegistration, key: CryptoKey, nowSec: number): Promise<string> {
  const segment = (x: unknown) => toBase64Url(encode(JSON.stringify(x)));
  const text = `${segment({ alg: 'ES256', kid: registration.keyId, typ: 'JWT' })}.${segment({ iss: registration.teamId, iat: nowSec, exp: nowSec + CLIENT_SECRET_TTL_SEC, aud: ISSUER, sub: registration.clientId })}`;
  return `${text}.${toBase64Url(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, encode(text))))}`;
}

/** Apple's keys, asked for again when a token names one that we don't have. */
let signingKeys = new Map<string, AppleJwk>();

/** For tests. */
export function __resetAppleKeyCache(): void {
  signingKeys = new Map();
}

async function signingKeyFor(kid: string): Promise<AppleJwk | undefined> {
  const cached = signingKeys.get(kid);
  if (cached) return cached;
  const response = await fetch(KEYS_URL, { signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS) });
  if (!response.ok) throw new AuthError('identity_fetch_failed', { reason: 'keys_unavailable', status: response.status });
  const { keys } = (await response.json()) as { keys?: AppleJwk[] };
  signingKeys = new Map((keys ?? []).flatMap((k) => (k.kid ? [[k.kid, k] as const] : [])));
  return signingKeys.get(kid);
}

function segmentOf(part: string): Record<string, unknown> {
  const bytes = fromBase64Url(part);
  if (!bytes) throw new Error('not base64url');
  return JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>;
}

export class AppleProvider implements IdentityProvider {
  readonly slug = 'apple';

  constructor(
    private readonly registration: AppleRegistration | undefined,
    private readonly privateKeyPem: string | undefined,
    private readonly redirectUris: readonly string[],
  ) {}

  async exchangeCode({ code, redirectUri }: ExchangeCodeInput): Promise<ExchangeCodeResult> {
    const key = await parseSigningKey(this.privateKeyPem);
    if (!this.registration || !key) throw new AuthError('code_exchange_failed', { reason: 'apple_not_configured' });
    const response = await fetch(TOKEN_URL, {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: this.registration.clientId,
        client_secret: await buildClientSecret(this.registration, key, Math.floor(Date.now() / 1000)),
        code,
        grant_type: 'authorization_code',
        redirect_uri: redirectUri,
      }).toString(),
      signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
    });
    const body = (await response.json()) as { access_token?: string; id_token?: string; error?: string };
    // Never the body itself: half a success would put a token into the log.
    if (!response.ok || !body.access_token || !body.id_token) throw new AuthError('code_exchange_failed', { status: response.status, error: body.error });
    return { accessToken: body.access_token, idToken: body.id_token, raw: null };
  }

  async fetchIdentity({ idToken }: ExchangeCodeResult, nonce: string): Promise<ProviderIdentity> {
    const refuse = (reason: string) => new AuthError('identity_fetch_failed', { reason });
    if (!this.registration || !idToken) throw refuse('missing_id_token');
    const [head = '', body = '', mark = '', ...rest] = idToken.split('.');
    if (!mark || rest.length > 0) throw refuse('malformed_id_token');
    let header: Record<string, unknown>;
    let claims: Record<string, unknown>;
    try {
      header = segmentOf(head);
      claims = segmentOf(body);
    } catch {
      throw refuse('malformed_id_token');
    }
    if (header.alg !== 'RS256' || typeof header.kid !== 'string') throw refuse('unexpected_algorithm');
    const jwk = await signingKeyFor(header.kid);
    if (!jwk) throw refuse('unknown_signing_key');
    const { kty, n, e } = jwk;
    const key = await crypto.subtle.importKey('jwk', { kty, n, e } as JsonWebKey, RS256, false, ['verify']);
    const signature = fromBase64Url(mark);
    if (!signature || !(await crypto.subtle.verify(RS256, key, signature, encode(`${head}.${body}`)))) throw refuse('bad_signature');

    if (claims.iss !== ISSUER) throw refuse('wrong_issuer');
    if (claims.aud !== this.registration.clientId) throw refuse('wrong_audience');
    if (typeof claims.exp !== 'number' || claims.exp * 1000 <= Date.now()) throw refuse('expired');
    if (!nonce || claims.nonce !== nonce) throw refuse('nonce_mismatch');
    if (typeof claims.sub !== 'string' || claims.sub === '') throw refuse('missing_sub');
    return { providerUserId: claims.sub, login: '' };
  }

  knownRedirectUris(): readonly string[] {
    return this.redirectUris;
  }

  /** The key has to parse too. Otherwise the button would only fail after the visit to Apple. */
  async publicClientConfig(): Promise<PublicClientConfig> {
    return this.registration && (await parseSigningKey(this.privateKeyPem)) ? { configured: true, clientId: this.registration.clientId } : { configured: false };
  }
}
