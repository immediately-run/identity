// githubApp.ts — an installation token of our GitHub App, which gives the handle lookup GitHub's
// authenticated quota. Ported from the backend (src/providers/githubApp.ts).
import { encode, toBase64Url } from '@immediately-run/edge-auth';
import { pkcs8 } from '../pem';
import { AuthError, PROVIDER_TIMEOUT_MS } from './types';

const API = 'https://api.github.com';
const COMMON_HEADERS: Record<string, string> = {
  Accept: 'application/vnd.github+json',
  'User-Agent': 'immediately-run-identity',
  'X-GitHub-Api-Version': '2022-11-28',
};
const RS256 = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' } as const;

/** GitHub wants a life of at most ten minutes, and advises an `iat` a minute in the past. */
export async function buildAppJwt(appId: string, privateKeyPem: string, nowSec: number): Promise<string> {
  const segment = (x: unknown) => toBase64Url(encode(JSON.stringify(x)));
  const text = `${segment({ alg: 'RS256', typ: 'JWT' })}.${segment({ iat: nowSec - 60, exp: nowSec + 9 * 60, iss: appId })}`;
  const key = await crypto.subtle.importKey('pkcs8', pkcs8(privateKeyPem), RS256, false, ['sign']);
  return `${text}.${toBase64Url(new Uint8Array(await crypto.subtle.sign(RS256, key, encode(text))))}`;
}

const tokenCache = new Map<string, { token: string; expEpochMs: number }>();
const installationCache = new Map<string, number>();
const pinHintLogged = new Set<string>();

function logPinHintOnce(appId: string, discoveredId: number): void {
  if (pinHintLogged.has(appId)) return;
  pinHintLogged.add(appId);
  console.log(`[github-app] installation discovered (${discoveredId}) for app ${appId}; set GITHUB_APP_INSTALLATION_ID to pin it`);
}

/** For tests. */
export function __resetAppAuthCaches(): void {
  tokenCache.clear();
  installationCache.clear();
  pinHintLogged.clear();
}

/**
 * The installation id from the configuration. Without one, a single installation is found. A value
 * that is there but no id is refused: falling back would quietly ignore what the operator wrote.
 */
export function parseInstallationId(raw: string | number | undefined): number | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw <= 0) {
      throw new AuthError('app_installation_id_invalid', { message: `GITHUB_APP_INSTALLATION_ID is ${raw}, which is not a positive integer.` });
    }
    return raw;
  }
  const trimmed = raw.trim();
  if (trimmed === '') return undefined;
  const parsed = Number.parseInt(trimmed, 10);
  if (!/^\d+$/.test(trimmed) || !Number.isSafeInteger(parsed) || parsed <= 0) {
    throw new AuthError('app_installation_id_invalid', {
      value: raw,
      message:
        `GITHUB_APP_INSTALLATION_ID is set to ${JSON.stringify(raw)}, which is not a positive integer. ` +
        'Set it to the numeric installation id, or unset it to fall back to single-installation discovery.',
    });
  }
  return parsed;
}

export class GithubAppAuth {
  constructor(
    private readonly appId: string,
    private readonly privateKeyPem: string,
    /** As configured, and only parsed when it is used: a typo here must not stop anybody from signing in. */
    private readonly installationId?: string | number,
    // A bare `fetch` as a property would lose its `this`, which Workers refuse.
    private readonly fetchImpl: typeof fetch = (input: RequestInfo | URL, init?: RequestInit) => fetch(input, init),
  ) {}

  async getInstallationToken(nowMs: number): Promise<string> {
    const pin = parseInstallationId(this.installationId);
    const cacheKey = `${this.appId}:${pin ?? 'discovered'}`;
    const cached = tokenCache.get(cacheKey);
    if (cached && cached.expEpochMs - nowMs > 60_000) return cached.token;
    const jwt = await buildAppJwt(this.appId, this.privateKeyPem, Math.floor(nowMs / 1000));
    const installationId = pin ?? (await this.discoverInstallationId(jwt));
    const res = await this.fetchImpl(`${API}/app/installations/${installationId}/access_tokens`, {
      method: 'POST',
      headers: { ...COMMON_HEADERS, Authorization: `Bearer ${jwt}` },
      signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
    });
    if (!res.ok) throw new AuthError('app_token_failed', { status: res.status });
    const body = (await res.json()) as { token?: string; expires_at?: string };
    if (!body.token || !body.expires_at) throw new AuthError('app_token_failed', { status: res.status });
    tokenCache.set(cacheKey, { token: body.token, expEpochMs: Date.parse(body.expires_at) });
    return body.token;
  }

  /** The App's only installation. GitHub promises no order, so with several nobody can guess the right one. */
  private async discoverInstallationId(jwt: string): Promise<number> {
    const cachedId = installationCache.get(this.appId);
    if (cachedId !== undefined) return cachedId;
    const res = await this.fetchImpl(`${API}/app/installations`, { headers: { ...COMMON_HEADERS, Authorization: `Bearer ${jwt}` }, signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS) });
    if (!res.ok) throw new AuthError('app_installations_failed', { status: res.status });
    const body = (await res.json()) as unknown;
    const list = Array.isArray(body) ? (body as Array<{ id?: unknown }>) : [];
    const ids = list.map((i) => i?.id).filter((id): id is number => typeof id === 'number' && Number.isSafeInteger(id) && id > 0);
    // Count what was listed, not what is readable: an entry with a strange id is an installation too.
    if (list.length > 1) {
      const named = ids.length > 0 ? ids.join(', ') : 'none readable';
      const message =
        `[github-app] app ${this.appId} has ${list.length} installations (${named}); refusing to guess which to mint a token for. ` +
        'Set the GITHUB_APP_INSTALLATION_ID secret to the id this deployment should use.';
      // The caller goes on without the App, so this is the only place that tells the operator.
      console.error(message);
      throw new AuthError('app_ambiguous_installation', { status: res.status, installationIds: named, message });
    }
    const [only] = ids;
    if (only === undefined) throw new AuthError('app_no_installation');
    logPinHintOnce(this.appId, only);
    installationCache.set(this.appId, only);
    return only;
  }
}
