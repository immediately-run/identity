// rs256.ts — tokens that somebody else signed with RS256: GitHub's for a workflow, and Cloudflare
// Access's for the owner. Our own are all ES256 (edge-auth).
import { encode, fromBase64Url } from '@immediately-run/edge-auth';

const RS256 = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' } as const;
const MAX_BYTES = 16 * 1024;
/** Their clock may be a little ahead of ours. */
const AHEAD_S = 30;

export type RsaJwk = JsonWebKey & { kid?: string };

/** The claims, if one of `keys` signed them for this audience and they count now. */
export async function openRs256(
  token: unknown,
  by: { issuer: string; audience: string; key: (kid: string) => Promise<RsaJwk | null> },
  now: number,
): Promise<Record<string, unknown> | null> {
  if (typeof token !== 'string' || token.length > MAX_BYTES) return null;
  const [head = '', body = '', mark = '', ...rest] = token.split('.');
  const [header, claims, signature] = [jsonOf(head), jsonOf(body), fromBase64Url(mark)];
  if (rest.length > 0 || !header || !claims || !signature || header.alg !== 'RS256' || typeof header.kid !== 'string') return null;
  const jwk = await by.key(header.kid);
  if (!jwk || jwk.kty !== 'RSA' || !jwk.n || !jwk.e) return null;
  const key = await crypto.subtle.importKey('jwk', { kty: 'RSA', n: jwk.n, e: jwk.e }, RS256, false, ['verify']);
  if (!(await crypto.subtle.verify(RS256, key, signature, encode(`${head}.${body}`)))) return null;
  const { iss, aud, exp, iat, nbf } = claims;
  // Access writes its audience as a list of one.
  if (iss !== by.issuer || (Array.isArray(aud) && aud.length === 1 ? aud[0] : aud) !== by.audience) return null;
  const seconds = now / 1000;
  const isPast = (x: unknown) => typeof x === 'number' && x <= seconds + AHEAD_S;
  if (typeof exp !== 'number' || exp <= seconds || !isPast(iat) || (nbf !== undefined && !isPast(nbf))) return null;
  return claims;
}

function jsonOf(text: string): Record<string, unknown> | null {
  const bytes = fromBase64Url(text);
  if (!bytes) return null;
  try {
    const x: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    return typeof x === 'object' && x !== null && !Array.isArray(x) ? (x as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}
