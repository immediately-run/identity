// state.ts — the signed OAuth `state` (FIREBASE_AUTH_SPEC §11). Ported from the backend
// (src/state.ts), with the same secret and format, because until Phase 9 a state from one is
// redeemed at the other: old builds get theirs from the backend and link through `proxy:link`.
import { encode, fromBase64Url, randomId, toBase64Url } from '@immediately-run/edge-auth';

const TTL_MS = 10 * 60 * 1000;
const MAX_STR = 256;

/** Where the tab goes after the sign-in. */
export type ReturnContext =
  | { mode: 'present' | 'edit'; provider: string; namespace: string; repository: string; ref: string; path?: string }
  | { kind: 'home' }
  | { kind: 'mode'; path: string };

export interface StatePayload {
  nonce: string;
  provider: string;
  return: ReturnContext;
  iat: number;
  exp: number;
  /** The SHA-256 of a secret that only the browser that started has. */
  binding?: string;
  /** Only for a link: the account that gets the identity. */
  linkPrimaryUid?: string;
  /** Only for a connection (R-ID-25): the user who asked for it. */
  connectUid?: string;
}

export const randomNonce = (): string => randomId(16);

export async function computeBinding(preimage: string): Promise<string> {
  return toBase64Url(new Uint8Array(await crypto.subtle.digest('SHA-256', encode(preimage))));
}

/** Whether the browser that finishes is the one that started. */
export async function bindingMatches(payload: StatePayload, preimage: unknown): Promise<boolean> {
  // The hash of what the caller sent tells nothing about a secret, so a plain comparison will do.
  return typeof payload.binding === 'string' && typeof preimage === 'string' && payload.binding === (await computeBinding(preimage));
}

/** Only known fields, and none too long. */
export function sanitizeReturn(input: unknown): ReturnContext {
  const r = (input ?? {}) as Record<string, unknown>;
  if (r.kind === 'home') return { kind: 'home' };
  if (r.kind === 'mode' && typeof r.path === 'string' && r.path.length > 0) return { kind: 'mode', path: r.path.slice(0, MAX_STR) };
  const str = (v: unknown): string => (typeof v === 'string' ? v.slice(0, MAX_STR) : '');
  return {
    mode: r.mode === 'present' ? 'present' : 'edit',
    provider: str(r.provider),
    namespace: str(r.namespace),
    repository: str(r.repository),
    ref: str(r.ref),
    ...(typeof r.path === 'string' && r.path.length > 0 ? { path: r.path.slice(0, MAX_STR) } : {}),
  };
}

/**
 * The backend's callback doesn't know connections and would take one for a sign-in. So their
 * signature covers a prefix, which can't be part of a payload, and the backend finds it wrong.
 */
const CONNECT = 'connect.';

async function hmac(secret: string, use: 'sign' | 'verify'): Promise<CryptoKey> {
  if (!secret) throw new Error('AUTH_STATE_SECRET is not configured');
  return crypto.subtle.importKey('raw', encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, [use]);
}

export async function signState(
  secret: string,
  input: { nonce: string; provider: string; return: ReturnContext; now: number; binding?: string | undefined; linkPrimaryUid?: string | undefined; connectUid?: string | undefined },
): Promise<string> {
  const payload: StatePayload = {
    nonce: input.nonce,
    provider: input.provider,
    return: input.return,
    iat: input.now,
    exp: input.now + TTL_MS,
    ...(input.binding ? { binding: input.binding } : {}),
    ...(input.linkPrimaryUid ? { linkPrimaryUid: input.linkPrimaryUid } : {}),
    ...(input.connectUid ? { connectUid: input.connectUid } : {}),
  };
  const text = toBase64Url(encode(JSON.stringify(payload)));
  const mark = await crypto.subtle.sign('HMAC', await hmac(secret, 'sign'), encode(input.connectUid ? CONNECT + text : text));
  return `${text}.${toBase64Url(new Uint8Array(mark))}`;
}

/** The payload, or null if we didn't sign it or it is too old. */
export async function verifyState(secret: string, state: unknown, now: number): Promise<StatePayload | null> {
  if (typeof state !== 'string') return null;
  const dot = state.indexOf('.');
  if (dot <= 0) return null;
  const text = state.slice(0, dot);
  const mark = fromBase64Url(state.slice(dot + 1));
  if (!mark) return null;
  const key = await hmac(secret, 'verify');
  const connects = await crypto.subtle.verify('HMAC', key, mark, encode(CONNECT + text));
  if (!connects && !(await crypto.subtle.verify('HMAC', key, mark, encode(text)))) return null;
  const bytes = fromBase64Url(text);
  const payload = bytes && payloadOf(bytes);
  if (!payload || typeof payload.exp !== 'number' || now > payload.exp) return null;
  if (typeof payload.nonce !== 'string' || typeof payload.provider !== 'string') return null;
  if (connects !== (payload.connectUid !== undefined)) return null;
  return payload;
}

function payloadOf(bytes: Uint8Array): StatePayload | null {
  try {
    const x: unknown = JSON.parse(new TextDecoder().decode(bytes));
    return typeof x === 'object' && x !== null ? (x as StatePayload) : null;
  } catch {
    return null;
  }
}
