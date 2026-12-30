// cookie.ts — the session cookie (IDENTITY_SPEC §3.1, §3.3).
import { encode, isId, isMacOf, isUid, type MacKey, macKey, macOf, randomId, toBase64Url } from '@immediately-run/edge-auth';
import type { Env } from './env';

export const COOKIE = '__Host-ir_session';
const IS_COOKIE = 'ir-session-cookie-v1';
const NEXT_ID = 'ir-session-next-id-v1';
const ATTRIBUTES = 'Secure; HttpOnly; SameSite=Strict; Path=/';
/** What a cookie's value may hold without quotes. */
const PLAIN = /^[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]+$/;

export interface OpenCookie {
  uid: string;
  sid: string;
  /** The secret. It leaves this file only as a hash. */
  id: string;
}

let key: { secret: string; key: MacKey } | null = null;
async function sessionKey(env: Env): Promise<MacKey> {
  if (key?.secret !== env.SESSION_MAC_KEY) key = { secret: env.SESSION_MAC_KEY, key: await macKey(env.SESSION_MAC_KEY) };
  return key.key;
}

export const newCookie = (uid: string): OpenCookie => ({ uid, sid: randomId(16), id: randomId(32) });

/** The next id is computed, so that a second tab with the same cookie gets the same new one. */
export async function nextOf(env: Env, { uid, sid, id }: OpenCookie): Promise<OpenCookie> {
  return { uid, sid, id: await macOf(await sessionKey(env), NEXT_ID, [sid, id]) };
}

export async function sha256(text: string): Promise<string> {
  return toBase64Url(new Uint8Array(await crypto.subtle.digest('SHA-256', encode(text))));
}

export const hashOf = ({ id }: OpenCookie): Promise<string> => sha256(id);

const partsOf = ({ uid, sid, id }: OpenCookie) => [uid.length, uid, sid, id];

export async function setCookie(env: Env, cookie: OpenCookie, expiresAt: number): Promise<string> {
  const { uid, sid, id } = cookie;
  if (!PLAIN.test(uid)) throw new Error('this uid can’t be in a cookie');
  const mac = await macOf(await sessionKey(env), IS_COOKIE, partsOf(cookie));
  return `${COOKIE}=${uid}.${sid}.${id}.${mac}; Max-Age=${Math.max(0, Math.floor((expiresAt - Date.now()) / 1000))}; ${ATTRIBUTES}`;
}

export const CLEAR_COOKIE = `${COOKIE}=; Max-Age=0; ${ATTRIBUTES}`;

/** The cookie, or null if we didn't make it. No object is asked. */
export async function readCookie(request: Request, env: Env): Promise<OpenCookie | null> {
  const found = (request.headers.get('Cookie') ?? '').split(/;\s*/).filter((c) => c.startsWith(`${COOKIE}=`));
  if (found.length !== 1) return null;
  // The uid may hold dots, so the parts are counted from the end.
  const m = /^(.+)\.([^.]+)\.([^.]+)\.([^.]+)$/.exec((found[0] ?? '').slice(COOKIE.length + 1));
  if (!m) return null;
  const [, uid, sid, id, mac] = m;
  if (!isUid(uid) || !isId(sid) || !id) return null;
  const cookie = { uid, sid, id };
  return (await isMacOf(await sessionKey(env), IS_COOKIE, partsOf(cookie), mac)) ? cookie : null;
}
