// callMac.ts — any Worker on the account can bind another's Durable Objects and Queues, so the
// receiver takes only what its own Worker made: calls to objects (IDENTITY_SPEC R-ID-11, plan
// phase 2 §3) and records that travel through a log or a queue.
import { encode, fromBase64Url, toBase64Url } from './bytes.js';

/** A call is refused when it is older than this. */
export const CALL_LIFE_MS = 30_000;
/** Objects run on other machines, whose clocks may be a little behind. */
const CALL_AHEAD_MS = 5_000;

export interface CallTarget {
  /** The object's class and name. A call to one object never works on another. */
  className: string;
  object: string;
  method: string;
}

/** What an object's method gets as its only argument. */
export interface SealedCall {
  at: number;
  /** The arguments as JSON, exactly as they were sealed. */
  args: string;
  mac: string;
}

export type MacKey = CryptoKey & { readonly __macKey?: never };

/** A secret of at least 32 bytes, base64url without padding. */
export async function macKey(secret: string): Promise<MacKey> {
  const bytes = fromBase64Url(secret);
  if (!bytes || bytes.length < 32) throw new Error('a MAC key is at least 32 bytes, base64url');
  return crypto.subtle.importKey('raw', bytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

/**
 * A MAC over `parts` under a label. Each purpose has a label of its own, so a MAC made for one
 * never passes for another. The JSON keeps the parts apart, so none can lend a character to its neighbour.
 */
export async function macOf(key: MacKey, label: string, parts: ReadonlyArray<string | number>): Promise<string> {
  return toBase64Url(new Uint8Array(await crypto.subtle.sign('HMAC', key, encode(JSON.stringify([label, ...parts])))));
}

export async function isMacOf(key: MacKey, label: string, parts: ReadonlyArray<string | number>, mac: unknown): Promise<boolean> {
  const bytes = typeof mac === 'string' ? fromBase64Url(mac) : null;
  return bytes !== null && crypto.subtle.verify('HMAC', key, bytes, encode(JSON.stringify([label, ...parts])));
}

const CALL = 'ir-call-v1';
const partsOf = (to: CallTarget, at: number, args: string) => [to.className, to.object, to.method, at, args];

/** The arguments must survive JSON: no `undefined`, no bytes, no dates. */
export async function sealCall(key: MacKey, to: CallTarget, args: readonly unknown[], now: number): Promise<SealedCall> {
  const text = JSON.stringify(args);
  return { at: now, args: text, mac: await macOf(key, CALL, partsOf(to, now, text)) };
}

/** The arguments, or null if the object's own Worker didn't just make this call to it. */
export async function openCall(key: MacKey, to: CallTarget, call: unknown, now: number): Promise<unknown[] | null> {
  const { at, args, mac } = (call ?? {}) as Partial<SealedCall>;
  if (!Number.isSafeInteger(at) || typeof args !== 'string') return null;
  const age = now - (at as number);
  if (age > CALL_LIFE_MS || age < -CALL_AHEAD_MS) return null;
  if (!(await isMacOf(key, CALL, partsOf(to, at as number, args), mac))) return null;
  return JSON.parse(args) as unknown[];
}
