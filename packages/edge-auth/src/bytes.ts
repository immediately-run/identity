// bytes.ts — encodings, strict in both directions: a second spelling of the same bytes is refused.

const utf8 = new TextEncoder();
export const encode = (s: string): Uint8Array<ArrayBuffer> => utf8.encode(s) as Uint8Array<ArrayBuffer>;

export function toBase64Url(b: Uint8Array): string {
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

/** Unpadded base64url, or null. */
export function fromBase64Url(s: string): Uint8Array<ArrayBuffer> | null {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) return null;
  const b = Uint8Array.from(atob(s.replaceAll('-', '+').replaceAll('_', '/')), (c) => c.charCodeAt(0));
  return toBase64Url(b) === s ? b : null;
}

/** The JSON object these bytes spell, or null. */
export function jsonObject(b: Uint8Array): Record<string, unknown> | null {
  try {
    const x: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(b));
    return isObject(x) ? x : null;
  } catch {
    return null;
  }
}

export const isObject = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x);

export function randomId(bytes = 16): string {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(bytes)));
}
