// sshsig.ts — check an SSH signature (PROTOCOL.sshsig, PROTOCOL.u2f). Copied from Baton
// (src/core/auth.ts and src/core/publicKeys.mjs, Apache-2.0) and cut down to what an owner's
// document needs: Ed25519 and P-256 keys, in software or on a FIDO key.

const KEY_TYPES = ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'sk-ssh-ed25519@openssh.com', 'sk-ecdsa-sha2-nistp256@openssh.com'] as const;
type Bytes = Uint8Array<ArrayBuffer>;

export interface SshKey {
  type: (typeof KEY_TYPES)[number];
  blob: Bytes;
  /** Ed25519's 32 bytes, or P-256's uncompressed point. */
  point: Bytes;
  /** A FIDO key's application. Null for a key in software. */
  application: string | null;
}

const utf8 = new TextEncoder();
const MAGIC = utf8.encode('SSHSIG');

function base64(s: string): Bytes {
  if (s.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(s)) throw new Error('not base64');
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

/** A reader of SSH's encoding. Reading past the end throws. */
class Wire {
  #at = 0;
  readonly #b: Bytes;
  constructor(b: Bytes) {
    this.#b = b;
  }
  bytes(n: number): Bytes {
    if (this.#at + n > this.#b.length) throw new Error('truncated');
    return this.#b.slice(this.#at, (this.#at += n));
  }
  u32(): number {
    const v = this.bytes(4);
    return new DataView(v.buffer).getUint32(0);
  }
  string(): Bytes {
    return this.bytes(this.u32());
  }
  text(): string {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(this.string());
  }
  end(): void {
    if (this.#at !== this.#b.length) throw new Error('trailing bytes');
  }
}

function concat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

function sshString(s: string | Uint8Array): Bytes {
  const b = typeof s === 'string' ? utf8.encode(s) : s;
  const n = new Uint8Array(4);
  new DataView(n.buffer).setUint32(0, b.length);
  return concat(n, b);
}

const sha = async (hash: 'SHA-256' | 'SHA-512', b: Uint8Array): Promise<Bytes> => new Uint8Array(await crypto.subtle.digest(hash, concat(b)));

const same = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((x, i) => x === b[i]);

/** An OpenSSH public key line (`type base64 [comment]`). Throws if it isn't one of the four types. */
export function parseSshKey(line: string): SshKey {
  const m = /^(\S+) (\S+)(?: [^\r\n]*)?$/.exec(line.trim());
  const type = KEY_TYPES.find((t) => t === m?.[1]);
  if (!m?.[2] || !type) throw new Error('not an SSH public key of a type we take');
  const blob = base64(m[2]);
  const w = new Wire(blob);
  if (w.text() !== type) throw new Error('the key is of another type than its line says');
  let point: Bytes;
  if (type.includes('ed25519')) {
    point = w.string();
    if (point.length !== 32) throw new Error('an Ed25519 key is 32 bytes');
  } else {
    if (w.text() !== 'nistp256') throw new Error('the curve is not nistp256');
    point = w.string();
    if (point.length !== 65 || point[0] !== 4) throw new Error('not an uncompressed P-256 point');
  }
  const application = type.startsWith('sk-') ? w.text() : null;
  w.end();
  return { type, blob, point, application };
}

/** What `ssh-keygen -Y sign` writes, as the bytes in it. */
function dearmor(text: string): Bytes {
  const m = /^-----BEGIN SSH SIGNATURE-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END SSH SIGNATURE-----\s*$/.exec(text);
  if (!m?.[1]) throw new Error('not an SSH signature');
  return base64(m[1].replace(/[\r\n]/g, ''));
}

/** An ECDSA signature's two numbers in WebCrypto's form, 32 bytes each. */
function ecdsaRaw(sig: Bytes): Bytes {
  const w = new Wire(sig);
  const fixed = (n: Bytes) => {
    let i = 0;
    while (i < n.length - 1 && n[i] === 0) i++;
    const v = n.subarray(i);
    if (v.length > 32) throw new Error('number too long');
    const out = new Uint8Array(32);
    out.set(v, 32 - v.length);
    return out;
  };
  const [r, s] = [fixed(w.string()), fixed(w.string())];
  w.end();
  return concat(r, s);
}

async function signedBy(key: SshKey, sig: Bytes, data: Bytes): Promise<boolean> {
  const w = new Wire(sig);
  if (w.text() !== key.type) return false;
  const raw = w.string();
  let message = data;
  if (key.application !== null) {
    const [flags, counter] = [w.bytes(1), w.bytes(4)];
    // Somebody touched the key.
    if (((flags[0] ?? 0) & 1) !== 1) return false;
    message = concat(await sha('SHA-256', utf8.encode(key.application)), flags, counter, await sha('SHA-256', data));
  }
  w.end();
  if (key.type.includes('ed25519')) {
    if (raw.length !== 64) return false;
    const k = await crypto.subtle.importKey('raw', key.point, { name: 'Ed25519' }, false, ['verify']);
    return crypto.subtle.verify({ name: 'Ed25519' }, k, raw, message);
  }
  const k = await crypto.subtle.importKey('raw', key.point, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, k, ecdsaRaw(raw), message);
}

/** Whether one of `keys` made this armored signature over `message` in `namespace`. */
export async function verifySshSignature(keys: readonly SshKey[], armored: string, message: Uint8Array, namespace: string): Promise<boolean> {
  try {
    const w = new Wire(dearmor(armored));
    if (!same(w.bytes(6), MAGIC) || w.u32() !== 1) return false;
    const blob = w.string();
    const key = keys.find((k) => same(k.blob, blob));
    const ns = w.text();
    const reserved = w.string();
    const hash = w.text();
    const signature = w.string();
    w.end();
    // The namespace keeps a signature for one purpose, such as a git commit, from serving another.
    if (!key || ns !== namespace || (hash !== 'sha256' && hash !== 'sha512')) return false;
    const digest = await sha(hash === 'sha256' ? 'SHA-256' : 'SHA-512', message);
    return await signedBy(key, signature, concat(MAGIC, sshString(ns), sshString(reserved), sshString(hash), sshString(digest)));
  } catch {
    return false;
  }
}
