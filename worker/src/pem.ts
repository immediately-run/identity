// pem.ts — private keys as the providers hand them out. WebCrypto only takes PKCS#8.

/** A key that was pasted into a secret often has `\n` as two characters. */
export const normalizePem = (pem: string): string => (pem.includes('\\n') ? pem.replaceAll('\\n', '\n') : pem);

function der(tag: number, body: Uint8Array): Uint8Array {
  const size: number[] = [];
  if (body.length < 128) size.push(body.length);
  else {
    for (let n = body.length; n > 0; n >>= 8) size.unshift(n & 255);
    size.unshift(0x80 | size.length);
  }
  return Uint8Array.from([tag, ...size, ...body]);
}

const VERSION_0 = [0x02, 0x01, 0x00];
/** SEQUENCE { rsaEncryption, NULL } */
const RSA = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];

/** The PKCS#8 bytes of a PEM private key. GitHub's `RSA PRIVATE KEY` is PKCS#1 and gets its wrapper here. */
export function pkcs8(pem: string): Uint8Array<ArrayBuffer> {
  const m = /-----BEGIN (RSA )?PRIVATE KEY-----([A-Za-z0-9+/=\s]+)-----END (RSA )?PRIVATE KEY-----/.exec(normalizePem(pem));
  if (!m?.[2] || m[1] !== m[3]) throw new Error('not a PEM private key');
  const bytes = Uint8Array.from(atob(m[2].replace(/\s/g, '')), (c) => c.charCodeAt(0));
  return m[1] ? Uint8Array.from(der(0x30, Uint8Array.from([...VERSION_0, ...RSA, ...der(0x04, bytes)]))) : bytes;
}
