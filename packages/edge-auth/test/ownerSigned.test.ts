import { describe, expect, it } from 'vitest';
import { isVersion, openOwnerSigned } from '../src/index.js';
import { DOCUMENT, ECDSA_KEY, ECDSA_SIGNATURE, ED25519_KEY, ED25519_SIGNATURE, GIT_SIGNATURE } from './sshFixtures.js';

const by = { namespace: 'ir-roles', ownerKeys: [ED25519_KEY, ECDSA_KEY], env: 'staging', iss: 'https://immediately.run', tenant: 'public' } as const;

describe('an owner’s document', () => {
  it('is taken from ssh-keygen', async () => {
    for (const signature of [ED25519_SIGNATURE, ECDSA_SIGNATURE, ED25519_SIGNATURE.replaceAll('\n', '\r\n')]) {
      expect(await openOwnerSigned({ document: DOCUMENT, signature }, by)).toMatchObject({ version: 3, roles: [{ uid: 'github:42', role: 'operator' }] });
    }
  });

  it.each([
    ['another key', { ownerKeys: [ECDSA_KEY] }],
    ['no owner', { ownerKeys: [] }],
    ['another purpose', { namespace: 'ir-ci-allowlist' as const }],
    ['another environment', { env: 'production' }],
    ['another issuer', { iss: 'https://staging.immediately.run' }],
    ['another tenant', { tenant: 'acme' }],
  ])('is refused: %s', async (_, change) => {
    expect(await openOwnerSigned({ document: DOCUMENT, signature: ED25519_SIGNATURE }, { ...by, ...change })).toBeNull();
  });

  it('is refused where no tenant is expected', async () => {
    const { tenant: _, ...anyTenant } = by;
    expect(await openOwnerSigned({ document: DOCUMENT, signature: ED25519_SIGNATURE }, anyTenant)).toBeNull();
  });

  it('is refused when a byte differs, and with a signature that is no signature', async () => {
    const open = (document: string, signature: string) => openOwnerSigned({ document, signature }, by);
    expect(await open(`${DOCUMENT} `, ED25519_SIGNATURE)).toBeNull();
    expect(await open(DOCUMENT.replace('3', '4'), ED25519_SIGNATURE)).toBeNull();
    expect(await open(DOCUMENT, GIT_SIGNATURE)).toBeNull();
    for (const bad of ['', 'x', ED25519_SIGNATURE.replace('U1NI', 'U1NJ'), ED25519_SIGNATURE.slice(0, 200)]) expect(await open(DOCUMENT, bad)).toBeNull();
    expect(await open(undefined as unknown as string, ED25519_SIGNATURE)).toBeNull();
  });

  it('throws on a configuration that can’t be right', async () => {
    await expect(openOwnerSigned({ document: DOCUMENT, signature: ED25519_SIGNATURE }, { ...by, ownerKeys: ['ssh-rsa AAAA x'] })).rejects.toThrow('SSH public key');
    await expect(openOwnerSigned({ document: DOCUMENT, signature: ED25519_SIGNATURE }, { ...by, env: '' })).rejects.toThrow('environment');
  });

  it('has a version that can be compared', () => {
    expect([1, 2 ** 53 - 1].every(isVersion)).toBe(true);
    expect([0, -1, 1.5, '3', null, undefined, 2 ** 53].some(isVersion)).toBe(false);
  });
});

// No FIDO key at hand, so this one is played by software, as PROTOCOL.u2f describes it.
describe('a FIDO key', () => {
  const enc = new TextEncoder();
  const join = (...p: Uint8Array[]) => Uint8Array.from(p.flatMap((x) => [...x]));
  const str = (s: string | Uint8Array) => { const b = typeof s === 'string' ? enc.encode(s) : s; return join(new Uint8Array([0, 0, b.length >> 8, b.length & 255]), b); };
  const sha = async (h: string, b: Uint8Array) => new Uint8Array(await crypto.subtle.digest(h, Uint8Array.from(b)));
  const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
  const type = 'sk-ssh-ed25519@openssh.com';

  async function fido(flags: number) {
    const pair = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    const blob = join(str(type), str(new Uint8Array((await crypto.subtle.exportKey('raw', pair.publicKey)) as ArrayBuffer)), str('ssh:'));
    const signed = join(enc.encode('SSHSIG'), str('ir-roles'), str(''), str('sha512'), str(await sha('SHA-512', enc.encode(DOCUMENT))));
    const [f, counter] = [new Uint8Array([flags]), new Uint8Array([0, 0, 0, 9])];
    const raw = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, pair.privateKey, join(await sha('SHA-256', enc.encode('ssh:')), f, counter, await sha('SHA-256', signed))));
    const sig = join(enc.encode('SSHSIG'), new Uint8Array([0, 0, 0, 1]), str(blob), str('ir-roles'), str(''), str('sha512'), str(join(str(type), str(raw), f, counter)));
    return { line: `${type} ${b64(blob)}`, signature: `-----BEGIN SSH SIGNATURE-----\n${b64(sig)}\n-----END SSH SIGNATURE-----\n` };
  }

  it('counts only if somebody touched it', async () => {
    const [touched, not] = [await fido(1), await fido(0)];
    expect(await openOwnerSigned({ document: DOCUMENT, signature: touched.signature }, { ...by, ownerKeys: [touched.line] })).not.toBeNull();
    expect(await openOwnerSigned({ document: DOCUMENT, signature: not.signature }, { ...by, ownerKeys: [not.line] })).toBeNull();
  });
});
