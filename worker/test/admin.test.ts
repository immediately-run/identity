// admin.test.ts — the documents that an owner signs (IDENTITY_SPEC §7.1, G-ID-13, G-ID-20).
import { runDurableObjectAlarm } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import { directoryOf, rolesOf } from '../src/objects';
import { admin, claimsOf, doc, env, freshWorld, MINUTE, nowS, operators, outside, pass, rs256, signedByOwner, signedIn } from './lib/harness';

freshWorld();
const alarm = () => runDurableObjectAlarm(env.ROLES.get(env.ROLES.idFromName('public:roles')) as never);
const rolesDoc = (version: number, change: Record<string, unknown> = {}) => doc({ version, roles: [{ uid: 'github:42', role: 'operator' }], ...change });
const refused = { status: 403, body: { error: 'forbidden' } };

describe('G-ID-13: the roles', () => {
  it('are in the api token of an operator, and in no other', async () => {
    expect(await operators(1, 'github:42')).toMatchObject({ status: 200, body: { version: 1 } });
    const browser = await signedIn('github:42');
    expect(claimsOf(await browser.token()).roles).toEqual(['operator']);
    expect(claimsOf(await browser.token('space-service')).roles).toBeUndefined();
    expect(claimsOf(await (await signedIn('github:7')).token()).roles).toBeUndefined();
  });

  it('come only from a newer document', async () => {
    const old = await signedByOwner('ir-roles', rolesDoc(1));
    await admin('roles', old);
    const second = await signedByOwner('ir-roles', doc({ version: 2, roles: [] }));
    expect((await admin('roles', second)).status).toBe(200);
    expect(await admin('roles', old)).toMatchObject(refused);
    expect(await admin('roles', await signedByOwner('ir-roles', rolesDoc(2)))).toMatchObject(refused);
    expect(await admin('roles', second), 'the current one again').toMatchObject({ status: 200, body: { version: 2 } });
    expect(await rolesOf(env).isOperator('github:42')).toBe(false);
  });

  it.each([
    ['for another environment', { env: 'production' }],
    ['from another issuer', { iss: 'https://example.com' }],
    ['for another tenant', { tenant: 'other' }],
    ['without a version', { version: undefined }],
    ['with version 0', { version: 0 }],
    ['with another role', { roles: [{ uid: 'github:42', role: 'preauth' }] }],
    ['that names somebody twice', { roles: [{ uid: 'a:1', role: 'operator' }, { uid: 'a:1', role: 'operator' }] }],
    ['with a field that nobody knows', { note: 'x' }],
  ])('aren’t in a document %s', async (_, change) => {
    expect(await admin('roles', await signedByOwner('ir-roles', rolesDoc(3, change)))).toMatchObject(refused);
  });

  it('need an owner’s signature for this purpose', async () => {
    const good = await signedByOwner('ir-roles', rolesDoc(1));
    expect(await admin('roles', { ...good, document: good.document.replace('github:42', 'github:43') })).toMatchObject(refused);
    expect(await admin('roles', await signedByOwner('ir-ci-allowlist', rolesDoc(1)))).toMatchObject(refused);
    const { privateKey } = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    const stranger = JSON.stringify(await crypto.subtle.exportKey('jwk', privateKey));
    expect(await admin('roles', await signedByOwner('ir-roles', rolesDoc(1), stranger))).toMatchObject(refused);
    expect((await admin('roles', { document: 1 })).status).toBe(400);
  });

  it.each([
    ['no token of Access', { token: null }],
    ['a made-up token', { token: 'a.b.c' }],
    ['somebody else', { access: { email: 'thief@example.com' } }],
    ['another application', { access: { aud: ['other'] } }],
    ['another team', { access: { iss: 'https://other.access.test' } }],
    ['a token that has expired', { access: { exp: 1 } }],
  ])('can’t be written with %s', async (_, how) => {
    expect(await admin('roles', await signedByOwner('ir-roles', rolesDoc(1)), how)).toMatchObject(refused);
  });

  it('can’t be written with a key that Access doesn’t have', async () => {
    const pair = (await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    const secret = JSON.stringify(await crypto.subtle.exportKey('jwk', pair.privateKey));
    const claims = { iss: 'https://team.access.test', aud: ['access-app'], email: 'owner@example.com', iat: nowS(), exp: nowS() + 60 };
    for (const kid of ['k1', 'k2']) expect(await admin('roles', await signedByOwner('ir-roles', rolesDoc(1)), { token: await rs256(secret, claims, kid) })).toMatchObject(refused);
  });

  it('can’t be written over a public route', async () => {
    const browser = await signedIn('github:42');
    for (const path of ['roles', 'admin/roles', 'admin/v1/roles', 'ci-allowlist']) expect((await browser.post(path, await signedByOwner('ir-roles', rolesDoc(1)))).status, path).toBe(404);
  });
});

describe('G-ID-20: who is no operator any more', () => {
  it('is none in Firebase either, also if the backend was down', async () => {
    await operators(1, 'github:42', 'github:43');
    outside.backendDown = true;
    await operators(2, 'github:43');
    await alarm();
    expect(outside.cleared).toEqual([]);
    outside.backendDown = false;
    pass(MINUTE);
    await alarm();
    expect(outside.cleared).toEqual(['github:42']);
    expect(outside.revoked).toEqual(['github:42']);
  });
});

describe('ending somebody’s sessions', () => {
  const request = (change: Record<string, unknown> = {}) => signedByOwner('ir-end-sessions', doc({ time: nowS(), uid: 'github:42', unlink: ['google:117'], ...change }));

  it('ends all of them and removes the links', async () => {
    const browser = await signedIn('github:42');
    await browser.link('google:117');
    const second = await signedIn('google:117');
    expect(await admin('end-sessions', await request())).toMatchObject({ status: 200, body: { ended: 'github:42', links: { 'google:117': 'unlinked' } } });
    expect([await browser.isSignedIn(), await second.isSignedIn()]).toEqual([false, false]);
    expect(await directoryOf(env).resolve('google:117')).toEqual({ uid: 'google:117' });
  });

  it('needs a request that an owner signed in the last five minutes', async () => {
    const browser = await signedIn('github:42');
    const old = await request();
    pass(5 * MINUTE + 1_000);
    expect(await admin('end-sessions', old)).toMatchObject(refused);
    expect(await admin('end-sessions', await request({ time: nowS() + 60 }))).toMatchObject(refused);
    expect(await admin('end-sessions', await request({ time: undefined }))).toMatchObject(refused);
    const { document } = await request();
    expect(await admin('end-sessions', { document, signature: '' })).toMatchObject(refused);
    expect(await browser.isSignedIn()).toBe(true);
  });
});

it('nobody is an operator before there is a document', async () => {
  expect(claimsOf(await (await signedIn('github:42')).token()).roles).toBeUndefined();
});
