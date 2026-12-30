// attest.test.ts — the attestation (IDENTITY_SPEC §8, G-ID-12).
import { attestationVerifier, pinnedKeys } from '@immediately-run/edge-auth';
import { describe, expect, it } from 'vitest';
import { keysOf } from '../src/keys';
import { Browser, claimsOf, env, freshWorld, MINUTE, ORIGIN, outside, pass, send, signedIn } from './lib/harness';

freshWorld();
const refused = { status: 403, body: { error: 'forbidden' } };
const clientId = 'a-random-id-of-the-page';

/** Turnstile, which says what the page gave it. */
function turnstile(change: Record<string, unknown> = {}, status = 200) {
  const asked: Record<string, unknown>[] = [];
  outside.other = (url, init) => {
    if (!url.includes('challenges.cloudflare.com')) return null as unknown as Response;
    const body = JSON.parse(String(init?.body)) as { secret: string; response: string };
    asked.push(body);
    return Response.json({ success: true, hostname: env.ATTEST_HOSTNAME, action: 'ir-attest', cdata: body.response.replace('proof-', ''), ...change }, { status });
  };
  return asked;
}

async function post(browser: Browser, path: string, body: unknown, origin = ORIGIN, called = ORIGIN) {
  const headers = { Origin: origin, 'Content-Type': 'application/json', 'CF-Connecting-IP': browser.address, ...(browser.cookie ? { Cookie: browser.cookie } : {}) };
  const response = await send(new Request(`${called}/_attest/v1/${path}`, { method: 'POST', headers, body: JSON.stringify(body) }));
  return { status: response.status, body: (await response.json()) as Record<string, string> };
}
const nonceFor = async (browser: Browser, body: unknown = { clientId }) => (await post(browser, 'nonce', body)).body.nonce!;
const attest = (browser: Browser, nonce: string, change: Record<string, unknown> = {}) => post(browser, 'token', { turnstileToken: `proof-${nonce}`, nonce, clientId, ...change });

describe('an attestation', () => {
  it('names the user if there is a session, and nobody if not', async () => {
    const asked = turnstile();
    const verifier = attestationVerifier({ issuer: `${ORIGIN}/_identity`, keys: pinnedKeys((await keysOf(env)).userRing), now: Date.now });
    const browser = await signedIn('github:42');
    const mine = (await attest(browser, await nonceFor(browser, {}))).body.token!;
    expect(claimsOf(mine)).toMatchObject({ aud: 'attest', sub: 'github:42' });
    expect((await verifier.verify(mine, { anonymous: false, user: 'github:42' })).ok).toBe(true);
    const visitor = new Browser();
    const anonymous = (await attest(visitor, await nonceFor(visitor))).body.token!;
    expect(Object.keys(claimsOf(anonymous)).sort()).toEqual(['aud', 'exp', 'iat', 'iss', 'jti']);
    expect((await verifier.verify(anonymous, { anonymous: true, user: null })).ok).toBe(true);
    expect((await verifier.verify(anonymous, { anonymous: false, user: 'github:42' })).ok).toBe(false);
    expect(asked[0]!.secret).toBe('turnstile-secret');
  });

  it('G-ID-12: takes a nonce once, also twice at the same time, and for two minutes', async () => {
    const asked = turnstile();
    const browser = new Browser();
    const nonce = await nonceFor(browser);
    expect((await Promise.all([attest(browser, nonce), attest(browser, nonce)])).map((r) => r.status).sort()).toEqual([200, 403]);
    expect(asked).toHaveLength(1);
    const late = await nonceFor(browser);
    pass(2 * MINUTE);
    expect(await attest(browser, late)).toMatchObject(refused);
    expect(await attest(browser, 'A'.repeat(43))).toMatchObject(refused);
  });

  it('G-ID-12: takes it only from its page or session, and uses it up', async () => {
    const asked = turnstile();
    const [a, b, visitor] = [await signedIn('github:1'), await signedIn('github:2'), new Browser()];
    const nonce = await nonceFor(a);
    expect(await attest(b, nonce)).toMatchObject(refused);
    expect(await attest(a, nonce)).toMatchObject(refused);
    expect(await attest(visitor, await nonceFor(visitor), { clientId: 'another-id-of-a-page' })).toMatchObject(refused);
    expect(await attest(visitor, await nonceFor(a))).toMatchObject(refused);
    expect(asked).toEqual([]);
  });

  it.each([
    ['no success', { success: false, 'error-codes': ['timeout-or-duplicate'] }],
    ['another page', { hostname: 'example.com' }],
    ['another action', { action: 'login' }],
    ['another nonce', { cdata: 'x' }],
  ])('is refused with %s', async (_, change) => {
    turnstile(change);
    const browser = new Browser();
    expect(await attest(browser, await nonceFor(browser))).toMatchObject(refused);
  });

  it('is unavailable if Cloudflare doesn’t answer, or our secret is wrong', async () => {
    const browser = new Browser();
    turnstile({}, 500);
    expect((await attest(browser, await nonceFor(browser))).status).toBe(503);
    turnstile({ success: false, 'error-codes': ['invalid-input-secret'] });
    expect((await attest(browser, await nonceFor(browser))).status).toBe(503);
  });

  it('works on the kiosks, for the page of the kiosk that was called', async () => {
    const [kiosk, asked] = ['https://kiosk.test', turnstile()];
    const { nonce } = (await post(new Browser(), 'nonce', { clientId }, kiosk, kiosk)).body;
    expect((await post(new Browser(), 'token', { turnstileToken: `proof-${nonce}`, nonce, clientId }, kiosk, kiosk)).status).toBe(200);
    expect(asked).toHaveLength(1);
    expect((await post(new Browser(), 'nonce', { clientId }, ORIGIN, kiosk)).status).toBe(403);
    expect((await post(new Browser(), 'nonce', { clientId }, 'https://other.test', 'https://other.test')).status).toBe(404);
    const elsewhere = await send(new Request(`${kiosk}/_identity/v1/token`, { method: 'POST', headers: { Origin: kiosk, 'Content-Type': 'application/json' }, body: '{"audience":"api"}' }));
    expect(elsewhere.status).toBe(404);
  });

  it('is only for our own page, and needs an id without a session', async () => {
    expect((await post(new Browser(), 'nonce', { clientId }, 'https://kiosk.test')).status).toBe(403);
    expect((await post(new Browser(), 'nonce', {})).status).toBe(400);
  });
});
