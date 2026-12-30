// Ported from the backend's tests of the same module.
import { test } from 'vitest';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import * as state from '../../src/state';
import type { ReturnContext, StatePayload } from '../../src/state';

const { bindingMatches, computeBinding, randomNonce, sanitizeReturn } = state;
const SECRET = 'test-state-secret-do-not-use-in-prod';
const signState = (input: Parameters<typeof state.signState>[1]) => state.signState(SECRET, input);
const verifyState = (text: unknown, now: number) => state.verifyState(SECRET, text, now);
const T0 = 1_700_000_000_000;
const TTL = 10 * 60 * 1000;

const ret: ReturnContext = {
  mode: 'edit',
  provider: 'github',
  namespace: 'octocat',
  repository: 'demo',
  ref: 'main',
};

const b64url = (s: string | Buffer) => Buffer.from(s).toString('base64url');
// Re-sign a payload the SAME way state.ts does, so we can craft validly-signed but
// otherwise hostile states (e.g. a non-JSON or expired payload).
const reSign = (payloadB64: string) =>
  `${payloadB64}.${b64url(createHmac('sha256', SECRET!).update(payloadB64).digest())}`;

// --- signState / verifyState round-trip ------------------------------------

test('signState → verifyState round-trips a valid state', async () => {
  const state = (await signState({ nonce: 'n1', provider: 'github', return: ret, now: T0 }));
  const decoded = (await verifyState(state, T0 + 1000));
  assert.ok(decoded);
  assert.equal(decoded!.nonce, 'n1');
  assert.equal(decoded!.provider, 'github');
  assert.equal(decoded!.iat, T0);
  assert.equal(decoded!.exp, T0 + TTL);
  assert.deepEqual(decoded!.return, ret);
});

test('signState produces payloadB64.signatureB64 (two base64url segments)', async () => {
  const state = (await signState({ nonce: 'n', provider: 'github', return: ret, now: T0 }));
  const parts = state.split('.');
  assert.equal(parts.length, 2);
  assert.match(parts[0], /^[A-Za-z0-9_-]+$/);
  assert.match(parts[1], /^[A-Za-z0-9_-]+$/);
});

// --- tamper / signature ----------------------------------------------------

test('verifyState rejects a tampered payload (signature no longer matches)', async () => {
  const state = (await signState({ nonce: 'n', provider: 'github', return: ret, now: T0 }));
  const [payloadB64, sig] = state.split('.');
  // Flip the last char of the payload but keep the original signature.
  const flipped = payloadB64.slice(0, -1) + (payloadB64.endsWith('A') ? 'B' : 'A');
  assert.equal((await verifyState(`${flipped}.${sig}`, T0 + 1)), null);
});

test('verifyState rejects a tampered signature of equal length', async () => {
  const state = (await signState({ nonce: 'n', provider: 'github', return: ret, now: T0 }));
  const [payloadB64, sig] = state.split('.');
  const flipped = sig.slice(0, -1) + (sig.endsWith('A') ? 'B' : 'A');
  assert.equal((await verifyState(`${payloadB64}.${flipped}`, T0 + 1)), null);
});

test('verifyState rejects a wrong-length signature (timingSafeEqual length guard)', async () => {
  const state = (await signState({ nonce: 'n', provider: 'github', return: ret, now: T0 }));
  const [payloadB64] = state.split('.');
  assert.equal((await verifyState(`${payloadB64}.short`, T0 + 1)), null);
});

test('verifyState rejects a state signed with a different secret', async () => {
  const state = (await signState({ nonce: 'n', provider: 'github', return: ret, now: T0 }));
  const [payloadB64] = state.split('.');
  const forgedSig = b64url(createHmac('sha256', 'attacker-secret').update(payloadB64).digest());
  assert.equal((await verifyState(`${payloadB64}.${forgedSig}`, T0 + 1)), null);
});

// --- TTL --------------------------------------------------------------------

test('verifyState accepts at exactly exp (boundary inclusive), rejects 1ms past', async () => {
  const state = (await signState({ nonce: 'n', provider: 'github', return: ret, now: T0 }));
  assert.ok((await verifyState(state, T0 + TTL))); // now === exp → allowed
  assert.equal((await verifyState(state, T0 + TTL + 1)), null); // now > exp → rejected
});

test('verifyState rejects a validly-signed but expired payload', async () => {
  // Craft and correctly sign a payload whose exp is already in the past.
  const payload: StatePayload = {
    nonce: 'n',
    provider: 'github',
    return: ret,
    iat: T0 - TTL,
    exp: T0 - 1,
  };
  const state = reSign(b64url(JSON.stringify(payload)));
  assert.equal((await verifyState(state, T0)), null);
});

// --- malformed input --------------------------------------------------------

test('verifyState rejects non-string / empty / dotless / leading-dot input', async () => {
  for (const bad of [undefined, null, 42, {}, '', 'no-dot', '.sig'])
    assert.equal((await verifyState(bad, T0)), null, JSON.stringify(bad));
});

test('verifyState rejects a validly-signed but non-JSON payload', async () => {
  const state = reSign(b64url('this is not json'));
  assert.equal((await verifyState(state, T0)), null);
});

test('verifyState rejects a validly-signed payload missing nonce/provider', async () => {
  const state = reSign(b64url(JSON.stringify({ exp: T0 + TTL })));
  assert.equal((await verifyState(state, T0)), null);
});

// --- sanitizeReturn ---------------------------------------------------------

// R3-510 → R3-522: the return is a three-variant union now; these tests exercise the
// coordinate branch, so they narrow with the same discriminant the code uses.
const asCoords = (r: ReturnContext) => {
  assert.ok(!('kind' in r), 'expected the coordinate variant');
  return r;
};

test('sanitizeReturn keeps a valid mode and drops unknown fields', async () => {
  const out = asCoords(sanitizeReturn({ mode: 'present', namespace: 'x', evil: 'drop-me' }));
  assert.equal(out.mode, 'present');
  assert.equal(out.namespace, 'x');
  assert.equal((out as unknown as Record<string, unknown>).evil, undefined);
});

test('sanitizeReturn falls back to edit for an invalid/absent mode', async () => {
  assert.equal(asCoords(sanitizeReturn({ mode: 'hacker' })).mode, 'edit');
  assert.equal(asCoords(sanitizeReturn({})).mode, 'edit');
  assert.equal(asCoords(sanitizeReturn(undefined)).mode, 'edit');
});

test('sanitizeReturn bounds string fields to 256 chars', async () => {
  const long = 'a'.repeat(1000);
  const out = asCoords(sanitizeReturn({ mode: 'edit', namespace: long, path: long }));
  assert.equal(out.namespace.length, 256);
  assert.equal(out.path!.length, 256);
});

// --- R3-510 — the home return variant ---

test('sanitizeReturn passes the home variant through as exactly { kind: home }', async () => {
  assert.deepEqual(sanitizeReturn({ kind: 'home' }), { kind: 'home' });
  // No fields ride along, whatever the client sent beside the kind.
  const out = sanitizeReturn({ kind: 'home', namespace: 'evil', evil: 'drop-me' }) as unknown as Record<
    string,
    unknown
  >;
  assert.deepEqual(out, { kind: 'home' });
});

test('sanitizeReturn treats a non-home kind as coordinates (unknown kind falls back to edit)', async () => {
  const out = asCoords(sanitizeReturn({ kind: 'evil', namespace: 'x' }));
  assert.equal(out.mode, 'edit');
  assert.equal((out as unknown as Record<string, unknown>).kind, undefined);
  assert.equal(out.namespace, 'x');
});

test('a home return survives the sign ⇄ verify round trip', async () => {
  const state = (await signState({ nonce: 'n1', provider: 'github', return: { kind: 'home' }, now: T0 }));
  const decoded = (await verifyState(state, T0 + 1));
  assert.ok(decoded);
  assert.deepEqual(decoded!.return, { kind: 'home' });
});

// --- R3-522 — the target-less mode return variant ---

test('sanitizeReturn passes a mode return through as exactly { kind: mode, path }', async () => {
  assert.deepEqual(sanitizeReturn({ kind: 'mode', path: '/home' }), { kind: 'mode', path: '/home' });
  assert.deepEqual(sanitizeReturn({ kind: 'mode', path: '/settings' }), { kind: 'mode', path: '/settings' });
  // No fields ride along, whatever the client sent beside the kind.
  const out = sanitizeReturn({ kind: 'mode', path: '/home', namespace: 'evil', evil: 'drop-me' }) as unknown as Record<
    string,
    unknown
  >;
  assert.deepEqual(out, { kind: 'mode', path: '/home' });
});

test('sanitizeReturn bounds the mode path to 256 chars', async () => {
  const out = sanitizeReturn({ kind: 'mode', path: `/${'a'.repeat(1000)}` }) as { kind: 'mode'; path: string };
  assert.equal(out.kind, 'mode');
  assert.equal(out.path.length, 256);
});

test('a malformed mode return (missing path) falls through to the coordinate fallback', async () => {
  const out = sanitizeReturn({ kind: 'mode' }) as unknown as Record<string, unknown>;
  assert.equal(out.kind, undefined);
  assert.equal((out as { mode: string }).mode, 'edit');
});

test('a mode return survives the sign ⇄ verify round trip', async () => {
  const state = (await signState({ nonce: 'n1', provider: 'github', return: { kind: 'mode', path: '/spaces' }, now: T0 }));
  const decoded = (await verifyState(state, T0 + 1));
  assert.ok(decoded);
  assert.deepEqual(decoded!.return, { kind: 'mode', path: '/spaces' });
});

test('sanitizeReturn omits path when absent or empty', async () => {
  assert.equal('path' in sanitizeReturn({ mode: 'edit' }), false);
  assert.equal('path' in sanitizeReturn({ mode: 'edit', path: '' }), false);
});

// --- randomNonce ------------------------------------------------------------

test('randomNonce is a 128-bit base64url value and unique across calls', async () => {
  const a = randomNonce();
  const b = randomNonce();
  assert.match(a, /^[A-Za-z0-9_-]{22}$/); // 16 bytes → 22 base64url chars
  assert.notEqual(a, b);
});

// --- FA-1 browser binding (P1-12) ------------------------------------------

test('computeBinding is the base64url SHA-256 of the preimage (stable, deterministic)', async () => {
  const preimage = 'browser-secret-xyz';
  const expected = createHash('sha256').update(preimage).digest('base64url');
  assert.equal((await computeBinding(preimage)), expected);
  assert.equal((await computeBinding(preimage)), (await computeBinding(preimage)));
});

test('signState carries the binding commitment only when supplied', async () => {
  const commit = (await computeBinding('secret'));
  const bound = (await verifyState(
    (await signState({ nonce: 'n', provider: 'github', return: ret, now: T0, binding: commit })),
    T0 + 1,
  ));
  assert.equal(bound!.binding, commit);
  const unbound = (await verifyState((await signState({ nonce: 'n', provider: 'github', return: ret, now: T0 })), T0 + 1));
  assert.equal('binding' in unbound!, false);
});

test('bindingMatches accepts the correct preimage, rejects a wrong one', async () => {
  const preimage = 'the-originating-browser-secret';
  const payload = (await verifyState(
    (await signState({
      nonce: 'n',
      provider: 'github',
      return: ret,
      now: T0,
      binding: (await computeBinding(preimage)),
    })),
    T0 + 1,
  ))!;
  assert.equal((await bindingMatches(payload, preimage)), true);
  assert.equal((await bindingMatches(payload, 'attacker-different-secret')), false);
});

test('bindingMatches rejects a missing preimage or an unbound payload', async () => {
  const bound = (await verifyState(
    (await signState({
      nonce: 'n',
      provider: 'github',
      return: ret,
      now: T0,
      binding: (await computeBinding('s')),
    })),
    T0 + 1,
  ))!;
  assert.equal((await bindingMatches(bound, undefined)), false);
  assert.equal((await bindingMatches(bound, 123)), false);
  const unbound: StatePayload = { nonce: 'n', provider: 'github', return: ret, iat: T0, exp: T0 + TTL };
  assert.equal((await bindingMatches(unbound, 's')), false);
});

// --- R3-203 (GOOGLE_IDENTITY §3.3b) — the LINK state's session binding -------
//
// A link state says two things a sign-in state does not: that it is a link at all,
// and WHICH account the link will attach the secondary to. Both ride inside the
// signed payload, and both matter for the same reason — the client controls
// everything else about the callback, so anything the callback derives from its own
// request describes whoever is holding a token when it returns, not whoever started
// the flow.

test('signState carries linkPrimaryUid only when supplied, and it survives the round-trip', async () => {
  const signIn = (await verifyState((await signState({ nonce: 'n', provider: 'google', return: ret, now: T0 })), T0))!;
  assert.equal(signIn.linkPrimaryUid, undefined, 'a sign-in state must carry no link audience');

  const link = (await verifyState(
    (await signState({ nonce: 'n', provider: 'google', return: ret, now: T0, linkPrimaryUid: 'github:42' })),
    T0,
  ))!;
  assert.equal(link.linkPrimaryUid, 'github:42');
});

test('the link audience CANNOT be altered after minting — it is inside the HMAC', async () => {
  // The attack this closes: take a link state minted for the victim's account, swap
  // the uid to your own, and complete the flow. Editing the payload invalidates the
  // signature, so the state stops verifying at all.
  const state = (await signState({ nonce: 'n', provider: 'google', return: ret, now: T0, linkPrimaryUid: 'github:42' }));
  const [payloadB64] = state.split('.');
  const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as StatePayload;
  payload.linkPrimaryUid = 'github:99';
  const forged = `${b64url(JSON.stringify(payload))}.${state.split('.')[1]}`;

  assert.equal((await verifyState(forged, T0)), null);
});

test('a re-signed forgery still fails without the secret — the audience is only as good as the HMAC', async () => {
  // Belt and braces on the previous test: an attacker who can re-sign owns
  // everything, so the assertion worth making is that re-signing needs the secret.
  const payload = { nonce: 'n', provider: 'google', return: ret, iat: T0, exp: T0 + TTL, linkPrimaryUid: 'github:99' };
  const payloadB64 = b64url(JSON.stringify(payload));
  const wrongSig = b64url(createHmac('sha256', 'not-the-secret').update(payloadB64).digest());

  assert.equal((await verifyState(`${payloadB64}.${wrongSig}`, T0)), null);
  // …and correctly re-signed, it verifies — which is what makes the secret the
  // whole boundary, and why this test exists rather than a vaguer "it is signed".
  assert.ok((await verifyState(reSign(payloadB64), T0)));
});

test('a link state and a sign-in state are DISTINGUISHABLE, which is what lets each route refuse the other', async () => {
  // The routes reject on `linkPrimaryUid === undefined` (link route) and
  // `!== undefined` (sign-in route). That only works if the field is a reliable
  // discriminator, so pin it: a sign-in state never carries one, even when the
  // caller passes an empty string.
  const empty = (await verifyState(
    (await signState({ nonce: 'n', provider: 'google', return: ret, now: T0, linkPrimaryUid: '' })),
    T0,
  ))!;
  assert.equal(empty.linkPrimaryUid, undefined);
});

test('a link state still expires — a stolen one is not usable forever', async () => {
  const state = (await signState({ nonce: 'n', provider: 'google', return: ret, now: T0, linkPrimaryUid: 'github:42' }));
  assert.equal((await verifyState(state, T0 + TTL + 1)), null);
});

test('the FA-1 browser binding composes with the link audience (both, not either)', async () => {
  // §3.3 requires BOTH: the binding proves the same browser, the audience proves the
  // same account. A second signed-in user in the same browser passes the binding and
  // must still fail the audience check.
  const preimage = 'browser-secret';
  const state = (await signState({
    nonce: 'n',
    provider: 'google',
    return: ret,
    now: T0,
    binding: (await computeBinding(preimage)),
    linkPrimaryUid: 'github:42',
  }));
  const decoded = (await verifyState(state, T0))!;
  assert.equal((await bindingMatches(decoded, preimage)), true);
  assert.equal((await bindingMatches(decoded, 'a-different-browser')), false);
  assert.equal(decoded.linkPrimaryUid, 'github:42');
});
