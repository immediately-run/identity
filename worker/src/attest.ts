// attest.ts — the sign that a real browser runs the page (IDENTITY_SPEC §8). It gives no rights.
import { randomId } from '@immediately-run/edge-auth';
import { hashOf, readCookie, sha256 } from './cookie';
import type { Env } from './env';
import { addressOf, bodyOf, json, limit, orUnavailable, refuse } from './http';
import { onceOf, sessionOf } from './objects';
import { mintAttestation } from './tokens';

const NONCE_LIFE_MS = 2 * 60_000;
const ACTION = 'ir-attest';
const SITEVERIFY = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';

/** Whom a nonce is for: a session, or a random id that the page made. */
type For = { uid: string; sid: string } | { clientId: string };

async function whose(request: Request, env: Env, clientId: unknown): Promise<For> {
  const cookie = await readCookie(request, env);
  const session = cookie && (await orUnavailable(sessionOf(env, cookie.uid).use(cookie.sid, await hashOf(cookie))));
  if (cookie && session) return { uid: cookie.uid, sid: session.sid };
  if (typeof clientId !== 'string' || !/^[A-Za-z0-9_-]{16,64}$/.test(clientId)) throw refuse('invalid');
  return { clientId };
}

async function limitUser(env: Env, who: For, what: string): Promise<void> {
  if ('uid' in who) await limit(env, `${what}:uid:${who.uid}`, 30);
}

export async function nonce(request: Request, env: Env): Promise<Response> {
  const { clientId } = await bodyOf(request);
  await limit(env, `nonce:${await addressOf(request, env)}`, 60);
  const who = await whose(request, env, clientId);
  await limitUser(env, who, 'nonce');
  const made = randomId(32);
  await orUnavailable(onceOf(env, 'nonce', await sha256(made)).put(who, Date.now() + NONCE_LIFE_MS));
  return json({ nonce: made });
}

export async function token(request: Request, env: Env): Promise<Response> {
  const { token: proof, nonce: sent, clientId } = await bodyOf(request);
  if (typeof proof !== 'string' || !proof || proof.length > 2_048 || typeof sent !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(sent)) throw refuse('invalid');
  await limit(env, `attest:${await addressOf(request, env)}`, 60);
  const who = await whose(request, env, clientId);
  await limitUser(env, who, 'attest');
  // Used up before Turnstile is asked, so that two requests can't both pass.
  const made = (await orUnavailable(onceOf(env, 'nonce', await sha256(sent)).take())) as For | null;
  if (!made) throw refuse('forbidden');
  const same = 'sid' in made ? 'sid' in who && who.sid === made.sid && who.uid === made.uid : made.clientId === clientId;
  if (!same) throw refuse('forbidden');
  if (!(await orUnavailable(isRealBrowser(env, proof, sent)))) throw refuse('forbidden');
  return json(await mintAttestation(env, 'uid' in made ? made.uid : null));
}

async function isRealBrowser(env: Env, proof: string, sent: string): Promise<boolean> {
  if (!env.TURNSTILE_SECRET || !env.ATTEST_HOSTNAME) throw new Error('Turnstile is not configured');
  const response = await fetch(SITEVERIFY, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ secret: env.TURNSTILE_SECRET, response: proof }),
    redirect: 'error',
    signal: AbortSignal.timeout(5_000),
  });
  if (response.status >= 500) throw new Error('Turnstile did not answer');
  const answer = (await response.json()) as { success?: unknown; hostname?: unknown; action?: unknown; cdata?: unknown; 'error-codes'?: unknown };
  const errors = Array.isArray(answer['error-codes']) ? (answer['error-codes'] as unknown[]) : [];
  // These are Cloudflare's trouble or ours, and say nothing about the browser.
  if (errors.some((e) => e === 'internal-error' || e === 'missing-input-secret' || e === 'invalid-input-secret')) throw new Error('Turnstile could not say');
  return answer.success === true && answer.hostname === env.ATTEST_HOSTNAME && answer.action === ACTION && answer.cdata === sent;
}
