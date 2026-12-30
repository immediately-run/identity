// backend.ts — identity's calls to the backend, at its own address (IDENTITY_SPEC §5.2). IR-54
// builds the other side. Firebase goes with Phase 9, and these calls with it.
import { isUid, signServiceToken } from '@immediately-run/edge-auth';
import type { Env } from './env';
import { keysOf } from './keys';

const TIMEOUT_MS = 5_000;

/** `verify-firebase` looked at the ID token, and said no. Anything else that is thrown is an outage. */
export class RefusedByBackend extends Error {}

async function call(env: Env, act: string, on: string | null, body: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
  const { service } = await keysOf(env);
  const { token } = await signServiceToken({ caller: 'identity', key: service, now: () => Date.now() }, { callee: 'backend', act, ...(on === null ? {} : { on }) });
  const response = await fetch(`${env.BACKEND_URL}/internal/${act}`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(on === null ? body : { ...body, on }),
    redirect: 'manual',
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  // A 403 may also be about our own token, or come from something in front of the backend. That must sign nobody out.
  if (response.status === 403 && ((await response.json().catch(() => null)) as { error?: unknown } | null)?.error === 'session-ended') throw new RefusedByBackend(`the backend refused ${act}`);
  // Also for a redirect, which nothing follows.
  if (!response.ok) throw new Error(`the backend answered ${act} with ${response.status}`);
  return (await response.json()) as Record<string, unknown>;
}

/** What the operator writes when Firebase is gone. An empty address is a mistake, and fails. */
const GONE = 'gone';

/** End every Firebase session of this uid. */
export async function revokeFirebase(env: Env, uid: string): Promise<void> {
  if (env.BACKEND_URL !== GONE) await call(env, 'revoke-firebase', uid);
}

/** Whether this uid has anything in Firestore. It throws unless the backend clearly says yes or no. */
export async function firestoreHasData(env: Env, uid: string): Promise<boolean> {
  const { hasData } = await call(env, 'firestoreHasData', uid);
  if (typeof hasData !== 'boolean') throw new Error('no answer about the data');
  return hasData;
}

/** Take the claim `operator` away in Firebase. No call can give it. */
export async function clearOperator(env: Env, uid: string): Promise<void> {
  if (env.BACKEND_URL !== GONE) await call(env, 'clear-operator', uid);
}

export interface FirebaseSignIn {
  uid: string;
  provider: string;
  providerUserId: string | null;
  login: string;
  /** Seconds. */
  authTime: number;
}

/** Whose fresh ID token this is. Throws `RefusedByBackend` if it isn't one that may migrate (§9.1). */
export async function verifyFirebase(env: Env, idToken: string): Promise<FirebaseSignIn> {
  const { uid, provider, providerUserId = null, login, authTime } = await call(env, 'verify-firebase', null, { idToken });
  if (!isUid(uid) || typeof provider !== 'string' || !provider || typeof login !== 'string' || !Number.isSafeInteger(authTime)) throw new Error('no answer about the sign-in');
  if (providerUserId !== null && typeof providerUserId !== 'string') throw new Error('no answer about the sign-in');
  return { uid, provider, providerUserId, login, authTime: authTime as number };
}
