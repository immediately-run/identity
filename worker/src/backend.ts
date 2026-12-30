// backend.ts — identity's calls to the backend, at its own address (IDENTITY_SPEC §5.2). IR-54
// builds the other side. Firebase goes with Phase 9, and these calls with it.
import { signServiceToken } from '@immediately-run/edge-auth';
import type { Env } from './env';
import { keysOf } from './keys';

const TIMEOUT_MS = 5_000;

async function call(env: Env, act: string, on: string): Promise<Record<string, unknown>> {
  const { service } = await keysOf(env);
  const { token } = await signServiceToken({ caller: 'identity', key: service, now: Date.now }, { callee: 'backend', act, on });
  const response = await fetch(`${env.BACKEND_URL}/internal/${act}`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ on }),
    redirect: 'error',
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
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
