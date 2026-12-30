// replay.ts — the step that uses a token up (IDENTITY_SPEC §6.2 row 14, §6.3 row 13). It is apart
// from the check, because several places check one token and only the one that carries out the call
// uses it up, once it knows that it admits the caller.
import { Budget } from './budget.js';
import { FORBIDDEN, type Refusal, unavailable } from './refusal.js';

/**
 * One store for everybody who may use the same token up: a Durable Object on Cloudflare, or in Node
 * something all processes share. Never the memory of one process.
 */
export interface ReplayStore {
  /** Record `id` until `keepUntil` (epoch ms), in one step. True if it wasn't there yet. */
  use(id: string, keepUntil: number): Promise<boolean>;
}

/** The store's clock may be behind the verifier's, so a record outlives its token by a minute. */
const KEEP_LONGER_MS = 60_000;

/** Null if the token was used up now, for the first time. A token without `useId` works again. */
export async function useUp(token: { useId: string | null; expiresAt: number }, store: ReplayStore, budget: Budget = new Budget()): Promise<Refusal | null> {
  const { useId } = token;
  if (useId === null) return null;
  try {
    const first = await budget.wait(() => store.use(useId, token.expiresAt + KEEP_LONGER_MS));
    return first === true ? null : FORBIDDEN;
  } catch {
    return unavailable();
  }
}
