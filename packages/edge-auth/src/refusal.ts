// refusal.ts — the four answers a verifier gives instead of yes (IDENTITY_SPEC §6.1, §6.4). None
// says which check failed. When a check can't be made, the answer is `unavailable`, never yes.

export type Refusal =
  /** 401: get a new token and try once more. */
  | { ok: false; error: 'auth-required' }
  /** 403: the same for every wrong token. */
  | { ok: false; error: 'forbidden' }
  /** 403: the attestation token is missing or wrong, so the host knows which token to replace. */
  | { ok: false; error: 'attest-required' }
  /** 503: something the check needs doesn't answer. */
  | { ok: false; error: 'unavailable'; retryAfter: number };

export type Outcome<T> = ({ ok: true } & T) | Refusal;

export const FORBIDDEN: Refusal = Object.freeze({ ok: false, error: 'forbidden' });
export const AUTH_REQUIRED: Refusal = Object.freeze({ ok: false, error: 'auth-required' });
export const ATTEST_REQUIRED: Refusal = Object.freeze({ ok: false, error: 'attest-required' });

/** How long a caller waits after an outage. A verifier that knows better says so. */
export const RETRY_AFTER_S = 5;
export const unavailable = (retryAfter: number = RETRY_AFTER_S): Refusal => ({
  ok: false,
  error: 'unavailable',
  retryAfter: Math.max(1, Math.ceil(retryAfter)),
});

export const STATUS = { 'auth-required': 401, forbidden: 403, 'attest-required': 403, unavailable: 503 } as const;

const WEIGHT = { 'attest-required': 0, 'auth-required': 1, unavailable: 2, forbidden: 3 } as const;

/**
 * The answer for a call that brings several tokens (STORE_PORTABILITY §5.5.5): one invalid token
 * gives `forbidden`; otherwise one that can't be checked, `unavailable`; otherwise one that is
 * missing, expired or signed with an unknown key, `auth-required`. Null if nothing was refused.
 */
export function worst(...outcomes: ReadonlyArray<{ ok: true } | Refusal>): Refusal | null {
  let out: Refusal | null = null;
  for (const o of outcomes) {
    if (o.ok) continue;
    if (!out || WEIGHT[o.error] > WEIGHT[out.error]) out = o;
    else if (o.error === 'unavailable' && out.error === 'unavailable' && o.retryAfter > out.retryAfter) out = o;
  }
  return out;
}
