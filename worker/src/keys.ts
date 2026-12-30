// keys.ts — identity's own keys (IDENTITY_SPEC §4.3).
import { type KeyRing, keyRing, type SigningKey, signingKey } from '@immediately-run/edge-auth';
import type { Env } from './env';

export interface PublicJwk {
  kty: string;
  crv: string;
  x: string;
  y: string;
}

function publicHalf(jwk: JsonWebKey): PublicJwk {
  const { kty, crv, x, y } = jwk;
  if (!kty || !crv || !x || !y) throw new Error('not an EC key');
  return { kty, crv, x, y };
}

export interface Keys {
  /** Signs users' tokens. */
  user: SigningKey;
  /** Signs service tokens and answers. */
  service: SigningKey;
  /** What `getKeys()` gives: the current key first. */
  userJwks: PublicJwk[];
  userRing: KeyRing;
  callers: Record<string, KeyRing>;
}

async function load(env: Env): Promise<Keys> {
  const current = JSON.parse(env.USER_SIGNING_KEY) as JsonWebKey;
  const userJwks = [publicHalf(current), ...env.OTHER_USER_KEYS.map(publicHalf)];
  const callers: Record<string, KeyRing> = {};
  for (const [caller, jwks] of Object.entries(env.CALLER_KEYS)) callers[caller] = await keyRing(jwks);
  return {
    user: await signingKey(current),
    service: await signingKey(JSON.parse(env.SERVICE_SIGNING_KEY)),
    userJwks,
    userRing: await keyRing(userJwks),
    callers,
  };
}

// The configuration only changes with a new deployment, which starts a new isolate.
let loaded: Keys | null = null;
export async function keysOf(env: Env): Promise<Keys> {
  loaded ??= await load(env);
  return loaded;
}
