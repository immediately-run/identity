// ci.ts — a workflow of GitHub Actions gets tokens (IDENTITY_SPEC §10.2).
import { sha256 } from './cookie';
import { type CiRow, GITHUB_ISSUER } from './documents';
import { type Env, issuerOf } from './env';
import { record } from './events';
import { bodyOf, json, limit, orUnavailable, refuse } from './http';
import { rolesOf } from './objects';
import { openRs256, type RsaJwk } from './rs256';
import { mintCiToken } from './tokens';

/** Fixed: no token says where its key is. */
const KEYS_URL = `${GITHUB_ISSUER}/.well-known/jwks`;
const KEYS_MAX_AGE_MS = 10 * 60_000;
const ASK_AGAIN_AFTER_MS = 60_000;
let held: { keys: RsaJwk[]; at: number } | null = null;

/** For tests. */
export function __forgetGithubKeys(): void {
  held = null;
}

async function githubKey(kid: string): Promise<RsaJwk | null> {
  const find = () => held?.keys.find((k) => k.kid === kid) ?? null;
  const age = held ? Date.now() - held.at : Infinity;
  if (age < (find() ? KEYS_MAX_AGE_MS : ASK_AGAIN_AFTER_MS)) return find();
  const response = await fetch(KEYS_URL, { redirect: 'manual', signal: AbortSignal.timeout(5_000) });
  if (!response.ok) throw new Error('GitHub gave no keys');
  const { keys } = (await response.json()) as { keys?: RsaJwk[] };
  if (!Array.isArray(keys)) throw new Error('GitHub gave no keys');
  held = { keys, at: Date.now() };
  return find();
}

const fits = (row: CiRow, claims: Record<string, unknown>): boolean =>
  (['iss', 'aud', 'repository_id', 'repository_owner_id', 'ref', 'job_workflow_ref'] as const).every((field) => claims[field] === row[field]) &&
  typeof claims.event_name === 'string' &&
  row.event_name.includes(claims.event_name);

export async function token(request: Request, env: Env): Promise<Response> {
  const { idToken } = await bodyOf(request);
  const claims = await orUnavailable(openRs256(idToken, { issuer: GITHUB_ISSUER, audience: issuerOf(env), key: githubKey }, Date.now()));
  // Only now, or junk from a shared address could lock another repository out.
  if (claims) await limit(env, `ci:${await sha256(String(claims.repository_id))}`, 30);
  const { version, rows } = await orUnavailable(rolesOf(env).ciAllowlist());
  const fitting = claims ? rows.filter((row) => fits(row, claims)) : [];
  const [row] = fitting;
  const used = claims && row && fitting.length === 1 && typeof claims.jti === 'string' && claims.jti
    ? !(await orUnavailable(rolesOf(env).spend(`github:${await sha256(claims.jti)}`, (claims.exp as number) * 1000)))
    : true;
  if (!row || used) {
    record({ kind: 'identity:ci-token', outcome: 'refused', uid: null });
    throw refuse('forbidden');
  }
  record({ kind: 'identity:ci-token', outcome: 'given', uid: row.uid });
  return json({ api: await mintCiToken(env, row, version, 'api'), 'space-service': await mintCiToken(env, row, version, 'space-service') });
}
