// admin.ts — what only an owner may do (IDENTITY_SPEC §7.1). Cloudflare Access is in front of this
// route, and what counts is still the owner's signature.
import { openOwnerSigned, type OwnerSigned, isUid } from '@immediately-run/edge-auth';
import { type Env, issuerOf, TENANT } from './env';
import { record } from './events';
import { bodyOf, json, orUnavailable, refuse } from './http';
import { directoryOf, rolesOf, sessionOf } from './objects';
import type { DocumentKind } from './objects/roles';
import { openRs256 } from './rs256';

const REQUEST_LIFE_S = 5 * 60;
const DOCUMENTS: Record<string, DocumentKind> = { roles: 'ir-roles', 'ci-allowlist': 'ir-ci-allowlist' };

/** A Worker that binds identity gets here without Access, so its token is checked here too. */
async function mustBeOwner(request: Request, { ACCESS }: Env): Promise<void> {
  if (!ACCESS.issuer || !ACCESS.audience) throw refuse('forbidden');
  const by = { issuer: ACCESS.issuer, audience: ACCESS.audience, key: async (kid: string) => ACCESS.keys.find((k) => k.kid === kid) ?? null };
  const claims = await openRs256(request.headers.get('Cf-Access-Jwt-Assertion'), by, Date.now());
  if (typeof claims?.email !== 'string' || !ACCESS.emails.includes(claims.email)) throw refuse('forbidden');
}

export async function admin(request: Request, env: Env, what: string): Promise<Response> {
  await mustBeOwner(request, env);
  const { document, signature } = await bodyOf(request);
  if (typeof document !== 'string' || typeof signature !== 'string') throw refuse('invalid');
  const signed = { document, signature };
  if (what === 'end-sessions') return json(await endSessions(env, signed));
  const kind = Object.hasOwn(DOCUMENTS, what) ? DOCUMENTS[what] : undefined;
  if (!kind) throw refuse('invalid');
  const accepted = await orUnavailable(rolesOf(env).accept(kind, signed));
  record({ kind: 'identity:document', namespace: kind, outcome: accepted ? 'accepted' : 'refused', version: accepted?.version ?? null });
  if (!accepted) throw refuse('forbidden');
  return json(accepted);
}

/** `{env, iss, tenant, time, uid, unlink}`: end every session of `uid`, and remove the links it names. */
async function endSessions(env: Env, signed: OwnerSigned): Promise<unknown> {
  const doc = await openOwnerSigned(signed, { namespace: 'ir-end-sessions', ownerKeys: env.OWNER_KEYS, env: env.ENVIRONMENT, iss: issuerOf(env), tenant: TENANT });
  const { time, uid, unlink = [] } = doc ?? {};
  const age = Date.now() / 1000 - (typeof time === 'number' ? time : NaN);
  const good = isUid(uid) && Array.isArray(unlink) && unlink.every(isUid) && age <= REQUEST_LIFE_S && age >= -30;
  record({ kind: 'identity:document', namespace: 'ir-end-sessions', outcome: good ? 'accepted' : 'refused', version: null });
  if (!good) throw refuse('forbidden');
  await orUnavailable(sessionOf(env, uid).endAll('owner'));
  const links: Record<string, string> = {};
  // Unlinking also ends what that identity may have opened in the meantime.
  for (const secondary of unlink as string[]) links[secondary] = await orUnavailable(directoryOf(env).unlink(secondary, uid));
  return { ended: uid, links };
}
