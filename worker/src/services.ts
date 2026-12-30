// services.ts — calls from other services (IDENTITY_SPEC §5.2), over the binding or, for the
// backend, over HTTP. Every answer is signed, because the backend's comes back through `host`.
import { isUid, type Outcome, type Pairs, type Refusal as Refused, serviceVerifier, type ServiceVerifier, signAnswer, useUp } from '@immediately-run/edge-auth';
import * as accounts from './accounts';
import { type Env, TENANT } from './env';
import { importer, IMPORTER_VERBS, type ImporterVerb } from './importer';
import { Refusal, refuse } from './http';
import { keysOf } from './keys';
import { directoryOf, rolesOf, sessionOf } from './objects';
import { apiTokens } from './session';

let verifier: ServiceVerifier | null = null;
/** Identity's part of the table in §5.2. A later ticket that builds a verb adds its row here. */
async function calls(env: Env): Promise<ServiceVerifier> {
  if (verifier) return verifier;
  const sessionLive = { on: isUid, sid: true } as const;
  const aboutUid = { on: isUid };
  const ciVersion = { on: 'nothing' } as const;
  const pairs: Pairs = {
    backend: {
      sessionLive,
      ciVersion,
      readAccount: aboutUid,
      'proxy:provision': aboutUid,
      'proxy:link': aboutUid,
      'proxy:unlink': aboutUid,
      'proxy:links': aboutUid,
      'proxy:lookup': aboutUid,
    },
    'space-service': { sessionLive, ciVersion },
    analysis: { sessionLive, ciVersion },
    importer: Object.fromEntries(IMPORTER_VERBS.map((verb) => [verb, { on: (on: string) => on === TENANT }])),
    api: { sessionLive, ciVersion, readAccount: aboutUid, provision: { on: isUid, user: { verifier: await apiTokens(env), isOn: true } } },
  };
  verifier = serviceVerifier({ callee: 'identity', pairs, keys: (await keysOf(env)).callers, now: () => Date.now() });
  return verifier;
}

export interface Call {
  act: string;
  /** What the request says it is about. Over the binding the token is all there is. */
  on: string | null | { from: 'token' };
  userToken?: unknown;
  /** For `proxy:*` the request as the backend received it, and for the importer its rows and manifest. */
  request?: Record<string, unknown>;
}

/** Whether this token may import at all. Asked before the rows are read, because they can be 16 MB. */
export async function mayImport(env: Env, token: unknown, act: string): Promise<Outcome<object>> {
  return (await calls(env)).verify(token, { act, on: TENANT });
}

/** The signed answer to a service token, or a refusal. */
export async function answer(env: Env, token: unknown, call: Call): Promise<Outcome<{ answer: string }>> {
  const outcome = await (await calls(env)).verify(token, call);
  if (!outcome.ok) return outcome;
  const { token: service, user } = outcome;
  // What `ciVersion` is about is nothing.
  const uid = service.on ?? '';
  // The object that the call is for keeps the used tokens.
  const store = service.act === 'sessionLive' ? sessionOf(env, uid) : service.act === 'ciVersion' ? rolesOf(env) : directoryOf(env);
  const used = await useUp(service, { use: (id, until) => store.spend(id, until) });
  if (used) return used;
  try {
    const value = await carryOut(env, uid, service.act, service.sid, user?.sid ?? null, call.request ?? {});
    return { ok: true, answer: await signAnswer({ callee: 'identity', key: (await keysOf(env)).service, now: () => Date.now() }, service, value) };
  } catch (err) {
    return refusedBy(err);
  }
}

/** The verbs' own refusals of a call as a whole. A proxy call's are in its signed answer. */
function refusedBy(err: unknown): Refused {
  const code = err instanceof Refusal ? err.body.error : null;
  if (code === 'forbidden' || code === 'session-ended') return { ok: false, error: 'forbidden' };
  return { ok: false, error: 'unavailable', retryAfter: 5 };
}

async function carryOut(env: Env, uid: string, act: string, sid: string | null, userSid: string | null, request: Record<string, unknown>): Promise<unknown> {
  switch (act) {
    case 'sessionLive':
      return sessionOf(env, uid).status(sid as string);
    case 'ciVersion':
      return { version: (await rolesOf(env).ciAllowlist()).version };
    case 'readAccount': {
      const account = await directoryOf(env).readAccount(uid);
      if (account === 'unavailable') throw refuse('unavailable');
      return account;
    }
    case 'provision': {
      // An ordinary token isn't looked up, but this one makes an account.
      if (!userSid || !(await sessionOf(env, uid).status(userSid)).live) throw refuse('forbidden');
      return asAnswer(async () => {
        const made = await accounts.provision(env, uid);
        if (made === 'linked-away') throw refuse('session-ended');
        return made;
      });
    }
    default:
      if ((IMPORTER_VERBS as readonly string[]).includes(act)) return importer(env, act as ImporterVerb, request);
      return forOldBuild(() => proxied(env, uid, act, request));
  }
}

async function proxied(env: Env, uid: string, act: string, { provider, login, body }: Record<string, unknown>): Promise<unknown> {
  const slug = typeof provider === 'string' ? provider : '';
  const sent = typeof body === 'object' && body !== null ? (body as Record<string, unknown>) : {};
  switch (act) {
    case 'proxy:provision': {
      const made = await accounts.provision(env, uid);
      if (made === 'linked-away') throw refuse('session-ended');
      return made;
    }
    case 'proxy:links':
      return accounts.linksOf(env, uid);
    case 'proxy:link':
      return accounts.link(env, uid, slug, sent);
    case 'proxy:unlink':
      return accounts.unlink(env, uid, slug, sent);
    case 'proxy:lookup':
      return accounts.lookup(env, uid, slug, login);
    default:
      throw new Error(`no verb ${act}`);
  }
}

interface HttpAnswer {
  status: number;
  body: unknown;
  retryAfter?: number;
}

async function asAnswer(work: () => Promise<unknown>): Promise<HttpAnswer> {
  try {
    return { status: 200, body: await work() };
  } catch (err) {
    if (!(err instanceof Refusal)) throw err;
    const retryAfter = err.headers['Retry-After'];
    return { status: err.status, body: err.body, ...(retryAfter ? { retryAfter: Number(retryAfter) } : {}) };
  }
}

/** An old build knows the backend's codes, not those of IDENTITY_SPEC §2.1. */
const OLD_CODES: Record<string, string> = {
  'session-ended': 'unauthorized',
  'auth-required': 'unauthorized',
  forbidden: 'link_identity_mismatch',
  invalid: 'invalid_params',
  'rate-limited': 'rate_limited',
};

async function forOldBuild(work: () => Promise<unknown>): Promise<HttpAnswer> {
  const answer = await asAnswer(work);
  if (answer.status === 200) return answer;
  const body = answer.body as { error: string };
  return { ...answer, body: { ...body, error: OLD_CODES[body.error] ?? body.error } };
}
