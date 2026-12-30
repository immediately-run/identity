// answers.ts — what identity, or the API Worker, says to a service that asked (IDENTITY_SPEC §5.3).
// An answer to the backend travels through `host`, so it is signed, and names the question.
import type { Budget } from './budget.js';
import { onlyClaims, openJws, isExpired, signJws, timesOf } from './jwt.js';
import { type KeyRing, pinnedKeys, type SigningKey } from './keys.js';
import { type Callee, type Caller, SERVICE_LIFE_S, type ServiceToken, signServiceToken } from './service.js';
import type { Liveness } from './user.js';

const TYP = 'ir-answer+jwt';
/** An answer may hold a list, so the limit for tokens is too low for it. */
const MAX_ANSWER_BYTES = 256 * 1024;

/** The answer to the call that `question` made. */
export async function signAnswer(
  from: { callee: Callee; key: SigningKey; now: () => number },
  question: Pick<ServiceToken, 'caller' | 'jti' | 'act' | 'on' | 'sid'>,
  answer: unknown,
): Promise<string> {
  if (answer === undefined) throw new Error('no answer');
  const iat = Math.floor(from.now() / 1000);
  return signJws(
    {
      iss: from.callee,
      aud: question.caller,
      re: question.jti,
      act: question.act,
      ...(question.on === null ? {} : { on: question.on }),
      ...(question.sid === null ? {} : { sid: question.sid }),
      iat,
      exp: iat + SERVICE_LIFE_S,
      answer,
    },
    TYP,
    from.key,
  );
}

export interface Question {
  callee: Callee;
  act: string;
  on?: string;
  sid?: string;
}

/**
 * Ask another service: sign a token for the question, send it, and return the answer only if that
 * service signed it for this very question. A throw means there is no answer, and the caller must
 * treat it as an outage.
 */
export async function ask(
  self: { caller: Caller; key: SigningKey; now: () => number },
  callee: { keys: KeyRing; send(token: string, question: Question): Promise<string> },
  question: Question,
  budget: Budget,
): Promise<unknown> {
  const { token, jti } = await signServiceToken(self, question);
  const reply = await budget.wait(() => callee.send(token, question));
  return openAnswer(reply, { ...question, caller: self.caller, jti }, callee.keys, self.now, budget);
}

export async function openAnswer(reply: string, asked: Question & { caller: Caller; jti: string }, keys: KeyRing, now: () => number, budget: Budget): Promise<unknown> {
  const opened = await openAnswerJws(reply, keys, budget);
  const { iss, aud, re, act, on, sid } = opened;
  const times = timesOf(opened, SERVICE_LIFE_S, now());
  const fits = iss === asked.callee && aud === asked.caller && re === asked.jti && act === asked.act && on === asked.on && sid === asked.sid;
  if (!fits || !onlyClaims(opened, ['iss', 'aud', 're', 'act', 'iat', 'exp', 'answer'], ['on', 'sid']) || !times || isExpired(times, now())) {
    throw new Error('not an answer to this question');
  }
  return opened.answer;
}

async function openAnswerJws(reply: string, keys: KeyRing, budget: Budget): Promise<Record<string, unknown>> {
  const opened = await openJws(reply, TYP, pinnedKeys(keys), budget, MAX_ANSWER_BYTES);
  if (!opened.ok) throw new Error('not an answer');
  return opened.claims;
}

/** The two questions a verifier has about a user's token (§6.2 rows 12 and 13). */
export function identityLiveness(
  self: { caller: Caller; key: SigningKey; now: () => number },
  identity: { keys: KeyRing; send(token: string, question: Question): Promise<string> },
  budget: () => Budget,
): Liveness {
  const put = async (question: Omit<Question, 'callee'>) => (await ask(self, identity, { callee: 'identity', ...question }, budget())) as Record<string, unknown> | null;
  return {
    async sessionLive(uid, sid) {
      const live = (await put({ act: 'sessionLive', on: uid, sid }))?.live;
      if (typeof live !== 'boolean') throw new Error('no answer about the session');
      return live;
    },
    async ciVersion() {
      const version = (await put({ act: 'ciVersion' }))?.version;
      if (!Number.isSafeInteger(version)) throw new Error('no answer about the allowlist');
      return version as number;
    },
  };
}
