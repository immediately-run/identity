// http.ts — requests and answers of identity's routes (IDENTITY_SPEC §2.1, §3.4).
import { limiterOf } from './objects';
import type { Env } from './env';
import { macOf } from '@immediately-run/edge-auth';
import { callKey } from './objects/sealed';

const STATUS = { 'session-ended': 401, 'auth-required': 401, forbidden: 403, invalid: 400, 'wrong-account': 403, 'rate-limited': 429, unavailable: 503 } as const;
export type Code = keyof typeof STATUS;
const RETRY_AFTER_S = 5;
const MAX_BODY_BYTES = 32 * 1024;

/** An answer that isn't a success. Codes that §2.1 doesn't have come from the ported routes. */
export class Refusal extends Error {
  readonly status: number;
  readonly headers: Record<string, string>;
  readonly body: Record<string, unknown>;
  constructor(status: number, code: string, more: Record<string, unknown> = {}, headers: Record<string, string> = {}) {
    super(code);
    this.status = status;
    this.body = { error: code, ...more };
    this.headers = headers;
  }
}

export function refuse(code: Code, retryAfter: number = RETRY_AFTER_S): Refusal {
  return new Refusal(STATUS[code], code, {}, code === 'rate-limited' || code === 'unavailable' ? { 'Retry-After': String(retryAfter) } : {});
}

export function json(body: unknown, headers: Record<string, string> = {}, status = 200): Response {
  return Response.json(body, { status, headers: { 'Cache-Control': 'no-store', ...headers } });
}

export const refusalResponse = (r: Refusal): Response => json(r.body, r.headers, r.status);

/** What an outage throws becomes `unavailable`, which never looks like a sign-out (R-ID-6). */
export async function orUnavailable<T>(work: Promise<T>): Promise<Exclude<T, 'unavailable'>> {
  let value: T;
  try {
    value = await work;
  } catch (err) {
    if (err instanceof Refusal) throw err;
    throw refuse('unavailable');
  }
  if (value === 'unavailable') throw refuse('unavailable');
  return value as Exclude<T, 'unavailable'>;
}

export function mustBeJson(request: Request): void {
  if (!/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(request.headers.get('Content-Type') ?? '')) throw refuse('forbidden');
}

/** R-ID-10: a route that changes something is only for our own page, on the hostname that was called. */
export function mustComeFromPage(request: Request): void {
  if (request.headers.get('Origin') !== new URL(request.url).origin) throw refuse('forbidden');
  mustBeJson(request);
}

/** The body, or a refusal as soon as it is too long. */
async function textOf(request: Request, maxBytes: number): Promise<string> {
  if (!request.body) return '';
  const parts: Uint8Array[] = [];
  let size = 0;
  // Leaving the loop cancels the rest.
  for await (const part of request.body as ReadableStream<Uint8Array>) {
    size += part.byteLength;
    if (size > maxBytes) throw refuse('invalid');
    parts.push(part);
  }
  return new Response(new Blob(parts)).text();
}

export async function bodyOf(request: Request, maxBytes: number = MAX_BODY_BYTES): Promise<Record<string, unknown>> {
  const text = await textOf(request, maxBytes);
  if (text === '') return {};
  try {
    const body: unknown = JSON.parse(text);
    if (typeof body === 'object' && body !== null && !Array.isArray(body)) return body as Record<string, unknown>;
  } catch {
    // The same answer as for an array.
  }
  throw refuse('invalid');
}

export const bearerOf = (request: Request): string | null => /^Bearer (\S+)$/.exec(request.headers.get('Authorization') ?? '')?.[1] ?? null;

/** Count a call. If the limiter doesn't answer, the call goes on: a limit gives nobody any rights (P5). */
export async function limit(env: Env, bucket: string, max: number, windowMs = 60_000): Promise<void> {
  let answer: { allowed: boolean; retryAfter: number };
  try {
    answer = await limiterOf(env, bucket).take(max, windowMs);
  } catch {
    return;
  }
  if (!answer.allowed) throw refuse('rate-limited', answer.retryAfter);
}

/** The caller's address as a bucket. The address itself is stored nowhere. */
export async function addressOf(request: Request, env: Env): Promise<string> {
  return `ip:${await macOf(await callKey(env), 'ir-address-v1', [request.headers.get('CF-Connecting-IP') ?? 'none'])}`;
}
