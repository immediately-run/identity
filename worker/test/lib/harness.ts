// harness.ts — a browser, the providers, the backend and the other services around the Worker.
import { env as testEnv, reset } from 'cloudflare:test';
import { exports } from 'cloudflare:workers';
import { encode, keyRing, openAnswer, Budget, signingKey, signServiceToken, toBase64Url, type Caller } from '@immediately-run/edge-auth';
import { afterEach, beforeEach, vi } from 'vitest';
import type { Env } from '../../src/env';
import { directoryOf } from '../../src/objects';

export const env = testEnv as unknown as Env & { TEST_CALLER_SECRETS: Record<string, string>; TEST_SERVICE_PUBLIC: JsonWebKey };
export const ORIGIN = env.ORIGIN;
const worker = (exports as unknown as { default: { fetch(r: Request): Promise<Response> } }).default;
export const send = (request: Request): Promise<Response> => worker.fetch(request);

/** In the future, so that no alarm goes off before a test says so. */
export const START = Date.parse('2096-12-01T12:00:00Z');
export const at = (ms: number): void => void vi.setSystemTime(START + ms);
export const pass = (ms: number): void => void vi.setSystemTime(Date.now() + ms);
export const SECOND = 1_000;
export const MINUTE = 60_000;
export const DAY = 24 * 60 * MINUTE;

/** What the world outside answers, and what it was asked. */
export const outside = {
  /** uids whose Firebase sessions were revoked, in order. */
  revoked: [] as string[],
  /** uids with something in Firestore. */
  withData: new Set<string>(),
  backendDown: false,
  /** Runs while the provider is asked for the identity, for races. */
  meanwhile: null as null | (() => Promise<void>),
  exchanged: [] as string[],
  other: null as null | ((url: string, init?: RequestInit) => Response | Promise<Response>),
};
const real = globalThis.fetch;

async function outsideFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const url = String(input instanceof Request ? input.url : input);
  const special = await outside.other?.(url, init);
  if (special) return special;
  if (url.startsWith(env.BACKEND_URL)) {
    if (outside.backendDown) return new Response('down', { status: 503 });
    const { on } = JSON.parse(String(init?.body)) as { on: string };
    if (url.endsWith('/revoke-firebase')) outside.revoked.push(on);
    if (url.endsWith('/firestoreHasData')) return Response.json({ hasData: outside.withData.has(on) });
    return Response.json({});
  }
  // The code says who signs in: `code-<id>`.
  if (/oauth2\.googleapis\.com|login\/oauth\/access_token/.test(url)) {
    const code = /code-[\w.-]+/.exec(String(init?.body))?.[0] ?? '';
    outside.exchanged.push(code);
    return Response.json({ access_token: `at-${code.slice(5)}`, token_type: 'bearer', scope: '' });
  }
  const id = (new Headers(init?.headers).get('Authorization') ?? '').replace(/^\S+ at-/, '');
  await outside.meanwhile?.();
  if (url.startsWith('https://openidconnect.googleapis.com')) return Response.json({ sub: id, email: `${id}@example.com`, name: id });
  if (url.startsWith('https://api.github.com/user')) return Response.json({ id: Number(id), login: `user${id}` });
  throw new Error(`nobody answers ${url}`);
}

/** Start every test with nobody signed in, at START, and identity as the one who writes the accounts. */
export function freshWorld(): void {
  beforeEach(async () => {
    await reset();
    vi.useFakeTimers({ toFake: ['Date'], now: START });
    Object.assign(outside, { revoked: [], withData: new Set(), backendDown: false, meanwhile: null, exchanged: [], other: null });
    globalThis.fetch = outsideFetch as typeof fetch;
    await directoryOf(env).setPhase('switched');
  });
  afterEach(() => {
    globalThis.fetch = real;
    vi.useRealTimers();
    vi.restoreAllMocks();
  });
}

export async function sha256(text: string): Promise<string> {
  return toBase64Url(new Uint8Array(await crypto.subtle.digest('SHA-256', encode(text))));
}

export interface Reply {
  status: number;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  body: any;
  headers: Headers;
}

export class Browser {
  cookie: string | null = null;
  /** Each browser has an address of its own, so that they don't share a limit. */
  address = `192.0.2.${Math.floor(Math.random() * 1e6)}`;

  async post(path: string, body: unknown = {}, headers: Record<string, string | null> = {}): Promise<Reply> {
    const all = new Headers({ Origin: ORIGIN, 'Content-Type': 'application/json', 'CF-Connecting-IP': this.address });
    if (this.cookie) all.set('Cookie', `other=1; ${this.cookie}`);
    for (const [name, value] of Object.entries(headers)) value === null ? all.delete(name) : all.set(name, value);
    const response = await send(new Request(`${ORIGIN}/_identity/v1/${path}`, { method: 'POST', headers: all, body: JSON.stringify(body) }));
    const set = response.headers.get('Set-Cookie');
    if (set) {
      const value = set.split(';')[0] ?? '';
      this.cookie = value.endsWith('=') ? null : value;
    }
    const text = await response.text();
    return { status: response.status, body: text ? JSON.parse(text) : null, headers: response.headers };
  }

  /** Go to the provider and come back with a code. */
  async start(identity: string, more: Record<string, unknown> = {}): Promise<{ slug: string; body: Record<string, unknown>; reply: Reply }> {
    const [slug = '', id = ''] = identity.split(':');
    const binding = crypto.randomUUID();
    const redirect_uri = `${ORIGIN}/auth/${slug}/callback`;
    const reply = await this.post(`${slug}/state`, { redirect_uri, binding: await sha256(binding), return: { kind: 'home' }, ...more });
    return { slug, reply, body: { code: `code-${id}`, state: reply.body.state, binding, redirect_uri, verifier: 'v' } };
  }

  async signIn(identity: string): Promise<Reply> {
    const { slug, body } = await this.start(identity);
    return this.post(`${slug}/callback`, body);
  }

  async connect(identity: string): Promise<Reply> {
    const { slug, body } = await this.start(identity, { connect: true });
    return this.post(`${slug}/callback`, body);
  }

  async token(audience = 'api'): Promise<string> {
    const reply = await this.post('token', { audience });
    if (reply.status !== 200) throw new Error(`no token: ${reply.status} ${JSON.stringify(reply.body)}`);
    return reply.body.token;
  }

  async link(identity: string): Promise<Reply> {
    const { slug, body } = await this.start(identity, { link: true });
    return this.post(`${slug}/link`, body, { Authorization: `Bearer ${await this.token()}` });
  }

  async unlink(identity: string): Promise<Reply> {
    const [slug, providerUserId] = identity.split(':');
    return this.post(`${slug}/unlink`, { providerUserId }, { Authorization: `Bearer ${await this.token()}` });
  }

  async isSignedIn(): Promise<boolean> {
    const { status } = await this.post('token', { audience: 'api' });
    if (status !== 200 && status !== 401) throw new Error(`neither signed in nor out: ${status}`);
    return status === 200;
  }
}

export async function signedIn(identity: string): Promise<Browser> {
  const browser = new Browser();
  const reply = await browser.signIn(identity);
  if (reply.status !== 200) throw new Error(`no sign-in: ${reply.status} ${JSON.stringify(reply.body)}`);
  return browser;
}

export function claimsOf(token: string): Record<string, unknown> {
  return JSON.parse(atob((token.split('.')[1] ?? '').replace(/-/g, '+').replace(/_/g, '/')));
}

/** A service that calls identity over HTTP, as the backend does. */
export async function serviceToken(caller: Caller, act: string, on: string, more: Record<string, unknown> = {}): Promise<{ token: string; jti: string }> {
  const key = await signingKey(JSON.parse(env.TEST_CALLER_SECRETS[caller] ?? ''));
  return signServiceToken({ caller, key, now: Date.now }, { callee: 'identity', act, on, ...more } as Parameters<typeof signServiceToken>[1]);
}

export async function serviceCall(token: string, act: string, body: Record<string, unknown>): Promise<Reply> {
  const response = await send(
    new Request(`${ORIGIN}/_identity/internal/v1/${act}`, { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  );
  return { status: response.status, body: await response.json(), headers: response.headers };
}

/** Ask as this service, and open the signed answer. */
export async function askAs(caller: Caller, act: string, on: string, { sid, ...body }: { sid?: string; request?: Record<string, unknown>; userToken?: string } = {}): Promise<unknown> {
  const { token, jti } = await serviceToken(caller, act, on, sid ? { sid } : {});
  const reply = await serviceCall(token, act, { on, ...body });
  if (reply.status !== 200) throw new Error(`identity refused: ${reply.status} ${JSON.stringify(reply.body)}`);
  return openAnswer(reply.body.answer, { callee: 'identity', caller, act, on, jti, ...(sid ? { sid } : {}) } as Parameters<typeof openAnswer>[1], await keyRing([env.TEST_SERVICE_PUBLIC]), Date.now, new Budget(2_000));
}
