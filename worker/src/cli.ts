// cli.ts — a program on the user's computer gets tokens for fifteen minutes (IDENTITY_SPEC §10.1).
import { encode, randomId } from '@immediately-run/edge-auth';
import { hashOf, readCookie, sha256 } from './cookie';
import { type Env } from './env';
import { record } from './events';
import { addressOf, bodyOf, json, limit, orUnavailable, refuse } from './http';
import { onceOf, sessionOf } from './objects';
import { mustHaveSession } from './session';
import { type Minted, mintToken } from './tokens';

const CODE_LIFE_MS = 60_000;
const CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
const VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;

/** The port, or null for any address but the one that is allowed (R-ID-23). */
function portOf(redirectUri: unknown): number | null {
  const port = typeof redirectUri === 'string' ? Number(/^http:\/\/127\.0\.0\.1:([1-9]\d{0,4})\/callback$/.exec(redirectUri)?.[1]) : NaN;
  return port <= 65_535 ? port : null;
}
const isState = (x: unknown): x is string => typeof x === 'string' && x.length > 0 && x.length <= 256;

interface Code {
  uid: string;
  sid: string;
  codeChallenge: string;
  redirectUri: string;
}

export async function approve(request: Request, env: Env): Promise<Response> {
  const { codeChallenge, redirectUri, state } = await bodyOf(request);
  if (typeof codeChallenge !== 'string' || !CHALLENGE.test(codeChallenge) || !isState(state) || portOf(redirectUri) === null) throw refuse('invalid');
  const { uid, session } = await mustHaveSession(request, env);
  await limit(env, `cli-approve:${uid}`, 5);
  const code = randomId(32);
  const value: Code = { uid, sid: session.sid, codeChallenge, redirectUri: redirectUri as string };
  await orUnavailable(onceOf(env, 'cli', await sha256(code)).put(value, Date.now() + CODE_LIFE_MS));
  record({ kind: 'identity:cli-approved', uid, sid: session.sid });
  return json({ redirect: `${redirectUri as string}?${new URLSearchParams({ code, state }).toString()}` });
}

/** For the program itself, which has no origin and no cookie. */
export async function token(request: Request, env: Env): Promise<Response> {
  const { code, codeVerifier, redirectUri } = await bodyOf(request);
  await limit(env, `cli:${await addressOf(request, env)}`, 10);
  if (typeof code !== 'string' || !CHALLENGE.test(code)) throw refuse('invalid');
  // Taken before anything is compared: a wrong try uses the code up too.
  const made = (await orUnavailable(onceOf(env, 'cli', await sha256(code)).take())) as Code | null;
  if (!made || made.redirectUri !== redirectUri || typeof codeVerifier !== 'string' || !VERIFIER.test(codeVerifier)) throw refuse('forbidden');
  if ((await sha256(codeVerifier)) !== made.codeChallenge) throw refuse('forbidden');
  const issued = await orUnavailable(sessionOf(env, made.uid).issue(made.sid));
  if (!issued) throw refuse('forbidden');
  const mint = (audience: 'api' | 'space-service'): Promise<Minted> => mintToken(env, made.uid, issued.session, audience, issued.issuedAt, { cli: true });
  return json({ api: await mint('api'), 'space-service': await mint('space-service') });
}

const SCRIPT = `
const { dataset } = document.body;
const button = document.querySelector('button');
const says = document.querySelector('[role=status]');
button?.addEventListener('click', async () => {
  button.disabled = true;
  says.textContent = '';
  try {
    const { codeChallenge, redirectUri, state } = dataset;
    const answer = await fetch('/_identity/v1/cli/approve', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ codeChallenge, redirectUri, state }),
    });
    if (!answer.ok) throw new Error();
    location.assign((await answer.json()).redirect);
  } catch {
    button.disabled = false;
    says.textContent = 'That didn\u2019t work. Sign in to immediately.run in this browser, and start again from the command line.';
  }
});
`;
const STYLE = 'body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem;color-scheme:light dark}button{font:inherit;padding:.5rem 1rem}';

/** A `GET`, so it changes nothing. The page asks, and its button calls `cli/approve`. */
export async function authorize(request: Request, env: Env): Promise<Response> {
  const query = new URL(request.url).searchParams;
  const [redirectUri, state, codeChallenge] = [query.get('redirect_uri'), query.get('state'), query.get('code_challenge')];
  const port = portOf(redirectUri);
  if (port === null || !isState(state) || !codeChallenge || !CHALLENGE.test(codeChallenge) || query.get('code_challenge_method') !== 'S256') {
    return page('<h1>This link doesn’t work</h1><p>Start again from the command line.</p>', 400);
  }
  const cookie = await readCookie(request, env);
  const session = cookie && (await orUnavailable(sessionOf(env, cookie.uid).look(cookie.sid, await hashOf(cookie))));
  if (!cookie || !session) return page('<h1>You aren’t signed in</h1><p>Sign in to immediately.run in this browser, and start again from the command line.</p>');
  const data = Object.entries({ 'redirect-uri': redirectUri, state, 'code-challenge': codeChallenge }).map(([name, value]) => ` data-${name}="${escape(value ?? '')}"`);
  return page(
    `<h1>Let a program use your account?</h1>
<p>You are signed in as <strong>${escape(session.login || cookie.uid)}</strong> (${escape(cookie.uid)}).</p>
<p>A program on this computer, which listens on port ${port}, will be able to act as this account for fifteen minutes. Go on only if you just started it yourself.</p>
<button>Allow it</button> <span role="status"></span>`,
    200,
    data.join(''),
  );
}

const escape = (text: string): string => text.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

async function page(content: string, status = 200, attributes = ''): Promise<Response> {
  const hash = async (text: string) => `'sha256-${btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256', encode(text)))))}'`;
  const policy = `default-src 'none'; script-src ${await hash(SCRIPT)}; style-src ${await hash(STYLE)}; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`;
  const html = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>immediately.run</title><style>${STYLE}</style><body${attributes}>${content}<script>${SCRIPT}</script></body></html>`;
  return new Response(html, {
    status,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'Content-Security-Policy': policy,
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Cross-Origin-Opener-Policy': 'same-origin',
    },
  });
}
