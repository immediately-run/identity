// programs.test.ts — the CLI and CI (IDENTITY_SPEC §10, G-ID-14, G-ID-22).
import { runDurableObjectAlarm } from 'cloudflare:test';
import { beforeEach, describe, expect, it } from 'vitest';
import { __forgetGithubKeys } from '../src/ci';
import { directoryOf } from '../src/objects';
import { apiTokens } from '../src/session';
import { admin, askAs, Browser, claimsOf, DAY, doc, env, freshWorld, MINUTE, nowS, operators, ORIGIN, outside, pass, program, rs256, SECOND, send, sha256, signedByOwner, signedIn } from './lib/harness';

freshWorld();
const refused = { status: 403, body: { error: 'forbidden' } };

describe('the CLI', () => {
  const redirectUri = 'http://127.0.0.1:8123/callback';
  const verifier = 'v'.repeat(43);
  const approve = async (browser: Browser, change: Record<string, unknown> = {}) => browser.post('cli/approve', { codeChallenge: await sha256(verifier), redirectUri, state: 'st&te', ...change });
  const codeOf = async (browser: Browser) => new URL((await approve(browser)).body.redirect).searchParams.get('code')!;
  const redeem = (code: string, change: Record<string, unknown> = {}) => program('cli/token', { code, codeVerifier: verifier, redirectUri, ...change });

  it('gets two tokens that say what it is, for fifteen minutes', async () => {
    await operators(1, 'github:42');
    const browser = await signedIn('github:42');
    const { redirect } = (await approve(browser)).body;
    expect(redirect).toMatch(/^http:\/\/127\.0\.0\.1:8123\/callback\?code=[\w-]{43}&state=st%26te$/);
    const { status, body } = await redeem(new URL(redirect).searchParams.get('code')!);
    expect(status).toBe(200);
    const [api, space] = [claimsOf(body.api.token), claimsOf(body['space-service'].token)];
    expect(api).toMatchObject({ aud: 'api', sub: 'github:42', cli: true, roles: ['operator'], sid: claimsOf(await browser.token()).sid });
    expect(space).toMatchObject({ aud: 'space-service', cli: true });
    expect(space.roles).toBeUndefined();
    expect((api.exp as number) - (api.iat as number)).toBe(900);
    expect(body.api.expiresAt).toBe(api.exp);
    expect((await (await apiTokens(env)).verify(body.api.token)).ok).toBe(true);
  });

  it.each([
    ['the wrong verifier', { codeVerifier: 'w'.repeat(43) }],
    ['another address', { redirectUri: 'http://127.0.0.1:8124/callback' }],
    ['no verifier', { codeVerifier: undefined }],
  ])('uses its code up with %s', async (_, change) => {
    const code = await codeOf(await signedIn('github:42'));
    expect(await redeem(code, change)).toMatchObject(refused);
    expect(await redeem(code)).toMatchObject(refused);
  });

  it('can use a code once, also twice at the same time, and for a minute', async () => {
    const browser = await signedIn('github:42');
    const code = await codeOf(browser);
    expect((await Promise.all([redeem(code), redeem(code)])).map((r) => r.status).sort()).toEqual([200, 403]);
    const late = await codeOf(browser);
    pass(MINUTE);
    expect(await redeem(late)).toMatchObject(refused);
    expect(await redeem('A'.repeat(43))).toMatchObject(refused);
  });

  it('gets nothing after the sign-out, and its tokens stop', async () => {
    const browser = await signedIn('github:42');
    const { body } = await redeem(await codeOf(browser));
    const code = await codeOf(browser);
    await browser.post('session/logout');
    expect(await redeem(code)).toMatchObject(refused);
    expect((await (await apiTokens(env)).verify(body.api.token)).ok).toBe(false);
  });

  it.each(['http://localhost:8123/callback', 'http://127.0.0.1/callback', 'http://127.0.0.1:0/callback', 'http://127.0.0.1:65536/callback', 'https://127.0.0.1:8123/callback', 'http://127.0.0.1:8123/callback?x=1', 'http://127.0.0.1:8123/other', 'http://127.0.0.1:8123@example.com/callback', 'http://127.0.0.1:8123/callback\n'])(
    'never gets a code at %j',
    async (address) => {
      const browser = await signedIn('github:42');
      expect((await approve(browser, { redirectUri: address })).status).toBe(400);
      const response = await send(new Request(`${ORIGIN}/_identity/v1/cli/authorize?${new URLSearchParams({ redirect_uri: address, state: 's', code_challenge: await sha256(verifier), code_challenge_method: 'S256' }).toString()}`, { headers: { Cookie: browser.cookie! } }));
      expect(response.status).toBe(400);
    },
  );

  it('needs a signed-in user, on our own page', async () => {
    expect((await approve(new Browser())).status).toBe(401);
    const browser = await signedIn('github:42');
    expect((await browser.post('cli/approve', {}, { Origin: 'http://127.0.0.1:8123' })).status).toBe(403);
  });

  it('can’t link an identity', async () => {
    const browser = await signedIn('github:42');
    const { body } = await redeem(await codeOf(browser));
    expect(await browser.post('google/link', {}, { Authorization: `Bearer ${body.api.token}` })).toMatchObject(refused);
  });

  describe('the page', () => {
    const open = async (cookie: string | null, change: Record<string, string> = {}) => {
      const query = new URLSearchParams({ redirect_uri: redirectUri, state: '"><script>x', code_challenge: await sha256(verifier), code_challenge_method: 'S256', ...change });
      const response = await send(new Request(`${ORIGIN}/_identity/v1/cli/authorize?${query.toString()}`, { headers: cookie ? { Cookie: cookie } : {} }));
      return { response, html: await response.text() };
    };

    it('says which account and port, can’t be framed, and runs only its own script', async () => {
      const { response, html } = await open((await signedIn('github:42')).cookie);
      expect(html).toContain('user42');
      expect(html).toContain('port 8123');
      expect(html.match(/<script>/g)).toHaveLength(1);
      expect(html).not.toContain('"><script>x');
      const policy = response.headers.get('Content-Security-Policy')!;
      expect(policy).toContain("default-src 'none'");
      expect(policy).toContain("frame-ancestors 'none'");
      const script = /<script>([^]*)<\/script>/.exec(html)![1]!;
      const hash = Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(script))).toString('base64');
      expect(policy).toContain(`script-src 'sha256-${hash}';`);
      expect(response.headers.get('Cache-Control')).toBe('no-store');
    });

    it('changes nothing, not even with an old cookie', async () => {
      const browser = await signedIn('github:42');
      const old = browser.cookie;
      pass(DAY + SECOND);
      await browser.token();
      pass(DAY + SECOND);
      await browser.token();
      expect((await open(old)).html).toContain('You aren’t signed in');
      expect(await browser.isSignedIn()).toBe(true);
    });

    it('sends somebody who isn’t signed in away, and refuses the plain method', async () => {
      expect((await open(null)).html).toContain('You aren’t signed in');
      expect((await open(null, { code_challenge_method: 'plain' })).response.status).toBe(400);
    });
  });
});

describe('CI', () => {
  const row = (change: Record<string, unknown> = {}) => ({
    uid: 'ci:deploy', roles: ['preauth'], iss: 'https://token.actions.githubusercontent.com', aud: `${ORIGIN}/_identity`, repository_id: '101', repository_owner_id: '7',
    ref: 'refs/heads/main', event_name: ['push', 'workflow_dispatch'], job_workflow_ref: 'immediately-run/deploy/.github/workflows/go.yml@refs/heads/main', ...change,
  });
  const allow = async (version: number, ...rows: unknown[]) => admin('ci-allowlist', await signedByOwner('ir-ci-allowlist', doc({ version, rows })));
  let github: { secret: string; jwk: JsonWebKey };
  let asked = 0;
  const claims = (change: Record<string, unknown> = {}) => {
    const { uid: _uid, roles: _roles, event_name: _events, ...same } = row();
    return { ...same, event_name: 'push', sub: 'repo:immediately-run/deploy', iat: nowS(), nbf: nowS() - 5, exp: nowS() + 300, jti: crypto.randomUUID(), ...change };
  };
  const exchange = async (change: Record<string, unknown> = {}, kid = 'gh') => program('ci/token', { idToken: await rs256(github.secret, claims(change), kid) });

  beforeEach(async () => {
    const pair = (await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    github = { secret: JSON.stringify(await crypto.subtle.exportKey('jwk', pair.privateKey)), jwk: (await crypto.subtle.exportKey('jwk', pair.publicKey)) as JsonWebKey };
    __forgetGithubKeys();
    asked = 0;
    outside.other = (url) => {
      if (url !== 'https://token.actions.githubusercontent.com/.well-known/jwks') return null as unknown as Response;
      asked++;
      return Response.json({ keys: [{ ...github.jwk, kid: 'gh' }] });
    };
  });

  it('gets two tokens, and the role only for the api', async () => {
    expect(await allow(4, row(), row({ uid: 'ci:other', repository_id: '102' }))).toMatchObject({ status: 200, body: { version: 4 } });
    const { status, body } = await exchange();
    expect(status).toBe(200);
    const [api, space] = [claimsOf(body.api.token), claimsOf(body['space-service'].token)];
    expect(api).toMatchObject({ sub: 'ci:deploy', ci: true, ci_version: 4, roles: ['preauth'], aud: 'api', tenant: 'public' });
    expect(space).toMatchObject({ sub: 'ci:deploy', ci: true, ci_version: 4, aud: 'space-service' });
    for (const missing of ['sid', 'provider', 'login', 'cli']) expect(api[missing], missing).toBeUndefined();
    expect(space.roles).toBeUndefined();
    expect((await (await apiTokens(env)).verify(body.api.token)).ok).toBe(true);
  });

  it.each([
    ['repository', { repository_id: '999' }],
    ['owner', { repository_owner_id: '999' }],
    ['number that is no text', { repository_id: 101 }],
    ['branch', { ref: 'refs/heads/evil' }],
    ['event', { event_name: 'pull_request' }],
    ['workflow', { job_workflow_ref: 'immediately-run/deploy/.github/workflows/other.yml@refs/heads/main' }],
    ['audience', { aud: 'https://staging.immediately.run/_identity' }],
    ['issuer', { iss: 'https://example.com' }],
  ])('gets nothing for another %s', async (_, change) => {
    await allow(1, row());
    expect(await exchange(change)).toMatchObject(refused);
  });

  it('gets nothing for an old or used token, one of somebody else, or two rows', async () => {
    await allow(1, row());
    expect(await exchange({ exp: nowS() - 1 })).toMatchObject(refused);
    expect(await exchange({ nbf: nowS() + 120 })).toMatchObject(refused);
    expect(await exchange({ jti: undefined })).toMatchObject(refused);
    const jti = crypto.randomUUID();
    expect((await exchange({ jti })).status).toBe(200);
    expect(await exchange({ jti })).toMatchObject(refused);
    expect(await program('ci/token', { idToken: await rs256(env.TEST_ACCESS_SECRET, claims(), 'gh') })).toMatchObject(refused);
    await allow(2, row(), row({ uid: 'ci:twin' }));
    expect(await exchange()).toMatchObject(refused);
  });

  it('gets nothing before there is an allowlist', async () => {
    expect(await exchange()).toMatchObject(refused);
  });

  it('makes nobody ask GitHub for keys all the time, and an outage there is an outage', async () => {
    await allow(1, row());
    for (let i = 0; i < 5; i++) expect(await exchange({}, `made-up-${i}`)).toMatchObject(refused);
    expect(asked).toBe(1);
    expect((await exchange()).status).toBe(200);
    __forgetGithubKeys();
    outside.other = () => new Response('', { status: 500 });
    expect(await exchange()).toMatchObject({ status: 503, body: { error: 'unavailable' } });
  });

  it('G-ID-14: its tokens stop with a new allowlist', async () => {
    await allow(1, row());
    const { body } = await exchange();
    expect(await askAs('space-service', 'ciVersion', undefined)).toEqual({ version: 1 });
    await allow(2, row());
    expect(await askAs('space-service', 'ciVersion', undefined)).toEqual({ version: 2 });
    expect((await (await apiTokens(env)).verify(body.api.token)).ok).toBe(false);
  });

  it.each([
    ['another role', { roles: ['operator'] }],
    ['both roles', { roles: ['preauth', 'operator'] }],
    ['another branch', { ref: 'refs/heads/dev' }],
    ['another event', { event_name: ['push', 'pull_request_target'] }],
    ['no event', { event_name: [] }],
    ['another issuer', { iss: 'https://example.com' }],
    ['another audience', { aud: 'https://immediately.run/_identity' }],
    ['a repository by name', { repository_id: 'immediately-run/deploy' }],
    ['a workflow on another branch', { job_workflow_ref: 'a/b/.github/workflows/c.yml@refs/heads/dev' }],
    ['a field that nobody knows', { note: 'x' }],
    ['the uid of another row', { uid: 'ci:deploy' }],
  ])('G-ID-22: a document with %s is refused as a whole', async (_, change) => {
    expect(await allow(1, row(), row({ uid: 'ci:second', repository_id: '55', ...change }))).toMatchObject(refused);
    expect(await askAs('backend', 'ciVersion', undefined)).toEqual({ version: 0 });
  });

  it('gets its account with the document that names it', async () => {
    await allow(1, row());
    await runDurableObjectAlarm(env.ROLES.get(env.ROLES.idFromName('public:roles')) as never);
    expect(await directoryOf(env).readAccount('ci:deploy')).toMatchObject({ exists: true });
  });
});
