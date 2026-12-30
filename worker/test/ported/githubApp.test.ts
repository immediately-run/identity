// Ported from the backend's tests of the same module.
import { test, afterEach } from 'vitest';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import { GithubAppAuth, buildAppJwt, parseInstallationId, __resetAppAuthCaches } from '../../src/providers/githubApp';
import { normalizePem } from '../../src/pem';
import { AuthError } from '../../src/providers/types';

// Ephemeral keypair so we can sign + verify without a real GitHub App key.
const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
});

function decodeSegment(seg: string): unknown {
  return JSON.parse(Buffer.from(seg.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
}

afterEach(() => {
  __resetAppAuthCaches();
});

// --- normalizePem -----------------------------------------------------------

test('normalizePem restores real newlines from literal \\n, leaves real PEM intact', async () => {
  assert.equal(normalizePem('a\\nb\\nc'), 'a\nb\nc');
  assert.equal(normalizePem('a\nb\nc'), 'a\nb\nc');
});

// --- buildAppJwt ------------------------------------------------------------

test('buildAppJwt signs an RS256 JWT with the expected claims, verifiable by the public key', async () => {
  const now = 1_700_000_000;
  const jwt = (await buildAppJwt('app-123', privateKey, now));
  const [h, p, s] = jwt.split('.');

  assert.deepEqual(decodeSegment(h), { alg: 'RS256', typ: 'JWT' });
  assert.deepEqual(decodeSegment(p), { iat: now - 60, exp: now + 540, iss: 'app-123' });

  const sig = Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  const ok = crypto.verify('RSA-SHA256', Buffer.from(`${h}.${p}`), publicKey, sig);
  assert.equal(ok, true);
});

test('buildAppJwt accepts a key stored with literal \\n newlines', async () => {
  const escaped = privateKey.replace(/\n/g, '\\n');
  const jwt = (await buildAppJwt('app-1', escaped, 1_700_000_000));
  const [h, p, s] = jwt.split('.');
  const sig = Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  assert.equal(crypto.verify('RSA-SHA256', Buffer.from(`${h}.${p}`), publicKey, sig), true);
});

// --- GithubAppAuth.getInstallationToken -------------------------------------

interface FakeCall {
  url: string;
  method: string;
}

function fakeFetch(handler: (url: string) => { status?: number; json: unknown }, log: FakeCall[]): typeof fetch {
  return (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const url = typeof input === 'string' ? input : String(input);
    log.push({ url, method: init?.method ?? 'GET' });
    const { status = 200, json } = handler(url);
    return {
      ok: status >= 200 && status < 300,
      status,
      json: async () => json,
    } as unknown as Response;
  }) as typeof fetch;
}

const installToken = (expEpochMs: number) => ({
  token: 'ghs_installation_token',
  expires_at: new Date(expEpochMs).toISOString(),
});

test('getInstallationToken discovers the installation, mints a token, and returns it', async () => {
  const log: FakeCall[] = [];
  const now = 1_700_000_000_000;
  const fetchImpl = fakeFetch((url) => {
    if (url.endsWith('/app/installations')) return { json: [{ id: 4242 }] };
    if (url.endsWith('/app/installations/4242/access_tokens'))
      return { status: 201, json: installToken(now + 3_600_000) };
    throw new Error(`unexpected url ${url}`);
  }, log);

  const auth = new GithubAppAuth('app-x1', privateKey, undefined, fetchImpl);
  const token = await auth.getInstallationToken(now);

  assert.equal(token, 'ghs_installation_token');
  assert.deepEqual(
    log.map((c) => `${c.method} ${new URL(c.url).pathname}`),
    ['GET /app/installations', 'POST /app/installations/4242/access_tokens'],
  );
});

test('getInstallationToken reuses a cached token until it nears expiry, then refreshes', async () => {
  const log: FakeCall[] = [];
  const now = 1_700_000_000_000;
  const fetchImpl = fakeFetch((url) => {
    if (url.endsWith('/app/installations')) return { json: [{ id: 7 }] };
    // Token valid for 2 minutes from `now`.
    return { status: 201, json: installToken(now + 120_000) };
  }, log);

  const auth = new GithubAppAuth('app-x2', privateKey, undefined, fetchImpl);
  await auth.getInstallationToken(now); // mint (2 calls)
  await auth.getInstallationToken(now + 30_000); // 90s left > 60s -> cached, no calls
  assert.equal(log.length, 2, 'second call within validity reused the cache');

  await auth.getInstallationToken(now + 70_000); // 50s left < 60s -> refresh (installation cached, mint only)
  assert.deepEqual(
    log.map((c) => `${c.method} ${new URL(c.url).pathname}`),
    [
      'GET /app/installations',
      'POST /app/installations/7/access_tokens',
      // installation id stays cached across the refresh, so only the mint repeats.
      'POST /app/installations/7/access_tokens',
    ],
  );
});

test('getInstallationToken uses a configured installation id without discovery', async () => {
  const log: FakeCall[] = [];
  const now = 1_700_000_000_000;
  const fetchImpl = fakeFetch(() => ({ status: 201, json: installToken(now + 3_600_000) }), log);

  const auth = new GithubAppAuth('app-x3', privateKey, 999, fetchImpl);
  await auth.getInstallationToken(now);
  assert.deepEqual(
    log.map((c) => new URL(c.url).pathname),
    ['/app/installations/999/access_tokens'],
  );
});

// --- R3-676: more than one installation is a refusal, not a choice ----------

test('getInstallationToken REFUSES when more than one installation is listed', async () => {
  // The defect this replaces: `list[0].id` silently picked whichever installation
  // GitHub listed first, and cached it for the life of the instance. `/app/installations`
  // has no documented ordering, so the "right" answer was luck.
  const log: FakeCall[] = [];
  const fetchImpl = fakeFetch(() => ({ json: [{ id: 11 }, { id: 22 }] }), log);
  const auth = new GithubAppAuth('app-ambig', privateKey, undefined, fetchImpl);

  await assert.rejects(
    () => auth.getInstallationToken(1_700_000_000_000),
    (e: unknown) => {
      assert.ok(e instanceof AuthError);
      assert.equal(e.code, 'app_ambiguous_installation');
      // The operator has to know WHICH id to pin, and the only other symptom of this
      // is a failed handle lookup — so both ids and the secret name must be in the error.
      const details = e.details as { installationIds?: string; message?: string };
      assert.match(String(details.installationIds), /11/);
      assert.match(String(details.installationIds), /22/);
      assert.match(String(details.message), /GITHUB_APP_INSTALLATION_ID/);
      return true;
    },
  );

  // It must refuse rather than mint: no token request went out.
  assert.deepEqual(
    log.map((c) => new URL(c.url).pathname),
    ['/app/installations'],
  );
});

test('an ambiguous installation list is NOT cached — the next call refuses again', async () => {
  // A refusal that poisoned the cache would be indistinguishable from a wrong answer
  // that stuck: the operator sets the secret, and a warm instance keeps failing.
  const log: FakeCall[] = [];
  const fetchImpl = fakeFetch(() => ({ json: [{ id: 11 }, { id: 22 }] }), log);
  const auth = new GithubAppAuth('app-ambig2', privateKey, undefined, fetchImpl);

  await assert.rejects(() => auth.getInstallationToken(1_700_000_000_000));
  await assert.rejects(() => auth.getInstallationToken(1_700_000_001_000));
  assert.equal(log.length, 2, 'the second call re-listed rather than reusing a cached refusal');
});

test('a configured installation id wins over an ambiguous list, with no discovery call', async () => {
  // The pin is the whole remedy, so it must not be reachable only when discovery would
  // have succeeded anyway.
  const log: FakeCall[] = [];
  const now = 1_700_000_000_000;
  const fetchImpl = fakeFetch((url) => {
    if (url.endsWith('/app/installations')) return { json: [{ id: 11 }, { id: 22 }] };
    return { status: 201, json: installToken(now + 3_600_000) };
  }, log);

  const auth = new GithubAppAuth('app-ambig3', privateKey, 22, fetchImpl);
  await auth.getInstallationToken(now);

  assert.deepEqual(
    log.map((c) => new URL(c.url).pathname),
    ['/app/installations/22/access_tokens'],
    'the pin short-circuits discovery entirely',
  );
});

test('exactly one installation still discovers, and the pin hint is not logged per request', async () => {
  // Keeping the discovery path is deliberate: it is how local and staging run without
  // the secret. But this code runs on every request (the registry rebuilds the provider
  // per request because secrets only resolve then), and advice repeated per request is
  // noise that trains people to ignore it.
  const log: FakeCall[] = [];
  const now = 1_700_000_000_000;
  const lines: string[] = [];
  const realLog = console.log;
  console.log = (...args: unknown[]) => void lines.push(args.join(' '));
  try {
    const fetchImpl = fakeFetch((url) => {
      if (url.endsWith('/app/installations')) return { json: [{ id: 7 }] };
      return { status: 201, json: installToken(now + 120_000) };
    }, log);
    // A fresh provider per request, exactly as getProvider() builds it.
    for (const at of [now, now + 70_000, now + 140_000]) {
      await new GithubAppAuth('app-single', privateKey, undefined, fetchImpl).getInstallationToken(at);
    }
  } finally {
    console.log = realLog;
  }

  // Three requests, two token mints (the middle one refreshes), ONE discovery, ONE hint.
  assert.equal(log.filter((c) => c.url.endsWith('/app/installations')).length, 1);
  const hints = lines.filter((l) => l.includes('set GITHUB_APP_INSTALLATION_ID to pin it'));
  assert.equal(hints.length, 1, `expected exactly one pin hint across three requests, got ${hints.length}`);
  assert.match(hints[0], /7/, 'the hint names the id it discovered');
});

test('getInstallationToken throws app_no_installation when the app has no installations', async () => {
  const log: FakeCall[] = [];
  const fetchImpl = fakeFetch(() => ({ json: [] }), log);
  const auth = new GithubAppAuth('app-x4', privateKey, undefined, fetchImpl);
  await assert.rejects(
    () => auth.getInstallationToken(1_700_000_000_000),
    (e: unknown) => e instanceof AuthError && e.code === 'app_no_installation',
  );
});

test('getInstallationToken throws app_token_failed on a non-ok mint', async () => {
  const log: FakeCall[] = [];
  const fetchImpl = fakeFetch((url) => {
    if (url.endsWith('/app/installations')) return { json: [{ id: 1 }] };
    return { status: 401, json: { message: 'bad' } };
  }, log);
  const auth = new GithubAppAuth('app-x5', privateKey, undefined, fetchImpl);
  await assert.rejects(
    () => auth.getInstallationToken(1_700_000_000_000),
    (e: unknown) => e instanceof AuthError && e.code === 'app_token_failed',
  );
});

// --- R3-676: parsing the pin (moved here from the registry — it is validated at USE) ---

test('parseInstallationId: absent or blank means "discover", not an error', async () => {
  // The local/staging path; it must keep working without the secret set.
  assert.equal(parseInstallationId(undefined), undefined);
  assert.equal(parseInstallationId(''), undefined);
  assert.equal(parseInstallationId('   '), undefined);
});

test('parseInstallationId: a numeric id parses, and surrounding whitespace is tolerated', async () => {
  // Secret Manager values acquire trailing newlines from `echo` and from console paste
  // often enough that refusing them would be a false alarm, not a caught typo.
  assert.equal(parseInstallationId('12345'), 12345);
  assert.equal(parseInstallationId(' 12345\n'), 12345);
  assert.equal(parseInstallationId('\t12345\t'), 12345);
  assert.equal(parseInstallationId(12345), 12345);
});

test('parseInstallationId: present but not a positive integer REFUSES, naming the secret', async () => {
  // Each is `Number.parseInt`-lenient or otherwise plausible from a console paste, and
  // every one must refuse rather than reach discovery.
  for (const bad of ['12abc', 'abc', '1.5', '-3', '0', '0x1f', '1e3', '١٢٣', '12 3', '+12']) {
    assert.throws(
      () => parseInstallationId(bad),
      (e: unknown) => {
        assert.ok(e instanceof AuthError);
        assert.equal(e.code, 'app_installation_id_invalid');
        assert.match(String((e.details as { message?: string }).message), /GITHUB_APP_INSTALLATION_ID/);
        return true;
      },
      `expected ${JSON.stringify(bad)} to be refused`,
    );
  }
});

test('parseInstallationId: the refusal quotes the value and gives both remedies', async () => {
  assert.throws(
    () => parseInstallationId('12abc'),
    (e: unknown) => {
      const msg = String(((e as AuthError).details as { message?: string }).message);
      assert.match(msg, /"12abc"/);
      assert.match(msg, /numeric installation id/);
      assert.match(msg, /unset it/);
      return true;
    },
  );
});

test('parseInstallationId: `Number.parseInt` alone would accept several of those', async () => {
  // Guard the guard: if the implementation is ever "simplified" to a bare parseInt, the
  // case above must still fail. This pins why the extra checks exist.
  assert.equal(Number.parseInt('12abc', 10), 12);
  assert.equal(Number.parseInt('1.5', 10), 1);
  assert.equal(Number.parseInt('+12', 10), 12);
});

test('parseInstallationId: an id beyond MAX_SAFE_INTEGER refuses rather than rounding', async () => {
  // `parseInt` would return a rounded value, minting tokens against a DIFFERENT
  // installation than the operator wrote down.
  assert.throws(
    () => parseInstallationId('9007199254740993'),
    (e: unknown) => e instanceof AuthError,
  );
});

test('a bad pin surfaces from getInstallationToken, NOT from construction', async () => {
  // Construction happens inside the per-request getProvider(); a throw there reaches six
  // routes that have nothing to do with App auth.
  const log: FakeCall[] = [];
  const fetchImpl = fakeFetch(() => ({ json: [{ id: 1 }] }), log);
  const auth = new GithubAppAuth('app-badpin', privateKey, 'not-a-number', fetchImpl);
  assert.ok(auth, 'constructing with a bad pin must not throw');
  return assert.rejects(
    () => auth.getInstallationToken(1_700_000_000_000),
    (e: unknown) => e instanceof AuthError && e.code === 'app_installation_id_invalid',
  );
});

test('a bad pin never falls through to discovery', async () => {
  // The whole point: a silent fallback would restore the order-dependent behaviour in
  // exactly the deployment whose operator believed they had pinned it.
  const log: FakeCall[] = [];
  const fetchImpl = fakeFetch(() => ({ json: [{ id: 1 }, { id: 2 }] }), log);
  const auth = new GithubAppAuth('app-badpin2', privateKey, '12abc', fetchImpl);
  return assert.rejects(
    () => auth.getInstallationToken(1_700_000_000_000),
    () => {
      assert.equal(log.length, 0, 'no request should have gone out at all');
      return true;
    },
  );
});

test('the ambiguity refusal is LOGGED with both ids, not only thrown', async () => {
  // The sole production caller (providers/github.ts) catches this and falls back to an
  // anonymous lookup; without a log at the throw site the two ids the refusal exists to
  // deliver reach no sink at all, and the test would be green while the property was
  // unobservable.
  const lines: string[] = [];
  const realErr = console.error;
  console.error = (...args: unknown[]) => void lines.push(args.join(' '));
  const fetchImpl = fakeFetch(() => ({ json: [{ id: 11 }, { id: 22 }] }), []);
  const auth = new GithubAppAuth('app-logged', privateKey, undefined, fetchImpl);
  return assert
    .rejects(() => auth.getInstallationToken(1_700_000_000_000))
    .finally(() => {
      console.error = realErr;
    })
    .then(() => {
      const hit = lines.find((l) => l.includes('refusing to guess'));
      assert.ok(hit, 'the refusal must reach console.error');
      assert.match(hit, /11/);
      assert.match(hit, /22/);
      assert.match(hit, /GITHUB_APP_INSTALLATION_ID/);
    });
});

test('a malformed sibling entry never renders as a blank id in the operator message', async () => {
  // `list.map(i => i?.id).join()` printed "11, " — one id and a blank — in the one
  // message whose job is to name the ids.
  const lines: string[] = [];
  const realErr = console.error;
  console.error = (...args: unknown[]) => void lines.push(args.join(' '));
  const fetchImpl = fakeFetch(() => ({ json: [{ id: 11 }, {}, { id: 22 }] }), []);
  const auth = new GithubAppAuth('app-malformed', privateKey, undefined, fetchImpl);
  return assert
    .rejects(
      () => auth.getInstallationToken(1_700_000_000_000),
      (e: unknown) => e instanceof AuthError && e.code === 'app_ambiguous_installation',
    )
    .finally(() => {
      console.error = realErr;
    })
    .then(() => {
      const hit = lines.find((l) => l.includes('refusing to guess')) ?? '';
      // Asserted POSITIVELY. The first version used `doesNotMatch(/,\s*\)/)`, which only
      // sees a blank immediately before the closing paren — and this fixture's malformed
      // entry is in the MIDDLE, so '(11, , 22)' passed it. The test was green while the
      // property it stood for was unobservable.
      assert.match(hit, /installations \(11, 22\)/, 'the readable ids, with no blank slot');
      assert.match(hit, /has 3 installations/, 'the COUNT is of listed entries, not readable ones');
    });
});

test('a two-entry list whose FIRST entry is malformed still refuses as AMBIGUOUS', async () => {
  // Ordered the other way this refused with app_no_installation — "the App is not
  // installed anywhere" — while two installations existed.
  const fetchImpl = fakeFetch(() => ({ json: [{}, { id: 22 }, { id: 33 }] }), []);
  const auth = new GithubAppAuth('app-firstbad', privateKey, undefined, fetchImpl);
  return assert.rejects(
    () => auth.getInstallationToken(1_700_000_000_000),
    (e: unknown) => e instanceof AuthError && e.code === 'app_ambiguous_installation',
  );
});

test('the token cache is keyed by installation id, not App id alone', async () => {
  // Not a present defect — one id per process — but the item's hand-off takes a MAP of
  // org id to installation id, at which point an appId-only key would serve org B's
  // request with org A's token.
  const log: FakeCall[] = [];
  const now = 1_700_000_000_000;
  const fetchImpl = fakeFetch(() => ({ status: 201, json: installToken(now + 3_600_000) }), log);

  return new GithubAppAuth('app-shared', privateKey, 111, fetchImpl)
    .getInstallationToken(now)
    .then(() => new GithubAppAuth('app-shared', privateKey, 222, fetchImpl).getInstallationToken(now))
    .then(() => {
      assert.deepEqual(
        log.map((c) => new URL(c.url).pathname),
        ['/app/installations/111/access_tokens', '/app/installations/222/access_tokens'],
        'the second pin must mint its own token rather than reuse the first',
      );
    });
});

test('a listed installation whose id is not a JSON number still counts as ambiguous', async () => {
  // The regression this closes: deciding on the FILTERED ids meant an unreadable entry
  // vanished from the count, so this list resolved to 11 and cached it for the life of
  // the process — the order-dependence the item exists to remove, reached by an odd
  // response shape instead of by a second org.
  const log: FakeCall[] = [];
  const fetchImpl = fakeFetch(() => ({ json: [{ id: 11 }, { id: '22' }] }), log);
  const auth = new GithubAppAuth('app-strid', privateKey, undefined, fetchImpl);
  return assert.rejects(
    () => auth.getInstallationToken(1_700_000_000_000),
    (e: unknown) => e instanceof AuthError && e.code === 'app_ambiguous_installation',
  );
});

test('two listed entries, one unreadable, still refuse rather than resolving to the other', async () => {
  const log: FakeCall[] = [];
  const fetchImpl = fakeFetch(() => ({ json: [{ id: 11 }, {}] }), log);
  const auth = new GithubAppAuth('app-onebad', privateKey, undefined, fetchImpl);
  return assert
    .rejects(
      () => auth.getInstallationToken(1_700_000_000_000),
      (e: unknown) => e instanceof AuthError && e.code === 'app_ambiguous_installation',
    )
    .then(() => {
      // And critically: it must not have minted for 11.
      assert.deepEqual(
        log.map((c) => new URL(c.url).pathname),
        ['/app/installations'],
        'no token was minted for the one readable entry',
      );
    });
});

test('when NO listed id is readable the refusal says so rather than printing a blank', async () => {
  const lines: string[] = [];
  const realErr = console.error;
  console.error = (...args: unknown[]) => void lines.push(args.join(' '));
  const fetchImpl = fakeFetch(() => ({ json: [{}, { id: null }] }), []);
  const auth = new GithubAppAuth('app-noneok', privateKey, undefined, fetchImpl);
  return assert
    .rejects(() => auth.getInstallationToken(1_700_000_000_000))
    .finally(() => {
      console.error = realErr;
    })
    .then(() => {
      const hit = lines.find((l) => l.includes('refusing to guess')) ?? '';
      assert.match(hit, /none readable/);
      assert.match(hit, /has 2 installations/);
    });
});

test('a single UNREADABLE entry is app_no_installation, not a resolve', async () => {
  const fetchImpl = fakeFetch(() => ({ json: [{ id: 'not-a-number' }] }), []);
  const auth = new GithubAppAuth('app-singlebad', privateKey, undefined, fetchImpl);
  return assert.rejects(
    () => auth.getInstallationToken(1_700_000_000_000),
    (e: unknown) => e instanceof AuthError && e.code === 'app_no_installation',
  );
});

test('a discovered id is held to the same floor as a pinned one', async () => {
  // The asymmetry this closes: `parseInstallationId` refuses 0, negatives, floats and
  // unsafe integers for a PINNED value, while discovery only shape-checked `typeof ===
  // 'number'` — so each of these reached a mint URL and was then cached for the life of
  // the process. Unreachable from real GitHub; the point is that the two paths now agree.
  const cases: Array<[string, unknown]> = [
    ['zero', 0],
    ['negative', -1],
    ['float', 1.5],
    ['beyond MAX_SAFE_INTEGER', 9007199254740993],
  ];
  return Promise.all(
    cases.map(([label, id]) => {
      const log: FakeCall[] = [];
      const fetchImpl = fakeFetch(() => ({ json: [{ id }] }), log);
      const auth = new GithubAppAuth(`app-floor-${label}`, privateKey, undefined, fetchImpl);
      return assert
        .rejects(
          () => auth.getInstallationToken(1_700_000_000_000),
          (e: unknown) => e instanceof AuthError && e.code === 'app_no_installation',
          `discovered id ${label} should not resolve`,
        )
        .then(() => {
          assert.deepEqual(
            log.map((c) => new URL(c.url).pathname),
            ['/app/installations'],
            `no token should be minted for a ${label} id`,
          );
        });
    }),
  ).then(() => undefined);
});
