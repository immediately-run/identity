import assert from 'node:assert/strict';
import { test } from 'node:test';
import { keyRing, serviceVerifier, signAnswer, signingKey } from '@immediately-run/edge-auth';
import { digestOf, isClean, main, planOf, readExport, run } from './identity-import.mjs';

const lines = (...rows) => rows.map((r) => JSON.stringify(r)).join('\n') + '\n';
const WHOLE = lines(
  { account: { uid: 'github:42', createdAtMs: 1 } },
  { link: { secondaryUid: 'google:7', primaryUid: 'github:42', createdAtMs: 2 } },
  { data: { uid: 'github:42' } },
  { data: { uid: 'github:9' } },
  { data: { uid: 'google:7' } },
  { end: { accounts: 1, links: 1, data: 3 } },
);

test('an export that is cut off, goes on, or has a strange line is refused', () => {
  assert.throws(() => readExport(WHOLE.split('\n').slice(0, -2).join('\n')), /not whole/);
  assert.throws(() => readExport(WHOLE.replace('"links":1', '"links":2')), /not whole/);
  assert.throws(() => readExport(WHOLE + WHOLE), /goes on/);
  assert.throws(() => readExport(lines({ other: 1 })), /none of ours/);
});

test('each step sends what it may, and its manifest names every uid', () => {
  const e = readExport(WHOLE);
  assert.deepEqual(planOf('import', e), {
    verb: 'import-identity',
    request: { rows: { accounts: [{ uid: 'github:42', createdAtMs: 1 }], links: [{ secondaryUid: 'google:7', primaryUid: 'github:42', createdAtMs: 2 }] } },
    ids: ['github:42', 'google:7'],
  });
  const accounts = planOf('accounts', e);
  assert.deepEqual(accounts.request.rows.links, []);
  assert.deepEqual(accounts.ids, ['github:42', 'github:9']);
  assert.deepEqual(planOf('switch', null).request, { phase: 'switched' });
  assert.throws(() => planOf('import', null), /needs --file/);
  assert.throws(() => planOf('constructor', e), /Usage/);
});

test('`complete` tells identity of every uid with data, also a linked one', () => {
  assert.deepEqual(planOf('complete', readExport(WHOLE)).request.uidsWithData.sort(), ['github:42', 'github:9', 'google:7']);
});

const newKey = async () => {
  const { privateKey, publicKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  return { secret: await signingKey(await crypto.subtle.exportKey('jwk', privateKey)), ring: await keyRing([await crypto.subtle.exportKey('jwk', publicKey)]) };
};

test('an export is read to its last page, and only identity’s own answers count', async () => {
  const [importer, identity, stranger] = [await newKey(), await newKey(), await newKey()];
  const uids = ['a:1', 'a:2', 'a:3'];
  const service = serviceVerifier({ callee: 'identity', pairs: { importer: { export: { on: (on) => on === 'public' } } }, keys: { importer: importer.ring }, now: Date.now });
  const send = (signer) => async (url, init) => {
    assert.equal(url, 'https://x.test/_identity/internal/v1/export');
    const { on, request } = JSON.parse(init.body);
    const outcome = await service.verify(init.headers.Authorization.slice(7), { act: 'export', on });
    assert.equal(outcome.ok, true);
    const rows = uids.filter((uid) => uid > request.after).slice(0, 2).map((uid) => ({ uid, createdAtMs: 0 }));
    return Response.json({ answer: await signAnswer({ callee: 'identity', key: signer.secret, now: Date.now }, outcome.token, { rows, phase: 'importing', seq: 0 }) });
  };
  const how = { origin: 'https://x.test', manifest: {}, key: importer.secret, identityKeys: identity.ring };
  const plan = planOf('export-accounts', null);
  assert.deepEqual((await run(plan, { ...how, send: send(identity) })).rows.map((r) => r.uid), uids);
  await assert.rejects(run(plan, { ...how, send: send(stranger) }));
  await assert.rejects(run(plan, { ...how, send: async () => Response.json({ error: 'forbidden' }, { status: 403 }) }), /403 forbidden/);
});

test('something to decide is no success', () => {
  assert.equal(isClean({ verb: 'import-identity' }, { conflictCount: 0 }), true);
  assert.equal(isClean({ verb: 'import-identity' }, { conflictCount: 1 }), false);
  assert.equal(isClean({ verb: 'import-phase', request: { phase: 'complete' } }, { phase: 'switched', linkedCount: 0 }), false);
});

test('it prints a manifest, and says how it is used', async () => {
  const said = [];
  assert.equal(await main(['manifest', 'switch', '--origin', 'https://x.test', '--env', 'staging'], (l) => said.push(l)), 0);
  const { time, ...doc } = JSON.parse(said[0]);
  assert.deepEqual(doc, { env: 'staging', iss: 'https://x.test/_identity', verb: 'import-phase', ids: ['switched'], sha256: digestOf({}) });
  assert.ok(Math.abs(time - Date.now() / 1000) < 5);
  assert.equal(await main(['run', 'switch', '--origin', 'https://x.test', '--env', 'staging'], (l) => said.push(l)), 2);
  assert.equal(await main([], (l) => said.push(l)), 2);
});
