// importer.test.ts — moving Firestore's accounts and links (IDENTITY_SPEC §9.2, G-ID-15).
import { reset } from 'cloudflare:test';
import { beforeEach, describe, expect, it } from 'vitest';
import { directoryOf } from '../src/objects';
import { askAs, Browser, claimsOf, DAY, doc, env, freshWorld, nowS, pass, serviceCall, serviceToken, sha256, signedByOwner, signedIn } from './lib/harness';

freshWorld();
beforeEach(() => reset());

const rows = {
  accounts: [{ uid: 'github:42', createdAtMs: 1 }, { uid: 'google:5', createdAtMs: 2 }],
  links: [{ secondaryUid: 'google:117', primaryUid: 'github:42', createdAtMs: 3 }],
};
const IDS = ['github:42', 'google:5', 'google:117'];

const manifest = async (verb: string, ids: string[], change: Record<string, unknown> = {}, sent: unknown = rows) => {
  const { tenant: _, ...rest } = doc({ verb, ids, sha256: await sha256(JSON.stringify(sent)), time: nowS(), ...change });
  return signedByOwner('ir-manifest', rest);
};
const run = async (verb: string, ids: string[], request: Record<string, unknown>) => askAs('importer', verb, 'public', { request: { ...request, manifest: await manifest(verb, ids, {}, request.rows ?? request.uidsWithData ?? null) } });
const phase = (to: string, uidsWithData?: string[]) => run('import-phase', [to], { phase: to, uidsWithData });
const imported = { accounts: 2, links: 1, conflicts: [], conflictCount: 0 };

describe('the import', () => {
  it('keeps every uid, and nobody can sign in before the switch', async () => {
    expect(await run('import-identity', IDS, { rows })).toEqual(imported);
    expect((await new Browser().signIn('google:117')).status).toBe(503);
    expect(await phase('switched')).toMatchObject({ phase: 'switched' });
    expect(claimsOf(await (await signedIn('google:117')).token()).sub).toBe('github:42');
    expect(claimsOf(await (await signedIn('google:5')).token()).sub).toBe('google:5');
    expect(await askAs('backend', 'readAccount', 'github:42')).toEqual({ exists: true, links: [{ secondaryUid: 'google:117', createdAtMs: 3 }], linkedTo: null });
  });

  it('takes only an empty directory', async () => {
    await run('import-identity', IDS, { rows });
    await expect(run('import-identity', IDS, { rows })).rejects.toThrow('403');
  });

  it('adds what is missing later, and changes nothing', async () => {
    await run('import-identity', IDS, { rows });
    const more = {
      accounts: [{ uid: 'github:42', createdAtMs: 99 }, { uid: 'github:43', createdAtMs: 4 }, { uid: 'google:117', createdAtMs: 5 }],
      links: [{ secondaryUid: 'google:117', primaryUid: 'github:43', createdAtMs: 6 }, { secondaryUid: 'google:118', primaryUid: 'github:43', createdAtMs: 7 }],
    };
    expect(await run('import-identity-delta', [...IDS, 'github:43', 'google:118'], { rows: more })).toEqual({
      accounts: 1,
      links: 1,
      conflicts: [{ uid: 'google:117', why: 'link_already_bound' }, { uid: 'google:117', why: 'linked-away' }],
      conflictCount: 2,
    });
    expect(await run('export', ['accounts'], { what: 'accounts' })).toMatchObject({ rows: [{ uid: 'github:42', createdAtMs: 1 }, { uid: 'github:43', createdAtMs: 4 }, { uid: 'google:5', createdAtMs: 2 }], phase: 'importing' });
    expect(await run('export', ['links'], { what: 'links', after: 'google:117' })).toMatchObject({ rows: [{ secondaryUid: 'google:118', primaryUid: 'github:43', createdAtMs: 7 }] });
  });

  it('G-ID-15: never brings back a link that somebody removed', async () => {
    await run('import-identity', IDS, { rows });
    await phase('switched');
    expect((await (await signedIn('github:42')).unlink('google:117')).status).toBe(200);
    await expect(run('import-identity-delta', IDS, { rows })).rejects.toThrow('403');
    expect(await run('import-identity-delta', IDS, { rows: { ...rows, links: [] } })).toMatchObject({ accounts: 0, links: 0 });
    expect(await directoryOf(env).resolve('google:117')).toEqual({ uid: 'google:117' });
  });

  it('is complete only when every uid with data has an account or is reported', async () => {
    await run('import-identity', IDS, { rows });
    await phase('switched');
    await expect(phase('complete')).rejects.toThrow('403');
    expect(await phase('complete', ['github:42', 'github:9', 'google:117'])).toEqual({ phase: 'switched', withoutAccount: ['github:9'], withoutAccountCount: 1, linked: ['google:117'], linkedCount: 1 });
    await run('import-identity-delta', ['github:9'], { rows: { accounts: [{ uid: 'github:9', createdAtMs: 1 }], links: [] } });
    expect(await phase('complete', ['github:42', 'github:9', 'google:117'])).toMatchObject({ phase: 'complete', linked: ['google:117'] });
    expect(await phase('switched')).toMatchObject({ phase: 'complete' });
    await expect(run('import-identity-delta', ['github:10'], { rows: { accounts: [{ uid: 'github:10', createdAtMs: 1 }], links: [] } })).rejects.toThrow('403');
  });

  it('takes no phase before its turn', async () => {
    expect(await phase('complete', [])).toMatchObject({ phase: 'importing' });
  });
});

describe('the manifest', () => {
  const send = async (signed: unknown, caller: 'importer' | 'backend' = 'importer') =>
    (await serviceCall((await serviceToken(caller, 'import-identity', 'public')).token, 'import-identity', { on: 'public', request: { rows, manifest: signed } })).status;

  it('has to name every uid, this verb and this environment, and be of today', async () => {
    expect(await send(undefined)).toBe(403);
    expect(await send(await manifest('import-identity', IDS.slice(1)))).toBe(403);
    expect(await send(await manifest('import-identity-delta', IDS))).toBe(403);
    expect(await send(await manifest('import-identity', IDS, { env: 'production' }))).toBe(403);
    expect(await send(await manifest('import-identity', IDS, { iss: 'https://example.com' }))).toBe(403);
    // The same uids, but another one gets the account.
    const swapped = { ...rows, links: [{ secondaryUid: 'google:5', primaryUid: 'github:42', createdAtMs: 3 }] };
    expect(await send(await manifest('import-identity', IDS, {}, swapped))).toBe(403);
    expect(await send(await manifest('import-identity', IDS, { sha256: undefined }))).toBe(403);
    const old = await manifest('import-identity', IDS);
    pass(DAY + 1_000);
    expect(await send(old)).toBe(403);
    expect(await send(await manifest('import-identity', IDS), 'backend')).toBe(403);
    expect(await send(await manifest('import-identity', IDS))).toBe(200);
  });

  it('doesn’t help rows that aren’t rows', async () => {
    for (const bad of [{ accounts: [{ uid: 'github:42' }], links: [] }, { accounts: [null], links: [] }, { accounts: [] }, null]) {
      await expect(run('import-identity', IDS, { rows: bad })).rejects.toThrow('403');
    }
  });
});
