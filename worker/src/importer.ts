// importer.ts — the importer's verbs (IDENTITY_SPEC §9.2). An operator runs it, and each call also
// needs a manifest that an owner signed. Phase 9 removes this file.
import { isUid, openOwnerSigned } from '@immediately-run/edge-auth';
import { sha256 } from './cookie';
import { type Env, issuerOf } from './env';
import { record } from './events';
import { refuse } from './http';
import { directoryOf } from './objects';
import type { ImportRows, Phase } from './objects/directory';

export const IMPORTER_VERBS = ['import-identity', 'import-identity-delta', 'import-phase', 'export'] as const;
export type ImporterVerb = (typeof IMPORTER_VERBS)[number];
/** The move takes some hours. A manifest from last week is for another one. */
const MANIFEST_LIFE_S = 24 * 60 * 60;

/**
 * `{env, iss, verb, ids, sha256, time}`. The ids are every uid that the rows name, or the phase, or
 * for an export what to export. `sha256` is `digestOf` what is sent with them. So who has the
 * importer's key, or passes its calls on, can only write what the owner has seen.
 */
async function idsOf(env: Env, verb: ImporterVerb, manifest: unknown, sent: unknown): Promise<Set<string>> {
  const { document, signature } = (manifest ?? {}) as { document: string; signature: string };
  const doc = await openOwnerSigned({ document, signature }, { namespace: 'ir-manifest', ownerKeys: env.OWNER_KEYS, env: env.ENVIRONMENT, iss: issuerOf(env) });
  const age = Date.now() / 1000 - (typeof doc?.time === 'number' ? doc.time : NaN);
  if (doc?.verb !== verb || !(age <= MANIFEST_LIFE_S && age >= -30) || !Array.isArray(doc.ids) || doc.sha256 !== (await digestOf(sent))) throw refuse('forbidden');
  return new Set(doc.ids as string[]);
}

/** SHA-256 of the JSON of the rows, of the uids with data, or of `null`. tools/identity-import.mjs makes the same. */
const digestOf = (sent: unknown): Promise<string> => sha256(JSON.stringify(sent));

export async function importer(env: Env, verb: ImporterVerb, request: Record<string, unknown>): Promise<unknown> {
  record({ kind: 'identity:importer-called', verb });
  const rows = verb === 'import-identity' || verb === 'import-identity-delta' ? rowsOf(request.rows) : null;
  const ids = await idsOf(env, verb, request.manifest, rows ?? request.uidsWithData ?? null);
  const directory = directoryOf(env);
  switch (verb) {
    case 'import-identity':
    case 'import-identity-delta': {
      if (!rows || ![...rows.accounts.map((a) => a.uid), ...rows.links.flatMap((l) => [l.secondaryUid, l.primaryUid])].every((uid) => ids.has(uid))) throw refuse('forbidden');
      const report = verb === 'import-identity' ? await directory.importAll(rows) : await directory.importMissing(rows);
      if (report === 'refused') throw refuse('forbidden');
      return { ...report, conflicts: some(report.conflicts), conflictCount: report.conflicts.length };
    }
    case 'import-phase': {
      const { phase, uidsWithData } = request;
      if ((phase !== 'switched' && phase !== 'complete') || !ids.has(phase)) throw refuse('forbidden');
      // Without the list nobody has looked, and an empty one has to be said.
      if (phase === 'complete' && !(Array.isArray(uidsWithData) && uidsWithData.every(isUid))) throw refuse('forbidden');
      const now = await directory.setPhase(phase as Phase, phase === 'complete' ? (uidsWithData as string[]) : []);
      return { phase: now.phase, withoutAccount: some(now.withoutAccount), withoutAccountCount: now.withoutAccount.length, linked: some(now.linked), linkedCount: now.linked.length };
    }
    case 'export': {
      const { what, after = '' } = request;
      if ((what !== 'accounts' && what !== 'links') || typeof after !== 'string' || !ids.has(what)) throw refuse('forbidden');
      return directory.exportPage(what, after);
    }
  }
}

/** An answer has a limit, so the counts say how many there are in all. */
const some = <T>(list: T[]): T[] => list.slice(0, 500);

/** The rows, or a refusal if one of them isn't what it should be. */
function rowsOf(x: unknown): ImportRows {
  const { accounts, links } = (x ?? {}) as Record<string, unknown>;
  const isTime = (t: unknown): boolean => Number.isSafeInteger(t) && (t as number) >= 0;
  const good =
    Array.isArray(accounts) &&
    Array.isArray(links) &&
    accounts.every((a: Record<string, unknown> | null) => isUid(a?.uid) && isTime(a?.createdAtMs)) &&
    links.every((l: Record<string, unknown> | null) => isUid(l?.secondaryUid) && isUid(l?.primaryUid) && isTime(l?.createdAtMs));
  if (!good) throw refuse('forbidden');
  // Only these fields, in this order, or the digest would depend on how they were written.
  return {
    accounts: (accounts as ImportRows['accounts']).map(({ uid, createdAtMs }) => ({ uid, createdAtMs })),
    links: (links as ImportRows['links']).map(({ secondaryUid, primaryUid, createdAtMs }) => ({ secondaryUid, primaryUid, createdAtMs })),
  };
}
