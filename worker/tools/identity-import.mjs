#!/usr/bin/env node
// identity-import.mjs — moves Firestore's accounts and links to identity (IDENTITY_SPEC §9.2). An
// operator runs it on their own machine, with the file from the backend's identityExportCli.
// tools/README.md has the steps. Phase 9 removes it.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { createHash } from 'node:crypto';
import { ask, Budget, keyRing, signingKey } from '@immediately-run/edge-auth';

const TENANT = 'public';
const WAIT_MS = 60_000;

const USAGE = `Usage: node tools/identity-import.mjs <command> --origin <https://…> --env <staging|production> …
  manifest <import|delta|accounts|switch|complete|export-accounts|export-links> [--file <export>]
           print the document that an owner has to sign with ssh-keygen -Y sign -n ir-manifest
  run      <the same>  [--file <export>] --manifest <document> (its signature is in <document>.sig)
           --key <importer's private JWK> --identity-key <identity's public service JWK>`;

class UsageError extends Error {}

/** What each step sends, and the ids that its manifest has to name. */
const STEPS = {
  import: { verb: 'import-identity', rows: (e) => e, needsFile: true },
  delta: { verb: 'import-identity-delta', rows: (e) => e, needsFile: true },
  // After the switch only accounts may be added, or an old row could bring an unlinked identity back.
  accounts: { verb: 'import-identity-delta', rows: (e) => ({ accounts: withData(e), links: [] }), needsFile: true },
  switch: { verb: 'import-phase', request: () => ({ phase: 'switched' }), ids: ['switched'] },
  complete: { verb: 'import-phase', request: (e) => ({ phase: 'complete', uidsWithData: [...new Set([...e.accounts.map((a) => a.uid), ...e.data])] }), ids: ['complete'], needsFile: true },
  'export-accounts': { verb: 'export', request: () => ({ what: 'accounts' }), ids: ['accounts'] },
  'export-links': { verb: 'export', request: () => ({ what: 'links' }), ids: ['links'] },
};

/** Every account, and one for every uid that has data without one (§9.2). A linked uid gets none: `complete` reports it. */
function withData({ accounts, links, data }) {
  const linked = new Set(links.map((l) => l.secondaryUid));
  const has = new Set(accounts.map((a) => a.uid));
  return [...accounts, ...data.filter((uid) => !has.has(uid) && !linked.has(uid)).map((uid) => ({ uid, createdAtMs: 0 }))];
}

/** The backend's export: JSON lines, with the counts in the last one. */
export function readExport(text) {
  const found = { accounts: [], links: [], data: [] };
  let end = null;
  for (const line of text.split('\n')) {
    if (line === '') continue;
    if (end) throw new Error('the export goes on after its last line');
    const row = JSON.parse(line);
    if (row.account) found.accounts.push({ uid: row.account.uid, createdAtMs: row.account.createdAtMs });
    else if (row.link) found.links.push({ secondaryUid: row.link.secondaryUid, primaryUid: row.link.primaryUid, createdAtMs: row.link.createdAtMs });
    else if (row.data) found.data.push(row.data.uid);
    else if (row.end) end = row.end;
    else throw new Error('the export has a line that is none of ours');
  }
  if (!end || ['accounts', 'links', 'data'].some((what) => end[what] !== found[what].length)) throw new Error('the export is not whole');
  return found;
}

/** `{verb, request, ids}` of a step. */
export function planOf(name, exported) {
  const step = Object.hasOwn(STEPS, name) ? STEPS[name] : null;
  if (!step) throw new UsageError(USAGE);
  if (step.needsFile && !exported) throw new UsageError(`${name} needs --file`);
  if (step.request) return { verb: step.verb, request: step.request(exported), ids: step.ids };
  const { accounts, links } = step.rows(exported);
  const ids = [...new Set([...accounts.map((a) => a.uid), ...links.flatMap((l) => [l.secondaryUid, l.primaryUid])])];
  return { verb: step.verb, request: { rows: { accounts, links } }, ids };
}

/** What identity compares the manifest with: the rows, or for `complete` the uids with data. */
export const digestOf = ({ rows, uidsWithData }) => createHash('sha256').update(JSON.stringify(rows ?? uidsWithData ?? null)).digest('base64url');

/** Send a step and return identity's signed answer. An export is asked for page after page. */
export async function run(plan, { origin, manifest, key, identityKeys, now = () => Date.now(), send = fetch }) {
  const self = { caller: 'importer', key, now };
  const once = (request) =>
    ask(
      self,
      {
        keys: identityKeys,
        async send(token) {
          const response = await send(`${origin}/_identity/internal/v1/${plan.verb}`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
            body: JSON.stringify({ on: TENANT, request: { ...request, manifest } }),
            redirect: 'error',
          });
          const body = await response.json();
          if (!response.ok) throw new Error(`identity refused: ${response.status} ${body.error}`);
          return body.answer;
        },
      },
      { callee: 'identity', act: plan.verb, on: TENANT },
      new Budget(WAIT_MS),
    );
  if (plan.verb !== 'export') return once(plan.request);
  const rows = [];
  for (let after = ''; ; ) {
    const page = await once({ ...plan.request, after });
    rows.push(...page.rows);
    if (page.rows.length === 0) return { ...page, rows };
    const last = page.rows.at(-1);
    after = last.uid ?? last.secondaryUid;
  }
}

/** Whether nothing is left for a person to decide. */
export const isClean = (plan, answer) =>
  plan.verb === 'export' || (plan.verb === 'import-phase' ? answer.phase === plan.request.phase && answer.linkedCount === 0 : answer.conflictCount === 0);

export async function main(argv, log = console.log) {
  try {
    const text = { type: 'string' };
    let parsed;
    try {
      parsed = parseArgs({ args: argv, allowPositionals: true, options: { origin: text, env: text, file: text, manifest: text, key: text, 'identity-key': text } });
    } catch (error) {
      throw new UsageError(`${error.message}\n${USAGE}`);
    }
    const { values, positionals } = parsed;
    const [command, step, ...rest] = positionals;
    if (!['manifest', 'run'].includes(command) || !step || rest.length > 0 || !values.origin || !values.env) throw new UsageError(USAGE);
    const plan = planOf(step, values.file ? readExport(readFileSync(values.file, 'utf8')) : null);
    if (command === 'manifest') {
      log(JSON.stringify({ env: values.env, iss: `${values.origin}/_identity`, verb: plan.verb, ids: plan.ids, sha256: digestOf(plan.request), time: Math.floor(Date.now() / 1000) }));
      return 0;
    }
    if (!values.manifest || !values.key || !values['identity-key']) throw new UsageError(USAGE);
    const answer = await run(plan, {
      origin: values.origin,
      manifest: { document: readFileSync(values.manifest, 'utf8'), signature: readFileSync(`${values.manifest}.sig`, 'utf8') },
      key: await signingKey(JSON.parse(readFileSync(values.key, 'utf8'))),
      identityKeys: await keyRing([JSON.parse(readFileSync(values['identity-key'], 'utf8'))]),
    });
    log(JSON.stringify(answer, null, 2));
    return isClean(plan, answer) ? 0 : 1;
  } catch (error) {
    log(error.message);
    return error instanceof UsageError ? 2 : 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exitCode = await main(process.argv.slice(2));
