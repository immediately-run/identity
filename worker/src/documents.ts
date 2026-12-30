// documents.ts — what an owner's signed documents may say (IDENTITY_SPEC §7.1, §10.2). A document
// counts as a whole: with one bad row, all of it is refused.
import { isUid } from '@immediately-run/edge-auth';

export const GITHUB_ISSUER = 'https://token.actions.githubusercontent.com';

/** The uids of the operators, or null. `operator` is the only role that a person can have. */
export function operatorsIn(doc: Record<string, unknown>): string[] | null {
  const { roles } = doc;
  if (!hasOnly(doc, ['env', 'iss', 'tenant', 'version', 'roles']) || !Array.isArray(roles)) return null;
  const uids: string[] = [];
  for (const row of roles as unknown[]) {
    if (!isRow(row) || !hasOnly(row, ['uid', 'role']) || !isUid(row.uid) || row.role !== 'operator' || uids.includes(row.uid)) return null;
    uids.push(row.uid);
  }
  return uids;
}

/** One workflow that may get tokens. Every field but the first two must be the same in GitHub's token. */
export interface CiRow {
  uid: string;
  roles: ('preauth')[];
  iss: string;
  aud: string;
  /** Numbers, because somebody else can take over a name. */
  repository_id: string;
  repository_owner_id: string;
  ref: string;
  event_name: string[];
  job_workflow_ref: string;
}

const CI_FIELDS = ['uid', 'roles', 'iss', 'aud', 'repository_id', 'repository_owner_id', 'ref', 'event_name', 'job_workflow_ref'];
const CI_EVENTS = ['push', 'workflow_dispatch'];
const isNumber = (x: unknown): x is string => typeof x === 'string' && /^[1-9]\d{0,19}$/.test(x);

export function ciRowsIn(doc: Record<string, unknown>, issuer: string): CiRow[] | null {
  const { rows } = doc;
  if (!hasOnly(doc, ['env', 'iss', 'tenant', 'version', 'rows']) || !Array.isArray(rows)) return null;
  const uids = new Set<string>();
  for (const row of rows as unknown[]) {
    if (!isRow(row) || !hasOnly(row, CI_FIELDS) || !isUid(row.uid) || uids.has(row.uid)) return null;
    uids.add(row.uid);
    const { roles, event_name: events, job_workflow_ref: workflow } = row;
    if (!isListOf(roles, ['preauth']) || !isListOf(events, CI_EVENTS) || events.length === 0) return null;
    if (row.iss !== GITHUB_ISSUER || row.aud !== issuer || row.ref !== 'refs/heads/main') return null;
    if (!isNumber(row.repository_id) || !isNumber(row.repository_owner_id)) return null;
    if (typeof workflow !== 'string' || !/^[\w.-]+\/[\w.-]+\/\.github\/workflows\/[\w.-]+@refs\/heads\/main$/.test(workflow)) return null;
  }
  return rows as CiRow[];
}

const isRow = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x);
const hasOnly = (x: Record<string, unknown>, fields: readonly string[]): boolean => Object.keys(x).length === fields.length && fields.every((f) => Object.hasOwn(x, f));
const isListOf = (x: unknown, allowed: readonly string[]): x is string[] => Array.isArray(x) && new Set(x).size === x.length && x.every((v) => allowed.includes(v as string));
