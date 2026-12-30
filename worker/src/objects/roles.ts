// roles.ts — the two documents that an owner signs, and the highest version of each that was ever
// accepted (IDENTITY_SPEC §7.1). The object checks the signature itself.
import { isVersion, openOwnerSigned, type OwnerSigned } from '@immediately-run/edge-auth';
import { clearOperator, revokeFirebase } from '../backend';
import { type CiRow, ciRowsIn, operatorsIn } from '../documents';
import { type Env, issuerOf, TENANT } from '../env';
import { directoryOf } from './index';
import { Outbox, OUTBOX } from './outbox';
import { SealedObject } from './sealed';

export type DocumentKind = 'ir-roles' | 'ir-ci-allowlist';

export type RolesVerbs = {
  /** The version, if the document counts from now on or did already. */
  accept(kind: DocumentKind, signed: OwnerSigned): Promise<{ version: number } | null>;
  isOperator(uid: string): boolean;
  /** Version 0 and no rows until an owner has signed something. */
  ciAllowlist(): { version: number; rows: CiRow[] };
};

type Owed = { do: 'clear-operator' | 'revoke-firebase' | 'provision'; uid: string };

export class RolesObject extends SealedObject<RolesVerbs> {
  readonly #owed: Outbox<Owed>;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env, 'RolesObject', [
      `CREATE TABLE document (kind TEXT PRIMARY KEY, version INTEGER NOT NULL, text TEXT NOT NULL);
       CREATE TABLE operator (uid TEXT PRIMARY KEY)`,
      OUTBOX,
    ]);
    this.#owed = new Outbox(ctx, async ({ do: what, uid }) => {
      if (what === 'clear-operator') return clearOperator(env, uid);
      if (what === 'revoke-firebase') return revokeFirebase(env, uid);
      const outcome = await directoryOf(env).provision(uid);
      if (outcome === 'unavailable' || outcome === 'locked') throw new Error(`provisioning is ${outcome}`);
    });
  }

  #current(kind: DocumentKind): { version: number; text: string } | null {
    return this.sql.exec<{ version: number; text: string }>('SELECT version, text FROM document WHERE kind = ?', kind).toArray()[0] ?? null;
  }

  protected readonly verbs: RolesVerbs = {
    accept: async (kind, signed) => {
      const { env } = this;
      const doc = await openOwnerSigned(signed, { namespace: kind, ownerKeys: env.OWNER_KEYS, env: env.ENVIRONMENT, iss: issuerOf(env), tenant: TENANT });
      if (!doc || !isVersion(doc.version)) return null;
      const { version } = doc;
      const operators = kind === 'ir-roles' ? operatorsIn(doc) : null;
      const rows = kind === 'ir-ci-allowlist' ? ciRowsIn(doc, issuerOf(env)) : null;
      if (!operators && !rows) return null;

      const counts = this.ctx.storage.transactionSync(() => {
        const current = this.#current(kind);
        if (current && version <= current.version) return version === current.version && signed.document === current.text;
        const now = Date.now();
        this.sql.exec('INSERT OR REPLACE INTO document VALUES (?, ?, ?)', kind, version, signed.document);
        if (operators) {
          const before = this.sql.exec<{ uid: string }>('DELETE FROM operator RETURNING uid').toArray();
          for (const uid of operators) this.sql.exec('INSERT INTO operator VALUES (?)', uid);
          // Firebase's tokens have a claim of their own for as long as they are accepted. The claim
          // goes first: a session that was opened between the two would still get it.
          for (const { uid } of before) if (!operators.includes(uid)) for (const what of ['clear-operator', 'revoke-firebase'] as const) this.#owed.add({ do: what, uid }, now);
        }
        // CI never has a session, so nobody else could make its accounts.
        for (const { uid } of rows ?? []) this.#owed.add({ do: 'provision', uid }, now);
        return true;
      });
      await this.#owed.schedule();
      return counts ? { version } : null;
    },

    isOperator: (uid) => this.sql.exec('SELECT 1 FROM operator WHERE uid = ?', uid).toArray().length > 0,

    ciAllowlist: () => {
      const current = this.#current('ir-ci-allowlist');
      return current ? { version: current.version, rows: (JSON.parse(current.text) as { rows: CiRow[] }).rows } : { version: 0, rows: [] };
    },
  };

  override async alarm(): Promise<void> {
    await this.#owed.run();
  }
}
