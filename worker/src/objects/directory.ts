// directory.ts — the accounts, and which identity belongs to which uid (IDENTITY_SPEC §3.6, §9.2,
// GOOGLE_IDENTITY_AND_DRIVE_SPEC §3). One object for each tenant, so a link is unique by itself.
import { macOf, randomId } from '@immediately-run/edge-auth';
import type { Env } from '../env';
import { record, type SecurityEvent } from '../events';
import { sessionOf } from './index';
import { Outbox, OUTBOX } from './outbox';
import { callKey, SealedObject } from './sealed';

export const LOCK_MS = 60_000;
/** GitHub gives our App 5,000 questions an hour. Nobody may use them all up. */
export const LOOKUPS_PER_HOUR = 4_000;
export const LOOKUPS_PER_USER_PER_HOUR = 200;

/**
 * Who writes the accounts and links (§9.2). `importing`: the backend does, and nothing here can be
 * relied on yet. `switched`: identity does. `complete`: Firestore has nothing left that counts.
 */
export type Phase = 'importing' | 'switched' | 'complete';
const PHASES: readonly Phase[] = ['importing', 'switched', 'complete'];

/** `unavailable` in the phase `importing`: an empty directory would say that nobody has linked anything. */
type OrUnavailable<T> = T | 'unavailable';

export interface Account {
  exists: boolean;
  /** The identities that are linked to it. */
  links: { secondaryUid: string; createdAtMs: number }[];
  /** Set if the uid is itself linked to this one. */
  linkedTo: string | null;
}

export type LinkRefusal = 'invalid_link' | 'link_in_progress' | 'link_conflict' | 'link_already_bound' | 'linked-away' | 'lock-lost';

export type DirectoryVerbs = {
  /** The uid that this identity signs in to. */
  resolve(identity: string): OrUnavailable<{ uid: string }>;
  readAccount(uid: string): OrUnavailable<Account>;
  /** Say that this uid has data. */
  provision(uid: string): Promise<OrUnavailable<'created' | 'exists' | 'locked' | 'linked-away'>>;
  /** Step 2 of a link: keep `provision` away from the second identity. `linked` if there is nothing left to do. */
  lock(secondary: string, primary: string): OrUnavailable<{ lock: string; askFirestore: boolean } | 'linked' | LinkRefusal>;
  unlock(secondary: string, lock: string): void;
  /** Steps 4 and 5. */
  link(secondary: string, primary: string, lock: string): Promise<OrUnavailable<'linked' | LinkRefusal>>;
  unlink(secondary: string, primary: string): Promise<OrUnavailable<'unlinked' | 'not_linked'>>;
  /** Count one question about a handle. */
  takeLookup(uid: string): { allowed: boolean; retryAfter: number };
  /** Move on to a later phase. False if that would be a step back. */
  setPhase(phase: Phase): boolean;
};

type Change = Extract<SecurityEvent, { kind: 'identity:directory-changed' }>['change'];
type Made = { change: Change; uid: string; other: string | null; seq: number; at: number };
type Order = { uid: string; end: 'all' } | { uid: string; end: 'openedBy'; identity: string };

const HOUR_MS = 60 * 60_000;

export class DirectoryObject extends SealedObject<DirectoryVerbs> {
  /** Sessions that a link or an unlink ends, in the objects that hold them. */
  readonly #orders: Outbox<Order>;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env, 'DirectoryObject', [
      `CREATE TABLE account (uid TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
       CREATE TABLE link (secondary TEXT PRIMARY KEY, primary_uid TEXT NOT NULL, created_at INTEGER NOT NULL);
       CREATE INDEX link_by_primary ON link (primary_uid);
       CREATE TABLE lock (secondary TEXT PRIMARY KEY, token TEXT NOT NULL, expires_at INTEGER NOT NULL);
       CREATE TABLE lookup (uid TEXT NOT NULL, hour INTEGER NOT NULL, calls INTEGER NOT NULL, PRIMARY KEY (uid, hour));
       CREATE TABLE state (one INTEGER PRIMARY KEY CHECK (one = 1), phase TEXT NOT NULL, seq INTEGER NOT NULL);
       INSERT INTO state VALUES (1, 'importing', 0)`,
      OUTBOX,
    ]);
    this.#orders = new Outbox(ctx, async (order) => {
      const session = sessionOf(env, order.uid);
      if (order.end === 'all') return session.endAll('linked');
      const [provider, id] = split(order.identity);
      return session.endOpenedBy(provider, id, 'unlinked');
    });
  }

  get #phase(): Phase {
    return this.sql.exec<{ phase: Phase }>('SELECT phase FROM state').one().phase;
  }

  #linkedTo(uid: string): string | null {
    return this.sql.exec<{ primary_uid: string }>('SELECT primary_uid FROM link WHERE secondary = ?', uid).toArray()[0]?.primary_uid ?? null;
  }

  #has(query: string, ...args: SqlStorageValue[]): boolean {
    return this.sql.exec(query, ...args).toArray().length > 0;
  }

  #lockIsLive(secondary: string): boolean {
    return this.#has('SELECT 1 FROM lock WHERE secondary = ? AND expires_at > ?', secondary, Date.now());
  }

  /** Why these two can't be linked, or null. `linked` if they are already. */
  #refusal(secondary: string, primary: string): 'linked' | LinkRefusal | null {
    if (secondary === primary) return 'invalid_link';
    if (this.#linkedTo(primary)) return 'linked-away';
    const already = this.#linkedTo(secondary);
    if (already) return already === primary ? 'linked' : 'link_already_bound';
    // Somebody's data would be stranded, or a chain would form.
    if (this.#has('SELECT 1 FROM account WHERE uid = ?', secondary) || this.#has('SELECT 1 FROM link WHERE primary_uid = ?', secondary)) return 'link_conflict';
    return null;
  }

  /** Inside the transaction of the change, so that the numbers have no gaps. */
  #change(change: Change, uid: string, other: string | null): Made {
    const { seq } = this.sql.exec<{ seq: number }>('UPDATE state SET seq = seq + 1 RETURNING seq').one();
    return { change, uid, other, seq, at: Date.now() };
  }

  async #recordChange(made: Made): Promise<void> {
    const mac = await macOf(await callKey(this.env), 'ir-directory-change-v1', [made.seq, made.change, made.uid, made.other ?? '', made.at]);
    record({ kind: 'identity:directory-changed', ...made, mac });
  }

  protected readonly verbs: DirectoryVerbs = {
    resolve: (identity) => (this.#phase === 'importing' ? 'unavailable' : { uid: this.#linkedTo(identity) ?? identity }),

    readAccount: (uid) => {
      if (this.#phase === 'importing') return 'unavailable';
      return {
        exists: this.#has('SELECT 1 FROM account WHERE uid = ?', uid),
        links: this.sql
          .exec<{ secondary: string; created_at: number }>('SELECT secondary, created_at FROM link WHERE primary_uid = ? ORDER BY created_at, secondary', uid)
          .toArray()
          .map((r) => ({ secondaryUid: r.secondary, createdAtMs: r.created_at })),
        linkedTo: this.#linkedTo(uid),
      };
    },

    provision: async (uid) => {
      if (this.#phase === 'importing') return 'unavailable';
      const made = this.ctx.storage.transactionSync(() => {
        if (this.#linkedTo(uid)) return 'linked-away';
        if (this.#has('SELECT 1 FROM account WHERE uid = ?', uid)) return 'exists';
        if (this.#lockIsLive(uid)) return 'locked';
        this.sql.exec('INSERT INTO account VALUES (?, ?)', uid, Date.now());
        return this.#change('account-created', uid, null);
      });
      if (typeof made === 'string') return made;
      await this.#recordChange(made);
      return 'created';
    },

    lock: (secondary, primary) => {
      const phase = this.#phase;
      if (phase === 'importing') return 'unavailable';
      return this.ctx.storage.transactionSync(() => {
        const refusal = this.#refusal(secondary, primary);
        if (refusal) return refusal;
        if (this.#lockIsLive(secondary)) return 'link_in_progress';
        const lock = randomId();
        this.sql.exec('INSERT OR REPLACE INTO lock VALUES (?, ?, ?)', secondary, lock, Date.now() + LOCK_MS);
        return { lock, askFirestore: phase !== 'complete' };
      });
    },

    unlock: (secondary, lock) => {
      this.sql.exec('DELETE FROM lock WHERE secondary = ? AND token = ?', secondary, lock);
    },

    link: async (secondary, primary, lock) => {
      if (this.#phase === 'importing') return 'unavailable';
      const made = this.ctx.storage.transactionSync(() => {
        const refusal = this.#refusal(secondary, primary);
        if (refusal) return refusal;
        // Without our lock, the second identity may have got data while Firestore was asked.
        if (!this.#has('SELECT 1 FROM lock WHERE secondary = ? AND token = ? AND expires_at > ?', secondary, lock, Date.now())) return 'lock-lost';
        this.sql.exec('INSERT INTO link VALUES (?, ?, ?)', secondary, primary, Date.now());
        this.sql.exec('DELETE FROM lock WHERE secondary = ?', secondary);
        this.#orders.add({ uid: secondary, end: 'all' }, Date.now());
        return this.#change('linked', primary, secondary);
      });
      if (typeof made === 'string') return made;
      await this.#recordChange(made);
      await this.#orders.run();
      return 'linked';
    },

    unlink: async (secondary, primary) => {
      if (this.#phase === 'importing') return 'unavailable';
      const made = this.ctx.storage.transactionSync(() => {
        // Whether it is linked to somebody else is nobody's business, so that is `not_linked` too.
        if (this.#linkedTo(secondary) !== primary) return null;
        this.sql.exec('DELETE FROM link WHERE secondary = ?', secondary);
        this.#orders.add({ uid: primary, end: 'openedBy', identity: secondary }, Date.now());
        return this.#change('unlinked', primary, secondary);
      });
      if (!made) return 'not_linked';
      await this.#recordChange(made);
      await this.#orders.run();
      return 'unlinked';
    },

    takeLookup: (uid) => {
      const hour = Math.floor(Date.now() / HOUR_MS);
      const retryAfter = Math.ceil(((hour + 1) * HOUR_MS - Date.now()) / 1000);
      this.sql.exec('DELETE FROM lookup WHERE hour < ?', hour);
      const calls = (who: string) => this.sql.exec<{ calls: number }>('SELECT calls FROM lookup WHERE uid = ? AND hour = ?', who, hour).toArray()[0]?.calls ?? 0;
      if (calls(uid) >= LOOKUPS_PER_USER_PER_HOUR || calls('') >= LOOKUPS_PER_HOUR) return { allowed: false, retryAfter };
      for (const who of [uid, '']) this.sql.exec('INSERT INTO lookup VALUES (?, ?, 1) ON CONFLICT DO UPDATE SET calls = calls + 1', who, hour);
      return { allowed: true, retryAfter: 0 };
    },

    setPhase: (phase) => {
      const [from, to] = [PHASES.indexOf(this.#phase), PHASES.indexOf(phase)];
      if (to < from) return false;
      this.sql.exec('UPDATE state SET phase = ?', phase);
      return true;
    },
  };

  override async alarm(): Promise<void> {
    await this.#orders.run();
  }
}

/** `provider:id`. The id may hold a colon, the provider can't. */
export function split(identity: string): [provider: string, id: string] {
  const at = identity.indexOf(':');
  return [identity.slice(0, at), identity.slice(at + 1)];
}
