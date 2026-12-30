// session.ts — all sessions of one user (IDENTITY_SPEC §3.2, §3.3, §7.2).
import { revokeFirebase } from '../backend';
import type { Env } from '../env';
import { type EndReason, record } from '../events';
import { POLICY } from '../policy';
import { Outbox, OUTBOX } from './outbox';
import { SealedObject } from './sealed';

const DAY_MS = 24 * 60 * 60_000;
export const IDLE_MS = 30 * DAY_MS;
export const LONGEST_MS = 90 * DAY_MS;
export const RENEW_AFTER_MS = DAY_MS;
/** So long an id still works after it was replaced, for another tab that asked at the same time. */
export const GRACE_MS = 30_000;
/** A custom token from before the end can be used for a minute after it, so Firebase is told twice. */
export const REVOKE_AGAIN_MS = 2 * 60_000;

/** The identity that signed in, which for a linked account isn't the one in the uid. */
export interface SignedInWith {
  provider: string;
  /** Null for a session from Firebase that doesn't say. */
  providerUserId: string | null;
  login: string;
}

export interface SessionInfo extends SignedInWith {
  sid: string;
  beganAt: number;
  expiresAt: number;
}

export type SessionVerbs = {
  /** `hash` is the SHA-256 of the cookie's id. The id itself never comes here. */
  open(sid: string, hash: string, by: SignedInWith): SessionInfo;
  /** The session this cookie opens, or null. An id that was replaced ends it. */
  use(sid: string, hash: string): SessionInfo | null;
  /** The same, for a new access token. With `renewed`, the browser gets the cookie with the next id. */
  renew(sid: string, hash: string, nextHash: string): { session: SessionInfo; renewed: boolean; issuedAt: number } | null;
  /** The same, for a page that may change nothing (§10.1). */
  look(sid: string, hash: string): SessionInfo | null;
  /** For a token without the cookie: the CLI's (§10.1). */
  issue(sid: string): { session: SessionInfo; issuedAt: number } | null;
  /** Open a session for somebody who signed in to Firebase at `authTime`, in seconds (§9.1). */
  migrate(sid: string, hash: string, by: SignedInWith, authTime: number): SessionInfo | null;
  status(sid: string): { live: boolean; epoch: number };
  /** Forget a session whose cookie nobody got. That is no sign-out, so no token and no Firebase session ends with it. */
  discard(sid: string): void;
  end(sid: string, reason: EndReason): void;
  endAll(reason: EndReason): void;
  /** End those that this identity opened. */
  endOpenedBy(provider: string, providerUserId: string, reason: EndReason): void;
};

type Row = {
  sid: string;
  hash: string;
  before: string | null;
  changed_at: number;
  used: number;
  provider: string;
  provider_user_id: string | null;
  login: string;
  began_at: number;
  renewed_at: number;
};

export class SessionObject extends SealedObject<SessionVerbs> {
  /** Calls to `revoke-firebase`. */
  readonly #owed: Outbox<{ uid: string }>;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env, 'SessionObject', [
      `CREATE TABLE session (
        sid TEXT PRIMARY KEY, hash TEXT NOT NULL, before TEXT, changed_at INTEGER NOT NULL, used INTEGER NOT NULL,
        provider TEXT NOT NULL, provider_user_id TEXT, login TEXT NOT NULL,
        began_at INTEGER NOT NULL, renewed_at INTEGER NOT NULL)`,
      'CREATE TABLE epoch (seconds INTEGER NOT NULL)',
      OUTBOX,
    ]);
    this.#owed = new Outbox(ctx, ({ uid }) => revokeFirebase(env, uid));
  }

  /** Every session that is here is live, unless its time is over: an ended one is deleted. */
  #find(sid: string): Row | null {
    const [row] = this.sql.exec<Row>('SELECT * FROM session WHERE sid = ?', sid).toArray();
    return row && expiryOf(row) > Date.now() ? row : null;
  }

  /** Whose id this is. Null after it ended the session, or if there was none. */
  #open(sid: string, hash: string): { row: Row; is: 'current' | 'before' } | null {
    const row = this.#find(sid);
    if (!row) return null;
    if (row.hash === hash) {
      if (!row.used) this.sql.exec('UPDATE session SET used = 1 WHERE sid = ?', sid);
      return { row, is: 'current' };
    }
    if (row.before === hash && (Date.now() - row.changed_at <= GRACE_MS || (POLICY.resendUnusedId && !row.used))) return { row, is: 'before' };
    // The cookie names this session and we made it, but its id is an old one. Somebody has a copy.
    this.#end([sid], 'old-cookie');
    return null;
  }

  get #epoch(): number {
    return this.sql.exec<{ seconds: number }>('SELECT seconds FROM epoch').toArray()[0]?.seconds ?? 0;
  }

  /** A token from the second in which a session ended counts as one from before. */
  get #issuedAt(): number {
    return Math.max(Math.floor(Date.now() / 1000), this.#epoch + 1);
  }

  #begin(sid: string, hash: string, by: SignedInWith): SessionInfo {
    const now = Date.now();
    this.sql.exec('DELETE FROM session WHERE renewed_at <= ? OR began_at <= ?', now - IDLE_MS, now - LONGEST_MS);
    const row = this.sql
      .exec<Row>(
        'INSERT INTO session (sid, hash, changed_at, used, provider, provider_user_id, login, began_at, renewed_at) VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?) RETURNING *',
        sid, hash, now, by.provider, by.providerUserId, by.login, now, now,
      )
      .one();
    return infoOf(row);
  }

  #end(sids: string[], reason: EndReason): void {
    const now = Date.now();
    const uid = this.subject();
    this.ctx.storage.transactionSync(() => {
      for (const sid of sids) this.sql.exec('DELETE FROM session WHERE sid = ?', sid);
      const epoch = Math.max(this.#epoch, Math.floor(now / 1000));
      this.sql.exec('DELETE FROM epoch');
      this.sql.exec('INSERT INTO epoch (seconds) VALUES (?)', epoch);
      this.#owed.add({ uid }, now);
      this.#owed.add({ uid }, now + REVOKE_AGAIN_MS);
    });
    void this.#owed.schedule();
    record({ kind: 'identity:sessions-ended', uid, sids, reason });
  }

  protected readonly verbs: SessionVerbs = {
    open: (sid, hash, by) => this.#begin(sid, hash, by),

    use: (sid, hash) => {
      const found = this.#open(sid, hash);
      return found && infoOf(found.row);
    },

    renew: (sid, hash, nextHash) => {
      const now = Date.now();
      const found = this.#open(sid, hash);
      if (!found) return null;
      let { row } = found;
      const renewed = found.is === 'before' || now - row.changed_at > RENEW_AFTER_MS;
      if (renewed && found.is === 'current') {
        row = this.sql.exec<Row>('UPDATE session SET before = hash, hash = ?, changed_at = ?, renewed_at = ?, used = 0 WHERE sid = ? AND hash = ? RETURNING *', nextHash, now, now, sid, hash).one();
      }
      return { session: infoOf(row), renewed, issuedAt: this.#issuedAt };
    },

    look: (sid, hash) => {
      const row = this.#find(sid);
      return row && (row.hash === hash || row.before === hash) ? infoOf(row) : null;
    },

    issue: (sid) => {
      const row = this.#find(sid);
      return row && { session: infoOf(row), issuedAt: this.#issuedAt };
    },

    // While Firebase hasn't heard that a session ended, a sign-in from before would bring it back.
    migrate: (sid, hash, by, authTime) => (authTime <= this.#epoch || this.#owed.waiting ? null : this.#begin(sid, hash, by)),

    status: (sid) => ({ live: this.#find(sid) !== null, epoch: this.#epoch }),

    end: (sid, reason) => {
      if (this.#find(sid)) this.#end([sid], reason);
    },

    discard: (sid) => void this.sql.exec('DELETE FROM session WHERE sid = ?', sid),

    // Without a session too: a Firebase session may be there, and a sign-in may be under way.
    endAll: (reason) => this.#end(this.sql.exec<{ sid: string }>('SELECT sid FROM session').toArray().map((r) => r.sid), reason),

    endOpenedBy: (provider, providerUserId, reason) =>
      this.#end(
        this.sql
          .exec<{ sid: string }>('SELECT sid FROM session WHERE provider = ? AND (provider_user_id = ? OR provider_user_id IS NULL)', provider, providerUserId)
          .toArray()
          .map((r) => r.sid),
        reason,
      ),
  };

  override async alarm(): Promise<void> {
    await this.#owed.run();
  }
}

const expiryOf = (row: Row): number => Math.min(row.renewed_at + IDLE_MS, row.began_at + LONGEST_MS);
const infoOf = (row: Row): SessionInfo => ({
  sid: row.sid,
  provider: row.provider,
  providerUserId: row.provider_user_id,
  login: row.login,
  beganAt: row.began_at,
  expiresAt: expiryOf(row),
});
