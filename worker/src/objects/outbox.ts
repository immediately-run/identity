// outbox.ts — calls that an object owes somebody else. They are written down together with what
// caused them, and repeated until they work (IDENTITY_SPEC §7.2).

// Two runs can overlap, so the id of a call that is done must never name a later one.
export const OUTBOX = 'CREATE TABLE outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, due_at INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 0, body TEXT NOT NULL)';

const FIRST_PAUSE_MS = 5_000;
const LONGEST_PAUSE_MS = 10 * 60_000;

export class Outbox<Body> {
  constructor(
    private readonly ctx: DurableObjectState,
    private readonly send: (body: Body) => Promise<void>,
  ) {}

  /** Part of the transaction that is open, if there is one. */
  add(body: Body, dueAt: number): void {
    this.ctx.storage.sql.exec('INSERT INTO outbox (due_at, body) VALUES (?, ?)', dueAt, JSON.stringify(body));
  }

  get waiting(): boolean {
    return this.ctx.storage.sql.exec('SELECT 1 FROM outbox LIMIT 1').toArray().length > 0;
  }

  /** Set the alarm for the next call that is due. */
  async schedule(): Promise<void> {
    const { due } = this.ctx.storage.sql.exec<{ due: number | null }>('SELECT min(due_at) AS due FROM outbox').one();
    if (due !== null) await this.ctx.storage.setAlarm(Math.max(due, Date.now()));
  }

  /** Make every call that is due. What fails stays, and waits longer each time. */
  async run(): Promise<void> {
    const { sql } = this.ctx.storage;
    for (const row of sql.exec<{ id: number; tries: number; body: string }>('SELECT id, tries, body FROM outbox WHERE due_at <= ? ORDER BY due_at', Date.now()).toArray()) {
      try {
        await this.send(JSON.parse(row.body) as Body);
        sql.exec('DELETE FROM outbox WHERE id = ?', row.id);
      } catch (err) {
        console.error('a call has to be repeated', row.tries + 1, err instanceof Error ? err.message : 'unknown');
        sql.exec('UPDATE outbox SET tries = tries + 1, due_at = ? WHERE id = ?', Date.now() + Math.min(LONGEST_PAUSE_MS, FIRST_PAUSE_MS * 2 ** Math.min(row.tries, 10)), row.id);
      }
    }
    await this.schedule();
  }
}
