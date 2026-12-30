// once.ts — something that works once and not for long: a CLI's code (IDENTITY_SPEC §10.1) or a
// nonce for the attestation (§8). One object for each, so nothing can take it twice.
import type { Env } from '../env';
import { SealedObject } from './sealed';

export type OnceVerbs = {
  put(value: unknown, until: number): void;
  /** What was put, the first time and in time. After that, null. */
  take(): unknown;
};

export class OnceObject extends SealedObject<OnceVerbs> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env, 'OnceObject', ['CREATE TABLE thing (value TEXT NOT NULL, until INTEGER NOT NULL)']);
  }

  protected readonly verbs: OnceVerbs = {
    put: (value, until) => {
      this.sql.exec('INSERT INTO thing VALUES (?, ?)', JSON.stringify(value), until);
      void this.ctx.storage.setAlarm(until);
    },
    take: () => {
      const [row] = this.sql.exec<{ value: string; until: number }>('DELETE FROM thing RETURNING value, until').toArray();
      return row && row.until > Date.now() ? JSON.parse(row.value) : null;
    },
  };

  override async alarm(): Promise<void> {
    await this.wipe();
  }
}
