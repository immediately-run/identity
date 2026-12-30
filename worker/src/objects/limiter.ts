// limiter.ts — counts, one object for each thing that is limited (IDENTITY_SPEC §3.5).
import type { Env } from '../env';
import { SealedObject } from './sealed';

export type LimiterVerbs = {
  /** Count one call in the current window. */
  take(max: number, windowMs: number): { allowed: boolean; retryAfter: number };
};

export class LimiterObject extends SealedObject<LimiterVerbs> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env, 'LimiterObject', ['CREATE TABLE counter (window INTEGER PRIMARY KEY, calls INTEGER NOT NULL)']);
  }

  protected readonly verbs: LimiterVerbs = {
    take: (max, windowMs) => {
      const now = Date.now();
      const window = now - (now % windowMs);
      this.sql.exec('DELETE FROM counter WHERE window < ?', window);
      const { calls } = this.sql.exec<{ calls: number }>('INSERT INTO counter VALUES (?, 1) ON CONFLICT DO UPDATE SET calls = calls + 1 RETURNING calls', window).one();
      if (calls === 1) void this.ctx.storage.setAlarm(window + 2 * windowMs);
      return { allowed: calls <= max, retryAfter: Math.max(1, Math.ceil((window + windowMs - now) / 1000)) };
    },
  };

  override async alarm(): Promise<void> {
    await this.wipe();
  }
}
