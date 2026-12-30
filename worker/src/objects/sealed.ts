// sealed.ts — the base of every Durable Object of identity (R-ID-11). Any Worker on the account
// can bind these classes and call them, so there is one entry point, `call`, and it takes only
// what this Worker sealed with IDENTITY_CALL_KEY.
import { DurableObject } from 'cloudflare:workers';
import { type MacKey, macKey, openCall, sealCall, type SealedCall } from '@immediately-run/edge-auth';
import type { Env } from '../env';

/** What a class does. Arguments and answers are JSON: `null`, never `undefined`. */
export type Verbs = Record<string, (...args: any[]) => unknown>;
export type Answer = { ok: true; value: unknown } | { ok: false };

/** Every class has this one. */
export interface CommonVerbs {
  /** Use a service token up (IDENTITY_SPEC §6.3 row 13). True for the first use. */
  spend(id: string, keepUntil: number): boolean;
}

const keys = new Map<string, Promise<MacKey>>();
export function callKey(env: Env): Promise<MacKey> {
  let key = keys.get(env.IDENTITY_CALL_KEY);
  if (!key) {
    key = macKey(env.IDENTITY_CALL_KEY);
    keys.set(env.IDENTITY_CALL_KEY, key);
  }
  return key;
}

const COMMON = `
  CREATE TABLE self (one INTEGER PRIMARY KEY CHECK (one = 1), name TEXT NOT NULL);
  CREATE TABLE spent (id TEXT PRIMARY KEY, keep_until INTEGER NOT NULL)`;

export abstract class SealedObject<V extends Verbs> extends DurableObject<Env> {
  /**
   * The verbs are in a field, and not methods: RPC reaches every method of a class, also one that
   * TypeScript calls private, but no field.
   */
  protected abstract readonly verbs: V;
  protected readonly sql: SqlStorage;
  readonly #className: string;
  readonly #migrations: readonly string[];
  #empty = false;

  constructor(ctx: DurableObjectState, env: Env, className: string, migrations: readonly string[]) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.#className = className;
    this.#migrations = [COMMON, ...migrations];
    migrate(ctx, this.#migrations);
  }

  /**
   * What `idFromName` got. One that was reached by a bare id has none and refuses everything. The
   * name is kept, because an instance that an alarm has started may not know it.
   */
  get #name(): string | null {
    const name = this.ctx.id.name;
    if (name) return name;
    return this.sql.exec<{ name: string }>('SELECT name FROM self').toArray()[0]?.name ?? null;
  }

  // These two are fields for the same reason as `verbs`: as methods, anybody could call them.

  /** The name without the tenant. */
  protected readonly subject = (): string => (this.#name ?? '').replace(/^[^:]*:/, '');

  /** Delete everything, for an object that nobody may ever ask again. */
  protected readonly wipe = async (): Promise<void> => {
    await this.ctx.storage.deleteAll();
    this.#empty = true;
  };

  async call(method: string, sealed: SealedCall): Promise<Answer> {
    if (this.#empty) {
      migrate(this.ctx, this.#migrations);
      this.#empty = false;
    }
    const object = this.#name;
    if (!object) return { ok: false };
    const args = await openCall(await callKey(this.env), { className: this.#className, object, method }, sealed, Date.now());
    if (!args) return { ok: false };
    this.sql.exec('INSERT OR IGNORE INTO self (one, name) VALUES (1, ?)', object);
    if (method === 'spend') return { ok: true, value: this.#spend(args[0] as string, args[1] as number) };
    const verb = Object.hasOwn(this.verbs, method) ? this.verbs[method] : undefined;
    if (!verb) return { ok: false };
    return { ok: true, value: (await verb(...args)) ?? null };
  }

  #spend(id: string, keepUntil: number): boolean {
    this.sql.exec('DELETE FROM spent WHERE keep_until <= ?', Date.now());
    return this.sql.exec('INSERT OR IGNORE INTO spent (id, keep_until) VALUES (?, ?)', id, keepUntil).rowsWritten > 0;
  }
}

/** Run the migrations that this object hasn't had. The list only grows, and no entry in it changes. */
function migrate(ctx: DurableObjectState, migrations: readonly string[]): void {
  ctx.storage.transactionSync(() => {
    const { sql } = ctx.storage;
    sql.exec('CREATE TABLE IF NOT EXISTS schema (version INTEGER NOT NULL)');
    const [row] = sql.exec<{ version: number }>('SELECT version FROM schema').toArray();
    const done = row?.version ?? 0;
    if (done >= migrations.length) return;
    for (const text of migrations.slice(done)) sql.exec(text);
    sql.exec('DELETE FROM schema');
    sql.exec('INSERT INTO schema (version) VALUES (?)', migrations.length);
  });
}

export type Remote<V extends Verbs> = { [M in keyof V]: (...args: Parameters<V[M]>) => Promise<Awaited<ReturnType<V[M]>>> };

/** The one way to reach an object. It throws if the object doesn't answer. */
export function remote<V extends Verbs>(env: Env, className: string, namespace: unknown, object: string): Remote<V & CommonVerbs> {
  // An id made without the jurisdiction would open an empty twin outside the EU.
  const all = namespace as DurableObjectNamespace;
  const home = env.JURISDICTION ? all.jurisdiction(env.JURISDICTION) : all;
  const stub = home.get(home.idFromName(object)) as unknown as { call(method: string, sealed: SealedCall): Promise<Answer> };
  return new Proxy({} as Remote<V & CommonVerbs>, {
    get(_, method) {
      // Not a promise, though `await` asks.
      if (typeof method !== 'string' || method === 'then') return undefined;
      return async (...args: unknown[]) => {
        const answer = await stub.call(method, await sealCall(await callKey(env), { className, object, method }, args, Date.now()));
        if (!answer.ok) throw new Error(`${className}.${method} refused the call`);
        return answer.value;
      };
    },
  });
}
