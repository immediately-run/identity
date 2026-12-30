// objects.test.ts — nobody but this Worker gets an object to do anything (R-ID-11, G-ID-8).
import { runInDurableObject } from 'cloudflare:test';
import { macKey, sealCall } from '@immediately-run/edge-auth';
import { describe, expect, it } from 'vitest';
import * as worker from '../src/worker';
import { directoryOf, limiterOf, sessionOf } from '../src/objects';
import { env, freshWorld, pass, signedIn } from './lib/harness';

freshWorld();

const CLASSES = { SessionObject: env.SESSION, DirectoryObject: env.DIRECTORY, LimiterObject: env.LIMITER, RolesObject: env.ROLES, OnceObject: env.ONCE } as unknown as Record<string, DurableObjectNamespace>;
type Raw = Record<string, (...args: unknown[]) => Promise<unknown>>;
const stubOf = (className: string, name = 'public:x') => {
  const ns = CLASSES[className]!;
  return ns.get(ns.idFromName(name)) as unknown as Raw;
};
const seal = async (key: string, target: { className: string; object: string; method: string }, args: unknown[], now = Date.now()) => sealCall(await macKey(key), target, args, now);

describe('every object', () => {
  it('is in this test', () => {
    const exported = Object.keys(worker).filter((name) => name.endsWith('Object'));
    expect(Object.keys(CLASSES).sort()).toEqual(exported.sort());
  });

  it.each(Object.keys(CLASSES))('%s has one entry point', async (className) => {
    // RPC reaches methods and getters of the prototypes, up to the runtime's own class.
    const found = await runInDurableObject(stubOf(className) as unknown as DurableObjectStub, (object: object) => {
      const names: string[] = [];
      for (let p = Object.getPrototypeOf(object); p && p.constructor.name !== 'DurableObject' && p !== Object.prototype; p = Object.getPrototypeOf(p)) {
        names.push(...Object.getOwnPropertyNames(p));
      }
      return names;
    });
    const reserved = ['constructor', 'alarm', 'fetch'];
    expect([...new Set(found)].filter((n) => !reserved.includes(n))).toEqual(['call']);
  });

  it.each(Object.keys(CLASSES))('%s gives away nothing over RPC', async (className) => {
    for (const name of ['verbs', 'wipe', 'subject', 'sql', 'ctx', 'env', 'spend', 'alarm']) {
      await expect((async () => stubOf(className)[name]!('a', 1))(), name).rejects.toThrow();
    }
  });

  it.each(Object.keys(CLASSES))('%s refuses a call that isn’t sealed for it', async (className) => {
    const right = { className, object: 'public:x', method: 'spend' };
    const args = ['id', Date.now() + 1_000];
    const call = async (sealed: unknown, method = 'spend', name?: string) => stubOf(className, name).call!(method, sealed);
    const other = Object.keys(CLASSES).find((c) => c !== className)!;
    const good = await seal(env.IDENTITY_CALL_KEY, right, args);

    expect(await call(good)).toEqual({ ok: true, value: true });
    expect(await call(undefined)).toEqual({ ok: false });
    expect(await call({ ...good, mac: 'A'.repeat(43) })).toEqual({ ok: false });
    expect(await call(await seal('A'.repeat(43), right, args))).toEqual({ ok: false });
    expect(await call(await seal(env.IDENTITY_CALL_KEY, { ...right, className: other }, args))).toEqual({ ok: false });
    expect(await call(good, 'spend', 'public:y')).toEqual({ ok: false });
    expect(await call(good, 'endAll')).toEqual({ ok: false });
    expect(await call(await seal(env.IDENTITY_CALL_KEY, right, args, Date.now() - 31_000))).toEqual({ ok: false });
  });

  it.each(Object.keys(CLASSES))('%s refuses a sealed call for a verb it hasn’t', async (className) => {
    for (const method of ['constructor', 'toString', '__proto__', 'nothing']) {
      const sealed = await seal(env.IDENTITY_CALL_KEY, { className, object: 'public:x', method }, []);
      expect(await stubOf(className).call!(method, sealed), method).toEqual({ ok: false });
    }
  });

  it('refuses if it was reached by an id without a name', async () => {
    const stub = env.SESSION.get(env.SESSION.newUniqueId()) as unknown as Raw;
    const sealed = await seal(env.IDENTITY_CALL_KEY, { className: 'SessionObject', object: '', method: 'spend' }, ['id', Date.now() + 1_000]);
    expect(await stub.call!('spend', sealed)).toEqual({ ok: false });
  });

  it('uses an id up once', async () => {
    const until = Date.now() + 60_000;
    const directory = directoryOf(env);
    expect(await Promise.all([directory.spend('a', until), directory.spend('a', until), directory.spend('b', until)])).toEqual([true, false, true]);
  });
});

describe('the limiter', () => {
  it('counts in windows, and forgets everything when it is no longer needed', async () => {
    const limiter = limiterOf(env, 'thing');
    const answers = [];
    for (let i = 0; i < 4; i++) answers.push((await limiter.take(3, 60_000)).allowed);
    expect(answers).toEqual([true, true, true, false]);
    pass(60_000);
    expect(await limiter.take(3, 60_000)).toEqual({ allowed: true, retryAfter: 60 });
    const stub = env.LIMITER.get(env.LIMITER.idFromName('public:thing'));
    await runInDurableObject(stub as unknown as DurableObjectStub, (object) => (object as { alarm(): Promise<void> }).alarm());
    expect((await limiter.take(1, 60_000)).allowed).toBe(true);
  });
});

it('nobody’s session is in somebody else’s object', async () => {
  const browser = await signedIn('google:1');
  const sid = browser.cookie!.split('.').at(-3)!;
  expect((await sessionOf(env, 'google:1').status(sid)).live).toBe(true);
  expect((await sessionOf(env, 'google:2').status(sid)).live).toBe(false);
});
