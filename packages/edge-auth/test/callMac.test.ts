import { describe, expect, it } from 'vitest';
import { isMacOf, macKey, macOf, openCall, randomId, sealCall } from '../src/index.js';
import { T0 } from './helpers.js';

describe('a call to an object', async () => {
  const key = await macKey(randomId(32));
  const to = { className: 'Session', object: 'public:github:42', method: 'renew' };

  it('brings its arguments', async () => {
    const call = await sealCall(key, to, ['a', { b: [1, null] }], T0);
    expect(await openCall(key, to, call, T0)).toEqual(['a', { b: [1, null] }]);
    expect(await openCall(key, to, call, T0 + 30_000)).not.toBeNull();
  });

  it('is refused when anything in it differs', async () => {
    const call = await sealCall(key, to, ['a'], T0);
    for (const other of [{ className: 'Directory' }, { object: 'public:github:4' }, { method: 'open' }]) expect(await openCall(key, { ...to, ...other }, call, T0)).toBeNull();
    for (const other of [{ at: T0 + 1 }, { args: '["b"]' }, { mac: undefined }, { mac: '' }, { mac: `${call.mac}A` }, { at: undefined }]) expect(await openCall(key, to, { ...call, ...other }, T0)).toBeNull();
    for (const nothing of [undefined, null, 'x', {}]) expect(await openCall(key, to, nothing, T0)).toBeNull();
    expect(await openCall(await macKey(randomId(32)), to, call, T0)).toBeNull();
    expect(await openCall(key, to, call, T0 + 30_001)).toBeNull();
    expect(await openCall(key, to, call, T0 - 5_001)).toBeNull();
  });

  it('keeps the parts and the purposes of a MAC apart', async () => {
    const mac = await macOf(key, 'one', ['ab', 'c']);
    expect(await isMacOf(key, 'one', ['ab', 'c'], mac)).toBe(true);
    expect(await isMacOf(key, 'one', ['a', 'bc'], mac)).toBe(false);
    expect(await isMacOf(key, 'two', ['ab', 'c'], mac)).toBe(false);
    expect(await isMacOf(key, 'one', ['ab', 'c'], 'not base64!')).toBe(false);
  });

  it('needs a long key', async () => {
    await expect(macKey(randomId(31))).rejects.toThrow('32 bytes');
    await expect(macKey('')).rejects.toThrow('32 bytes');
  });
});
