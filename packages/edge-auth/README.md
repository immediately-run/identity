# @immediately-run/edge-auth

The one library that checks immediately.run's tokens, for Workers and Node. It follows
[IDENTITY_SPEC §4 to §8](https://github.com/immediately-run/specifications/blob/main/content/specs/IDENTITY_SPEC.mdx).
It uses only WebCrypto and has no dependencies.

| To check | Use |
|---|---|
| a user's access token | `userVerifier` |
| a call from another service, and the user's token that comes with it | `serviceVerifier` |
| an attestation token | `attestationVerifier` |
| identity's answer to a question | `ask`, or `identityLiveness` for the two questions a verifier has |
| a document that an owner signed with an SSH key | `openOwnerSigned` |
| that a Durable Object is called by its own Worker | `openCall` |

A verifier answers `{ ok: true, … }` or one of four refusals, and `STATUS` has the HTTP status for each.
None says which check failed. If a check can't be made, the answer is `unavailable`, never yes.

```ts
const users = userVerifier({
  issuer: env.ISSUER,
  audience: 'space-service',
  keys: boundKeys(() => env.IDENTITY.getKeys(), Date.now), // or pinnedKeys(await keyRing(jwks))
  identity: identityLiveness({ caller: 'space-service', key, now: Date.now }, { keys: identityKeys, send }, () => new Budget()),
  now: Date.now,
});

const outcome = await users.verify(token);
if (!outcome.ok) return refuse(outcome);
// … decide whether outcome.token.uid may do this, then:
const refused = await useUp(outcome.token, store);
if (refused) return refuse(refused);
```

## Things to know

- **`useUp` is a second step.** Service tokens and CI tokens work once. Several places may check one
  token, but only the one that carries out the call uses it up, and only once it knows that it admits the caller.
- **Make verifiers once,** not for each request: they keep keys and answers. Pass one `Budget` through
  all steps of a call, so that they wait five seconds together and not each.
- **The set of claims is closed.** A token with a claim that this version doesn't know is refused. So
  a new claim is released here, and reaches every verifier, before identity puts it into a token.
- **The version of a signed document is the caller's job.** `openOwnerSigned` checks who signed it and for where.
  Only the object that keeps the highest accepted version can refuse an older one.
- `shown` is how somebody signed in, for display. Decide nothing by it.

## Development

`npm run verify` in the root of the repository builds the package, checks the types, and runs every
test in Node and in the Workers runtime. The tests sign their tokens with another library (`jose`).
