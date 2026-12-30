# The identity Worker

It signs people in, keeps their sessions, signs their access tokens, and knows which identities
belong to which account. The specification is `IDENTITY_SPEC` in `immediately-run/specifications`,
and the section numbers in the code are its sections.

| Where | What |
|---|---|
| `src/worker.ts` | The routes under `/_identity/`, and `Internal`, which other Workers call over their binding |
| `src/signIn.ts`, `src/state.ts`, `src/providers/` | Signing in, and connecting Google Drive |
| `src/accounts.ts` | Accounts, links and handles |
| `src/services.ts` | Which service may ask what, and the signed answers |
| `src/objects/` | The Durable Objects: one for each user's sessions, one directory of accounts and links, one for each limit |
| `src/policy.ts` | Two rules that wait for the owner's answer |

Every Durable Object has one entry point, `call`, which takes only what this Worker sealed. Anything
else that RPC can reach would be open to any Worker on the account. That includes methods and getters
that TypeScript calls `protected`, so those are fields. `test/objects.test.ts` checks every class.

## Configuration

`wrangler.toml` has what isn't secret. For each environment the operator fills in `BACKEND_URL` (the
backend's own address, or `gone` once Firebase is), `CALLER_KEYS` (the public JWKs of `backend`,
`space-service`, `analysis` and `api`), and the ids of Apple's registration (`APPLE_CLIENT_ID`,
`APPLE_TEAM_ID`, `APPLE_KEY_ID`). Such a change goes into `bindings.allow.json` too.

Secrets, set by the operator:

| Secret | What |
|---|---|
| `USER_SIGNING_KEY` | A private P-256 JWK, for users' tokens |
| `SERVICE_SIGNING_KEY` | Another one, for identity's calls to services and its answers |
| `IDENTITY_CALL_KEY`, `SESSION_MAC_KEY` | 32 random bytes each, in base64url |
| `AUTH_STATE_SECRET` | The same as the backend's, until Phase 9 |
| `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | As in the backend |
| `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY`, `GITHUB_APP_INSTALLATION_ID` | As in the backend. Optional |
| `APPLE_PRIVATE_KEY` | Optional |

A new directory is in the phase `importing` and answers `unavailable`, so nobody can sign in until
the import (IR-61) has moved it on.

## Not here yet

`attest`, the CLI, roles, CI tokens, the Firebase bridge, the import and the restore: IR-53, IR-54 and
IR-58 to IR-61.
