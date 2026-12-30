# The identity Worker

It signs people in, keeps their sessions, signs their access tokens, and knows which identities
belong to which account. The specification is `IDENTITY_SPEC` in `immediately-run/specifications`,
and the section numbers in the code are its sections.

| Where | What |
|---|---|
| `src/worker.ts` | The routes under `/_identity/`, and `Internal`, which other Workers call over their binding |
| `src/signIn.ts`, `src/state.ts`, `src/providers/` | Signing in, and connecting Google Drive |
| `src/accounts.ts` | Accounts, links and handles |
| `src/cli.ts`, `src/ci.ts` | Tokens for a program on the user's computer, and for a workflow of GitHub Actions |
| `src/admin.ts`, `src/documents.ts` | What only an owner may do: roles, the CI allowlist, ending somebody's sessions |
| `src/attest.ts` | The sign that a real browser runs the page |
| `src/importer.ts` | The move from Firestore. Phase 9 removes it |
| `src/services.ts` | Which service may ask what, and the signed answers |
| `src/objects/` | The Durable Objects: one for each user's sessions, one directory of accounts and links, one with the owner's documents, one for each code or nonce, one for each limit |
| `src/policy.ts` | Two rules that wait for the owner's answer |

Every Durable Object has one entry point, `call`, which takes only what this Worker sealed. Anything
else that RPC can reach would be open to any Worker on the account. That includes methods and getters
that TypeScript calls `protected`, so those are fields. `test/objects.test.ts` checks every class.

## Configuration

`wrangler.toml` has what isn't secret. For each environment the operator fills in `BACKEND_URL` (the
backend's own address, or `gone` once Firebase is), `CALLER_KEYS` (the public JWKs of `backend`,
`space-service`, `analysis`, `api` and, during the move, `importer`), `OWNER_KEYS` (the owners' OpenSSH
public key lines), `ACCESS` (the Access application in front of `/_identity/admin/*`: its issuer, audience,
the owners' e-mail addresses and its public keys as JWKs), `KIOSK_ORIGINS` (where attestations also work), `ATTEST_HOSTNAME` (the page that runs
Turnstile), and the ids of Apple's registration (`APPLE_CLIENT_ID`,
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
| `TURNSTILE_SECRET` | Of the widget on the attestation page |

A new directory is in the phase `importing` and answers `unavailable`, so nobody can sign in until
the import (IR-61) has moved it on.

Access changes its keys about every six weeks. Until `ACCESS` has the new ones, the admin route refuses
everything, so the operator's daily check has to compare them.

## What an owner signs

`ssh-keygen -Y sign -n <namespace> -f <key> <file>` makes the signature. The body of the request is
`{"document": "<the file's text>", "signature": "<the .sig file's text>"}`. Every document has `env`, `iss`
and `tenant` of this deployment.

| `POST /_identity/admin/v1/` | Namespace | Besides those three |
|---|---|---|
| `roles` | `ir-roles` | `version`, `roles: [{uid, role: "operator"}]` |
| `ci-allowlist` | `ir-ci-allowlist` | `version`, `rows` with the fields of `src/documents.ts` |
| `end-sessions` | `ir-end-sessions` | `time` (seconds, at most five minutes ago), `uid`, `unlink: []` |

A manifest for the importer (`ir-manifest`) has `env`, `iss`, `verb`, `ids`, `sha256` (of the JSON of the rows, of the uids with data, or of `null`) and `time`, no `tenant`, and works for a day.
`ids` are all the uids in the rows, or the phase, or for an export `accounts` or `links`.

## Not here yet

`markNewUser` (Phase 6), and `backupExport` and `restoreFromBackup`.
