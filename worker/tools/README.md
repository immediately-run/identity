# Moving the accounts and links to identity

`identity-import.mjs` sends what the backend's `identityExportCli` wrote. Every step needs a manifest
that an owner signed on the same day. Build the library first: `npm ci && npm run build` at the root.

1. Stop linking and unlinking in the backend. Export.
2. `import`, then export again and run `delta`, until `delta` adds nothing.
3. `export-accounts` and `export-links`, and compare them with the backend's export.
4. `switch`. From here on identity is the writer. Release the backend that passes the old routes on.
5. Export again and run `accounts`, until it adds nothing.
6. After Phase 6: export again, `accounts`, then `complete`.

For each step:

```sh
node tools/identity-import.mjs manifest import --origin https://staging.immediately.run --env staging --file export.jsonl > import.json
ssh-keygen -Y sign -n ir-manifest -f <owner's key> import.json
node tools/identity-import.mjs run import --origin https://staging.immediately.run --env staging --file export.jsonl \
  --manifest import.json --key importer.jwk --identity-key identity-service.pub.jwk
```

It exits with 0 if all is well, 1 if there is something to look at, and 2 if it was called wrongly. Identity
writes nothing for a row in `conflicts`, and `linked` lists uids with data that are linked to another one.
The owner decides about both.
