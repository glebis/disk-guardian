# Executor attestation ceremony

Disk Guardian signs run-event pages with a local Ed25519 executor identity.
Personal Contracts verifies those pages only after an operator explicitly pins
the exact public key, executor ID, and journal ID. IPC authentication is not a
trust ceremony, and neither application automatically trusts identity material
returned over IPC.

These commands expose public material only. The Guardian identity file remains
owner-only `0600` in an owner-only, non-symlinked `0700` directory. Do not copy
`executor-identity.json`; it contains the active private key.

## First-time initialization

1. Choose and record stable identifiers. The normal executor ID is
   `guardian.local`; choose a unique journal ID such as
   `guardian-journal-<operator-generated-uuid>`.
2. In Disk Guardian, initialize once:

   ```text
   node src/cli.js executor-initialize \
     --executor-id guardian.local \
     --journal-id guardian-journal-<operator-generated-uuid> \
     --json
   ```

3. Read the identity again through the local filesystem-backed status command:

   ```text
   node src/cli.js executor-status --json
   ```

   Independently record the displayed `executorId`, `journalId`, generation,
   and active SHA-256 fingerprint. Do not substitute values returned by IPC.
4. Export only the public key, binding the export to the fingerprint you just
   confirmed:

   ```text
   node src/cli.js executor-export \
     --fingerprint sha256:<confirmed-64-lowercase-hex> > guardian-executor-public.pem
   ```

5. In Personal Contracts, check that trust is uninitialized, then pin the exact
   recorded values and public key:

   ```text
   npm run guardian:trust -- status --json
   npm run guardian:trust -- pin \
     --executor-id guardian.local \
     --journal-id guardian-journal-<operator-generated-uuid> \
     --fingerprint sha256:<confirmed-64-lowercase-hex> \
     --json < guardian-executor-public.pem
   ```

6. Re-run both status commands and compare the journal ID, active fingerprint,
   and generation exactly. Move the exported public-key file to Trash when it
   is no longer needed. Public material is not secret, but stale ceremony files
   are easy to confuse with current state.

A mismatch fails without establishing trust. An initialized registry cannot be
silently replaced by running `pin` again.

## Rotation

Rotation is deliberately staged. Guardian will not sign while its identity has
a pending key; Personal Contracts will not accept pages while its trust registry
has a pending key. This creates a fail-closed maintenance window.

1. Record both current generation values and the shared old fingerprint.
2. Stage Guardian with its exact current generation and old fingerprint.
3. Confirm the displayed pending fingerprint and export that pending public key
   using `executor-export --fingerprint`.
4. Stage Personal Contracts with its exact current generation, old fingerprint,
   new fingerprint, and the exported public key on stdin.
5. Commit Guardian using its new staged generation and both fingerprints.
6. Commit Personal Contracts using its staged trust generation and both
   fingerprints.
7. Confirm that both statuses are active, have no pending key, use the same new
   fingerprint, and report the same generation.

The commands are:

```text
node src/cli.js executor-rotation-stage \
  --generation <guardian-generation> \
  --old-fingerprint sha256:<old> --json

node src/cli.js executor-rotation-commit \
  --generation <guardian-staged-generation> \
  --old-fingerprint sha256:<old> \
  --new-fingerprint sha256:<new> --json

npm run guardian:trust -- rotation-stage \
  --generation <trust-generation> \
  --old-fingerprint sha256:<old> \
  --new-fingerprint sha256:<new> --json < guardian-executor-public.pem

npm run guardian:trust -- rotation-commit \
  --generation <trust-staged-generation> \
  --old-fingerprint sha256:<old> \
  --new-fingerprint sha256:<new> --json
```

There is currently no rotation-abort transition. Do not start a rotation unless
both applications and the operator are ready to complete it. If any expectation
fails, inspect both statuses and retry only the exact pending transition; do not
initialize a replacement registry.

## Revocation

Revoke Personal Contracts trust first so verification stops before Guardian
discards its active private key. Then revoke Guardian using each side's exact
current generation and active fingerprint:

```text
npm run guardian:trust -- revoke \
  --generation <trust-generation> \
  --fingerprint sha256:<active> --json

node src/cli.js executor-revoke \
  --generation <guardian-generation> \
  --fingerprint sha256:<active> --json
```

Revocation is fail closed and does not authorize cleanup. A revoked registry
has no active verifier or signer. Recovery requires an explicit future design;
the current CLI will not silently reinitialize revoked state.
