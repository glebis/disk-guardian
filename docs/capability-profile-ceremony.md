# Capability profile introduction and cleanup authorization runbook

Disk Guardian executes destructive work only under a bounded, preview-bound
authorization issued by Personal Contracts and approved by a human reviewer.
This runbook covers the two operator ceremonies that make that possible:

1. **Profile introduction** — activating a new capability profile (for example
   `guardian.cleanup.trash`) in the signed profile lifecycle on both sides.
2. **Cleanup authorization** — issuing, delivering, and executing one bounded
   cleanup run against a compiled preview.

Every state-changing step except the human approval is scripted below with the
exact commands used in production. The approval click in the Personal Contracts
UI is the human boundary the system exists for; do not approve proposals
programmatically.

## Concepts

- The **compiled registry** is the ordered list of capability profiles built
  into each application. Profiles are only ever appended, never edited, so a
  stored lifecycle may be a *prefix* of the compiled registry.
- The **profile lifecycle** is a signed, generation-numbered history. A new
  generation either retires one active profile or introduces the next compiled
  profile in registry order. Personal Contracts holds the kernel state; Disk
  Guardian holds a verified replica.
- An **execution authorization** binds one contract, one exact profile
  (ID + version + digest), numeric bounds, an executor, an expiry, and — for
  cleanup — one compiled preview by reference and digest. Guardian refuses
  expired, retired, or out-of-bounds work at every gate.

## Prerequisites

- Personal Contracts dev server running on `http://localhost:8080`
  (`pnpm dev` in the `personal-contracts` checkout).
- Disk Guardian service running (`npm run service:status`).
- The issuer authority key initialized in Personal Contracts and the executor
  trust pinned per `docs/executor-attestation-ceremony.md`.
- Cleanup enabled on this Mac (`cleanupEnabled: true` in
  `~/Library/Application Support/app.disk-guardian/config.json`).

## Ceremony 1: introduce a capability profile

1. Ship the profile in both compiled registries (same ID, version, and
   digest on both sides) and deploy both services with the new code.
2. In the Personal Contracts checkout, submit the introduction proposal:

   ```text
   node --import tsx -e "
   import { submitContractProposal } from './server/contracts/repository.ts';
   const proposal = await submitContractProposal({
     kind: 'introduce_capability_profile',
     profileId: 'guardian.cleanup.trash',
     profileVersion: 1,
     expectedGeneration: <current generation>,
     rationale: '<why this profile is being activated>',
   }, 'agent:disk-guardian');
   console.log(proposal.id, proposal.status);
   "
   ```

3. The operator reviews and approves the proposal in
   `http://localhost:8080/contracts`. The review card shows the exact profile
   ID, version, digest, and expected generation. Approval applies the kernel
   command and advances the lifecycle by one generation.
4. Publish the signed lifecycle history to Guardian:

   ```text
   node --import tsx -e "
   import { publishProfileLifecycleToGuardian } from './server/contracts/profile-lifecycle-publish.ts';
   const ack = await publishProfileLifecycleToGuardian({
     publisher: '<authenticated user email>',
     acknowledgedAt: new Date().toISOString(),
   });
   console.log(ack);
   "
   ```

5. Verify the Guardian replica independently (never trust the publish call
   alone):

   ```text
   node -e "
   Promise.all([import('./src/profile-lifecycle.js'), import('./src/authority-trust.js')]).then(async ([pl, at]) => {
     const base = process.env.HOME + '/Library/Application Support/app.disk-guardian';
     const { trustedIssuers } = await at.loadAuthorityAuditKeyring({ trustPath: base + '/authority-trust.json' });
     const state = await new pl.ProfileLifecycleReplica(base + '/profile-lifecycle.json').read(trustedIssuers);
     const head = state.history[state.history.length - 1];
     console.log(head.manifest.generation, head.digest);
     console.log(head.manifest.profiles);
   });
   "
   ```

   The new profile must appear as `active` and the head digest must equal the
   acknowledgement digest from step 4.

## Ceremony 2: run a bounded cleanup

1. Compile a preview from the current diagnostic report. Selection entries
   must be candidates of the latest scan; each is re-statted at compile time:

   ```text
   node -e "
   import('./src/ipc.js').then(async (ipc) => {
     const fs = await import('node:fs');
     const base = process.env.HOME + '/Library/Application Support/app.disk-guardian';
     const token = fs.readFileSync(base + '/guardian-app.ipc-token', 'utf8').trim();
     const result = await ipc.requestGuardianStatus({
       socketPath: base + '/guardian.sock',
       type: 'create_cleanup_preview',
       requestId: 'preview-' + Date.now(),
       token,
       entries: [
         { scopeId: 'user.caches', relativePath: '<folder>' },
       ],
     });
     console.log(result.data.previewRef, result.data.previewDigest, result.data.totals);
   });
   "
   ```

2. In Personal Contracts, submit the authorization proposal. `expiresAt` may
   not exceed the profile's `maxAuthorizationLifetimeSeconds` (900 s for
   `guardian.cleanup.trash`), and the estimate plus headroom must fit
   `maxBytes`:

   ```text
   node --import tsx -e "
   import { submitContractProposal } from './server/contracts/repository.ts';
   const proposal = await submitContractProposal({
     kind: 'issue_execution_authorization',
     contractId: '<active contract whose policy allows execution.issue>',
     profileId: 'guardian.cleanup.trash',
     profileVersion: 1,
     parameters: { maxEntries: <n>, maxBytes: <estimate + 10%>, maxDurationMs: 300000 },
     executorId: 'guardian.local',
     expiresAt: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
     previewRef: '<previewRef>',
     previewDigest: '<previewDigest>',
     estimatedBytes: '<totals.estimatedBytes>',
     rationale: '<what is being cleaned and why>',
   }, 'agent:disk-guardian');
   console.log(proposal.id, proposal.status);
   "
   ```

3. The operator approves in `http://localhost:8080/contracts`. **The clock is
   running**: the authorization must be approved, delivered, and started
   before `expiresAt`, or Guardian refuses it and the proposal must be
   re-issued.
4. Deliver the signed receipt to Guardian:

   ```text
   node --import tsx -e "
   import { deliverExecutionAuthorizationToGuardian } from './server/contracts/authorization-delivery.ts';
   const result = await deliverExecutionAuthorizationToGuardian({
     authorizationId: '<authorization-...>',
     reviewer: '<authenticated user email>',
     now: new Date().toISOString(),
   });
   console.log(result.delivery);
   "
   ```

5. Start the run through the live service (single-flight; one cleanup at a
   time):

   ```text
   node -e "
   import('./src/ipc.js').then(async (ipc) => {
     const fs = await import('node:fs');
     const base = process.env.HOME + '/Library/Application Support/app.disk-guardian';
     const token = fs.readFileSync(base + '/guardian-app.ipc-token', 'utf8').trim();
     const result = await ipc.requestGuardianStatus({
       socketPath: base + '/guardian.sock',
       type: 'start_scan',
       requestId: 'run-' + Date.now(),
       token,
       authorizationId: '<authorization-...>',
     });
     console.log(result.data);
   });
   "
   ```

6. Poll `get_runs` until the run reaches a terminal status, then inspect
   `result.counts` (`trashed`, `skippedChanged`, `skippedUnreadable`,
   `skippedBound`, `failed`) and `result.stopReason`. Entries are
   re-validated at execution (file ID, device, mtime); anything that changed
   since the preview is skipped, not forced.
7. Synchronize the signed run events into Personal Contracts, which completes
   the contract:

   ```text
   node --import tsx -e "
   import { pullGuardianRunLifecycle } from './server/contracts/guardian-lifecycle-sync.ts';
   console.log(await pullGuardianRunLifecycle({ now: new Date().toISOString() }));
   "
   ```

   Expect `appliedCommands: 4` for a clean run (claim, start, progress,
   succeed) and the authorization result recorded as
   `{ reclaimedBytes: "<bytesMoved>" }`.

## Recovery and safety

- Everything trashed is recoverable with Finder's **Put Back**: the trash
  addon uses `-[NSFileManager trashItemAtURL:resultingItemURL:error:]`, the
  same API as Cmd-Delete, so original locations are recorded.
- Live applications may recreate their cache folders seconds after a run
  (observed with Chrome). The trashed original stays in Trash; the fresh
  folder is new and small. This is expected, not a failure.
- If an authorization expires before start, issue a fresh one; never extend
  `expiresAt` past the profile limit.

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Guardian run event contains an unsupported field` | Personal Contracts parser is older than Guardian's event taxonomy | Update Personal Contracts; the parser must know the `cleanup.*` event types |
| `Capability profile lifecycle generation conflict` | `expectedGeneration` is stale | Re-read the workspace and resubmit with the current generation |
| `authorization expired before claim or start` | Approval/delivery/start took longer than the authorization lifetime | Issue a fresh authorization and run the ceremony promptly |
| `selection is not a candidate of the current report` | Preview selection not in the latest scan | Run a fresh scan, then compile the preview again |
| `profile lifecycle signer is absent from authority trust history` | Replica read without trusted issuers | Read with `loadAuthorityAuditKeyring` as in ceremony 1, step 5 |
