# Disk Guardian Destructive-Readiness Specification

**Status:** Draft 0.1
**Scope:** Phase 4 of `docs/product-spec.md` §15
**Platform:** macOS
**Execution model:** current user only; no root helper; no subprocess
**Language:** English

## 1. Purpose and standing

`docs/product-spec.md` §1 states that the initial product is read-only and that
cleanup execution remains unavailable until a separate destructive-readiness
specification and approval flow are complete. This document is that
specification. It defines the design that any cleanup implementation must
satisfy. It does not authorize implementation, and its existence does not enable
any cleanup adapter.

Product-spec §15 Phase 4 requires coverage of nine subjects. They map to
sections here as follows.

| Phase 4 requirement | Section |
| --- | --- |
| Immutable preview identity | §4 |
| Exact entry binding | §4.3, §5.4 |
| Revalidation before each mutation | §7 |
| Owner and symlink checks | §7.2, §7.3 |
| Current-user-only roots | §6 |
| Byte, count, and time limits | §5.2, §8 |
| Cooperative cancellation semantics | §8.3 |
| Trash behavior through a direct macOS API | §9 |
| Key rotation, revocation, recovery, tamper-evident audit | §11, §12 |

The security requirements of product-spec §12 remain in force without exception.
This document narrows three of them for the destructive case: §12.3 ("no
automatic cleanup") becomes the explicit-enablement rule in §5.5, §12.6 ("no
symlink traversal") becomes the total lstat rule in §7.2, and §12.9 ("exact
signed authorization verification") is extended by preview binding in §5.4.

## 2. Terminology

| Term | Meaning |
| --- | --- |
| **Candidate** | A scope-relative entry observed by a bounded diagnostic scan. |
| **Selection** | The set of candidates the user has checked in the Sources view. |
| **Cleanup preview** | The immutable, content-addressed manifest compiled from a selection (§4). |
| **Preview entry** | One row of the manifest, identifying exactly one filesystem object. |
| **Proposal** | The Personal Contracts review request that carries the preview identity. |
| **Authorization** | A verified `AuthorizationReceipt` bound to one preview and one executor. |
| **Cleanup run** | One durable execution of one authorization by the Guardian LaunchAgent. |
| **Mutation** | Moving exactly one preview entry to Trash. |

## 3. Actors and locus of execution

The boundaries of product-spec §5 are unchanged. Cleanup adds no new actor and
moves no authority.

| Component | Cleanup responsibility | Explicitly forbidden |
| --- | --- | --- |
| Disk Guardian app | Selection UI, preview display, proposal handoff, run view | Compiling the preview, mutating anything, starting a run implicitly |
| Guardian LaunchAgent | Compiling the preview, verifying the authorization, executing every mutation, signing every event | Root, shell, subprocess, accepting caller-supplied absolute paths |
| Personal Contracts | Human review, one-time issuance, profile lifecycle, authoritative audit | Executing, previewing, or reaching the filesystem |
| Cenno | Nothing. Cenno has no cleanup surface | Displaying cleanup controls, opening a cleanup proposal, carrying trust material |

The Guardian LaunchAgent is the sole executor. There is no second execution
path, no fallback executor, and no app-side quick delete.

## 4. Immutable preview identity

### 4.1 Compilation

The user selects candidates in the Sources view with one checkbox per bounded
scan candidate. On confirmation, the app sends the selected candidate keys
(`scopeId` plus `relativePath` plus `kind`) to Guardian over authenticated local
IPC. The app never sends absolute paths. Guardian resolves each key against its
compiled symbolic root table and compiles the manifest itself. A key that does
not correspond to a candidate present in the referenced diagnostic report is
rejected; the whole compilation fails rather than silently dropping entries.

### 4.2 Manifest shape

```
CleanupPreview {
  schemaVersion: 1
  protocol: "guardian.cleanup-preview.v1"
  compiledAt: instant
  generatedFrom: instant            // observedAt of the source diagnostic report
  scanReportDigest: sha256          // digest of that report
  executorId: string                // the executor permitted to consume it
  entries: PreviewEntry[]           // canonically ordered, see 4.4
  totals: { entryCount: integer, estimatedBytes: decimal-string }
}

PreviewEntry {
  scopeId: "user.caches" | "user.downloads" | "user.developer-builds" | "user.trash"
  relativePath: string              // scope-relative, no "." or ".." component, no leading "/"
  kind: "file" | "folder"
  bytes: decimal-string             // for a folder, the recursive metadata sum observed by the scan
  mtimeNs: decimal-string           // st_mtimespec as integer nanoseconds
  fileId: decimal-string            // st_ino
  deviceId: decimal-string          // st_dev
  ownerUid: integer
}
```

`bytes`, `mtimeNs`, `fileId`, and `deviceId` are decimal strings, matching the
existing convention in `src/diagnostics.js` that byte quantities never pass
through floating-point arithmetic. `deviceId` is carried alongside `fileId`
because an inode number is unique only within a device.

### 4.3 Identity

`previewDigest` is `sha256` over the canonical JSON encoding of the manifest,
using the same canonicalization already implemented in
`src/run-event-chain.js:canonicalJson` (recursive key sort, `undefined` members
dropped). `previewRef` is a stable opaque identifier assigned at compilation and
used as the storage key and the value carried in
`AuthorizationReceipt.authorization.previewRef`.

The manifest is immutable after compilation. There is no edit path. Changing a
selection produces a new preview with a new `previewRef` and a new
`previewDigest`. Guardian stores the manifest owner-only (`0600`) under its
application-support directory, written through the existing atomic
temp-file-plus-rename discipline. The manifest is never transmitted to Cenno and
never leaves the machine.

### 4.4 Canonical ordering

Entries are sorted by `scopeId`, then `relativePath` bytewise, then `kind`. A
duplicate `(scopeId, relativePath, kind)` triple is a compilation error. An
entry whose `relativePath` is a descendant of another entry's folder path is
also a compilation error: nested selections would double-count bytes and make
the byte bound meaningless. The existing containment filter in
`DiagnosticsScanner.createPreview` already performs this collapse for
diagnostics; cleanup compilation rejects rather than collapses, so the user sees
exactly what they selected.

## 5. Approval

### 5.1 Flow

The approval flow is unchanged from product-spec §9. Disk Guardian may prepare
and open one bounded proposal. It must not approve, reject, deliver, or start.
Approval, delivery, and start remain three separate explicit human actions.

### 5.2 Capability profile

A new compiled profile is required. It is added to the compiled registry in
`src/capability-profiles.js` and, like every other profile, cannot be added or
altered without a code change and tests.

| Field | Value |
| --- | --- |
| `id` | `guardian.cleanup.trash` |
| `version` | `1` |
| `operation` | `cleanup` |
| `adapterId` | `guardian-trash-direct` |
| `allowedRoots` | `user.caches`, `user.downloads`, `user.developer-builds` |
| `timeoutSeconds` | `300` |
| `maxAuthorizationLifetimeSeconds` | `900` |
| `cancellation` | `cooperative` |
| `requiresPreview` | `true` |
| `maxEstimatedBytes` | `100000000000` |

Parameters:

| Parameter | Type | Minimum | Maximum | Meaning |
| --- | --- | --- | --- | --- |
| `maxEntries` | integer | 1 | 5000 | Hard cap on entries the run may mutate |
| `maxBytes` | integer | 1 | 100000000000 | Hard cap on the sum of actual bytes moved |
| `maxDurationMs` | integer | 1000 | 300000 | Wall-clock bound on the mutation loop |

`user.trash` is deliberately absent from `allowedRoots`. Moving an entry that is
already in Trash to Trash is either a no-op or a destructive rename, and neither
is worth the added surface. Emptying Trash is out of scope for this
specification.

The authorization lifetime is 900 seconds rather than the 3600 used for scans:
the preview describes filesystem state that decays, and a shorter window reduces
the number of entries that will fail revalidation.

### 5.3 Relationship to the existing `guardian.cleanup.safe` profile

`src/capability-profiles.js` already contains a `guardian.cleanup.safe` v1
profile with the adapter id `disk-cleanup-safe-adapter`, a single `maxEntries`
parameter, and `user.trash` among its allowed roots. That profile predates this
specification, has no adapter behind it, and conflicts with product-spec §4,
which lists wrapping Disk Cleanup scripts as a non-goal. It must not be the
vehicle for cleanup. Two resolutions are acceptable and the choice is recorded
in §14: retire it through the normal profile-lifecycle retirement ceremony, or
leave it inert and unreferenced. It must never be issued against.

### 5.4 Binding the authorization to the preview

`AuthorizationReceipt.authorization` already carries `previewRef`,
`previewDigest`, and `estimatedBytes`, and `src/receipts.js` already requires
all three for a cleanup-operation receipt and rejects an `estimatedBytes` above
the profile maximum. Cleanup adds these checks, all performed inside the
existing profile-lifecycle gate before any durable start:

1. `previewRef` names a manifest present in Guardian's owner-only preview store.
2. Recomputing the canonical digest of that stored manifest yields exactly
   `previewDigest`. A mismatch fails the run closed and records a tamper event.
3. `manifest.executorId` equals the executor identity of this Guardian.
4. `manifest.totals.entryCount` is less than or equal to `parameters.maxEntries`.
5. `manifest.totals.estimatedBytes` equals `authorization.estimatedBytes` and is
   less than or equal to `parameters.maxBytes`.
6. Every `entry.scopeId` appears in the profile's `allowedRoots`.
7. The authorization has not expired and has not been claimed before.

Failure of any check is terminal for the run and produces a typed reason. None
of them are warnings.

### 5.5 Explicit enablement

A cleanup profile is never enabled implicitly. Product-spec §15 already states
that no cleanup adapter may be enabled merely because the interface exists. Two
independent conditions must both hold before Guardian will compile a preview or
accept a cleanup receipt:

- the build contains the native Trash addon and it loaded successfully (§9.4); and
- a durable, owner-only Guardian setting records that the human explicitly
  enabled cleanup, with the instant of enablement.

The enablement setting is not exposed to Cenno, not settable over the
agent-facing surface, and not implied by installing an update. Absent either
condition, cleanup IPC methods reject before dispatch and the app renders
cleanup as unavailable rather than hiding it.

## 6. Roots and path discipline

Cleanup uses the same compiled symbolic root table as diagnostics
(`src/diagnostics.js`), resolved against the current user's home directory. No
caller — app, Cenno, agent, or Personal Contracts — may supply an absolute path,
a root override, or a scope not in the table. Adding a root requires a code
change and tests.

Every resolved root must satisfy, at run start:

1. it lies within the current user's home directory as reported by the process's
   own uid, not by an environment variable;
2. its owner uid equals the process uid;
3. it is a real directory, not a symlink, verified by `lstat`;
4. its `st_dev` matches the device recorded for that scope in the preview.

A root failing any of these aborts the run before the first mutation.

## 7. Per-entry mutation protocol

Every entry is processed independently. A failure on one entry never aborts the
run; it is recorded and the loop continues, unless a stop condition in §8 has
been reached.

### 7.1 Resolution

The entry path is constructed by joining the compiled scope root with
`relativePath`. `relativePath` was validated at compilation to contain no `.`,
no `..`, no empty component, and no leading separator; it is validated again
here rather than trusted. After joining, a lexical containment check confirms
the result is inside the scope root, with the separator boundary respected so
that `/Caches` does not match `/CachesOther`.

### 7.2 No symlink traversal, at any component

There is no symlink traversal anywhere in the cleanup path. Guardian does not
call `realpath` and does not rely on it: resolving a symlink and then checking
the result is exactly the pattern that a swapped-ancestor race defeats.

Instead, every component of the path from the scope root to the entry is
`lstat`ed and must be a real directory owned by the current uid on the expected
device. A symlink at any ancestor position is not followed and not resolved; it
causes the entry to be skipped with `skipped-unreadable`. The entry itself is
then `lstat`ed and must not be a symlink; a symlink entry is skipped with
`skipped-changed`.

Where the platform makes it available, the implementation should walk the path
with directory file descriptors opened `O_NOFOLLOW | O_DIRECTORY` and operate
relative to the final descriptor, which closes the window between the check and
the mutation. Where it is not available, the component-wise `lstat` walk is the
minimum bar. The choice must not become a silent downgrade: if descriptor-based
walking is compiled in but fails at runtime, the run fails closed.

### 7.3 Revalidation before each mutation

Immediately before each mutation, and never once for the batch, the entry's
`lstat` result must match the preview entry exactly:

| Property | Requirement |
| --- | --- |
| Type | Not a symlink; `kind` matches (`file` implies regular file, `folder` implies directory) |
| `st_uid` | Equals the current process uid, and equals `entry.ownerUid` |
| `st_ino` | Equals `entry.fileId` |
| `st_dev` | Equals `entry.deviceId` |
| `st_mtimespec` | Equals `entry.mtimeNs` exactly |
| `st_size` | For `kind: "file"`, equals `entry.bytes` exactly |
| `st_nlink` | For `kind: "file"`, equals 1 — a hard-linked file is shared state |

Folder sizes are not revalidated: the preview's folder byte figure is a bounded
metadata sum, and re-walking the tree to confirm it would be a second scan with
its own bounds. A folder is bound by its identity (`fileId`, `deviceId`,
`mtimeNs`, owner) rather than its size. This asymmetry is deliberate and must be
stated in the run report.

Any mismatch skips the entry with `skipped-changed` and a typed field naming the
property that differed. Nothing is retried. Nothing is corrected to the observed
value.

### 7.4 Mutation

The entry is moved to Trash through the direct macOS API described in §9. The
`resultingItemURL` returned by the API is recorded verbatim for the entry so the
report can tell the user where the item now is and so Finder put-back is
discoverable. The actual bytes credited to the byte bound are the revalidated
`st_size` for a file and the preview `bytes` for a folder; the report labels the
folder figure as an estimate.

### 7.5 Outcome vocabulary

Each entry produces exactly one outcome.

| Outcome | Meaning |
| --- | --- |
| `trashed` | Moved to Trash; `resultingItemURL` recorded |
| `skipped-changed` | Revalidation mismatch — identity, owner, size, mtime, type, or link count |
| `skipped-unreadable` | Path component missing, permission denied, ancestor symlink, or I/O error |
| `skipped-bound` | A stop condition was reached before this entry was attempted |
| `failed` | The Trash API returned an error for an entry that had passed revalidation |

`failed` is distinct from `skipped-*` because it means the mutation was
attempted and the system refused, which is the case a user most needs to see.

## 8. Bounds and cancellation

### 8.1 Stop conditions

The mutation loop evaluates all of the following between entries, before
attempting the next one:

| Condition | Effect |
| --- | --- |
| Entries mutated equals `maxEntries` | Stop, reason `max_entries` |
| Bytes moved would exceed `maxBytes` | Stop, reason `max_bytes` |
| Elapsed monotonic time exceeds `maxDurationMs` | Stop, reason `max_duration` |
| Authorization `expiresAt` has passed | Stop, reason `expired` |
| Cancellation requested | Stop, reason `cancelled` |
| Profile retired in a newer lifecycle generation | Stop, reason `profile_retired` |

Elapsed time is measured on a monotonic clock, not the wall-clock string clock
used for event timestamps, so that a clock adjustment cannot extend the window.
The byte bound is evaluated before the mutation, using the revalidated size, so
the sum of bytes actually moved never exceeds `maxBytes`.

Remaining unprocessed entries are recorded as `skipped-bound`. A bounded stop is
a successful, partial run, not a failure — the same distinction the product spec
already draws for partial scans.

### 8.2 Expiry revalidation

Expiry is checked at import, inside the lifecycle gate before durable start, and
between every entry. The last of these is the one this specification adds:
`docs/architecture.md`, "Required before destructive execution" item 4, requires
expiry revalidation immediately before any destructive phase, and every entry is
a destructive phase.

### 8.3 Cooperative cancellation

Cancellation is cooperative and never interrupts an in-flight mutation. A cancel
request sets an abort flag on the run's `AbortController`, matching
`GuardianExecutionController.cancelRun`. The loop observes the flag only between
entries. A `trashItem` call that has already started runs to completion and its
outcome is recorded before the run terminates. There is no forced abort, no
signal delivery, and no rollback: an item already moved to Trash stays in Trash,
and the report says so.

A cancelled run is terminal with status `cancelled` and carries the full
per-entry outcome list accumulated up to that point. Cancelling a run that has
already reached a terminal state is rejected, not silently accepted.

### 8.4 Concurrency

At most one cleanup run may be active per Guardian process, enforced by the
existing `active` map in `GuardianExecutionController` keyed by authorization
id. Beyond that, at most one cleanup run may be active per scope across the
process, so two authorizations covering overlapping trees cannot interleave.
Whether that exclusion should be per-scope or global is recorded in §14.

## 9. Trash through a direct macOS API

### 9.1 Mechanism

Moving an item to Trash is performed by `NSFileManager`
`-trashItemAtURL:resultingItemURL:error:`. This is the documented system API; it
places the item in the user's Trash with the metadata Finder needs to offer Put
Back. It is reached from Node through a minimal prebuilt N-API native addon.

There is no subprocess, no `osascript`, no AppleScript, no shell, no `trash`
CLI, and no `rm`. This is not a preference. Product-spec §12.1 forbids arbitrary
shell, subprocess, or command-string execution, and every one of those
alternatives reintroduces exactly the command-string surface the architecture
exists to eliminate.

### 9.2 Addon contract

The addon exposes exactly one function.

```
trashItem(absolutePath: string) -> { trashedPath: string }
```

- Input is one absolute path string. There is no argument vector, no options
  object, no glob, no recursion flag, and no batch form. A batch API would move
  the per-entry revalidation boundary into native code, where it cannot be
  audited alongside the rest of the protocol.
- The call is synchronous with respect to the filesystem effect and must be
  invoked off the event loop's critical path if it blocks; whichever binding
  style is chosen, exactly one item is affected per call.
- `trashedPath` is the file-system path of `resultingItemURL`. If the API
  succeeds but returns no resulting URL, that is an error, not a success with an
  empty string — put-back reporting depends on it.
- Errors surface as a typed error carrying the `NSError` domain and code. The
  addon never retries, never falls back to another mechanism, and never deletes.
- The addon performs no path resolution, no symlink handling, and no validation
  beyond what the system API does. All policy lives in JavaScript, in the
  protocol of §7, where it is testable.

### 9.3 Build and signing

The addon is a compiled binary inside the application bundle and therefore
changes the packaging story:

- it must be built for both `arm64` and `x86_64` and shipped as prebuilt
  binaries; no compilation on the user's machine, which would require a
  toolchain and a network fetch at install time;
- it must be code-signed with the same Developer ID as the app, and included in
  the notarization submission, or Gatekeeper will refuse to load it;
- the hardened runtime must be configured so that loading the addon does not
  require the `disable-library-validation` entitlement;
- its source and build inputs are part of the reviewed repository, and its
  binary hash is pinned and verified by the test suite so an unreviewed binary
  cannot be substituted.

### 9.4 Fallback

There is no fallback mechanism. If the addon is absent, fails to load, fails its
hash check, or its single function is missing, then cleanup is unavailable:
preview compilation, cleanup receipt import, and cleanup start all reject with a
typed unavailable reason. Read-only monitoring, diagnostics, and scan execution
continue normally, consistent with product-spec §12.14.

Guardian never substitutes a different deletion mechanism, and never degrades to
deleting instead of trashing.

## 10. Audit

### 10.1 One chain

Cleanup events are appended to the existing signed run-event chain in
`src/authorized-scans.js` and `src/run-event-chain.js`. There is no parallel
cleanup chain, no separate cursor, and no separate keyring. The hash-chained
page digest, the challenge binding in `attestRunEventPage`, and the idempotent
Personal Contracts synchronization all apply unchanged.

### 10.2 Events

Lifecycle events reuse the existing `authorization.*` types, so an existing
consumer sees a cleanup run as a run. Cleanup adds per-entry events:

| Event type | Details |
| --- | --- |
| `cleanup.preview.compiled` | `previewRef`, `previewDigest`, `entryCount`, `estimatedBytes` |
| `cleanup.entry.trashed` | entry index, `scopeId`, redacted `relativePath`, `bytes`, `trashedPath` |
| `cleanup.entry.skipped` | entry index, `scopeId`, redacted `relativePath`, reason code, mismatched property |
| `cleanup.entry.failed` | entry index, `scopeId`, redacted `relativePath`, error domain and code |
| `cleanup.stopped` | stop reason, entries processed, bytes moved, entries remaining |

Per-entry events carry the same redacted relative form the Sources view uses.
No absolute path and no file content ever enters the chain. `trashedPath` is
recorded relative to the user's Trash directory for the same reason.

### 10.3 Terminal report

The terminal report distinguishes, with counts and byte totals:

- `trashed`;
- `skipped-changed`;
- `skipped-unreadable`;
- `stopped-at-bound`, naming which bound;
- `cancelled`;
- `failed`.

It states the byte total actually moved, separately from the estimate, and
states that folder byte figures are estimates from the source scan. It names the
authorization, the profile id and version, the `previewRef`, and the expiry.

### 10.4 Volume

A 5000-entry run produces at least 5000 events. Event pages are already bounded
and cursor-driven, so synchronization is unaffected, but the local run store's
retention and compaction must account for cleanup runs being one to two orders
of magnitude noisier than scans. Retention policy for per-entry events, and for
preview manifests, is recorded in §14.

## 11. Keys

Cleanup introduces no new key material. It reuses the authority-trust registry
(`src/authority-trust.js`) for the Personal Contracts issuing key and the
executor identity (`src/executor-identity.js`) for signing event pages.

### 11.1 Rotation

Authority key rotation follows the existing staged ceremony:
`stageAuthorityRotation` adds one non-authorizing pending key, whose mere
presence already blocks receipt import and execution; `commitAuthorityRotation`
requires the fixed Personal Contracts public pointer to match the staged key
exactly, retires the old key, and activates the new one in a single generation;
`abortAuthorityRotation` revokes the never-active staged key and preserves the
audit event.

For cleanup this has one added consequence: a pending key blocks a cleanup
*start*, not only an import. A rotation that begins while a cleanup run is in
flight does not abort the run — the authorization was verified against the
then-active key — but the run's remaining entries continue under the same
verified receipt and no new cleanup run may start until the rotation commits or
aborts.

### 11.2 Revocation

`revokeActiveAuthority` leaves the trust registry with no active key. Existing
behavior already makes receipts non-executable via the `issuer_not_active`
reason in `GuardianExecutionController.auditReceipts`. For cleanup the rule is
absolute and stricter than for scans:

- a revoked issuer key makes every cleanup authorization non-executable, whether
  or not it was issued before revocation;
- an in-flight cleanup run stops at the next entry boundary with reason
  `authority_revoked`, and its already-trashed entries are reported;
- read-only monitoring and cached diagnostics continue.

If the executor identity is revoked rather than the authority key, cleanup is
likewise unavailable: an executor that cannot sign its events cannot produce the
audit trail that makes a destructive run accountable.

### 11.3 Recovery

Recovery from a lost or compromised trust bundle is re-provisioning through
Personal Contracts, and only through Personal Contracts. It is a human ceremony
that pins a fresh authority public key with its expected fingerprint and
generation, as documented in `docs/executor-attestation-ceremony.md`.

Cenno must never carry, display, or transport trust material, and the Disk
Guardian app must not offer a repair-trust affordance. An app-side repair path
would be a way to swap the key that authorizes deletion from inside the process
that requests deletion. Corrupt or unavailable trust state fails closed and the
user is directed to Personal Contracts.

### 11.4 Tamper evidence

Tamper evidence for cleanup is the mechanism already implemented for scans:
hash-chained event pages from a fixed genesis digest, and challenge binding in
the attested page so a replayed page is detectable. Cleanup adds one artifact to
the evidence set — the preview manifest — whose digest is recorded in the chain
at compilation and re-verified before start, so a manifest edited between
approval and execution is detected rather than executed.

The known limitation recorded in `docs/architecture.md` still applies: the local
JSON journal is inspectable but not itself tamper-proof against a process
running as the same user. The chain makes tampering detectable to Personal
Contracts, not impossible locally. Cleanup does not change this, and the report
must not claim more.

## 12. Failure posture

| Condition | Behavior |
| --- | --- |
| Native addon missing or unloadable | Cleanup unavailable; monitoring continues |
| Preview manifest missing or digest mismatch | Run fails closed; tamper event recorded |
| Authority key pending, revoked, or unpinned | Cleanup start rejected |
| Profile retired | Cleanup start rejected; in-flight run stops at next boundary |
| Run store lock held | Cleanup unavailable, as for scans |
| Trash API error on one entry | Entry recorded `failed`; loop continues |
| Repeated Trash API errors | Run fails after a bounded consecutive-failure threshold, rather than grinding through the manifest |

Every ambiguous state resolves toward not deleting.

## 13. Interface requirements

These are requirements on the app, not a design. They extend product-spec §7.2
and §11.

1. **Selection shows exact entries.** The Sources view lists each selectable
   candidate with its redacted relative location, kind, and observed bytes.
   Selection state is per-entry. There is no select-all that spans scopes.
2. **The preview is reviewable before the proposal.** Before Personal Contracts
   opens, the user sees the full compiled entry list, the entry count, and the
   total estimated bytes, with folder totals labeled as scan estimates.
3. **The proposal shows the bounds.** `maxEntries`, `maxBytes`, `maxDurationMs`,
   expiry, profile id and version, and preview identity are visible next to the
   action, per product-spec §11.1.
4. **The run view shows per-entry outcomes** as they are recorded, using the
   §7.5 vocabulary, not an aggregate spinner.
5. **No celebratory language.** No "cleaned", no "freed", no reclaimed-space
   celebration, no green success claim. The report states what was moved.
6. **Trash is described accurately.** The report says items were moved to Trash
   and can be restored from Finder with Put Back, and states that space is not
   reclaimed until Trash is emptied. Disk Guardian does not empty Trash.
7. **Skips are visible, not hidden.** A run where most entries were skipped must
   read as such at a glance; the count of skipped entries is as prominent as the
   count of moved entries.
8. **Cleanup unavailability is stated, not hidden.** When §5.5 enablement or the
   addon is absent, the view explains why rather than omitting the control.

## 14. Open decisions

1. **Addon packaging and notarization.** Prebuilt universal binary committed to
   the repository, or built in CI and attached to the release? Which
   entitlements the hardened runtime requires, and how the binary hash pin is
   maintained across releases.
2. **Size drift tolerance.** §7.3 requires exact `st_size` and `mtimeNs` match
   for files. On a live cache directory this will skip a substantial fraction of
   entries. Should a bounded tolerance exist — and if so, on which property —
   or is exact-match-only the right trade, accepting a high skip rate as honest?
3. **Concurrent-cleanup exclusion granularity.** Per-scope exclusion (§8.4)
   permits a `user.downloads` run alongside a `user.caches` run. Is per-scope
   sufficient, or should cleanup be globally single-flight per Guardian process?
4. **Preview manifest retention.** How long are compiled manifests kept after a
   run reaches a terminal state, and are unconsumed manifests collected on a
   timer or only at compaction? They contain a redacted inventory of the user's
   filesystem and should not accumulate indefinitely.
5. **Disposition of `guardian.cleanup.safe` v1** (§5.3): formally retire through
   the profile-lifecycle ceremony, or leave inert.
6. **Per-entry event retention** (§10.4): whether per-entry events are retained
   at full fidelity locally after Personal Contracts has accepted the cursor, or
   compacted to the terminal report.
7. **Folder revalidation depth.** §7.3 binds a folder by identity only. Should a
   bounded re-walk confirm that a folder has not grown by more than some factor
   since the scan, and what bound would that walk itself carry?
