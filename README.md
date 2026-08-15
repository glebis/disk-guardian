# Disk Guardian

[![CI](https://github.com/glebis/disk-guardian/actions/workflows/ci.yml/badge.svg)](https://github.com/glebis/disk-guardian/actions/workflows/ci.yml)

The standalone product and interface specification is in
[`docs/product-spec.md`](docs/product-spec.md).

## Purpose

Disk Guardian keeps enough free space available on a Mac to prevent unexpected
`no space left` failures. It detects risk early, explains it plainly, offers
bounded safe options, and may clean only after explicit human approval.

Disk Guardian is not a general-purpose command runner. The MVP runs entirely as
the current user, has no persistent administrator privileges, and never deletes
anything automatically.

## Jobs to be done

1. When free space is declining quickly, provide a quiet warning with the cause
   and understandable safe options before work fails.
2. When folders grow, show the trend and largest sources without requiring a
   manual investigation.
3. Before any cleanup, show exactly what would be affected, the estimated space
   recovery, and the applicable limits so the user can make an informed choice.
4. During an approved operation, show progress, allow cooperative cancellation,
   and produce a final report.
5. When automation requests an operation, ask the user to approve one specific,
   bounded capability—not access to arbitrary commands.

## MVP scope

Included:

- free-space, threshold, folder-growth, and safe diagnostic monitoring;
- Cenno menu-bar status, quiet macOS notifications, settings, and reports;
- a two-stage scan then separately approved cleanup flow;
- versioned safe-mode capabilities for Mole and Disk Cleanup;
- an audit trail for approvals, runs, progress, cancellation, expiry, and results.

Excluded:

- arbitrary shell commands or user-provided command strings;
- cleanup without explicit approval;
- system folders, other user accounts, or root access;
- mandatory cloud data transfer.

## Architecture

| Component | Responsibility |
| --- | --- |
| **Cenno** | Menu-bar status, quiet macOS notifications, and concise suggested questions that open Disk Guardian. |
| **Personal Contracts** | Sole authority for deterministic policy checks, one-time execution authorization, and authoritative audit. |
| **Disk Guardian** | Separate macOS app and user LaunchAgent. It owns monitoring, settings, diagnostics, scan progress, reports, and validation of imported authorizations. |
| **Capability adapters** | Versioned fixed direct-library adapters that accept only predeclared safe capabilities; cleanup has no implementation in this MVP. |

The intended flow is: Guardian reports risk → Cenno quietly notifies and suggests
a useful question → Disk Guardian presents the detailed status and safe options →
the user reviews a contract in Personal Contracts → Personal Contracts issues a
one-time authorization → Guardian executes only the matching fixed adapter →
progress and the final result remain visible in Disk Guardian and reconcile to
the authoritative audit.

The existing Guardian authorization kernel is a prototype of the state machine,
not an authority boundary. Its caller-supplied roles must not be used for real
execution. Personal Contracts must own issuance and lifecycle transitions before
any destructive adapter is enabled.

## Security decisions

### Cenno and the Disk Guardian app

Cenno already provides a Tauri/Rust macOS application, menu-bar foundation, and
native notifications. It is the quiet ambient surface, not the Disk Guardian
workspace. The separate Disk Guardian Tauri/React app owns detailed status,
threshold settings, source diagnostics, scan progress, and report/preview views.

An interface-only prototype lives in `app/`. It intentionally contains no
cleanup command and no production IPC wiring. Run it with `cd app && npm install
&& npm run dev`; use `npm run tauri dev` to exercise the separate desktop shell.

Guardian communication requires a new authenticated local IPC channel. The
existing agent-facing Cenno MCP socket has a different trust model and must not
be reused. The new channel must have a versioned allowlisted protocol, owner-only
filesystem permissions, peer/user validation where available, a separate local
credential, message limits, and timeouts.

### Personal Contracts

Personal Contracts remains the source of truth for authorization. An execution
authorization binds the contract, capability profile ID/version/digest,
parameters, expiry, executor identity, preview digest, and byte estimate.

Only the bound executor may claim, start, report monotonic progress, confirm a
cooperative cancellation, or complete the authorization. Expired, reused,
policy-denied, or mismatched authorizations fail closed. Success and cancellation
must atomically close the associated contract through the same deterministic
policy and audit path. Pre-start expiry terminalizes only the authorization;
Personal Contracts deliberately leaves the parent contract active because
expiry is neither successful completion nor a policy-authorized cancellation.

Cenno must not forge Personal Contracts frontend identity. Until an authenticated
inter-app identity channel exists, Cenno should deep-link to the Personal
Contracts review UI for the human approval step.

### Guardian safe mode

Guardian never interprets commands. A compiled registry maps a capability ID to
a fixed adapter and symbolic roots. Each profile defines allowed roots,
exclusions, limits, timeout, preview rules, cooperative cancellation, and the
maximum cleanup estimate. Changes require code review and a new profile version.

The MVP touches only current-user caches, Downloads, build artefacts, and Trash.
It does not need a privileged helper. Any future system-level operation would be
a separately designed capability with explicit macOS approval.

## Implemented foundation

The framework-free Node.js foundation currently provides:

- immutable, versioned, data-only capability profiles with compiled adapter and
  symbolic-root allowlists;
- a deterministic prototype state machine for one-time authorization, claim,
  start, progress, cancellation, expiry, success, failure, and linked audit
  decisions/events;
- atomic owner-only JSON state snapshots and bounded NDJSON telemetry;
- read-only `statfs` collection using `bavail`, integer basis-point thresholds,
  stale-data detection, and conservative three-sample trend projection;
- a user LaunchAgent that records a sample every five minutes without root;
- bounded read-only folder diagnostics for four compiled scopes, with no symlink
  traversal, explicit depth/file/time limits, cooperative cancellation, partial
  error reporting, deterministic top candidates, preview digests, and growth
  comparison.
- canonical Ed25519 authorization receipts issued by Personal Contracts, with
  an explicitly confirmed authority fingerprint, a generation-CAS trust
  registry supporting staged rotation and revocation, compiled-profile digest
  matching, one-time durable import, expiry checks, and replay rejection;
- an authorized read-only scan path with durable claim/start/result events,
  deterministic progress after each completed compiled scope, cooperative
  cancellation, interrupted-run recovery, and no cleanup entry point. An
  imported or claimed authorization observed expired before start is durably
  terminalized exactly once with a bounded executor-signed expiry event; it is
  never presented as startable again.
- a bounded, owner-only replica of Personal Contracts' signed profile lifecycle.
  Manifests arrive before receipts, replay contiguously from genesis, and bind
  receipt generation/digest to an accepted historical point. Current retirement
  blocks only the exact profile identity; cleanup v1 is retired by default. A
  shared owner-only filesystem gate orders imports against durable scan start
  across the CLI and LaunchAgent processes.
- authenticated, strict pull-based lifecycle reconciliation in Personal
  Contracts, applying Guardian claim/start/progress/terminal transitions
  atomically and idempotently through the authoritative kernel.
- independent owner-only IPC credentials for Personal Contracts and Cenno,
  with server-side method permissions derived from the credential itself.
- a Cenno-only, read-only security-status snapshot. It reports Guardian's
  execution health, local trust of the Personal Contracts issuer, executor
  identity state, and accepted profile-lifecycle head/counts. Every subsystem
  fails independently with a stable redacted code; reads never initialize or
  repair security state and never expose PEM, private keys, paths, or raw errors.
- an owner-only revisioned monitoring-policy snapshot. Cenno can compare-and-swap
  only warning/critical byte and basis-point thresholds; Guardian rejects all
  operational fields and reloads the accepted thresholds on each service cycle.

Byte quantities are decimal strings so JSON never loses precision. Diagnostic
scans read metadata only; they do not read file contents, start processes, or
mutate user data.

## Commands

```sh
npm test
npm run test:interop          # verify the Personal Contracts receipt wire contract
npm run verify:live           # non-destructive checks against the installed service
npm run verify:live:observe   # also wait one interval and prove telemetry advances

npm run once                 # collect and persist one free-space sample
npm run status               # compact current risk status
npm run history -- --limit 48
npm run scan                 # bounded read-only folder diagnostic
npm run diagnostics -- --limit 10

node src/cli.js authority-status --json
node src/cli.js authority-trust --fingerprint sha256:CONFIRMED_HEX
node src/cli.js authority-migrate-legacy --fingerprint sha256:CONFIRMED_HEX
node src/cli.js authority-rotation-stage --generation 1 --old-fingerprint sha256:OLD --new-fingerprint sha256:NEW < new-public.pem
node src/cli.js authority-rotation-commit --generation 2 --old-fingerprint sha256:OLD --new-fingerprint sha256:NEW
node src/cli.js authority-rotation-abort --generation 2 --old-fingerprint sha256:OLD --new-fingerprint sha256:NEW --reason "Owner cancelled rotation"
node src/cli.js authority-revoke --generation 3 --fingerprint sha256:ACTIVE --reason "Private key may be compromised"
node src/cli.js profile-lifecycle-import --json < signed-manifest.json
node src/cli.js authorization-import --json < receipt.json
node src/cli.js authorization-run --authorization AUTHORIZATION_ID --json
node src/cli.js authorization-audit --json
node src/cli.js runs --json

npm run service:install      # install/restart the user LaunchAgent
npm run service:status       # inspect launchd state
npm run service:uninstall    # stop it and move its plist to Trash
```

Add `--json` for an indented machine-readable report or `--ndjson` for a
lossless streaming record. Human history shows timestamps, decimal GB, and free
space percentage. Human diagnostic output shows total observed bytes, growth
since the prior scan, and the largest candidates by symbolic scope and relative
path.

## Local data

Owner-only state lives under
`~/Library/Application Support/app.disk-guardian/`:

- `samples.ndjson`: append-only free-space samples;
- `status.json`: atomic current sample and risk evaluation;
- `diagnostics.ndjson`: bounded read-only folder reports;
- `diagnostics-status.json`: latest report, growth comparison, and data-only preview;
- `events.ndjson`: collection failures, never converted into fake zero values;
- `config.json`: Guardian-owned target, collection interval, retention, and
  fixed trend-evaluation parameters;
- `monitoring-policy.json`: owner-only revisioned warning/critical thresholds.
  Byte values are canonical decimal strings and ratios are integer basis points;
  Cenno updates this exact four-field policy with the current revision;
- `authority-trust.json`: strict generation-CAS registry of active, pending,
  retired, and revoked Personal Contracts Ed25519 public keys plus the local
  ceremony audit history. Public status omits PEM material;
- `personal-contracts-authority.pem`: legacy pinned public key retained unchanged
  as evidence when explicitly migrated; new ceremonies never create, overwrite,
  or delete it;
- `authorization-receipts.json`: verified imported receipts, each accepted at
  most once; execution re-verifies only the exact selected receipt, while the
  store audit reports valid/invalid status independently for every receipt;
- `profile-lifecycle.json`: bounded contiguous signed manifest history. Every
  read revalidates exact compiled ordering, digest chain, signature, and signer
  against the authority-trust audit keyring;
- `authorized-runs.json`: local non-authoritative scan claim, cancellation,
  restart, and result journal;
- `executor-identity.json`: Guardian-only Ed25519 executor identity and stable
  journal ID. The complete bounded run-event page is signed with its active key;
  pending rotation or revocation blocks page signing;
- `personal-contracts.ipc-token`: credential limited to authorization import
  and lossless event-cursor reads;
- `cenno.ipc-token`: credential limited to status, diagnostics, run-journal,
  redacted Guardian-reported security status, the four-field monitoring policy,
  fixed scan start, and cooperative cancellation. This status does not claim
  what Personal Contracts has pinned or how far its audit cursor has advanced;
- `guardian.stdout.log` / `guardian.stderr.log`: concise operational output.

A held execution-store lock no longer takes disk monitoring down with it. The
service reports `execution_store_lock_held` in an optional, bounded execution
health object while status, cached diagnostics, and policy access remain live.
Profile/receipt imports, run reads, event pages, starts, and cancellation all
fail closed. Guardian never guesses that the lock is stale or removes it during
startup. To recover, stop the service, independently verify that no Guardian
process is active, preserve the specific owner-owned regular lock as evidence,
and only then move it to Trash. Otherwise leave it untouched and scans blocked.

The directory is mode `0700`; state files are mode `0600`. Authorization and run
state reads reject symlinks, non-regular files, foreign ownership, and permissive
modes. Free-space history is
limited to 8,640 samples (30 days at five-minute intervals). Diagnostic history
is limited to 90 reports.

Receipt selection does not weaken the snapshot boundary: malformed top-level
state, duplicate authorization IDs, or an insecure store file still reject the
entire read. After that boundary passes, an unrelated invalid historical receipt
cannot block a different valid authorization. Invalid audit entries contain
bounded error metadata and are never returned as executable receipt snapshots.
Authorization import and execution accept only the registry's sole active key.
A staged rotation blocks both operations until it is committed or aborted.
Retired and revoked keys remain available only to audit verification, so
historical receipts remain inspectable but cannot regain authority. Audit
reports cryptographic validity separately from `executableNow`; expiry,
inactive issuer trust, or exact-profile retirement preserves evidence while
preventing execution.
Initial trust reads the fixed Personal Contracts active public pointer and
requires an exact separately confirmed fingerprint. Commit re-reads that
owner-only, no-follow `0600` pointer and succeeds only when it is the exact
staged key. Aborting revokes the never-active staged key; active revocation
leaves the registry initialized with no active key, preventing a stale pointer
from silently establishing fresh trust.

The LaunchAgent pins the absolute Node executable selected during installation.
Re-run `npm run service:install` after that Node version is upgraded or removed.
Installation provisions both client credentials before stopping the existing
service. A legacy owner-only regular `ipc-token` is then moved to Trash; an
ambiguous legacy path fails the cutover. There is no shared-token compatibility.

## Release signing

The desktop bundle is configured for hardened-runtime signing with an explicit
entitlements file (`app/src-tauri/entitlements.plist`, intentionally empty).
Credentials stay in the environment; none are committed to the repository.

```sh
cd app

# Signing identity (Developer ID Application certificate in the login keychain)
export APPLE_SIGNING_IDENTITY="Developer ID Application: Your Name (TEAMID)"

# Notarization credentials: either app-specific password…
export APPLE_ID="you@example.com"
export APPLE_PASSWORD="xxxx-xxxx-xxxx-xxxx"
export APPLE_TEAM_ID="TEAMID"

# …or App Store Connect API key
# export APPLE_API_KEY="/path/to/AuthKey_KEYID.p8"
# export APPLE_API_ISSUER="issuer-uuid"

npm run tauri build
```

When the identity and notarization variables are set, `tauri build` signs the
`.app` with the hardened runtime, submits it for notarization, and staples the
ticket. Without `APPLE_SIGNING_IDENTITY` the bundle falls back to ad-hoc
signing, which is acceptable for local testing only — never for distribution.
Verify a produced bundle with
`codesign --verify --deep --strict --verbose=2` and
`spctl --assess --type execute -vv`.

## Remaining integration gates

1. Add a coordinated UI for the implemented executor-attestation ceremony.
   Guardian now signs every bounded event page with a separate Ed25519 executor
   identity, and Personal Contracts verifies an explicitly pinned key and
   journal before its transactional cursor update. The operator-facing local
   CLI supports explicit initialization, public-only export, exact pinning,
   staged rotation, and revocation as documented in
   [`docs/executor-attestation-ceremony.md`](docs/executor-attestation-ceremony.md),
   but the ceremony is not yet exposed in the Personal Contracts/Cenno UI.
2. Add a coordinated Personal Contracts/Cenno UI for the implemented Guardian
   authority and profile-retirement ceremonies. The authenticated backend and
   local CLI exist; Cenno does not yet render these controls.
   Its commit validates a snapshot of the fixed Personal Contracts pointer, but
   Personal Contracts revocation or a later rotation is not automatically
   propagated: the operator must stage and complete the matching Guardian step.
   Staging blocks Guardian locally only after that step, and the two applications
   do not provide a cross-process atomic ceremony.
3. Add a packaged macOS end-to-end test covering Personal Contracts approval,
   Guardian restart, Cenno status/run controls, expiry, and cancellation. The
   opt-in live verifier already checks the installed LaunchAgent, filesystem
   permissions, fresh telemetry, authenticated read-only IPC, and the production
   source safety gate.
4. Resolve the adapter-specification conflict documented in
   [`docs/adapter-assessment.md`](docs/adapter-assessment.md). Neither Mole nor
   the named Disk Cleanup project currently exposes a supported embeddable API;
   wrapping their command surfaces would violate this specification.
5. Only after the complete two-way authority path and adapter decision are
   proven, add one fixed direct-API cleanup adapter with expiry recheck and
   cooperative cancellation.

See [`docs/architecture.md`](docs/architecture.md) for the detailed invariants
and known limitations.
