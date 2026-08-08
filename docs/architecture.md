# Initial security layer

## Placement

Disk Guardian remains a standalone project. The neighbouring implementations
have useful patterns but different responsibilities:

- Personal Contracts owns human approval and issues signed execution
  authorizations.
- Disk Guardian owns compiled capability validation, local execution checks,
  read-only telemetry, and a non-authoritative operational journal.
- Cenno presents status, preview, approval, progress, and cancellation through
  a dedicated authenticated IPC channel.

The initial implementation mirrors the pure, deterministic kernel in Personal
Contracts: one JSON-compatible aggregate, an explicit clock, immutable input,
and a decision/event pair for every accepted or denied command. It does not
import the Personal Contracts web application or alter either neighbouring
project.

Disk telemetry is a separate module. Its collector is the only read-only I/O
edge and calls Node's `statfs` API directly; threshold and trend evaluation is a
pure function and does not enter the authorization aggregate.

The operational monitor persists samples as bounded NDJSON and publishes an
atomic status snapshot. A user LaunchAgent starts the fixed Node entry point at
login and keeps one sequential collection loop alive. Its interval is five
minutes, I/O priority is low, and SIGTERM/SIGINT stop the loop between cycles.
The installer uses fixed `launchctl` arguments; it is not a general command
runner and refuses root execution.

The diagnostic collector is a second read-only I/O edge. It resolves only four
compiled symbolic roots below the trusted home directory, reads metadata without
following symlinks, and enforces file, depth, duration, and cancellation bounds.
Reports and previews are JSON data; preview byte estimates select non-overlapping
candidates so nested folders and files are not counted twice.

The running agent also exposes a dedicated Unix socket. Its parent directory is
`0700`; the socket and two independent 256-bit client credentials are `0600`.
Requests are size/time bounded, and the protocol accepts only versioned status,
four-scalar monitoring-policy reads/CAS updates, signed authorization import,
fixed scan start, run-journal, and cancellation messages.
Request payloads cannot contain roles, paths, commands, executables, or scan
parameters. The diagnostics response omits the full file observation set and
absolute scope roots. Credential possession authenticates one local same-user
client. The server derives the principal by matching the presented credential;
callers cannot assert a client ID. Personal Contracts may only publish signed
profile lifecycle, import signed authorizations, and read attested run events.
Cenno may read status, diagnostics, runs, and the Guardian-owned monitoring
policy. It may also read `get_security_status`, a strictly redacted snapshot of
Guardian's own execution health, trust in the Personal Contracts issuer,
executor identity state, and accepted profile-lifecycle head/counts. This read
uses only non-creating state readers: it never initializes an identity, pins an
issuer, repairs a journal, or writes a file. Each subsystem is isolated behind
a stable generic unavailable code, so malformed data cannot expose parser or
filesystem details or hide healthy independent state. The response contains no
PEM, private material, filesystem path, raw reason, or executor journal ID. It
does not infer the inverse trust relationship or Personal Contracts' event
cursor; Cenno directs users to Personal Contracts for those facts.

Cenno may CAS-update only warning/critical byte and basis-point thresholds,
then start or cancel an already imported fixed scan. Duplicate credentials are
rejected. The Personal Contracts Ed25519 signature separately proves
human-approved authorization scope.

Personal Contracts stores its Ed25519 private key in an owner-only `0700`
authority directory and `0600` non-symlink key file. Guardian never reads that
private key. Initial Guardian trust reads only Personal Contracts' fixed active
public pointer after the user confirms its exact SHA-256 fingerprint. Guardian
stores canonical public-only SPKI PEM in an owner-only generation-CAS registry;
the older single PEM is accepted only through an explicit migration and remains
untouched as evidence. Receipts use a strict versioned schema, sorted-key
canonical JSON, lowercase hexadecimal SHA-256 digests, and canonical unpadded
base64url Ed25519 signatures.

## Enforced invariants

- There is no command string, executable path, argument vector, process spawn,
  privileged helper, or cleanup implementation.
- Profiles select only adapters and symbolic roots compiled into the kernel.
  Adding another adapter or root requires a code change and tests.
- Profile versions cannot be replaced. An authorization binds the exact
  profile version, validated parameters, contract, executor, preview, estimate,
  and expiry instant.
- Claim is one-time and executor-specific. Start requires a claim. Progress is
  an integer from the previous value through 100. Terminal states are immutable.
- Cleanup profiles require a preview and an estimated byte count no greater
  than the profile limit.
- All commands, including malformed or unknown commands, create linked Decision
  and Event records. Authorization events record the prior and resulting state.
- Stored snapshots are schema-validated. Writes use an adjacent temporary file,
  atomic rename, owner-only `0600` permissions, in-process serialization across
  store instances, and a fail-closed filesystem lock for other processes.
- Authority trust has exactly one active key except after explicit active-key
  revocation. Rotation first adds one non-authorizing pending key; its presence
  blocks receipt import and execution. Commit requires the fixed Personal
  Contracts public pointer to match the staged key exactly, retires the old key,
  and activates the staged key in one generation. Abort revokes the never-active
  staged key and preserves the audit event. Every mutation supplies the expected
  generation and exact relevant fingerprints.
- Disk samples use `bavail` for space actually available to the unprivileged
  Guardian. Byte quantities and projections are decimal strings, while ratios
  use integer basis points, so large volumes never pass through floating-point
  arithmetic.
- Editable monitoring thresholds live in a separate owner-only `0600` snapshot.
  Updates require the exact prior revision, reject every field except two
  canonical decimal byte strings and two bounded integer basis-point values,
  and preserve `critical <= warning`. The service reloads the accepted snapshot
  before every collection cycle, so a successful update needs no restart.
- Trend projection requires at least three strictly ordered samples, stable
  total capacity, a minimum observation span, and a minimum decline. Stale data
  yields `unknown`; recovery, capacity changes, and insufficient history are
  never extrapolated.
- Diagnostic logs validate their complete schema, reject traversal-shaped
  relative paths and malformed byte values, serialize writers with an
  owner-only lock, retain at most 90 reports, and recover a status snapshot from
  an already-committed same-clock report after an interrupted write.
- IPC startup uses a bounded transport-only connection probe, so no external
  health method exists and a second Guardian instance cannot disconnect the
  active server. Only a verified stale socket may be removed; ambiguous probe
  failures leave the path untouched.
- An already-held `authorized-runs.json.lock` degrades only the execution
  subsystem. Monitoring, cached diagnostics, and monitoring-policy IPC still
  start, while run reads, event pages, authorization/profile imports, starts,
  and cancellation reject before dispatch. Status schema version 1 gains only
  a bounded `execution` health object; its sole degraded reason is the redacted
  `execution_store_lock_held`. Other run-store validation, permission, and I/O
  failures remain fatal.

## Trust boundary and known limitations

The original authorization module is a state-machine prototype, not an authority system.
Its `actor`, `roles`, and `contract.activate` input are caller assertions and
must never authorize a real execution. Personal Contracts must become the sole
issuer and lifecycle authority; Guardian may only validate a verifiable imported
receipt against its compiled profile registry and keep a non-authoritative run
cache.

The JSON journal is local and inspectable but not tamper-evident. The parent
directory is a real owner-only application-support directory, and receipt/run
reads use no-follow handles and require owner-only regular files.
Atomic rename prevents partial snapshots, but this first layer does not promise
power-loss durability. A lock left by a crashed writer intentionally blocks new
execution writes and reads; it is never auto-broken on an ambiguous age check.
Manual recovery requires stopping the service, independently verifying that no
Guardian process is active, preserving the specific owner-owned regular lock as
incident evidence, and only then moving it to Trash. Without that proof the
lock stays untouched and scans stay blocked.

Imported signed receipts are claimed once in an owner-only durable Guardian run
journal. Immediately before start, Guardian selects exactly one authorization ID
from the strictly validated snapshot and re-verifies that persisted receipt's
issuer, signature, compiled profile, executor, and expiry against the pinned
authority key. A malformed or untrusted unrelated historical receipt therefore
does not poison a distinct valid start, but duplicate IDs or malformed outer
store state still reject the entire snapshot. The audit API verifies each stored
receipt independently, returns bounded valid/invalid findings, and never exposes
an invalid finding as an executable receipt. The read-only adapter records
restart failure and maps abort to cooperative cancellation. Cleanup receipts
verify cryptographically but have no executable path.

If that recheck observes an imported or durably claimed authorization at or
after its bound expiry instant, Guardian does not leave the receipt looking
startable and does not invent a claim. Under the same owner-only run-store lock
used by claim/start, it terminalizes the authorization as `expired` and appends
exactly one `authorization.expired` event. The event has a canonical observation
time no earlier than the receipt expiry and the exact bounded result
`{"code":"authorization_expired"}`; retries and restarts return the same durable
transition without appending another event. A start that races expiry is ordered
by that lock: expiry may win only before start, while a durable start wins and
continues as a running scan. Signed event pages cover the expiry event exactly as
they cover every other journal event.

The authority registry validates exact fields, canonical timestamps, canonical
Ed25519 public-key identity, unique key IDs/fingerprints, state pointers, and a
replay of its complete mutation history. Reads reject symlinks, foreign
ownership, permissive modes, truncation, and non-`0700` parent directories.
Initial publish links a fully written and fsynced temporary inode without
replacing an existing registry; later lock-serialized generation updates use
atomic rename. The active key alone is used for import and immediate
pre-execution receipt verification. A separate all-recorded-public-keys keyring
is reachable only through receipt audit, allowing retired or revoked key history
to remain inspectable without authorizing it.

Scan progress is derived inside the fixed adapter from completed compiled
scopes. For the current four-scope profile the durable values are 25, 50, 75,
and 100; callers cannot submit their own percentages. A limit may end a partial
scan before every scope, after which the terminal success transition sets 100
to represent completion of the bounded operation.

Personal Contracts pulls Guardian claim/progress/result events through its
owner-only authenticated `get_run_events` channel and applies each event
directly through the kernel as `guardian.local`. Pages contain at most 100
events but are read from the complete persisted journal with a contiguous
sequence cursor; no aggregate run state is used to advance authority state.
Every page is wrapped in the exact `disk-guardian.run-event-page.v2` envelope
and signed by a Guardian-owned Ed25519 executor identity. The identity has a
stable journal ID and is separate from the Personal Contracts authorization
issuer. Its owner-only state rejects symlinks and blocks signing while a key
rotation is pending or after revocation. A fresh 32-byte Personal Contracts
challenge is signature-bound to each response, so a captured empty page cannot
be replayed to hide events appended after its original head.
Personal Contracts commits the last applied event sequence and prefix digest in
the same SQL transaction as the corresponding kernel transitions. Failed page
reconciliation leaves both state and cursor unchanged, while exact replay is a
no-op. Personal Contracts must explicitly pin the executor fingerprint and
journal ID; IPC authentication alone does not establish executor trust.

The event chain uses sorted-key JSON recursively (undefined object members are
omitted; arrays retain order). Its fixed genesis is
`sha256:11bec68d1239d9bbeece99e4486ef88691f1517e8467acff0b27a51dbfc0de79`,
the SHA-256 of `disk-guardian.run-events.v1.genesis`. Each next digest is
SHA-256 over canonical JSON `{event,previousDigest}`. Guardian calculates the
requested prefix from the full validated journal and rejects a mismatched or
future cursor. This detects gaps, rollback, and altered replay across the local
channel. The page signature authenticates the complete bounded response against
the explicitly pinned executor key. It does not protect against compromise of
the same macOS account while Guardian's private identity is available.

Personal Contracts schema v3 owns a bounded, append-only history of exact
profile identities and active-to-retired transitions. It publishes the signed
history over the Personal Contracts-only IPC method; Guardian validates the
safe genesis, contiguous digests, signer trust, and exactly one retirement per
generation. The shared owner-only filesystem gate linearizes manifest import
against receipt import and the start path through durable claim/start. A local
retirement is authoritative in Personal Contracts but may await Guardian
acknowledgement while Guardian is offline. Cenno can request cancellation through the dedicated typed
Guardian channel; Guardian remains the process that records the executor-side
terminal transition. That transition is not yet acknowledged to Personal
Contracts.

The running monitor deliberately has no cleanup authority. Status, diagnostics,
and the bounded scan-run journal are consumed through owner-only JSON/NDJSON
files, the CLI, and the dedicated authenticated socket. The Cenno UI exposes
typed read-only status/report views, the four-field Guardian policy editor, and
start/cancel controls for already imported, human-approved scan authorizations.
It has no import control and cannot edit targets, paths, interval, retention,
trend rules, or cleanup behavior. The
Guardian server enforces that separation with independent credentials and a
fixed per-principal method matrix.
The trust ceremony is local rather than cross-process atomic. Commit verifies a
single no-follow owner-only snapshot of the Personal Contracts active pointer;
Personal Contracts revocation or a subsequent rotation is not pushed to
Guardian automatically. An operator must stage and complete the corresponding
Guardian ceremony, and the local pending-state block begins only after staging.
The LaunchAgent pins the absolute Node executable used at installation time, so
a Node upgrade requires reinstalling the plist. The dedicated Guardian IPC is
separate from Cenno's MCP socket.

The LaunchAgent installer provisions both new credentials before stopping the
old service. During the fail-closed cutover it moves a legacy `ipc-token` to
Trash only when it is a real owner-owned `0600` regular file. Symlinks, foreign
ownership, or permissive modes stop installation. The server never accepts the
legacy credential.

## Required before destructive execution

1. Add a packaged cross-application test for signed expiry, cancellation, and
   restart recovery using the pinned Guardian executor identity and durable
   sequence/digest cursor.
2. Add the remaining coordinated Cenno UI for the implemented Guardian
   authority rotation/revocation and profile-retirement ceremonies.
3. Implement any cleanup adapter as a direct library API with a fixed identifier.
   Never concatenate command strings. Resolve symbolic roots through a fixed
   table, canonicalize paths, enforce the current user's home, and deny
   sensitive directories.
4. Revalidate authorization expiry immediately before any destructive phase,
   support cooperative cancellation, and persist progress/results transactionally.
5. Move durable production state to a single-writer SQLite store or add a
   recovery protocol for the fail-closed JSON lock.
