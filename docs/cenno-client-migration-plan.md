# Migrating the cenno-side Guardian client into this project

**Status:** Tier 1 landed (`ff233b3`); Tiers 2–3 proposed. **Baseline:** commit `5e5a2ac`.

## Where the code is

The work was developed inside the `cenno` repository and never committed there. It is
now parked in that repo as a stash:

```
cd ~/ai_projects/cenno
git stash list          # stash@{0}: disk-guardian integration (rolled back 2026-08-08)
git show stash@{0}                       # tracked-file changes
git show 'stash@{0}^3' --stat            # the untracked new files
```

Individual files can be read without restoring anything:

```
git show 'stash@{0}^3:src-tauri/src/guardian.rs'
git show 'stash@{0}^3:src-tauri/src/navigation.rs'
git show 'stash@{0}:src/SettingsWindow.tsx'
```

Nothing in this plan requires the cenno working tree to be disturbed.

## What actually exists on each side

Both clients speak the same protocol, against the same directory
(`~/Library/Application Support/app.disk-guardian`). They differ only in principal:
this app authenticates as `guardian-app` (`guardian-app.ipc-token`), cenno as `cenno`
(`cenno.ipc-token`). **The migration must keep the `guardian-app` token filename** —
the principal determines what Guardian authorises.

| | `app/src-tauri/src/guardian.rs` (here) | cenno's `guardian.rs` (stashed) |
|---|---|---|
| Size | 352 lines | 1,845 lines |
| Payloads | opaque `serde_json::Value` passthrough | ~40 typed structs/enums |
| Response validation | envelope only (version, requestId, ok) | envelope + ~350 lines of semantic validation |
| Token handling | `read_to_string` | `O_NOFOLLOW`, regular-file check, mode `0600`, uid check |
| Socket handling | `connect` and hope | symlink rejection, is-a-socket, mode `0600`, uid check |
| Directory handling | none | symlink rejection, mode `0700`, uid check |
| Response size cap | 1 MiB | 1 MiB + `MAX_JS_SAFE_INTEGER` clamps, collection caps |
| I/O | `std` + `spawn_blocking` | `tokio` async + timeout |
| Commands | 11, incl. **cleanup preview** | 8, **no cleanup preview** |
| Error contract | rejects with `{"code","message"}` JSON | rejects with a bare `String` |

So cenno's client is a superset on *rigor* and a subset on *surface*. Neither one
simply replaces the other.

## Recommendation: port the hardening and the types, keep this app's shell

Three tiers, in the order I'd do them. Each is independently shippable and independently
revertable now that the repo is under version control.

### Tier 1 — filesystem hardening — **DONE** (`ff233b3`)

Port these six functions from cenno's `guardian.rs` into this app's `guardian.rs`,
unchanged apart from the error type:

`validate_and_read_token`, `validate_directory`, `validate_socket`, `reject_symlink`,
`validate_regular_owner_only`, `no_follow_flag` / `effective_uid`.

They slot in ahead of the existing `UnixStream::connect` in `exchange()`. They add no
dependencies (`libc` is avoidable — cenno declares `geteuid` via `unsafe extern "C"`)
and no protocol change. Map each failure onto the existing
`GuardianError::new("socket_unavailable" | "token_invalid", …)` codes so the frontend's
`toGuardianClientError` keeps working.

**Why first:** this is the part with no design argument attached. A world-writable or
symlinked token path is a real privilege problem for a daemon that deletes files, and
this app currently does not check.

**Test:** landed with seven fixture tests (`tempfile` added as a dev-dependency) plus an
`#[ignore]`d `accepts_the_live_guardian_directory_socket_and_token`, which checks the
validators against the running daemon rather than a fixture:

```
cd app/src-tauri && cargo test --lib                # 18 pass
cd app/src-tauri && cargo test --lib -- --ignored   # needs a running Guardian
```

### Tier 2 — typed payloads (medium risk)

Replace the `Value` passthrough with cenno's typed model plus its validators.

**Two hazards to resolve before starting:**

1. **`deny_unknown_fields` on 15 of the structs.** That makes the bridge fail closed the
   moment the Guardian service adds a field — an upgrade of `src/ipc.js` would break the
   app rather than degrade. Decide deliberately: either strip the attribute, or accept
   lockstep versioning between daemon and app. I'd strip it and rely on `schemaVersion`.
2. **`GuardianStatus` drops `execution`.** `app/src/guardian/types.ts` declares
   `MonitoringStatus.execution?: unknown`, and cenno's struct has no such field. Typing
   the bridge would silently delete it from the payload the webview receives. Check
   whether any view reads it before porting; add the field if so.

Also note the frontend already mirrors these shapes in `types.ts` (209 lines). After
this tier, the Rust types and `types.ts` are two hand-maintained copies of one contract
that only the daemon actually defines — worth a follow-up to generate one from the other.

**Leave the cleanup-preview commands exactly as they are.** They have no typed
counterpart in cenno and the entries payload is deliberately passed through untouched.

### Tier 3 — tray + notifications (additive feature, no conflict)

This app has no tray at all. The stashed cenno diff has a complete implementation:

- `tray.rs`: a disabled-by-default status item, `refresh_guardian_item(app, severity)`
  with `healthy / warning / critical / unknown / unavailable` labels, updated on the
  main thread.
- `lib.rs`: `guardian_request_notification_permission` (explicitly gated behind a user
  gesture — never requested at startup or during polling) and
  `guardian_transition_should_notify`, which fires only on a *change* into warning or
  critical from an already-observed severity.
- `config.rs`: `GuardianConfig { notifications_enabled }`, opt-in, defaulting to off.

Read it with `git diff 'stash@{0}^' 'stash@{0}' -- src-tauri/src/lib.rs src-tauri/src/tray.rs src-tauri/src/config.rs`.

Porting needs `tauri-plugin-notification = "2"` added to `app/src-tauri/Cargo.toml`, and
a config home — this app has no config module, so `notifications_enabled` needs somewhere
to live. Simplest is Guardian's own monitoring-policy store rather than inventing a
second settings file in the app.

The polling that drives `refresh_guardian_item` already exists on the frontend side in
`src/guardian/hooks.ts` (`setInterval`, bounded while runs are active). Decide whether the
tray polls in Rust or the webview pushes severity down — the cenno version did the latter.

## What I would not migrate

- **`SettingsWindow.tsx` / `.css` / `.test.tsx`** (~3,300 lines). This is cenno's own
  four-tab settings shell with a Guardian tab bolted on, including cenno-specific tab
  routing via `?tab=` query params. This app already has `views/Overview | Sources |
  Journal | Settings`, `components/StorageStrata`, `ProgressMeter`, `CleanupPreviewPanel`,
  and a `format.ts`. The Guardian-specific rendering inside the cenno file is a strictly
  poorer version of what is already here. Nothing to take.
- **`navigation.rs`** — deferred by decision, see below.

## Open decision: `navigation.rs` vs `contracts.rs`

**Deferred — not part of the tiers above.**

This app's `contracts.rs` compiles the origin in (`http://localhost:8080`) and its doc
comment cites spec §8.2/§9: *"The webview may only ask to open the compiled Personal
Contracts origin… It can never supply a URL, path, credential, or any other authority
material."*

cenno's `navigation.rs` (430 lines) replaces that with an origin the owner pins through a
CLI ceremony, persisted in a `trust/personal-contracts-review-origin.json` file with a
schema version, a 4 KiB cap, and permission checks. It was **never wired in** on the cenno
side — no `pub mod navigation`, no callers, no frontend references. It is unproven code.

This is a genuine design disagreement, not an upgrade: it moves the origin from
compile-time authority to runtime trust state. Resolving it means deciding whether the
spec's §8.2 constraint is satisfied by "owner-pinned via a ceremony the webview cannot
reach" — a question about the spec, not about the code. Worth settling against
`docs/product-spec.md` and `docs/executor-attestation-ceremony.md` before either path.

## Suggested sequencing

1. ~~Tier 1, with its tests, verified against a live daemon.~~ **Done — `ff233b3`.**
2. Resolve the two Tier 2 hazards, then Tier 2.
3. Tier 3 once the config home question is answered.
4. Settle the `navigation.rs` design question separately.
5. Drop `stash@{0}` in the cenno repo only after Tiers 1–3 land here.
