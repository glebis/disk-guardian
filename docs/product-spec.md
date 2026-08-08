# Disk Guardian Product and Interface Specification

**Status:** Draft 0.1  
**Platform:** macOS  
**Application stack:** Tauri 2, Rust, React, TypeScript  
**Execution model:** current user only; no root helper  
**Language:** English

## 1. Summary

Disk Guardian is a standalone macOS application for monitoring disk pressure,
explaining where space is going, and guiding the user through explicitly
approved, bounded maintenance.

Cenno is not the Disk Guardian workspace. Cenno provides quiet notifications
and suggests useful questions when disk risk changes. Selecting a notification
opens the relevant view in Disk Guardian. Disk Guardian owns detailed status,
diagnostics, scan progress, reports, and settings. Personal Contracts remains
the sole authority for approvals and execution authorizations.

The initial product is read-only. It monitors available space and performs only
bounded metadata scans. Cleanup execution remains unavailable until a separate
destructive-readiness specification and approval flow are complete.

## 2. Problem

Low disk space can cause application failures, incomplete writes, broken builds,
and macOS instability. Existing cleanup tools often present one of two unsafe
extremes:

- opaque automatic cleanup with weak user understanding; or
- unrestricted command execution that is difficult to audit or bound.

Users need early warning, understandable evidence, and safe next actions without
granting an agent arbitrary shell, filesystem, or administrator access.

## 3. Product goals

Disk Guardian must:

1. Warn before disk pressure causes avoidable failures.
2. Explain risk using current free space, thresholds, trend, and scan coverage.
3. Identify meaningful sources of growth using bounded, read-only metadata.
4. Present one clear next action without implying that cleanup is automatic.
5. Show live run state, cooperative cancellation, partial coverage, and results.
6. Require explicit human approval for each execution authorization.
7. Keep a local run journal and reconcile signed lifecycle events to Personal
   Contracts.
8. Operate as the current macOS user without root access.

## 4. Non-goals

The initial product does not:

- delete, move, trash, compress, or modify user files;
- execute arbitrary commands or user-provided command strings;
- inspect file contents;
- follow symbolic links during diagnostics;
- scan system folders, other user accounts, or cloud storage by default;
- reuse Cenno's agent-facing MCP socket;
- let Cenno mint roles, approvals, or execution authorizations;
- claim complete disk attribution from a bounded diagnostic sample;
- implement or wrap Mole, Disk Cleanup scripts, or another CLI cleanup tool.

## 5. Product boundaries

| Component | Owns | Must not own |
| --- | --- | --- |
| **Cenno** | Menu-bar signal, macOS notifications, suggested questions, and opening a specific Disk Guardian view | Detailed diagnostics, scan execution, approval issuance, or cleanup controls |
| **Disk Guardian app** | Detailed status, source diagnostics, scan journal, progress, reports, monitoring settings, and approval handoffs | Human identity, policy authority, arbitrary execution, or silent cleanup |
| **Disk Guardian LaunchAgent** | Collection, bounded scans, signed executor events, and authenticated local IPC | Root privileges, UI authority, or agent-supplied paths and commands |
| **Personal Contracts** | Human review, deterministic policy, one-time authorization issuance, and authoritative lifecycle audit | Filesystem scanning or direct cleanup execution |

## 6. Primary user journey

1. The LaunchAgent detects that warning or critical thresholds have been
   reached.
2. Cenno shows a quiet native notification with a short explanation and a
   suggested question, for example: **“Disk space is critical. What is taking
   space, and what can I safely review?”**
3. The user opens Disk Guardian from the notification.
4. Disk Guardian shows current risk, evidence freshness, trend, and the latest
   bounded diagnostic result.
5. If more evidence is needed, Disk Guardian presents the exact proposed scan
   limits before opening Personal Contracts.
6. The user reviews and approves or rejects the proposal in Personal Contracts.
7. The approved signed authorization is delivered to Guardian.
8. Disk Guardian shows the imported authorization but does not start it
   automatically.
9. The user explicitly selects **Start scan** in Disk Guardian.
10. Disk Guardian shows durable progress and permits cooperative cancellation.
11. The final report states what was observed, which bound stopped the scan,
    whether coverage was partial, and that no files were changed.
12. Personal Contracts synchronizes the signed executor lifecycle into its
    authoritative audit.

## 7. Information architecture

The standalone app has four primary sections.

### 7.1 Overview

The Overview answers three questions:

- How urgent is the situation?
- What evidence supports that assessment?
- What is the safest useful next action?

Required content:

- healthy, warning, critical, unknown, or execution-degraded state;
- available and total bytes with a human-readable percentage;
- observation time and stale-data state;
- threshold reasons and trend when valid;
- a storage-strata visualization that distinguishes whole-volume capacity from
  bounded diagnostic evidence;
- the latest scan coverage and result;
- a Cenno-suggested question when the app was opened from a notification;
- an explicit statement that no changes were made.

### 7.2 Space sources

The Sources view presents bounded evidence rather than claiming a complete disk
inventory.

Required content:

- compiled symbolic scope, never an agent-provided absolute root;
- relative, redacted candidate location;
- observed metadata size;
- growth since the comparable prior scan when valid;
- scan limits and stop reason;
- unreadable or skipped areas as explicit partial errors;
- preview reference and estimated bytes when applicable;
- a visible statement that diagnostic evidence is not cleanup approval.

### 7.3 Scan journal

The journal displays imported authorizations and executor runs.

Required states:

- `imported`
- `claimed`
- `running`
- `succeeded`
- `failed`
- `cancelled`
- `expired`

Each row includes authorization ID, profile ID and version, expiry, timestamps,
progress, terminal result, and whether Personal Contracts has accepted the
signed event cursor.

Action rules:

- **Start scan** is shown only for an imported, unexpired, executable
  authorization.
- **Cancel scan** is shown only for a running authorization.
- Terminal runs expose no start or cancel action.
- Duplicate clicks are suppressed while an action is pending.
- A start response triggers bounded polling or subscription until a terminal
  state is visible; a one-time refresh is insufficient.
- Progress remains visible long enough to be understood even when a scan
  completes quickly.

### 7.4 Settings

Disk Guardian owns monitoring settings. Cenno may display notification
preferences but must not become the detailed settings workspace.

Initial editable settings:

- warning bytes;
- critical bytes;
- warning basis points;
- critical basis points.

Operational fields remain compiled or Guardian-owned and are not exposed to an
agent or generic client:

- target path;
- scan roots;
- collection interval;
- retention;
- timeout implementation;
- adapter selection;
- cleanup behavior.

Updates use exact schema validation and revision compare-and-swap.

## 8. Cenno integration

Cenno exposes only an ambient surface for Disk Guardian.

### 8.1 Notification content

A notification contains:

- severity;
- concise free-space summary;
- one plain-language consequence;
- one suggested question or safe next step;
- an action that opens Disk Guardian.

Example:

> **Disk space is critical**  
> 6.4 GB remains. Builds and temporary writes may fail.  
> **Open Disk Guardian**

### 8.2 Opening Disk Guardian

Cenno sends only a typed, allowlisted navigation intent, such as:

```json
{
  "version": 1,
  "view": "overview",
  "reason": "critical_space"
}
```

The navigation message must not contain:

- raw filesystem paths;
- commands;
- roles or approval claims;
- IPC credentials;
- receipt material;
- arbitrary URLs.

### 8.3 Cenno UI reduction

The existing detailed Guardian workspace inside Cenno is transitional. It must
be reduced to:

- current severity and freshness;
- notification preference;
- an **Open Disk Guardian** action;
- a short degraded/unavailable message when the app or service cannot be
  reached.

## 9. Personal Contracts handoff

Disk Guardian may prepare or open a review for one bounded proposal. It must not
approve, reject, deliver, or start an authorization on the user's behalf.

The review must show:

- contract ID;
- capability profile ID, version, and digest;
- fixed executor ID;
- maximum files;
- maximum depth;
- maximum duration;
- result limit;
- expiry;
- preview identity when required;
- explicit read-only effect;
- explicit absence of cleanup authority.

After approval, delivery remains a separate explicit action. Starting the scan
remains a separate explicit action in Disk Guardian.

## 10. Progress behavior

Progress is durable executor state, not a decorative animation.

Requirements:

- display the latest signed or locally durable percentage;
- show the current symbolic scope when available;
- poll at a bounded interval or subscribe to typed events while running;
- stop polling immediately at a terminal state;
- recover the correct state after app reload or restart;
- never regress progress;
- show a terminal 100% state for success;
- distinguish a partial successful scan from a complete inventory;
- retain the final state after fast runs rather than leaving the UI at 0%.

The current scope-granular collector may emit 25%, 50%, 75%, and 100%. If a
bound is reached in the first scope, it may emit 25% followed by terminal
success at 100%. The interface must represent this truthfully.

## 11. Visual direction

Disk Guardian should feel like a precise macOS instrument rather than an agent
dashboard or generic settings panel.

### 11.1 Design principles

- quiet, dense, and legible;
- system-native interaction behavior;
- severity used sparingly;
- metadata and limits visible near actions;
- no celebratory cleanup language;
- no green “safe” claim when evidence is partial or stale;
- no card grid when a ruled list or timeline communicates structure better.

### 11.2 Signature element

The **storage strata** visualization is a vertical capacity core. It separates:

- genuinely available volume space;
- the critical threshold boundary;
- space outside diagnostic scope;
- bounded observed sources.

It must not imply that sampled source proportions represent the entire disk.

### 11.3 Accessibility

- all actions are keyboard accessible;
- visible focus treatment;
- semantic headings, lists, tables, and progress values;
- status changes use appropriate live regions without excessive announcements;
- color is never the only status cue;
- reduced-motion preferences are respected;
- minimum desktop window size remains usable;
- responsive fallback remains understandable in a web prototype.

## 12. Security and privacy requirements

1. No arbitrary shell, subprocess, or command-string execution.
2. No root access or privileged helper.
3. No automatic cleanup.
4. No file-content reads during diagnostic scans.
5. Fixed compiled symbolic roots only.
6. No symlink traversal.
7. Owner-only application data and IPC credentials.
8. Separate Cenno and Personal Contracts IPC credentials with server-side
   method allowlists.
9. Exact signed authorization verification before execution.
10. One-time claim and bounded expiry.
11. Profile lifecycle retirement checked immediately before durable start.
12. Signed, challenge-bound executor event pages for Personal Contracts.
13. Corrupt or unavailable trust state fails closed.
14. Read-only monitoring remains available when execution state is degraded,
    where safely possible.

## 13. Prototype scope

The interface prototype in `app/` includes:

- separate React/Vite package;
- minimal Tauri 2 shell source;
- Overview, Sources, Journal, and Settings views;
- realistic bounded scan data;
- an inert Personal Contracts handoff dialog;
- responsive layout and keyboard focus states;
- behavior tests proving navigation and cleanup absence.

The prototype does not yet include:

- production Guardian IPC wiring;
- live polling or event subscription;
- native Cenno-to-Guardian app navigation;
- a working Personal Contracts deep link;
- packaged app assets, signing, or notarization;
- cleanup preview or execution.

## 14. MVP acceptance criteria

The read-only desktop MVP is complete when:

1. Disk Guardian launches as a separate signed macOS app.
2. The app reads status, diagnostics, runs, policy, and redacted security state
   from authenticated local Guardian IPC.
3. Cenno shows notifications and opens a typed Disk Guardian destination.
4. Cenno no longer hosts the detailed Guardian workspace.
5. The app displays stale, partial, degraded, and error states truthfully.
6. A human can review an authorization in Personal Contracts without identity
   forgery or an arbitrary URL.
7. An imported authorization requires a separate Start action.
8. Running scans display durable progress and terminal state without manual
   refresh.
9. Cooperative cancellation is visible and tested.
10. Restart restores the correct run state.
11. Personal Contracts accepts signed lifecycle events idempotently.
12. No production source path can execute cleanup, shell commands, or root
    operations.
13. Unit, protocol, restart, and near-packaged cross-app tests pass.

## 15. Delivery phases

### Phase 1 — Interface prototype

- standalone React/Tauri source;
- static realistic data;
- final information architecture and visual direction;
- no production actions.

### Phase 2 — Read-only live app

- authenticated Guardian IPC client;
- live status, diagnostics, policy, and run journal;
- progress polling or subscription;
- typed Cenno open-app handoff.

### Phase 3 — Approval handoff

- exact-origin Personal Contracts review navigation;
- explicit proposal, approval, delivery, and start states;
- packaged cross-app restart and expiry tests.

### Phase 4 — Destructive-readiness design

Before any cleanup implementation, produce a separate specification covering:

- immutable preview identity;
- exact entry binding;
- revalidation before each mutation;
- owner and symlink checks;
- current-user-only roots;
- byte, count, and time limits;
- cooperative cancellation semantics;
- Trash behavior through a direct macOS API;
- key rotation, revocation, recovery, and tamper-evident audit requirements.

No cleanup adapter may be enabled merely because the interface exists.

This specification now exists as Draft 0.1 at `docs/destructive-readiness-spec.md`.

## 16. Open decisions

1. Should Disk Guardian be a conventional Dock app, a menu-bar app with a full
   window, or both?
2. Should progress use bounded polling first or a dedicated authenticated event
   stream?
3. Which exact Disk Guardian destinations may Cenno open?
4. Should notification thresholds remain editable only in Disk Guardian, with
   Cenno exposing notification enablement only?
5. What packaged macOS automation will verify Cenno notification → Disk Guardian
   window → Personal Contracts review?
6. What minimum free-space reserve is required before dependency installation,
   Tauri compilation, and packaging are allowed on a development machine?

