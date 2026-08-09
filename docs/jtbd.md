# Disk Guardian

> Warns a macOS developer before free space breaks a build, shows bounded read-only evidence of where the space went, and acts only after a human signs one specific, expiring authorization.

*Machine-readable source of truth: [`../jtbd.json`](../jtbd.json). Companion messaging seeds live outside the repo at `~/jtbd/disk-guardian/messaging-angles.md`. No `gtm-brief.md` was generated — see below for why.*

> [!WARNING]
> **Every claim below is INFERRED from repository documents, not validated with a user.**
> No interview, transcript, or review data exists for this project. The Granularity
> Gate **fails** on `evidence_quote` (score 0 — blocking), because zero user quotes
> exist; every quotation here is the project authors' own design claim. Read this as
> a sharpened statement of intent and a list of things to go test — not as demand
> evidence. Citations are `file:line` or `file §section` against
> `/Users/glebkalinin/ai_projects/disk-guardian`.

## The job

When **free space on my Mac is falling toward the point where builds, installs, and temporary writes start failing, and an agent or script is asking to "just clean it up"**, I want to **be warned early, see exactly which folders grew and by how much, and approve one bounded action rather than granting shell or admin access**, so I can **keep working without a `no space left` failure, and without ever wondering what was deleted or by whose authority**.

*(INFERRED from README.md:18-27; docs/product-spec.md:28-49)*

## Who hurts, and how

**Who:** A macOS developer running local builds, package installs, and coding agents on a single-user machine. *(INFERRED from docs/product-spec.md §2, §16.6 — the repo asks what free-space reserve is needed before dependency installation and Tauri compilation, which is the sharpest picture of the user it contains. No real person is described anywhere.)*

**What hurts:** Existing cleanup tools present one of two unsafe extremes — "opaque automatic cleanup with weak user understanding; or unrestricted command execution that is difficult to audit or bound" (docs/product-spec.md:31-34). Neither gives early warning with evidence attached.

**What it costs today:** "Low disk space can cause application failures, incomplete writes, broken builds, and macOS instability" (docs/product-spec.md:28-30) — lost work and a debugging detour at the worst possible moment. **Never quantified**: the repo contains no time cost, no frequency, no reserve figure.

## What they're doing now

**This is the weakest part of the analysis.** The repo names only the tools it declines to wrap — Mole and the "Disk Cleanup" CLI scripts (docs/product-spec.md:63; README.md:308-311) — and implies manual inspection by promising sources "without requiring a manual investigation" (README.md:20-21). `df`, Finder's storage pane, and DaisyDisk are **category inference, not repo evidence**. Nobody has described an attempt and why it failed.

## Switch forces

| Force | What the documents say (INFERRED — no user was asked) |
|---|---|
| **Push** — why leave today | The current trade is bad in both directions: opaque auto-cleanup you can't understand, or unbounded command execution you can't audit (product-spec.md:31-34). Growth investigation is manual (README.md:20-21), and the failure announces itself as a broken build rather than a warning (product-spec.md:28-29). |
| **Pull** — why come here | Bounded evidence *plus* retained authority: read-only metadata scans inside compiled symbolic roots (product-spec.md:56-59); one-time signed authorizations that expire and cannot be replayed (README.md:132-141); the exact entry list and byte estimate reviewable *before* the approval screen (destructive-readiness §13.2); skips and partial coverage as prominent as successes (§13.7). |
| **Habit** — what keeps them stuck | One-command habits with no approval ceremony: `df`, Finder, a space visualizer, a hand-rolled cache script. Only Mole and Disk Cleanup are actually evidenced (product-spec.md:63); the rest is inference. **Least-supported force of the four.** |
| **Anxiety** — what they fear | (1) *Deleting something I still need* — answered by move-to-Trash via a direct macOS API with Put Back, never an unlink (destructive-readiness §9), per-entry revalidation before each mutation (§7.3), no select-all across scopes (§13.1). (2) *The ceremony is too heavy to bother with* — the approval path is genuinely twelve steps (product-spec §6) and **nothing in the repo addresses this second fear.** |

## What it must do

- Warn before disk pressure causes avoidable failures, with the cause attached (product-spec.md:41).
- Explain risk from free space, thresholds, trend, and scan coverage — including when the evidence is stale (product-spec.md:42; README.md:127-131).
- Identify growth sources from bounded read-only metadata, never file contents (product-spec.md:43, :56-58).
- Show the exact proposed bounds — max files, depth, duration, expiry, profile digest — next to the action (product-spec §9).
- Require a separate explicit human approval per authorization, and a separate explicit Start (product-spec.md:46, :88-90).
- Show durable progress, cooperative cancellation, partial coverage, and a report that survives restart (product-spec §10).
- Reconcile a local run journal into Personal Contracts' authoritative signed audit (README.md:148-151).
- Run as the current user, no root helper (product-spec.md:49).

## How it must feel

- **Calm, not alarmed** — quiet ambient signal, severity used sparingly (product-spec §11.1).
- **In authority** — nothing happens that the person did not name and sign (README.md:10-14).
- **Trustworthy on its face** — no green "safe" claim when evidence is partial or stale (product-spec.md:297-298).
- **Unembarrassing** — no celebratory cleanup language; the report states what was moved (destructive-readiness §13.5).

## What it ships

- Menu-bar severity and a quiet notification: severity, free-space summary, one plain consequence, one suggested question (product-spec §8.1).
- Overview: state, bytes, freshness, threshold reasons, trend, and a storage-strata capacity visualization separating volume capacity from bounded evidence (§7.1, §11.2).
- Sources: redacted relative candidates by symbolic scope, observed bytes, growth since the prior comparable scan, limits, stop reason, explicit partial errors (§7.2).
- Scan journal across imported / claimed / running / succeeded / failed / cancelled / expired (§7.3).
- Ed25519-signed executor event pages reconciled into the authoritative audit (README.md:132-151).

## What it must NOT do

- No arbitrary shell, subprocess, or command-string execution (product-spec §12.1).
- No root access, no privileged helper (§12.2).
- No automatic cleanup — every execution needs a fresh, human-approved, one-time authorization (§12.3).
- No file-content reads, no symlink traversal at any path component (§12.4-6; destructive-readiness §7.2).
- Fixed compiled symbolic roots only; never an agent-supplied absolute path (§12.5).
- Cenno must not mint roles, approvals, or authorizations (product-spec.md:65-66).
- Never claim complete disk attribution from a bounded sample (§11.2).
- No celebratory language, no "freed", no green success claim (destructive-readiness §13.5).

## Opportunity scores (creator estimates — hypotheses, not measurements)

`opportunity = importance + max(0, importance − satisfaction)`. Importance and
satisfaction were **inferred from repo emphasis and implementation maturity**, not
rated by any respondent. Tiers: ≥12 prioritize, ≤8 skip.

| # | Outcome | Stage | Imp | Sat | Opp | Tier |
|---|---|---|---|---|---|---|
| 1 | Minimize the time it takes to learn that free space is trending toward failure when a build, install, or compile is about to run | monitor | 9 | 3 | **15.0** | prioritize |
| 2 | Minimize the number of privileges granted to an automated agent when it needs to act on disk pressure | confirm | 8 | 2 | **14.0** | prioritize |
| 3 | Minimize the likelihood of removing something still needed when reclaiming space under time pressure | execute | 9 | 4 | **14.0** | prioritize |
| 4 | Minimize the time it takes to identify which folders caused recent growth when free space drops | locate | 8 | 4 | 12.0 | prioritize |
| 5 | Minimize the time it takes to confirm what an approved maintenance run actually did when it finishes | conclude | 7 | 3 | 11.0 | marginal |
| 6 | Increase the likelihood that a removal can be reversed when the wrong item was selected | modify | 8 | 5 | 11.0 | marginal |

## Open questions

- Does anyone actually get warned **in time**? A five-minute LaunchAgent cadence plus default thresholds may still fire after the build has died. No lead-time target is specified anywhere.
- **Is the ceremony acceptable under pressure?** Twelve steps (product-spec §6) plus a Personal Contracts review, against a stalled build. If the answer is no, the person runs `rm -rf` on a cache directory instead and the entire thesis fails. Nothing in the repo tests this.
- How much does exact `st_size`/`mtimeNs` revalidation skip on a live cache directory, and at what skip rate does an honest report read as useless? (destructive-readiness open decision 2.)
- Do users read "moved to Trash, space not reclaimed until you empty it" as safety, or as the job left unfinished? Guardian deliberately does not empty Trash (§13.6).
- Is "without granting an agent shell access" a *felt* fear for this audience, or the authors' fear?
- Does the storage-strata visualization avoid implying whole-disk attribution, or do people read sampled proportions as the whole disk anyway?
- Which incumbent does the person actually leave — `df`, Finder, DaisyDisk, a cache script, or nothing?

---

**Evidence source:** repo_documents (no interview, no transcript, no reviews)
**Granularity Gate:** FAILS — `evidence_quote` scores 0 (blocking). Deterministic run of `scripts/validate_granularity.py`: actor 2, context 2, workaround 1, measurable outcome 2, quote 0 — total 7/10, `passes: false`. My own read is harsher than the script's on actor specificity (a role, not a named actor) and measurable outcome (directional only — no reserve GB, no lead time, no acceptable skip rate).
**Weaknesses:** no user quotes; current workaround named but never observed failing; no quantified target.
