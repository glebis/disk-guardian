# Heuristic Evaluation — Disk Guardian desktop app

**Mode:** Evaluation · **Input type:** Codebase (React/TypeScript source at `app/src/`, read in full) plus one user-supplied screenshot of the Run journal screen
**Date:** 2026-08-16 · **Evaluator:** single (Kimi, humane:nielsen-heuristics skill)

**Inventory examined:**

- Titlebar with `ServiceState` service indicator (`App.tsx:29-54`)
- Sidebar navigation, 4 sections + approval trust note (`App.tsx:92-117`)
- **Overview** — severity headline, sample freshness/stale notice, reasons, trend, question block, storage strata figure, latest-scan summary strip (`views/Overview.tsx`, `components/StorageStrata.tsx`)
- **Space sources** — limits strip, grouped candidates, scope coverage table, partial-coverage notice, safety callout (`views/Sources.tsx`)
- **Cleanup review** — presets, per-entry checkbox selection, draft summary card, stale-report notice, preview panel, cleanup-disabled state (`views/CleanupReview.tsx`, `components/CleanupPreviewPanel.tsx`)
- **Run journal** — status chips, run facts, outcome counts, progress meters, start/cancel controls, empty state (`views/Journal.tsx`, `components/ProgressMeter.tsx`, `guardian/hooks.ts`)
- **Settings** — notifications toggle, thresholds form with validation, Guardian-owned operation, Automation prototype tab (`views/Settings.tsx`)
- **Handoff dialog** — scan and cleanup variants (`components/HandoffDialog.tsx`)
- **Degraded banner** and error copy table (`components/DegradedBanner.tsx`, `strings.ts:148-187`)
- Styles for focus, hover, reduced-motion, responsive breakpoints (`styles.css`)

## Findings by heuristic

### H1 — Visibility of system status · rollup: Sev 2

- **[Sev 2]** The journal only polls while a run is `running`. A cleanup run is started by the Guardian service, not by this app: while it sits in `imported` (or `claimed`) state no polling happens, so when the service starts it the journal does not update until the user presses Refresh — on the exact screen whose job is live run evidence. *Evidence:* `guardian/hooks.ts:146-157` (`hasRunning` checks only `status === "running"`); `views/Journal.tsx:200-205` states cleanup runs are service-driven. *Fix:* poll while any run is in a non-terminal state (`imported`, `claimed`, `running`).
- Checked and found OK: titlebar service indicator with 15 s heartbeat recovery (`App.tsx:35-38`); stale-sample and stale-report notices (`Overview.tsx:155-164`, `CleanupReview.tsx:120-134`); progress meter with text value and `aria-valuetext` (`ProgressMeter.tsx:13-25`); `aria-live` loading announcements (`Journal.tsx:111-117`); busy labels on actions ("Preparing…", "Saving…", "Opening…").

### H2 — Match between system and real world · rollup: Sev 2

- **[Sev 2]** Every cleanup run row carries the chip "Cleanup · moved to Trash" regardless of status — including `imported` and `running` runs that have moved nothing yet. In a product whose core promise is precise truth about what moved, the chip asserts an outcome before it exists. *Evidence:* `views/Journal.tsx:146` renders the chip whenever `isCleanupRun(run.profileId)`, with no status condition; visible in the user-supplied journal screenshot next to a "Succeeded" row, where it is redundant, and it would be wrong next to "Imported". *Fix:* show "Cleanup" as the kind chip and reserve "moved to Trash" for terminal runs that actually moved entries.
- **[Sev 1]** Scan run summaries render "1 files" — no plural handling on the file count. This is not hypothetical: the contract test pinned from the live service asserts the app renders "1 files · 36 bytes observed" for real data. *Evidence:* `views/Journal.tsx:79` interpolates `${result.files.toLocaleString()} files`; `app/src/runs-contract.test.tsx` documents the rendered string. *Fix:* route the count through the `plural` helper in `strings.ts` like every other count sentence.
- **[Sev 1]** The Overview summary strip renders the raw wire enum in lowercase ("succeeded · 16 Aug 2026, 23:55") while the journal maps the same values to capitalized labels ("Succeeded"). *Evidence:* `views/Overview.tsx:235` (`${latestRun.status}`) vs `views/Journal.tsx:16-24` (`STATUS_COPY`). *Fix:* reuse `STATUS_COPY[status].label`.
- Checked and found OK: plain-language error copy with no service messages leaked (`strings.ts:148-187`, `DegradedBanner.tsx:6-9`); Trash/Finder real-world language throughout; whole-sentence plural templates (`strings.ts:24-33`).

### H3 — User control and freedom · rollup: none

- Checked: "← Back to space sources" exit from the review flow (`CleanupReview.tsx:102`); Cancel scan control (`Journal.tsx:216-225`); dialog closes via Escape, backdrop click, and an initially-focused Cancel button (`HandoffDialog.tsx:60-67, 93, 204`); every destructive-path screen states Trash reversibility. No issues.

### H4 — Consistency and standards · rollup: Sev 2

- **[Sev 2]** The notifications toggle says "Stored on this Mac only" but is a React `useState` in the App component — it resets to on every launch. The words claim persistence the behavior doesn't have. *Evidence:* `App.tsx:68` (`useState(true)`), `views/Settings.tsx:150-151`. *Fix:* persist the flag (e.g. localStorage or a Guardian preference) or soften the copy.
- **[Sev 1]** Every interactive element gets the app's cobalt focus outline except the cleanup-review checkboxes, which fall back to the browser default ring. The orphaned `.select-box` rules (used by no component) still carry the intended checkbox focus style — the style and the control drifted apart. *Evidence:* `styles.css:48, 267, 374` style focus for nav, buttons, fields, tabs, presets; `styles.css:324-327` (`.select-box`) matches nothing in `app/src/`; the live checkbox rule `styles.css:421` has no `:focus-visible`. *Fix:* point the orphaned focus rule at `.review-entry input` and delete the dead `.select-box` block.
- Checked and found OK: one shared vocabulary table for stop reasons (`strings.ts:36-43`); consistent button classes and tab ARIA (`Settings.tsx:287-295`).

### H5 — Error prevention · rollup: none

- Checked: presets exclude Downloads and Trash by construction (`CleanupReview.tsx:29-35`); overlapping candidates are deduplicated so the same bytes can't be selected twice (`Sources.tsx:107-110`); threshold validation blocks critical > warning and malformed input before submit (`Settings.tsx:31-59`); the preview is immutable and entries are revalidated before any move (`CleanupPreviewPanel.tsx:84-92`); submit buttons disable while invalid or busy (`HandoffDialog.tsx:69-72, 210`). No issues.

### H6 — Recognition rather than recall · rollup: none

- Checked: presets are visible buttons, not remembered commands (`CleanupReview.tsx:140-152`); fields show hints plus a live mirror of the stored wire value (`Settings.tsx:359-368, 404-407`); journal rows carry all facts inline — nothing must be remembered across screens. No issues.

### H7 — Flexibility and efficiency of use · rollup: none

- Checked: presets act as bulk-select accelerators over per-entry ticking; Refresh controls on every read surface. No keyboard shortcuts exist, but the app's action vocabulary is four verbs — the novice path is already short. No finding.

### H8 — Aesthetic and minimalist design · rollup: none

- Checked: one dominant primary action per screen; progressive disclosure via `<details>` in cleanup groups (`CleanupReview.tsx:161`); the strata figure states its own compression instead of decorating (`StorageStrata.tsx:186-191`). The journal's five-timestamp fact grid is dense, but the journal is explicitly the evidence surface — the density earns its place. No finding.

### H9 — Help users recognize, diagnose, and recover from errors · rollup: Sev 2

- **[Sev 2]** The `cleanup_disabled` state is a dead end: "There is nothing here to switch on; nothing can be enabled from this screen." It says what isn't possible but offers no path to what is — and this exact state already produced a real support question from the app's own operator ("what does it mean and how to enable it?"). *Evidence:* `views/CleanupReview.tsx:204-208`; the observed user question from 2026-08-15. *Fix:* add one sentence pointing at the actual enablement path (the operator runbook / Guardian service configuration), e.g. "Cleanup is enabled in the Guardian service configuration on this Mac — see the operator runbook."
- Checked and found OK: every other error code maps to plain-language cause + next action with a labelled code for support (`strings.ts:148-184`, `DegradedBanner.tsx`); field errors render inline at the source (`Settings.tsx:408-412`); revision-conflict recovery reloads and explains (`Settings.tsx:107-118`).

### H10 — Help and documentation · rollup: none

- Checked: empty states teach the next action (journal: `Journal.tsx:119-131`; sources with no candidates: `Sources.tsx:100-106`); boundary explainers sit at the point of need (`Sources.tsx:189-196`, `Settings.tsx:257-263`); the handoff dialog explains the approval boundary exactly where the decision is made. No issues.

## Considered but rejected

1. **Raw authorization UUIDs in journal rows** (`Journal.tsx:147`) — rejected: the journal is the local evidence surface whose entries must correlate with Personal Contracts; the identifier is the correlation key, not decoration.
2. **Profile IDs "guardian.cleanup.trash v1" / "diagnostics.bounded v4" in the handoff dialog** (`HandoffDialog.tsx:111, 150`) — rejected: at the approval boundary the exact capability identity is the content; precision over friendliness is the intentional convention.
3. **"Save automation prototype" persists nothing** (`Settings.tsx:350`) — rejected: the surface is labelled "Interface prototype", "Draft only", and "Not connected to Guardian", and its own confirmation message says "for this session". The heuristic permits clearly-labelled inert prototypes.
4. **Modal has no focus trap** (`HandoffDialog.tsx`) — rejected as a heuristic finding: primarily a WCAG concern; H3 is satisfied via Escape, backdrop click, and initial focus on Cancel. Flagged here only as a note for a future accessibility pass.
5. **Cancel scan needs no confirmation** (`Journal.tsx:216-225`) — rejected: cancelling a read-only scan is low-cost and re-runnable; a confirmation would add friction while protecting nothing.

## Top 3 prioritized fixes

1. **Gate the "moved to Trash" chip to terminal cleanup runs** (Sev 2) — `Journal.tsx:146`; the chip currently asserts an outcome before it exists, against the product's core promise.
2. **Give the cleanup-disabled state a recovery pointer** (Sev 2) — `CleanupReview.tsx:204-208`; one sentence naming the real enablement path closes a dead end that already produced a support question.
3. **Make the notifications toggle match its "Stored on this Mac" claim** (Sev 2) — `App.tsx:68` / `Settings.tsx:150-151`; persist it or soften the copy.

## Verification

- **Not verified — rendered visuals:** this evaluation read source and one screenshot; contrast, spacing, and the strata figure's drawn output were not rendered and re-measured.
- **Not verified — native shell:** the Tauri deep link (`openContractsReview`) and native titlebar path were read, not driven.
- **Not verified — live error states:** degraded and error presentations were evaluated from `ERROR_COPY` and component source plus mock-driven tests, not from faults injected into the running service.
- Verified by test: the journal's rendering of the real `get_runs` wire shape (`app/src/runs-contract.test.tsx`, 36/36 app tests green at commit `1c6b740`).

## Verdict

**Minor issues only** — nothing above severity 2. Humane mapping: **Needs changes** (actionable findings exist; none block release).

*Caveat: a single evaluator finds only ~1/3 of usability problems; 3–5 evaluators are recommended for confidence. This is not a "ready to ship" sign-off.*
