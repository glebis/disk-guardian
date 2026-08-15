// User-facing sentences that carry a count, a shared vocabulary, or both.
//
// Every count sentence is a whole template with its own plural forms rather
// than a number with a suffix glued to it, because a suffix rule that lives at
// the call site cannot be replaced per locale later. No locale files exist yet;
// this module is the single table they would be generated from.

/** Fills {name} placeholders. Missing keys render as empty rather than "undefined". */
function fill(template: string, params: Record<string, string | number>): string {
  return template.replace(/\{(\w+)\}/g, (_, key: string) =>
    key in params ? String(params[key]) : "",
  );
}

export interface PluralForms {
  one: string;
  other: string;
}

/**
 * English has two plural categories. A locale with more supplies more forms
 * here; call sites never branch on the count themselves.
 */
export function plural(
  count: number,
  forms: PluralForms,
  params: Record<string, string | number> = {},
): string {
  return fill(count === 1 ? forms.one : forms.other, {
    count: count.toLocaleString(),
    ...params,
  });
}

/** Plain words for the bounds a scan can stop at. One vocabulary everywhere. */
export const LIMIT_LABELS: Record<string, string> = {
  max_files: "the maximum file count",
  max_depth: "the maximum directory depth",
  max_duration: "the maximum duration",
  max_entries: "the maximum entry count",
  max_bytes: "the maximum byte total",
  result_limit: "the result limit",
};

function joinPhrases(phrases: string[]): string {
  if (phrases.length <= 1) return phrases[0] ?? "";
  if (phrases.length === 2) return `${phrases[0]} and ${phrases[1]}`;
  return `${phrases.slice(0, -1).join(", ")}, and ${phrases[phrases.length - 1]}`;
}

/**
 * A whole sentence either way. The no-limits case used to be a fragment
 * interpolated into "The scan stopped at …", which read as
 * "The scan stopped at the scope was exhausted."
 */
export function stopReasonSentence(limitsHit: string[]): string {
  if (limitsHit.length === 0) return "The scan covered every scope completely.";
  const labels = limitsHit.map((limit) => LIMIT_LABELS[limit] ?? limit);
  return `The scan stopped at ${joinPhrases(labels)}.`;
}

export function unreadableEntries(count: number): string {
  return plural(count, {
    one: "1 entry could not be read",
    other: "{count} entries could not be read",
  });
}

export function selectedItems(count: number, bytes: string): string {
  return plural(
    count,
    { one: "1 item · {bytes} selected", other: "{count} items · {bytes} selected" },
    { bytes },
  );
}

export function previewEntryTotal(count: number): string {
  return plural(count, {
    one: "1 entry, estimated total",
    other: "{count} entries, estimated total",
  });
}

export function folderEstimateNote(count: number): string {
  return plural(count, {
    one: "One entry is a folder, so its size is the bounded sum the scan observed, not a fresh measurement.",
    other:
      "{count} entries are folders, so their sizes are the bounded sums the scan observed, not fresh measurements.",
  });
}

export function movedToTrash(count: number, bytes: string): string {
  return plural(
    count,
    { one: "Moved 1 item · {bytes} to Trash", other: "Moved {count} items · {bytes} to Trash" },
    { bytes },
  );
}

export function skippedChanged(count: number): string {
  return plural(count, {
    one: "1 skipped because it changed",
    other: "{count} skipped because they changed",
  });
}

export function skippedUnreadable(count: number): string {
  return plural(count, {
    one: "1 skipped because it could not be read",
    other: "{count} skipped because they could not be read",
  });
}

export function skippedBound(count: number): string {
  return plural(count, {
    one: "1 not attempted after a bound was reached",
    other: "{count} not attempted after a bound was reached",
  });
}

export function failedEntries(count: number): string {
  return plural(count, { one: "1 failed", other: "{count} failed" });
}

export function lastCleanupSummary(count: number, when: string): string {
  return plural(
    count,
    {
      one: "Last cleanup: 1 item moved to Trash · {when}",
      other: "Last cleanup: {count} items moved to Trash · {when}",
    },
    { when },
  );
}

export function runsInProgress(count: number): string {
  return plural(count, {
    one: "1 run in progress. Progress updates automatically.",
    other: "{count} runs in progress. Progress updates automatically.",
  });
}

/**
 * Every code the app can surface, stated as what could not be done plus the
 * one thing worth doing next. A service-internal message is never shown: those
 * sentences are written for a developer reading a log.
 */
export const ERROR_COPY: Record<string, string> = {
  socket_unavailable:
    "The Guardian service isn't answering. Try again, and reopen Disk Guardian if it keeps failing.",
  unauthorized:
    "This app is not authorized to read Guardian state. Reopen Disk Guardian to re-establish the connection.",
  revision_conflict:
    "These settings changed elsewhere while you were editing. Review the reloaded values and save again.",
  bridge_error:
    "The connection to the Guardian service failed unexpectedly. Try again, and reopen Disk Guardian if it keeps failing.",
  client_error:
    "The Guardian service could not be reached. Try again, and reopen Disk Guardian if it keeps failing.",
  cleanup_disabled:
    "Cleanup is not enabled on this Mac, and it cannot be enabled from this app.",
  run_not_found:
    "That authorization is no longer in the journal. Refresh to see the runs that are still there.",
  invalid_state:
    "That run has already moved past the state this action applies to. Refresh to see where it stands now.",
  authorization_expired:
    "That authorization expired before it started. Request a new one in Personal Contracts.",
  preview_not_found:
    "That cleanup preview is no longer stored. Select the entries again to compile a new one.",
  preview_invalid_selection:
    "The selection no longer matches what is on this Mac — entries changed or disappeared since the scan they came from. Run a fresh scan, reload the evidence, and select again.",
  preview_unavailable:
    "There is no diagnostic report to compile a preview against. Run a scan first, then select the entries again.",
  cleanup_unavailable:
    "The Trash adapter is not available on this Mac, so cleanup cannot run. Read-only monitoring is unaffected.",
  cleanup_run_active:
    "A cleanup run is already in progress. Wait for it to finish before preparing another preview.",
  unknown_candidate:
    "One of the selected entries is not in the latest scan result. Request a fresh scan, then select again.",
  scope_not_allowed:
    "One of the selected entries is outside the scopes cleanup is allowed to touch. Select again without it.",
  empty_selection: "Select at least one entry before preparing a preview.",
  open_failed:
    "Personal Contracts could not be opened. Open it yourself to review the proposal.",
};

export const UNKNOWN_ERROR_COPY =
  "The Guardian service refused the request and gave no reason this app can explain. Try again, and reopen Disk Guardian if it keeps failing.";
