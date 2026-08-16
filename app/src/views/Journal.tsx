import DegradedBanner from "../components/DegradedBanner";
import ProgressMeter from "../components/ProgressMeter";
import { isStartable, isTerminalRun, useRunsJournal } from "../guardian";
import { isCleanupRun } from "../guardian/cleanup";
import {
  failedEntries,
  movedToTrash,
  runsInProgress,
  skippedBound,
  skippedChanged,
  skippedUnreadable,
} from "../strings";
import { formatBytes, formatTimestamp } from "../guardian/format";
import type { RunStatus } from "../guardian/types";

const STATUS_COPY: Record<RunStatus, { label: string; tone: string; note: string }> = {
  imported: { label: "Imported", tone: "pending", note: "Approved and delivered. It will not start on its own." },
  claimed: { label: "Claimed", tone: "pending", note: "The one-time claim was taken; execution is starting." },
  running: { label: "Running", tone: "active", note: "Bounded read-only scan in progress." },
  succeeded: { label: "Succeeded", tone: "good", note: "Finished within its bounds. No files were changed." },
  failed: { label: "Failed", tone: "bad", note: "Stopped before completion. No files were changed." },
  cancelled: { label: "Cancelled", tone: "bad", note: "Cancelled cooperatively. No files were changed." },
  expired: { label: "Expired", tone: "muted", note: "The authorization expired before it was started." },
};

/** Cleanup runs carry per-entry outcomes and are described in those terms. */
const CLEANUP_STATUS_NOTES: Partial<Record<RunStatus, string>> = {
  imported: "Approved and delivered. It will not start on its own.",
  claimed: "The one-time claim was taken; execution is starting.",
  running: "Moving approved entries to Trash, one at a time.",
  succeeded: "Finished within its bounds. Entries that passed revalidation were moved to Trash.",
  failed: "Stopped before completion. Entries already moved to Trash stay there.",
  cancelled: "Cancelled between entries. Entries already moved to Trash stay there.",
  expired: "The authorization expired before it was started. Nothing was moved.",
};

const OUTCOME_LABELS: Array<[string, string]> = [
  ["trashed", "Moved to Trash"],
  ["skippedChanged", "Skipped — changed since the scan"],
  ["skippedUnreadable", "Skipped — could not be read"],
  ["skippedBound", "Not attempted — a bound was reached"],
  ["failed", "Failed when the move was attempted"],
];

function readOutcomes(result: Record<string, unknown> | undefined): Record<string, number> {
  const counts = result?.counts;
  if (!counts || typeof counts !== "object") return {};
  const outcomes: Record<string, number> = {};
  for (const [key, value] of Object.entries(counts as Record<string, unknown>)) {
    if (typeof value === "number") outcomes[key] = value;
  }
  return outcomes;
}

/**
 * Factual one-line report. Moved and skipped counts sit in the same sentence so
 * a mostly-skipped run reads as one at a glance (spec §13.7).
 */
function cleanupSummary(result: Record<string, unknown> | undefined): string | null {
  if (!result) return null;
  const counts = readOutcomes(result);
  const moved = counts.trashed ?? 0;
  const bytes = typeof result.bytesMoved === "string" ? formatBytes(result.bytesMoved) : null;
  const parts = [movedToTrash(moved, bytes ?? "no measured bytes")];
  const changed = counts.skippedChanged ?? 0;
  const unreadable = counts.skippedUnreadable ?? 0;
  const bound = counts.skippedBound ?? 0;
  const failed = counts.failed ?? 0;
  if (changed > 0) parts.push(skippedChanged(changed));
  if (unreadable > 0) parts.push(skippedUnreadable(unreadable));
  if (bound > 0) parts.push(skippedBound(bound));
  if (failed > 0) parts.push(failedEntries(failed));
  return parts.join(" · ");
}

function resultSummary(result: Record<string, unknown> | undefined): string | null {
  if (!result) return null;
  const parts: string[] = [];
  if (typeof result.files === "number") parts.push(`${result.files.toLocaleString()} files`);
  if (typeof result.observedBytes === "string") parts.push(`${formatBytes(result.observedBytes)} observed`);
  if (typeof result.stopReason === "string") parts.push(`stopped at ${result.stopReason}`);
  if (result.partial === true) parts.push("partial coverage");
  parts.push("no changes made");
  return parts.join(" · ");
}

function Journal({ now }: { now: number }) {
  const journal = useRunsJournal();

  const runningCount = journal.runs.filter((run) => run.status === "running").length;

  return (
    <>
      <section className="page-heading">
        <div>
          <h1>Run journal</h1>
          <p className="page-context">
            Authorizations and runs — the local execution journal for this Mac.
          </p>
        </div>
        <button className="button secondary" type="button" onClick={journal.reload}>
          Refresh
        </button>
      </section>

      {journal.error && <DegradedBanner error={journal.error} what="The run journal" onRetry={journal.reload} />}
      {journal.actionError && (
        <DegradedBanner error={journal.actionError} what="The last requested action" />
      )}

      <p className="visually-hidden" role="status" aria-live="polite">
        {runningCount > 0
          ? runsInProgress(runningCount)
          : journal.loading
            ? "Loading the run journal."
            : "No run is in progress."}
      </p>

      {!journal.error && journal.runs.length === 0 && !journal.loading && (
        <div className="page-intro">
          <p>
            No authorizations have been delivered to this executor yet. Monitoring, thresholds and the last
            diagnostic result all keep working without one.
          </p>
          <p>
            An authorization starts on Overview: use <strong>Request another scan</strong> to open Personal
            Contracts, approve it there, and the delivered authorization appears here with its own Start scan
            control.
          </p>
        </div>
      )}

      <ol className="journal">
        {journal.runs.map((run) => {
          const status = STATUS_COPY[run.status];
          const startable = isStartable(run, now);
          const terminal = isTerminalRun(run);
          const cleanup = isCleanupRun(run.profileId);
          const note = (cleanup && CLEANUP_STATUS_NOTES[run.status]) || status.note;
          const summary = cleanup ? cleanupSummary(run.result) : resultSummary(run.result);
          const outcomes = cleanup && terminal ? readOutcomes(run.result) : {};
          return (
            <li key={run.authorizationId} className={`journal-row ${status.tone}`}>
              <div className="journal-head">
                <span className={`run-state ${status.tone}`}>{status.label}</span>
                {cleanup && (
                  <span className="run-kind">
                    {/* "Moved to Trash" asserts an outcome; only a finished run has one. */}
                    {terminal ? "Cleanup · moved to Trash" : "Cleanup"}
                  </span>
                )}
                <code>{run.authorizationId}</code>
              </div>
              <div className="journal-body">
                <p className="journal-note-line">{note}</p>
                <dl className="run-facts">
                  <div>
                    <dt>Profile</dt>
                    <dd>
                      {run.profileId} v{run.profileVersion}
                    </dd>
                  </div>
                  <div>
                    <dt>Expires</dt>
                    <dd>{formatTimestamp(run.expiresAt)}</dd>
                  </div>
                  <div>
                    <dt>Claimed</dt>
                    <dd>{run.claimedAt ? formatTimestamp(run.claimedAt) : "—"}</dd>
                  </div>
                  <div>
                    <dt>Started</dt>
                    <dd>{run.startedAt ? formatTimestamp(run.startedAt) : "—"}</dd>
                  </div>
                  <div>
                    <dt>Finished</dt>
                    <dd>{run.finishedAt ? formatTimestamp(run.finishedAt) : "—"}</dd>
                  </div>
                </dl>
                {summary && <p className="run-result">{summary}</p>}
                {cleanup && terminal && (
                  <>
                    <dl className="outcome-facts">
                      {OUTCOME_LABELS.map(([key, label]) => (
                        <div key={key}>
                          <dt>{label}</dt>
                          <dd>{(outcomes[key] ?? 0).toLocaleString()}</dd>
                        </div>
                      ))}
                    </dl>
                    <p className="run-caveat">
                      Folder sizes are the bounded sums the scan observed, not fresh measurements.
                      Items are in Trash and can be put back in Finder; space is not reclaimed until
                      the Trash is emptied, and Disk Guardian does not empty it.
                    </p>
                  </>
                )}
              </div>
              <div className="journal-side">
                <ProgressMeter
                  value={run.displayProgress}
                  label={`${cleanup ? "Cleanup" : "Scan"} progress for ${run.authorizationId}`}
                  terminal={terminal}
                />
                {cleanup && !terminal && (
                  <p className="journal-side-note">
                    A cleanup run is started and stopped by the Guardian service. This app has no
                    control over it.
                  </p>
                )}
                {!cleanup && startable && (
                  <button
                    className="button primary"
                    type="button"
                    disabled={run.actionPending}
                    onClick={() => journal.startScan(run.authorizationId)}
                  >
                    {run.actionPending ? "Starting…" : "Start scan"}
                  </button>
                )}
                {!cleanup && run.status === "running" && (
                  <button
                    className="button secondary"
                    type="button"
                    disabled={run.actionPending}
                    onClick={() => journal.cancelRun(run.authorizationId)}
                  >
                    {run.actionPending ? "Cancelling…" : "Cancel scan"}
                  </button>
                )}
              </div>
            </li>
          );
        })}
      </ol>

      <p className="journal-note">
        Personal Contracts remains the authoritative approval and lifecycle audit. This journal is the executor’s
        local evidence, and it can neither approve nor extend an authorization.
      </p>
    </>
  );
}

export default Journal;
