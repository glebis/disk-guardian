import { useCallback, useState } from "react";
import CleanupPreviewPanel from "../components/CleanupPreviewPanel";
import DegradedBanner from "../components/DegradedBanner";
import HandoffDialog from "../components/HandoffDialog";
import { SCOPE_LABELS, SCOPE_TONES } from "../components/StorageStrata";
import { useGuardianClient, useGuardianResource } from "../guardian";
import { candidateKey, isSelectableScope } from "../guardian/cleanup";
import { groupCandidates, truncateMiddle } from "../guardian/grouping";
import { selectedItems, stopReasonSentence, unreadableEntries } from "../strings";
import { asGuardianError } from "../guardian/hooks";
import { formatBytes, formatTimestamp, parseBytes } from "../guardian/format";
import type {
  CleanupPreviewManifest,
  CleanupPreviewSummary,
  DiagnosticCandidate,
  DiagnosticsSnapshot,
  GuardianClientError,
} from "../guardian/types";

interface Growth {
  comparedTo?: string;
  deltas?: Record<string, string>;
}

function readGrowth(snapshot: DiagnosticsSnapshot): Growth | null {
  const growth = snapshot.growth;
  if (!growth || typeof growth !== "object") return null;
  return growth as Growth;
}

interface CleanupSelection {
  keys: string[];
  toggle: (candidate: DiagnosticCandidate) => void;
  preparing: boolean;
  summary: CleanupPreviewSummary | null;
  manifest: CleanupPreviewManifest | null;
  error: GuardianClientError | null;
  prepare: (candidates: DiagnosticCandidate[]) => void;
}

/**
 * Selection is local and inert: it produces nothing but a request for the
 * Guardian service to compile a preview. Changing the selection discards the
 * compiled preview, because a preview is bound to exactly one selection.
 */
function useCleanupSelection(): CleanupSelection {
  const client = useGuardianClient();
  const [keys, setKeys] = useState<string[]>([]);
  const [preparing, setPreparing] = useState(false);
  const [summary, setSummary] = useState<CleanupPreviewSummary | null>(null);
  const [manifest, setManifest] = useState<CleanupPreviewManifest | null>(null);
  const [error, setError] = useState<GuardianClientError | null>(null);

  const toggle = useCallback((candidate: DiagnosticCandidate) => {
    const key = candidateKey(candidate);
    setSummary(null);
    setManifest(null);
    setError(null);
    setKeys((previous) =>
      previous.includes(key) ? previous.filter((item) => item !== key) : [...previous, key],
    );
  }, []);

  const prepare = useCallback(
    (candidates: DiagnosticCandidate[]) => {
      if (preparing || candidates.length === 0) return;
      setPreparing(true);
      setError(null);
      const entries = candidates.map((candidate) => ({
        scope: candidate.scope,
        relativePath: candidate.relativePath,
      }));
      void client
        .createCleanupPreview(entries)
        .then(async (compiled) => {
          const stored = await client.getCleanupPreview(compiled.previewRef);
          setSummary(compiled);
          setManifest(stored);
        })
        .catch((cause: unknown) => {
          setSummary(null);
          setManifest(null);
          setError(asGuardianError(cause));
        })
        .finally(() => setPreparing(false));
    },
    [client, preparing],
  );

  return { keys, toggle, preparing, summary, manifest, error, prepare };
}

function Sources() {
  const diagnostics = useGuardianResource("diagnostics", (client) => client.getDiagnostics());
  const selection = useCleanupSelection();
  const [showHandoff, setShowHandoff] = useState(false);

  if (diagnostics.error) {
    return (
      <>
        <section className="page-heading">
          <div>
            <h1>Space sources</h1>
            <p className="page-context">Where the sample grew.</p>
          </div>
        </section>
        <DegradedBanner error={diagnostics.error} what="Diagnostic evidence" onRetry={diagnostics.reload} />
      </>
    );
  }

  if (!diagnostics.data) {
    return (
      <section className="page-heading">
        <div>
          <h1>Space sources</h1>
          <p className="page-context" aria-live="polite">
            Reading the last bounded diagnostic result…
          </p>
        </div>
      </section>
    );
  }

  const { report } = diagnostics.data;
  const growth = readGrowth(diagnostics.data);
  const groups = groupCandidates(report.topCandidates);
  const selected = report.topCandidates.filter((candidate) =>
    selection.keys.includes(candidateKey(candidate)),
  );
  let selectedBytes = 0n;
  for (const candidate of selected) selectedBytes += parseBytes(candidate.bytes);
  const unreadable = report.scopes.filter((scope) => !scope.readable);
  const stopReason = stopReasonSentence(report.limitsHit);

  return (
    <>
      <section className="page-heading">
        <div>
          <h1>Space sources</h1>
          <p className="page-context">
            Where the sample grew. Bounded diagnostic result observed{" "}
            {formatTimestamp(report.observedAt)}.
          </p>
        </div>
        <span className="result-chip">Read only</span>
      </section>
      <p className="page-intro">
        Relative locations only. Disk Guardian did not read file contents, follow symlinks, or cross its fixed
        user scopes. This is a sample of {formatBytes(report.totals.bytes)} across{" "}
        {report.totals.files.toLocaleString()} files and {report.totals.folders.toLocaleString()} folders — not a
        disk inventory.
      </p>

      <section className="limits-strip" aria-label="Scan limits and coverage">
        <div>
          <span>Stop reason</span>
          <strong>{stopReason}</strong>
        </div>
        <div>
          <span>Coverage</span>
          <strong>{report.partial ? "Partial — some areas were not reached" : "Complete for the fixed scopes"}</strong>
        </div>
        <div>
          <span>Errors</span>
          <strong>
            {report.errorCount === 0
              ? "None"
              : unreadableEntries(report.errorCount)}
          </strong>
        </div>
      </section>

      <h2 className="section-title">Observed candidates</h2>
      {report.topCandidates.length === 0 && (
        <p className="page-intro">
          The scan finished without ranking any candidate. Either every scope was empty, or it stopped
          before reaching a large entry. {stopReason} The scope coverage table below still reports what
          was measured, and requesting a fresh scan from Overview widens the bounds.
        </p>
      )}
      <p className="candidates-hint">
        Entries that contain one another are listed once, under the outermost entry: moving it to
        Trash takes everything inside it, so overlapping paths cannot both be selected.
      </p>
      {groups.map((group) => (
        <section className="scope-group" key={group.scope} aria-labelledby={`scope-${group.scope}`}>
          <h3 className="scope-group-head" id={`scope-${group.scope}`}>
            <span className={`scope-dot ${SCOPE_TONES[group.scope] ?? "slate"}`} aria-hidden="true" />
            {SCOPE_LABELS[group.scope] ?? group.scope} · {formatBytes(group.totalBytes)} observed
          </h3>
          {(() => {
            const delta = growth?.deltas?.[group.scope];
            return delta && parseBytes(delta) > 0n ? (
              <p className="scope-group-growth">
                +{formatBytes(delta)} since{" "}
                {growth?.comparedTo ? formatTimestamp(growth.comparedTo) : "the prior scan"}
              </p>
            ) : null;
          })()}
          <ul className="candidate-list">
            {group.rows.map((row) => {
              const selectable = row.selectable && isSelectableScope(group.scope);
              return (
                <li className="candidate-row" key={row.key}>
                  <div className="candidate-select">
                    {selectable ? (
                      <label className="select-box">
                        <input
                          type="checkbox"
                          checked={selection.keys.includes(row.key)}
                          onChange={() => selection.toggle(row.candidate)}
                        />
                        <span className="visually-hidden">
                          Include ~/{row.candidate.relativePath} in a cleanup preview
                        </span>
                      </label>
                    ) : row.selectable ? (
                      <span className="select-unavailable">Cleanup can’t reach this scope</span>
                    ) : null}
                  </div>
                  <div className="candidate-name">
                    <strong>{row.title}</strong>
                    <code>~/{row.candidate.relativePath}</code>
                    {row.contains && (
                      <span className="candidate-detail">
                        contains …/{truncateMiddle(row.contains)}
                      </span>
                    )}
                    {row.insideOf && (
                      <span className="candidate-detail">inside {row.insideOf}</span>
                    )}
                  </div>
                  <div className="candidate-size">{formatBytes(row.candidate.bytes)}</div>
                </li>
              );
            })}
          </ul>
        </section>
      ))}

      <div className="selection-region" role="status" aria-live="polite">
        {selected.length > 0 && (
          <div className="selection-bar">
            <p>
              <strong>{selectedItems(selected.length, formatBytes(selectedBytes))}</strong>
              <span>
                Selecting entries changes nothing on disk. The Guardian service compiles the preview.
              </span>
            </p>
            <button
              className="button primary"
              type="button"
              disabled={selection.preparing}
              onClick={() => selection.prepare(selected)}
            >
              {selection.preparing ? "Preparing…" : "Prepare cleanup preview"}
            </button>
          </div>
        )}
      </div>

      {selection.error?.code === "cleanup_disabled" ? (
        <section className="notice cleanup-disabled" role="status">
          <strong>Cleanup is not enabled on this Mac.</strong>
          <p>
            The Guardian service refused to compile a preview. Cleanup runs only when the build
            carries the native Trash component and a durable, owner-only setting records that a
            human enabled it. Neither is settable from Disk Guardian, so there is nothing here to
            switch on. Diagnostics, thresholds and the run journal are unaffected.
          </p>
        </section>
      ) : (
        selection.error && (
          <DegradedBanner error={selection.error} what="The cleanup preview" />
        )
      )}

      {selection.manifest && (
        <CleanupPreviewPanel
          manifest={selection.manifest}
          onRequestApproval={() => setShowHandoff(true)}
        />
      )}

      {showHandoff && selection.summary && (
        <HandoffDialog cleanup={selection.summary} onClose={() => setShowHandoff(false)} />
      )}

      <h2 className="section-title">Scope coverage</h2>
      <table className="scope-table">
        <caption className="visually-hidden">Files, folders and bytes observed per fixed scope</caption>
        <thead>
          <tr>
            <th scope="col">Scope</th>
            <th scope="col">Files</th>
            <th scope="col">Folders</th>
            <th scope="col">Observed</th>
            <th scope="col">Read state</th>
          </tr>
        </thead>
        <tbody>
          {report.scopes.map((scope) => (
            <tr key={scope.id}>
              <th scope="row">{SCOPE_LABELS[scope.id] ?? scope.id}</th>
              <td>{scope.files.toLocaleString()}</td>
              <td>{scope.folders.toLocaleString()}</td>
              <td>{formatBytes(scope.bytes)}</td>
              <td className={scope.readable ? "" : "partial-cell"}>
                {scope.readable ? "Read" : "Partial — skipped, not readable"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      {(report.partial || unreadable.length > 0 || report.errorCount > 0) && (
        <section className="notice partial" role="status">
          <strong>Coverage is partial.</strong>
          <p>
            {unreadable.length > 0
              ? `${unreadable.map((scope) => SCOPE_LABELS[scope.id] ?? scope.id).join(", ")} could not be fully read, so ${unreadable.length === 1 ? "its" : "their"} totals are lower bounds. `
              : ""}
            {stopReason} Unlisted space is unmeasured rather than empty.
          </p>
        </section>
      )}

      <aside className="safety-callout">
        <strong>Nothing here deletes anything</strong>
        <p>
          Diagnostic evidence is not cleanup approval. Selecting entries produces a preview that
          identifies them exactly; the preview has to be approved as a separate human decision in
          Personal Contracts, and only the Guardian service ever moves a file. No control on this
          page removes anything.
        </p>
      </aside>
    </>
  );
}

export default Sources;
