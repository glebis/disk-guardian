import DegradedBanner from "../components/DegradedBanner";
import { SCOPE_LABELS, SCOPE_TONES } from "../components/StorageStrata";
import { useGuardianResource } from "../guardian";
import { groupCandidates, truncateMiddle } from "../guardian/grouping";
import { stopReasonSentence, unreadableEntries } from "../strings";
import { formatBytes, formatTimestamp, parseBytes } from "../guardian/format";
import type { DiagnosticsSnapshot } from "../guardian/types";

interface Growth {
  comparedTo?: string;
  deltas?: Record<string, string>;
}

function readGrowth(snapshot: DiagnosticsSnapshot): Growth | null {
  const growth = snapshot.growth;
  if (!growth || typeof growth !== "object") return null;
  return growth as Growth;
}

function Sources({ onOpenCleanupReview }: { onOpenCleanupReview: () => void }) {
  const diagnostics = useGuardianResource("diagnostics", (client) => client.getDiagnostics());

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
        <div className="heading-actions">
          <span className="result-chip">Read only</span>
          <button className="button primary" type="button" onClick={onOpenCleanupReview}>
            Review cleanup candidates
          </button>
        </div>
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
              return (
                <li className="candidate-row" key={row.key}>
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
          Diagnostic evidence is not cleanup approval. The separate review screen can compile a
          bounded preview, but Personal Contracts still owns the human decision. No control on this
          page selects or removes anything.
        </p>
      </aside>
    </>
  );
}

export default Sources;
