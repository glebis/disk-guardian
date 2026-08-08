import { truncateDigest } from "./HandoffDialog";
import { SCOPE_LABELS } from "./StorageStrata";
import { formatBytes, formatTimestamp } from "../guardian/format";
import type { CleanupPreviewManifest } from "../guardian/types";

/**
 * The compiled preview, shown before any proposal is opened (spec §13.2).
 * It is a statement of what a run would attempt, not an approval: the panel's
 * only action opens the Personal Contracts handoff.
 */
function CleanupPreviewPanel({
  manifest,
  onRequestApproval,
}: {
  manifest: CleanupPreviewManifest;
  onRequestApproval: () => void;
}) {
  const folders = manifest.entries.filter((entry) => entry.kind === "folder").length;

  return (
    <section className="preview-panel" aria-labelledby="cleanup-preview-title">
      <div className="preview-head">
        <div>
          <h3 id="cleanup-preview-title">Cleanup preview</h3>
          <p className="preview-context">
            Compiled by the Guardian service {formatTimestamp(manifest.createdAt)}. It is immutable —
            changing the selection compiles a new preview with a new identity.
          </p>
        </div>
        <dl className="preview-identity">
          <div>
            <dt>Preview</dt>
            <dd>
              <code className="identity">{manifest.previewRef}</code>
            </dd>
          </div>
          <div>
            <dt>Digest</dt>
            <dd>
              <code className="identity">{truncateDigest(manifest.previewDigest)}</code>
            </dd>
          </div>
        </dl>
      </div>

      <table className="preview-table">
        <caption className="visually-hidden">Exact entries this preview identifies</caption>
        <thead>
          <tr>
            <th scope="col">Location</th>
            <th scope="col">Scope</th>
            <th scope="col">Kind</th>
            <th scope="col">Observed</th>
          </tr>
        </thead>
        <tbody>
          {manifest.entries.map((entry) => (
            <tr key={`${entry.scopeId}:${entry.relativePath}:${entry.kind}`}>
              <th scope="row">
                <code>~/{entry.relativePath}</code>
              </th>
              <td>{SCOPE_LABELS[entry.scopeId] ?? entry.scopeId}</td>
              <td>{entry.kind === "folder" ? "Folder" : "File"}</td>
              <td>
                {formatBytes(entry.bytes)}
                {entry.kind === "folder" && <span className="estimate-note"> scan estimate</span>}
              </td>
            </tr>
          ))}
        </tbody>
        <tfoot>
          <tr>
            <th scope="row" colSpan={3}>
              {manifest.entries.length.toLocaleString()}{" "}
              {manifest.entries.length === 1 ? "entry" : "entries"}, estimated total
            </th>
            <td>{formatBytes(manifest.estimatedBytes)}</td>
          </tr>
        </tfoot>
      </table>

      {folders > 0 && (
        <p className="preview-note">
          {folders === 1 ? "One entry is a folder" : `${folders} entries are folders`}, so{" "}
          {folders === 1 ? "its" : "their"} size is the bounded sum the scan observed, not a fresh
          measurement.
        </p>
      )}

      <ul className="preview-statements">
        <li>Diagnostic evidence is not cleanup approval.</li>
        <li>Every entry is revalidated immediately before it is moved; anything that changed since the scan is skipped instead.</li>
        <li>
          Items are moved to Trash and can be put back in Finder. Space is not reclaimed until the
          Trash is emptied, and Disk Guardian does not empty it.
        </li>
        <li>A run that stops at one of its bounds is partial, not failed.</li>
      </ul>

      <div className="preview-actions">
        <button className="button primary" type="button" onClick={onRequestApproval}>
          Request cleanup approval
        </button>
      </div>
    </section>
  );
}

export default CleanupPreviewPanel;
