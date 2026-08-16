import { useCallback, useEffect, useMemo, useState } from "react";
import CleanupPreviewPanel from "../components/CleanupPreviewPanel";
import DegradedBanner from "../components/DegradedBanner";
import HandoffDialog from "../components/HandoffDialog";
import { SCOPE_LABELS, SCOPE_TONES } from "../components/StorageStrata";
import { asGuardianError, useGuardianClient, useGuardianResource } from "../guardian";
import { candidateKey, isSelectableScope } from "../guardian/cleanup";
import { ageMs, formatAge, formatBytes, parseBytes } from "../guardian/format";
import { groupCandidates } from "../guardian/grouping";
import { selectedItems } from "../strings";
import type {
  CleanupPreviewManifest,
  CleanupPreviewSummary,
  DiagnosticCandidate,
  GuardianClientError,
} from "../guardian/types";

type Preset = "verified" | "caches" | "custom";

/**
 * A preview compiles against the live filesystem, so evidence older than this
 * is likely to name entries that changed or disappeared since the scan.
 */
const STALE_REPORT_MS = 24 * 60 * 60 * 1000;

/** Preview rejections a fresh scan plus evidence reload can plausibly fix. */
const RELOADABLE_PREVIEW_ERRORS = new Set(["preview_invalid_selection", "preview_unavailable"]);

function presetKeys(candidates: DiagnosticCandidate[], preset: Exclude<Preset, "custom">): string[] {
  const allowed = preset === "caches" ? new Set(["user.caches"]) : new Set(["user.caches", "user.developer-builds"]);
  const roots = groupCandidates(candidates).flatMap((group) => group.rows);
  return roots
    .filter((row) => row.selectable && allowed.has(row.candidate.scope) && isSelectableScope(row.candidate.scope))
    .map((row) => candidateKey(row.candidate));
}

export default function CleanupReview({ onBack }: { onBack: () => void }) {
  const client = useGuardianClient();
  const diagnostics = useGuardianResource("diagnostics-cleanup-review", (guardian) => guardian.getDiagnostics());
  const [preset, setPreset] = useState<Preset>("verified");
  const [keys, setKeys] = useState<string[]>([]);
  const [initialized, setInitialized] = useState(false);
  const [preparing, setPreparing] = useState(false);
  const [summary, setSummary] = useState<CleanupPreviewSummary | null>(null);
  const [manifest, setManifest] = useState<CleanupPreviewManifest | null>(null);
  const [error, setError] = useState<GuardianClientError | null>(null);
  const [showHandoff, setShowHandoff] = useState(false);

  const candidates = diagnostics.data?.report.topCandidates ?? [];
  const groups = useMemo(() => groupCandidates(candidates), [candidates]);
  const reportAge = diagnostics.data ? ageMs(diagnostics.data.report.observedAt, Date.now()) : null;
  const reportStale = reportAge !== null && reportAge > STALE_REPORT_MS;

  useEffect(() => {
    if (initialized || candidates.length === 0) return;
    setKeys(presetKeys(candidates, "verified"));
    setInitialized(true);
  }, [candidates, initialized]);

  const selectPreset = (next: Preset) => {
    setPreset(next);
    setSummary(null);
    setManifest(null);
    setError(null);
    if (next !== "custom") setKeys(presetKeys(candidates, next));
  };

  const toggle = useCallback((candidate: DiagnosticCandidate) => {
    const key = candidateKey(candidate);
    setPreset("custom");
    setSummary(null);
    setManifest(null);
    setError(null);
    setKeys((previous) => previous.includes(key) ? previous.filter((item) => item !== key) : [...previous, key]);
  }, []);

  const selected = candidates.filter((candidate) => keys.includes(candidateKey(candidate)));
  const selectedBytes = selected.reduce((total, candidate) => total + parseBytes(candidate.bytes), 0n);

  const prepare = () => {
    if (preparing || selected.length === 0) return;
    setPreparing(true);
    setError(null);
    void client
      .createCleanupPreview(selected.map((candidate) => ({ scope: candidate.scope, relativePath: candidate.relativePath })))
      .then(async (compiled) => {
        setSummary(compiled);
        setManifest(await client.getCleanupPreview(compiled.previewRef));
      })
      .catch((cause: unknown) => {
        setSummary(null);
        setManifest(null);
        setError(asGuardianError(cause));
      })
      .finally(() => setPreparing(false));
  };

  return (
    <>
      <section className="page-heading cleanup-review-heading">
        <div>
          <button className="back-link" type="button" onClick={onBack}>← Back to space sources</button>
          <h1>Review files before cleanup</h1>
          <p className="page-context">Choose a conservative preset, then inspect every included relative location.</p>
        </div>
        <span className="result-chip">Preview only</span>
      </section>

      <section className="review-safety" aria-label="Cleanup safety boundary">
        <div><span>Personal Contracts approval</span><strong>Always required</strong></div>
        <div><span>Automatic deletion</span><strong>Off</strong></div>
        <div><span>Action after approval</span><strong>Move to Trash</strong></div>
      </section>

      {diagnostics.error && <DegradedBanner error={diagnostics.error} what="Cleanup candidates" onRetry={diagnostics.reload} />}
      {!diagnostics.data && !diagnostics.error && <p className="page-intro">Loading bounded diagnostic evidence…</p>}

      {diagnostics.data && (
        <>
          {reportStale && (
            <section className="notice stale" role="status">
              <strong>This scan is stale — observed {formatAge(diagnostics.data.report.observedAt, Date.now())}.</strong>
              <p>
                A cleanup preview only compiles against what is on this Mac right now, and entries may
                have changed or disappeared since. Run a fresh scan (disk-guardian scan), then reload
                this evidence before selecting.
              </p>
              <div>
                <button className="button secondary" type="button" onClick={diagnostics.reload}>
                  Reload evidence
                </button>
              </div>
            </section>
          )}
          <section className="preset-panel" aria-labelledby="cleanup-presets-title">
            <div>
              <h2 id="cleanup-presets-title">Choose a preset</h2>
              <p>Presets only change this draft selection. Nothing is moved or authorized.</p>
            </div>
            <div className="preset-switcher" role="group" aria-label="Cleanup presets">
              {(["verified", "caches", "custom"] as const).map((id) => (
                <button
                  type="button"
                  key={id}
                  className={preset === id ? "preset-button active" : "preset-button"}
                  aria-pressed={preset === id}
                  onClick={() => selectPreset(id)}
                >
                  {id === "verified" ? "Verified safe" : id === "caches" ? "Caches only" : "Custom"}
                </button>
              ))}
            </div>
            <p className="preset-note">
              Verified safe includes user caches and developer build artefacts. Downloads and Trash stay excluded.
            </p>
          </section>

          <div className="cleanup-review-layout">
            <div className="cleanup-groups">
              {groups.map((group) => (
                <details className="cleanup-group" key={group.scope} open={group.scope === "user.caches"}>
                  <summary>
                    <span className={`scope-dot ${SCOPE_TONES[group.scope] ?? "slate"}`} aria-hidden="true" />
                    <strong>{SCOPE_LABELS[group.scope] ?? group.scope}</strong>
                    <span>{formatBytes(group.totalBytes)}</span>
                  </summary>
                  <ul>
                    {group.rows.map((row) => {
                      const selectable = row.selectable && isSelectableScope(group.scope);
                      return (
                        <li key={row.key}>
                          <label className={selectable ? "review-entry" : "review-entry unavailable"}>
                            {selectable ? (
                              <input
                                type="checkbox"
                                checked={keys.includes(row.key)}
                                onChange={() => toggle(row.candidate)}
                                aria-label={`Include ~/${row.candidate.relativePath} in a cleanup preview`}
                              />
                            ) : <span className="review-lock" aria-hidden="true">—</span>}
                            <span><strong>{row.title}</strong><code>~/{row.candidate.relativePath}</code></span>
                            <b>{formatBytes(row.candidate.bytes)}</b>
                          </label>
                        </li>
                      );
                    })}
                  </ul>
                </details>
              ))}
            </div>

            <aside className="cleanup-summary-card">
              <span className="eyebrow">Current draft</span>
              <strong>{selectedItems(selected.length, formatBytes(selectedBytes))}</strong>
              <p>Compiling a preview only records exact identities and bounds. It does not grant cleanup authority.</p>
              <button className="button primary" type="button" disabled={preparing || selected.length === 0} onClick={prepare}>
                {preparing ? "Preparing…" : "Prepare cleanup preview"}
              </button>
            </aside>
          </div>
        </>
      )}

      {error?.code === "cleanup_disabled" ? (
        <section className="notice cleanup-disabled" role="status">
          <strong>Cleanup is not enabled on this Mac.</strong>
          <p>The Guardian service refused to compile a preview. There is nothing here to switch on; nothing can be enabled from this screen.</p>
          <p>
            Cleanup is enabled in the Guardian service's own configuration on this Mac —{" "}
            <code>cleanupEnabled</code> in its <code>config.json</code> — not from any app. The
            operator runbook (<code>docs/capability-profile-ceremony.md</code>) describes the full
            ceremony.
          </p>
        </section>
      ) : error ? (
        <DegradedBanner
          error={error}
          what="The cleanup preview"
          onRetry={RELOADABLE_PREVIEW_ERRORS.has(error.code) ? diagnostics.reload : undefined}
          retryLabel="Reload evidence"
        />
      ) : null}

      {manifest && <CleanupPreviewPanel manifest={manifest} onRequestApproval={() => setShowHandoff(true)} />}
      {showHandoff && summary && <HandoffDialog cleanup={summary} onClose={() => setShowHandoff(false)} />}
    </>
  );
}
