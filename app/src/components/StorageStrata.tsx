import type { DiagnosticsSnapshot, MonitoringPolicy, MonitoringStatus } from "../guardian/types";
import { formatBytes, parseBytes, percentOf } from "../guardian/format";

const SCOPE_LABELS: Record<string, string> = {
  "user.developer-builds": "Developer builds",
  "user.caches": "User caches",
  "user.downloads": "Downloads",
  "user.trash": "Trash",
};

const SCOPE_TONES: Record<string, string> = {
  "user.developer-builds": "cobalt",
  "user.caches": "teal",
  "user.downloads": "amber",
  "user.trash": "slate",
};

/**
 * Vertical capacity core. Volume-scale layers (available, observed sample,
 * space outside diagnostic scope) are strictly proportional; the sample
 * composition is drawn separately so sampled shares are never read as a
 * whole-disk attribution.
 */
function StorageStrata({
  status,
  diagnostics,
  policy,
}: {
  status: MonitoringStatus;
  diagnostics: DiagnosticsSnapshot | null;
  policy: MonitoringPolicy | null;
}) {
  const total = parseBytes(status.sample.totalBytes);
  const available = parseBytes(status.sample.availableBytes);
  const observed = diagnostics ? parseBytes(diagnostics.report.totals.bytes) : 0n;
  const outOfScope = total - available - observed;

  const availablePercent = percentOf(available, total) ?? 0;
  const observedPercent = percentOf(observed, total) ?? 0;
  const outOfScopePercent = percentOf(outOfScope > 0n ? outOfScope : 0n, total) ?? 0;
  const criticalPercent = policy ? (percentOf(policy.criticalBytes, total) ?? 0) : null;

  // Thin bands are floored so they stay legible; the exact bytes are labelled.
  const availableHeight = Math.max(availablePercent, 6);
  const observedHeight = observed > 0n ? Math.max(observedPercent, 4) : 0;
  const outOfScopeHeight = Math.max(100 - availableHeight - observedHeight, 10);

  const scopes = diagnostics?.report.scopes ?? [];
  const sampleTotal = observed > 0n ? observed : 1n;

  return (
    <figure className="strata">
      <figcaption>
        <span>Storage strata</span>
        <strong>{formatBytes(status.sample.totalBytes)} volume</strong>
      </figcaption>
      <div className="core" aria-hidden="true">
        <div className="layer free" style={{ height: `${availableHeight}%` }}>
          <span>Available · {formatBytes(status.sample.availableBytes)}</span>
        </div>
        <div className="layer unknown" style={{ height: `${outOfScopeHeight}%` }}>
          <span>Used, outside diagnostic scope · {formatBytes(outOfScope > 0n ? outOfScope : 0n)}</span>
        </div>
        {observedHeight > 0 && (
          <div className="layer observed" style={{ height: `${observedHeight}%` }}>
            <span>Observed by bounded scan · {formatBytes(observed)}</span>
          </div>
        )}
        {criticalPercent !== null && (
          <i className="critical-line" style={{ top: `${Math.min(Math.max(criticalPercent, 2), 40)}%` }}>
            <span>Critical boundary · {formatBytes(policy!.criticalBytes, 0)}</span>
          </i>
        )}
      </div>

      <ul className="strata-readout">
        <li>
          <span>Available</span>
          <strong>
            {formatBytes(status.sample.availableBytes)} · {availablePercent.toFixed(2)}%
          </strong>
        </li>
        <li>
          <span>Outside diagnostic scope</span>
          <strong>{outOfScopePercent.toFixed(2)}% of the volume was never sampled</strong>
        </li>
        <li>
          <span>Bounded sample</span>
          <strong>
            {formatBytes(observed)} · {observedPercent.toFixed(2)}% of the volume
          </strong>
        </li>
      </ul>

      {scopes.length > 0 && (
        <div className="sample-mix">
          <p className="sample-mix-title">Sample composition (shares of the sample, not of the disk)</p>
          <ul>
            {scopes.map((scope) => {
              const share = Number((parseBytes(scope.bytes) * 10000n) / sampleTotal) / 100;
              return (
                <li key={scope.id}>
                  <span className={`source-swatch ${SCOPE_TONES[scope.id] ?? "slate"}`} aria-hidden="true" />
                  <span className="sample-mix-name">{SCOPE_LABELS[scope.id] ?? scope.id}</span>
                  <span className="sample-mix-value">
                    {formatBytes(scope.bytes)} · {share.toFixed(1)}% of sample
                  </span>
                </li>
              );
            })}
          </ul>
        </div>
      )}

      <p>
        The core is drawn to volume scale. Source layers describe a bounded read-only sample and do not
        attribute the whole disk.
      </p>
    </figure>
  );
}

export { SCOPE_LABELS, SCOPE_TONES };
export default StorageStrata;
