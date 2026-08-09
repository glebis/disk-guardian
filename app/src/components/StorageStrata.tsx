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

/** Vessel geometry, in pixels. */
const VESSEL_HEIGHT = 340;
/** Fixed height of the labelled axis break standing in for the unsampled span. */
const BREAK_HEIGHT = 76;
/**
 * Floors that keep a band and its readout legible. They are large enough that
 * two neighbouring readout groups can never collide, which is what previously
 * produced overlapping and clipped labels.
 */
const AVAILABLE_MIN = 64;
const OBSERVED_MIN = 44;

interface Band {
  height: number;
  center: number;
}

/**
 * Available and observed share one scale. Where the smaller of the two would
 * fall below its legibility floor it is raised to that floor and the taller
 * band gives up the difference; the caption says so rather than letting the
 * heights be read as exact.
 */
export function layoutBands(availableBytes: bigint, observedBytes: bigint): { available: Band; break: Band; observed: Band } {
  const scaled = VESSEL_HEIGHT - BREAK_HEIGHT;
  const sum = availableBytes + observedBytes;
  let availableHeight = scaled - OBSERVED_MIN;
  let observedHeight = OBSERVED_MIN;

  if (sum > 0n && observedBytes > 0n) {
    availableHeight = Number((availableBytes * BigInt(scaled)) / sum);
    observedHeight = scaled - availableHeight;
    if (observedHeight < OBSERVED_MIN) {
      observedHeight = OBSERVED_MIN;
      availableHeight = scaled - OBSERVED_MIN;
    }
    if (availableHeight < AVAILABLE_MIN) {
      availableHeight = AVAILABLE_MIN;
      observedHeight = scaled - AVAILABLE_MIN;
    }
  } else if (observedBytes === 0n) {
    availableHeight = scaled;
    observedHeight = 0;
  }

  const breakTop = availableHeight;
  const observedTop = breakTop + BREAK_HEIGHT;
  return {
    available: { height: availableHeight, center: availableHeight / 2 },
    break: { height: BREAK_HEIGHT, center: breakTop + BREAK_HEIGHT / 2 },
    observed: { height: observedHeight, center: observedTop + observedHeight / 2 },
  };
}

/**
 * Vertical capacity core (product-spec §11.2). It separates available space,
 * the critical threshold boundary, space outside diagnostic scope, and the
 * bounded observed sources.
 *
 * Every label lives outside the vessel in a readout column joined by a tick,
 * so nothing is ever drawn over a curved edge or clipped by one. The unsampled
 * span is compressed into an explicitly labelled axis break: at true volume
 * scale it is several hundred pixels of empty slab that crushes every band
 * that carries information. Compression is stated in the readout and the
 * caption rather than hidden.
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
  const outOfScopeRaw = total - available - observed;
  const outOfScope = outOfScopeRaw > 0n ? outOfScopeRaw : 0n;

  const availablePercent = percentOf(available, total) ?? 0;
  const observedPercent = percentOf(observed, total) ?? 0;
  const outOfScopePercent = percentOf(outOfScope, total) ?? 0;

  const bands = layoutBands(available, observed);

  // The threshold is an amount of available space, so it is marked inside the
  // available band. Once available has fallen below it the rule pins to the
  // top of the band and the readout says the boundary has been crossed.
  const criticalShare = policy ? percentOf(policy.criticalBytes, available) : null;
  const criticalCrossed = criticalShare === null || criticalShare >= 100;
  const criticalTop = policy
    ? Math.min(
        Math.max(criticalCrossed ? 0 : bands.available.height * (1 - criticalShare / 100), 8),
        Math.max(bands.available.height - 4, 8),
      )
    : null;

  const scopes = (diagnostics?.report.scopes ?? []).filter((scope) => parseBytes(scope.bytes) > 0n);
  // Shares are taken against the sum of the per-scope totals, which are
  // disjoint by construction. Ranked candidates are never summed here: a
  // bounded scan lists an ancestor and its heavy descendant separately, so
  // adding those would count the same bytes more than once and push the
  // shares past 100%.
  let scopeTotal = 0n;
  for (const scope of scopes) scopeTotal += parseBytes(scope.bytes);
  const sampleTotal = scopeTotal > 0n ? scopeTotal : 1n;

  return (
    <figure className="strata">
      <figcaption>
        <span>Storage strata</span>
        <strong>{formatBytes(status.sample.totalBytes)} volume</strong>
      </figcaption>

      <div className="strata-plot" style={{ height: `${VESSEL_HEIGHT}px` }}>
        {/* Purely graphic: it carries no text, so nothing can be clipped by
            the vessel's radius or overlap its edges. */}
        <div className="vessel" aria-hidden="true">
          <div className="band available" style={{ height: `${bands.available.height}px` }} />
          <div className="band unsampled" style={{ height: `${BREAK_HEIGHT}px` }} />
          {bands.observed.height > 0 && (
            <div className="band observed" style={{ height: `${bands.observed.height}px` }} />
          )}
          {criticalTop !== null && <i className="critical-rule" style={{ top: `${criticalTop}px` }} />}
        </div>

        <ul className="strata-readout">
          <li className="readout" style={{ top: `${bands.available.center}px` }}>
            <span className="readout-tick amber" aria-hidden="true" />
            <div>
              <span className="readout-label">Available</span>
              <strong>
                {formatBytes(status.sample.availableBytes)} · {availablePercent.toFixed(2)}% of the volume
              </strong>
              {policy && (
                <span className="readout-sub">
                  Critical boundary · {formatBytes(policy.criticalBytes, 0)}
                  {criticalCrossed ? " — available is below it" : ""}
                </span>
              )}
            </div>
          </li>
          <li className="readout" style={{ top: `${bands.break.center}px` }}>
            <span className="readout-tick slate" aria-hidden="true" />
            <div>
              <span className="readout-label">Outside diagnostic scope</span>
              <strong>{formatBytes(outOfScope)} not sampled</strong>
              <span className="readout-sub">
                Compressed here · {outOfScopePercent.toFixed(2)}% of the volume was never looked at
              </span>
            </div>
          </li>
          {bands.observed.height > 0 && (
            <li className="readout" style={{ top: `${bands.observed.center}px` }}>
              <span className="readout-tick cobalt" aria-hidden="true" />
              <div>
                <span className="readout-label">Observed by bounded scan</span>
                <strong>
                  {formatBytes(observed)} · {observedPercent.toFixed(2)}% of the volume
                </strong>
              </div>
            </li>
          )}
        </ul>
      </div>

      <p>
        Available and observed are drawn to one scale; a thin band is floored so it stays legible,
        so compare the figures rather than the heights. The unsampled span is compressed by the
        amount labelled. Source layers describe a bounded read-only sample and do not attribute the
        whole disk.
      </p>

      {scopes.length > 0 && (
        <div className="sample-mix">
          <p className="sample-mix-title">Sample composition (shares of the sample, not of the disk)</p>
          {scopes.length === 1 ? (
            <p className="sample-mix-single">
              <span className={`source-swatch ${SCOPE_TONES[scopes[0].id] ?? "slate"}`} aria-hidden="true" />
              The entire sample is {SCOPE_LABELS[scopes[0].id] ?? scopes[0].id}
            </p>
          ) : (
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
          )}
        </div>
      )}
    </figure>
  );
}

export { SCOPE_LABELS, SCOPE_TONES };
export default StorageStrata;
