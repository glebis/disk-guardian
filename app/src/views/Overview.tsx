import { useMemo } from "react";
import DegradedBanner from "../components/DegradedBanner";
import StorageStrata from "../components/StorageStrata";
import { isTerminalRun, useGuardianResource } from "../guardian";
import { isCleanupRun } from "../guardian/cleanup";
import { lastCleanupSummary, stopReasonSentence } from "../strings";
import { ageMs, formatAge, formatBytes, formatDuration, formatTimestamp, percentOf } from "../guardian/format";
import type { Severity } from "../guardian/types";

/** Evidence older than this is presented as stale rather than current. */
export const STALE_AFTER_MS = 10 * 60 * 1000;

const SEVERITY_COPY: Record<Severity, { label: string; headline: string; lede: string; tone: string }> = {
  critical: {
    label: "Critical",
    headline: "Space is critically low",
    lede: "macOS and active apps may fail when temporary files cannot be written. You still decide what happens next.",
    tone: "critical",
  },
  warning: {
    label: "Warning",
    headline: "Space is getting tight",
    lede: "Free space has crossed the warning threshold. Nothing is failing yet, and nothing has been changed.",
    tone: "warning",
  },
  healthy: {
    label: "Healthy",
    headline: "Free space is within thresholds",
    lede: "The most recent sample is above both configured limits. Evidence below is still bounded, not a full inventory.",
    tone: "healthy",
  },
  unknown: {
    label: "Unknown",
    headline: "Disk risk cannot be assessed",
    lede: "Guardian could not evaluate the latest sample. No severity is being claimed.",
    tone: "unknown",
  },
};

function Overview({
  onRequestScan,
  onOpenSources,
  now,
}: {
  onRequestScan: () => void;
  onOpenSources: () => void;
  now: number;
}) {
  const status = useGuardianResource("status", (client) => client.getStatus());
  const security = useGuardianResource("security", (client) => client.getSecurityStatus());
  const diagnostics = useGuardianResource("diagnostics", (client) => client.getDiagnostics());
  const policy = useGuardianResource("policy", (client) => client.getMonitoringPolicy());
  const runs = useGuardianResource("runs-overview", (client) => client.getRuns());

  const latestRun = useMemo(() => {
    const records = Object.values(runs.data?.runs ?? {}).filter((run) => run.finishedAt);
    return records.sort(
      (a, b) => new Date(b.finishedAt!).getTime() - new Date(a.finishedAt!).getTime(),
    )[0];
  }, [runs.data]);

  // Only a terminal cleanup run can have moved anything.
  const lastCleanup = useMemo(() => {
    const records = Object.values(runs.data?.runs ?? {})
      .filter((run) => isCleanupRun(run.profileId) && isTerminalRun(run) && run.finishedAt)
      .sort((a, b) => new Date(b.finishedAt!).getTime() - new Date(a.finishedAt!).getTime());
    const latest = records[0];
    if (!latest) return null;
    const outcomes = latest.result?.outcomes;
    const moved =
      outcomes && typeof outcomes === "object"
        ? Number((outcomes as Record<string, unknown>).trashed ?? 0)
        : 0;
    return { moved, finishedAt: latest.finishedAt! };
  }, [runs.data]);

  const reloadAll = () => {
    status.reload();
    security.reload();
    diagnostics.reload();
    policy.reload();
    runs.reload();
  };

  if (status.error) {
    return (
      <>
        <section className="page-heading">
          <div>
            <h1>Status is unavailable</h1>
            <p className="page-context">This Mac, last read from the Guardian service.</p>
          </div>
          <button className="button secondary" type="button" onClick={reloadAll}>
            Refresh
          </button>
        </section>
        <DegradedBanner error={status.error} what="Monitoring status" onRetry={status.reload} />
        <p className="page-intro">
          Disk Guardian will not estimate free space while the service cannot be read. No changes were made.
        </p>
      </>
    );
  }

  if (!status.data) {
    return (
      <section className="page-heading">
        <div>
          <h1 aria-live="polite">Reading monitoring state…</h1>
          <p className="page-context">This Mac, reading from the Guardian service.</p>
        </div>
      </section>
    );
  }

  const sample = status.data.sample;
  const evaluation = status.data.evaluation;
  const execution = security.data?.execution;
  const severity = evaluation.severity;
  const copy = SEVERITY_COPY[severity] ?? SEVERITY_COPY.unknown;

  const sampleAge = ageMs(sample.observedAt, now);
  const stale = sampleAge === null || sampleAge > STALE_AFTER_MS;
  const availablePercent = percentOf(sample.availableBytes, sample.totalBytes);
  const report = diagnostics.data?.report;

  return (
    <>
      <section className="page-heading">
        <div>
          <h1>{copy.headline}</h1>
          <p className="page-context">
            This Mac, observed {formatAge(sample.observedAt, now)}
            {stale ? ", now stale" : ""}.
          </p>
        </div>
        <button className="button secondary" type="button" onClick={reloadAll}>
          Refresh
        </button>
      </section>

      {execution && execution.status !== "available" && (
        <section className="notice execution" role="status">
          <strong>Execution is {execution.status}.</strong>
          <p>
            Read-only monitoring continues, but new scans may not start. Reported code: <code>{execution.code}</code>
          </p>
        </section>
      )}

      {security.error && (
        <DegradedBanner error={security.error} what="Execution state" onRetry={security.reload} />
      )}

      {stale && (
        <section className="notice stale" role="status">
          <strong>This sample is stale.</strong>
          <p>
            Last observed {formatTimestamp(sample.observedAt)}
            {sampleAge !== null ? ` (${formatDuration(sampleAge)} ago)` : ""}. The figures below describe that
            moment, not the present.
          </p>
        </section>
      )}

      <section className="risk-layout">
        <div className="risk-copy">
          <p className={`severity ${copy.tone}`}>
            <span>{copy.label}</span>
            {formatBytes(sample.availableBytes)} available of {formatBytes(sample.totalBytes)}
            {availablePercent !== null ? ` · ${availablePercent.toFixed(2)}%` : ""}
          </p>
          <p className="lede">{copy.lede}</p>

          <section className="reasons" aria-labelledby="reasons-title">
            <h2 id="reasons-title">Why this assessment</h2>
            {evaluation.reasons.length > 0 ? (
              <ul>
                {evaluation.reasons.map((reason) => (
                  <li key={reason}>{reason}</li>
                ))}
              </ul>
            ) : (
              <p>No threshold was crossed by the latest sample.</p>
            )}
            {evaluation.trend ? (
              <p className="trend">
                Trend over {formatDuration(evaluation.trend.windowMs)}: {formatBytes(evaluation.trend.dropBytes)}{" "}
                consumed
                {evaluation.trend.timeToCriticalMs === "0"
                  ? " · already at the critical boundary"
                  : ` · critical in about ${formatDuration(Number(evaluation.trend.timeToCriticalMs))}`}
                .
              </p>
            ) : (
              <p className="trend">No valid trend is available for this window.</p>
            )}
          </section>

          <div className="question-block">
            <span className="question-from">Suggested by Cenno</span>
            <h2>What is taking space, and what can I safely review?</h2>
            <p>
              {report
                ? `A bounded read-only scan observed ${formatBytes(report.totals.bytes)} across ${report.totals.files.toLocaleString()} entries. ${stopReasonSentence(report.limitsHit)}`
                : "No bounded diagnostic evidence is available yet."}
            </p>
            <div className="action-row">
              <button className="button primary" type="button" onClick={onOpenSources}>
                Open space sources
              </button>
              <button className="button secondary" type="button" onClick={onRequestScan}>
                {latestRun ? "Request another scan" : "Request a scan"}
              </button>
            </div>
          </div>
        </div>

        <StorageStrata
          status={status.data}
          diagnostics={diagnostics.data}
          policy={policy.data?.policy ?? null}
        />
      </section>

      {diagnostics.error && (
        <DegradedBanner error={diagnostics.error} what="Diagnostic evidence" onRetry={diagnostics.reload} />
      )}

      <section className="summary-strip" aria-label="Latest scan summary">
        <div>
          <span>Latest completed scan</span>
          <strong>
            {latestRun
              ? `${latestRun.status} · ${formatTimestamp(latestRun.finishedAt!)}`
              : runs.error
                ? "Unavailable"
                : "No completed run"}
          </strong>
        </div>
        <div>
          <span>Coverage</span>
          <strong>
            {report
              ? `${report.totals.files.toLocaleString()} entries · ${report.partial ? "partial" : "complete for scope"}`
              : "Unknown"}
          </strong>
        </div>
        <div>
          <span>Changes made</span>
          <strong>
            {lastCleanup
              ? lastCleanupSummary(lastCleanup.moved, formatTimestamp(lastCleanup.finishedAt))
              : "None — no cleanup has run"}
          </strong>
        </div>
      </section>
    </>
  );
}

export default Overview;
