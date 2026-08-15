import { ERROR_COPY, UNKNOWN_ERROR_COPY } from "../strings";
import type { GuardianClientError } from "../guardian/types";

/**
 * Quiet, non-blocking statement that data is missing. It never renders a value
 * in place of the data it could not read, and never surfaces the service's own
 * message: those sentences are written for a developer, not for the person
 * looking at the screen. The code stays visible, labelled, for support.
 */
function DegradedBanner({
  error,
  what,
  onRetry,
  retryLabel,
}: {
  error: GuardianClientError;
  what: string;
  onRetry?: () => void;
  retryLabel?: string;
}) {
  return (
    <section className="degraded" role="status">
      <span className="degraded-mark" aria-hidden="true">
        !
      </span>
      <div>
        <strong>{what} is unavailable.</strong>
        <p>{ERROR_COPY[error.code] ?? UNKNOWN_ERROR_COPY}</p>
        <p className="degraded-code">
          Error code <code>{error.code}</code>
        </p>
      </div>
      {onRetry && (
        <button className="button secondary" type="button" onClick={onRetry}>
          {retryLabel ?? "Try again"}
        </button>
      )}
    </section>
  );
}

export default DegradedBanner;
