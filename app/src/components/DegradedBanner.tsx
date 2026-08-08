import type { GuardianClientError } from "../guardian/types";

const CODE_EXPLANATIONS: Record<string, string> = {
  socket_unavailable: "The Guardian service socket is not answering. Monitoring data cannot be read right now.",
  unauthorized: "This app is not authorised to read Guardian state. No data is being shown.",
  revision_conflict: "The monitoring policy changed elsewhere before this change was saved.",
  bridge_error: "The Guardian bridge returned an unexpected failure.",
};

/**
 * Quiet, non-blocking statement that data is missing. It never renders a value
 * in place of the data it could not read.
 */
function DegradedBanner({
  error,
  what,
  onRetry,
}: {
  error: GuardianClientError;
  what: string;
  onRetry?: () => void;
}) {
  return (
    <section className="degraded" role="status">
      <span className="degraded-mark" aria-hidden="true">
        !
      </span>
      <div>
        <strong>{what} is unavailable.</strong>
        <p>
          {CODE_EXPLANATIONS[error.code] ?? error.message}{" "}
          <code>{error.code}</code>
        </p>
      </div>
      {onRetry && (
        <button className="button secondary" type="button" onClick={onRetry}>
          Try again
        </button>
      )}
    </section>
  );
}

export default DegradedBanner;
