import { useEffect, useRef, useState } from "react";
import { openContractsReview } from "../guardian/contracts";
import { formatBytes } from "../guardian/format";
import { GuardianClientError, type CleanupPreviewSummary } from "../guardian/types";

export const MAX_FILES_MIN = 100;
export const MAX_FILES_MAX = 100_000;
export const MAX_FILES_DEFAULT = 5_000;

/** Profile ceiling from the destructive-readiness spec §5.2. */
export const CLEANUP_MAX_BYTES_CEILING = 100_000_000_000n;
export const CLEANUP_MAX_DURATION_MS = 60_000;

/**
 * Proposed byte bound: the preview estimate plus ten percent, rounded up to a
 * whole megabyte so the figure reads cleanly, and clamped to the profile
 * ceiling. Folder figures are scan estimates, so the run needs headroom above
 * the estimate to avoid stopping at `max_bytes` on a benign difference.
 */
export function proposedMaxBytes(estimatedBytes: string): string {
  let value: bigint;
  try {
    value = BigInt(estimatedBytes);
  } catch {
    return "0";
  }
  if (value <= 0n) return "0";
  const withHeadroom = (value * 11n + 9n) / 10n;
  const megabyte = 1_000_000n;
  const rounded = ((withHeadroom + megabyte - 1n) / megabyte) * megabyte;
  return (rounded > CLEANUP_MAX_BYTES_CEILING ? CLEANUP_MAX_BYTES_CEILING : rounded).toString();
}

export function truncateDigest(digest: string): string {
  return digest.length <= 16 ? digest : `${digest.slice(0, 16)}…`;
}

/**
 * Personal Contracts handoff. Disk Guardian describes the proposal and may
 * open the review surface at its compiled origin; approval, delivery, and
 * authorization stay outside this app (spec §9). The bounds shown here are the
 * human's proposed values — the proposal itself is composed and approved in
 * Personal Contracts, and the deep link carries no parameters.
 *
 * With `cleanup` set, the dialog describes the cleanup profile and carries the
 * identity of one compiled preview. It still cannot approve or start anything.
 */
function HandoffDialog({
  onClose,
  cleanup,
}: {
  onClose: () => void;
  cleanup?: CleanupPreviewSummary;
}) {
  const closeRef = useRef<HTMLButtonElement>(null);
  const [maxFiles, setMaxFiles] = useState(String(MAX_FILES_DEFAULT));
  const [opening, setOpening] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    closeRef.current?.focus();
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  const parsed = Number.parseInt(maxFiles, 10);
  const maxFilesValid =
    /^\d+$/.test(maxFiles.trim()) && parsed >= MAX_FILES_MIN && parsed <= MAX_FILES_MAX;
  const blocked = cleanup ? false : !maxFilesValid;

  const open = async () => {
    if (opening || blocked) return;
    setOpening(true);
    setError(null);
    try {
      await openContractsReview();
      onClose();
    } catch (cause) {
      setError(
        cause instanceof GuardianClientError
          ? cause.message
          : "Personal Contracts could not be opened.",
      );
    } finally {
      setOpening(false);
    }
  };

  return (
    <div className="dialog-backdrop" role="presentation" onMouseDown={onClose}>
      <section
        className="dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="handoff-title"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <p className="dialog-kicker">Human approval boundary</p>
        <h2 id="handoff-title">{cleanup ? "Request cleanup approval" : "Request a bounded scan"}</h2>
        <p>
          Disk Guardian opens Personal Contracts for review. This app cannot approve, deliver, or
          start an authorization on your behalf, and the link carries only the review destination.
        </p>
        {cleanup ? (
          <dl className="terms">
            <div>
              <dt>Capability profile</dt>
              <dd>guardian.cleanup.trash v1</dd>
            </div>
            <div>
              <dt>Effect</dt>
              <dd>Move to Trash, reversible in Finder</dd>
            </div>
            <div>
              <dt>Preview</dt>
              <dd>
                <code className="identity">{cleanup.previewRef}</code>
              </dd>
            </div>
            <div>
              <dt>Preview digest</dt>
              <dd>
                <code className="identity">{truncateDigest(cleanup.previewDigest)}</code>
              </dd>
            </div>
            <div>
              <dt>Maximum entries</dt>
              <dd>{cleanup.totals.entryCount.toLocaleString()}</dd>
            </div>
            <div>
              <dt>Maximum bytes</dt>
              <dd>{formatBytes(proposedMaxBytes(cleanup.totals.estimatedBytes))}</dd>
            </div>
            <div>
              <dt>Time limit</dt>
              <dd>60 seconds</dd>
            </div>
            <div>
              <dt>Authorization lifetime</dt>
              <dd>15 minutes</dd>
            </div>
          </dl>
        ) : (
          <dl className="terms">
            <div>
              <dt>Capability profile</dt>
              <dd>diagnostics.bounded v4</dd>
            </div>
            <div>
              <dt>Effect</dt>
              <dd>Read-only metadata</dd>
            </div>
            <div>
              <dt>
                <label htmlFor="handoff-max-files">Maximum files</label>
              </dt>
              <dd>
                <input
                  id="handoff-max-files"
                  className="terms-input"
                  type="text"
                  inputMode="numeric"
                  value={maxFiles}
                  onChange={(event) => setMaxFiles(event.target.value)}
                  aria-invalid={maxFilesValid ? undefined : true}
                  aria-describedby="handoff-max-files-hint"
                />
                <small id="handoff-max-files-hint" className={maxFilesValid ? "hint" : "hint invalid"}>
                  {maxFilesValid
                    ? `Proposed bound; confirm it in Personal Contracts.`
                    : `Enter a whole number between ${MAX_FILES_MIN.toLocaleString()} and ${MAX_FILES_MAX.toLocaleString()}.`}
                </small>
              </dd>
            </div>
            <div>
              <dt>Maximum depth</dt>
              <dd>6</dd>
            </div>
            <div>
              <dt>Time limit</dt>
              <dd>15 seconds</dd>
            </div>
            <div>
              <dt>Cleanup</dt>
              <dd>Not part of this authorization</dd>
            </div>
          </dl>
        )}
        {cleanup && (
          <p className="dialog-footnote">
            These are proposed bounds. Personal Contracts is where they are confirmed or changed,
            and a run that stops at one of them is partial, not failed.
          </p>
        )}
        {error && (
          <p className="dialog-error" role="alert">
            {error}
          </p>
        )}
        <div className="dialog-actions">
          <button className="button secondary" type="button" ref={closeRef} onClick={onClose}>
            Cancel
          </button>
          <button
            className="button primary"
            type="button"
            disabled={opening || blocked}
            onClick={open}
          >
            {opening ? "Opening…" : "Open Personal Contracts"}
          </button>
        </div>
      </section>
    </div>
  );
}

export default HandoffDialog;
