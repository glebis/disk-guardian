import { GuardianClientError } from "./types";

/**
 * Opens the Personal Contracts review surface at its compiled exact origin.
 * Inside the Tauri shell the URL is built and opened by the Rust bridge; the
 * webview never supplies it. The web prototype opens the same origin directly.
 */
export const CONTRACTS_REVIEW_URL = "http://localhost:8080/contracts";

export async function openContractsReview(): Promise<void> {
  if ("__TAURI_INTERNALS__" in window) {
    const { invoke } = await import("@tauri-apps/api/core");
    try {
      await invoke("guardian_open_contracts_review", {});
    } catch (cause) {
      if (typeof cause === "string") {
        try {
          const parsed = JSON.parse(cause) as { code?: string; message?: string };
          throw new GuardianClientError(
            parsed.code ?? "open_failed",
            parsed.message ?? "Personal Contracts could not be opened.",
          );
        } catch (error) {
          if (error instanceof GuardianClientError) throw error;
        }
      }
      throw new GuardianClientError("open_failed", "Personal Contracts could not be opened.");
    }
    return;
  }
  const opened = window.open(CONTRACTS_REVIEW_URL, "_blank", "noopener,noreferrer");
  if (!opened) {
    throw new GuardianClientError("open_failed", "The browser blocked opening Personal Contracts.");
  }
}
