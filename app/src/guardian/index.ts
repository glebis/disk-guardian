// Client selection and public surface of the Guardian client layer.

import type { GuardianClient } from "./types";
import { MockGuardianClient } from "./mock";
import { TauriGuardianClient } from "./tauri";

export * from "./context";
export * from "./hooks";
export { MockGuardianClient } from "./mock";
export { TauriGuardianClient } from "./tauri";

/** True when the bundle is running inside the Tauri shell rather than a browser. */
export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export function createGuardianClient(): GuardianClient {
  return isTauriRuntime() ? new TauriGuardianClient() : new MockGuardianClient();
}
