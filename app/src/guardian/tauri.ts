// Guardian client backed by the Rust bridge. Every command resolves with the
// data object directly; rejections carry a JSON string {"code","message"}.

import { invoke } from "@tauri-apps/api/core";
import type {
  CancelRunResult,
  CleanupPreviewManifest,
  CleanupPreviewSummary,
  CleanupSelectionEntry,
  DiagnosticsSnapshot,
  GuardianClient,
  MonitoringPolicy,
  MonitoringPolicySnapshot,
  MonitoringStatus,
  RunsSnapshot,
  SecurityStatus,
  StartScanResult,
} from "./types";
import { GuardianClientError } from "./types";

type Invoke = typeof invoke;

export function toGuardianClientError(error: unknown): GuardianClientError {
  if (error instanceof GuardianClientError) return error;
  if (typeof error === "string") {
    try {
      const parsed: unknown = JSON.parse(error);
      if (parsed && typeof parsed === "object") {
        const { code, message } = parsed as { code?: unknown; message?: unknown };
        if (typeof code === "string") {
          return new GuardianClientError(code, typeof message === "string" ? message : code);
        }
      }
    } catch {
      // Not a structured bridge error; fall through to the opaque case.
    }
    return new GuardianClientError("bridge_error", error);
  }
  if (error instanceof Error) return new GuardianClientError("bridge_error", error.message);
  return new GuardianClientError("bridge_error", "The Guardian bridge failed for an unknown reason.");
}

export class TauriGuardianClient implements GuardianClient {
  constructor(private readonly call: Invoke = invoke) {}

  private async command<T>(name: string, args?: Record<string, unknown>): Promise<T> {
    try {
      return (await this.call(name, args)) as T;
    } catch (error) {
      throw toGuardianClientError(error);
    }
  }

  getStatus(): Promise<MonitoringStatus> {
    return this.command<MonitoringStatus>("guardian_get_status");
  }

  getDiagnostics(): Promise<DiagnosticsSnapshot> {
    return this.command<DiagnosticsSnapshot>("guardian_get_diagnostics");
  }

  getRuns(): Promise<RunsSnapshot> {
    return this.command<RunsSnapshot>("guardian_get_runs");
  }

  getSecurityStatus(): Promise<SecurityStatus> {
    return this.command<SecurityStatus>("guardian_get_security_status");
  }

  getMonitoringPolicy(): Promise<MonitoringPolicySnapshot> {
    return this.command<MonitoringPolicySnapshot>("guardian_get_monitoring_policy");
  }

  updateMonitoringPolicy(
    expectedRevision: number,
    policy: MonitoringPolicy,
  ): Promise<MonitoringPolicySnapshot> {
    return this.command<MonitoringPolicySnapshot>("guardian_update_monitoring_policy", {
      expectedRevision,
      policy,
    });
  }

  startScan(authorizationId: string): Promise<StartScanResult> {
    return this.command<StartScanResult>("guardian_start_scan", { authorizationId });
  }

  cancelRun(authorizationId: string): Promise<CancelRunResult> {
    return this.command<CancelRunResult>("guardian_cancel_run", { authorizationId });
  }

  createCleanupPreview(entries: CleanupSelectionEntry[]): Promise<CleanupPreviewSummary> {
    return this.command<CleanupPreviewSummary>("guardian_create_cleanup_preview", { entries });
  }

  getCleanupPreview(previewRef: string): Promise<CleanupPreviewManifest> {
    return this.command<CleanupPreviewManifest>("guardian_get_cleanup_preview", { previewRef });
  }
}
