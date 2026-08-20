// Shared Guardian IPC contract for the desktop app.
// Mirrors the wire shapes served by the Guardian service (src/ipc.js,
// src/index.d.ts at the repo root). All large byte quantities are bigint
// values serialized as decimal strings.

export type Severity = "healthy" | "warning" | "critical" | "unknown";

export interface DiskSample {
  schemaVersion: 1;
  targetId: string;
  observedAt: string;
  totalBytes: string;
  availableBytes: string;
  freeBytes: string;
  blockSizeBytes: string;
}

export interface DiskRiskEvaluation {
  severity: Severity;
  reasons: string[];
  evaluatedAt: string;
  latestSampleAt: string;
  availableBytes: string;
  availableBasisPoints: number;
  trend?: {
    windowMs: number;
    dropBytes: string;
    timeToCriticalMs: string;
  };
}

export interface MonitoringStatus {
  schemaVersion: 1;
  generatedAt: string;
  sample: DiskSample;
  evaluation: DiskRiskEvaluation;
  execution?: unknown;
}

export type DiagnosticScopeId =
  | "user.caches"
  | "user.downloads"
  | "user.trash"
  | "user.developer-builds";

export interface DiagnosticCandidate {
  scope: DiagnosticScopeId;
  kind: "file" | "folder";
  relativePath: string;
  bytes: string;
}

export interface DiagnosticsSnapshot {
  schemaVersion: 1;
  generatedAt: string;
  report: {
    schemaVersion: 1;
    observedAt: string;
    scopes: Array<{
      id: DiagnosticScopeId;
      files: number;
      folders: number;
      bytes: string;
      readable: boolean;
    }>;
    totals: { files: number; folders: number; bytes: string };
    topCandidates: DiagnosticCandidate[];
    partial: boolean;
    limitsHit: string[];
    errorCount: number;
  };
  growth: DiagnosticsGrowth | null;
  preview: unknown;
}

/** Wire shape of the service's bounded growth comparison (src/diagnostics.js). */
export interface DiagnosticsGrowth {
  schemaVersion: 1;
  previousObservedAt: string;
  currentObservedAt: string;
  totals: { filesDelta: number; bytesDelta: string };
  /** Exact per-scope deltas from the reports' own totals. */
  scopes: Record<string, { bytesDelta: string; filesDelta: number }>;
  /** Top growers only — capped by the service at MAX_GROWTH_CANDIDATES. */
  candidates: Array<{
    scope: string;
    relativePath: string;
    previousBytes: string;
    currentBytes: string;
    deltaBytes: string;
  }>;
  candidateCount: number;
}

/** One candidate the user checked in the Sources view. Never an absolute path. */
export interface CleanupSelectionEntry {
  scope: string;
  relativePath: string;
}

/** Identity and totals of a compiled preview, returned at compilation time. */
export interface CleanupPreviewSummary {
  schemaVersion: 1;
  previewRef: string;
  previewDigest: string;
  compiledAt: string;
  totals: { entryCount: number; estimatedBytes: string };
}

export interface CleanupPreviewEntry {
  scopeId: DiagnosticScopeId;
  relativePath: string;
  kind: "file" | "folder";
  bytes: string;
  mtimeNs?: string;
  ownerUid?: number;
}

/** The stored preview manifest. Field names match the service wire shape. */
export interface CleanupPreviewManifest extends CleanupPreviewSummary {
  /** observedAt of the diagnostic report this preview compiled against. */
  generatedFrom: string;
  entries: CleanupPreviewEntry[];
}

export type RunStatus =
  | "imported"
  | "claimed"
  | "running"
  | "succeeded"
  | "failed"
  | "cancelled"
  | "expired";

export interface RunRecord {
  authorizationId: string;
  profileId: string;
  profileVersion: number;
  expiresAt: string;
  status: RunStatus;
  progress: number; // 0–100
  claimedAt?: string;
  startedAt?: string;
  finishedAt?: string;
  result?: Record<string, unknown>;
}

export interface RunsSnapshot {
  schemaVersion: 1;
  sequence: number;
  /** The service serves runs as an array; keyed maps only ever came from mocks. */
  runs: RunRecord[];
  events: unknown[];
}

export interface MonitoringPolicy {
  warningBytes: string;
  criticalBytes: string;
  warningBasisPoints: number;
  criticalBasisPoints: number;
}

export interface MonitoringPolicySnapshot {
  schemaVersion: 1;
  revision: number;
  policy: MonitoringPolicy;
}

export interface SecurityStatus {
  schemaVersion: 1;
  reportedBy: "disk-guardian";
  execution:
    | { status: "available" }
    | { status: "degraded"; code: string }
    | { status: "unavailable"; code: string };
  personalContractsAuthority: unknown;
  executorIdentity: unknown;
  profileLifecycle: unknown;
}

export interface StartScanResult {
  authorizationId: string;
  status: "running";
  startedAt: string;
}

export interface CancelRunResult {
  authorizationId: string;
  status: "cancelled";
}

/** Typed error surfaced by any GuardianClient method. */
export class GuardianClientError extends Error {
  constructor(
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "GuardianClientError";
  }
}

/**
 * Read-only-plus-scan client surface for the desktop app.
 * Implementations: MockGuardianClient (static prototype data) and
 * TauriGuardianClient (invokes the Rust bridge, which speaks the
 * authenticated local socket protocol as the `guardian-app` principal).
 */
export interface GuardianClient {
  getStatus(): Promise<MonitoringStatus>;
  getDiagnostics(): Promise<DiagnosticsSnapshot>;
  getRuns(): Promise<RunsSnapshot>;
  getSecurityStatus(): Promise<SecurityStatus>;
  getMonitoringPolicy(): Promise<MonitoringPolicySnapshot>;
  updateMonitoringPolicy(
    expectedRevision: number,
    policy: MonitoringPolicy,
  ): Promise<MonitoringPolicySnapshot>;
  startScan(authorizationId: string): Promise<StartScanResult>;
  cancelRun(authorizationId: string): Promise<CancelRunResult>;
  /**
   * Asks Guardian to compile an immutable preview from checked candidates.
   * The app never compiles the manifest and never sends absolute paths; a
   * rejection with code `cleanup_disabled` means cleanup is not enabled on
   * this Mac and cannot be enabled from the app.
   */
  createCleanupPreview(entries: CleanupSelectionEntry[]): Promise<CleanupPreviewSummary>;
  getCleanupPreview(previewRef: string): Promise<CleanupPreviewManifest>;
}
