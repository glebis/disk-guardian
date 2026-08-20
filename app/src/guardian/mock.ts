// Static, realistic Guardian data for `npm run dev` and tests. The mock keeps
// the numbers of the Phase 1 prototype (6.4 GB of 494.4 GB, critical) and adds
// mutable run state so start/cancel and progress polling are exercisable.

import type {
  CancelRunResult,
  CleanupPreviewEntry,
  CleanupPreviewManifest,
  CleanupPreviewSummary,
  CleanupSelectionEntry,
  DiagnosticsSnapshot,
  GuardianClient,
  MonitoringPolicy,
  MonitoringPolicySnapshot,
  MonitoringStatus,
  RunRecord,
  RunsSnapshot,
  SecurityStatus,
  StartScanResult,
} from "./types";
import { isSelectableScope } from "./cleanup";
import { GuardianClientError } from "./types";

const TOTAL_BYTES = "494400000000";
const AVAILABLE_BYTES = "6400000000";

/** Truthful coarse steps emitted by the scope-granular collector. */
const PROGRESS_STEPS = [25, 50, 75, 100];
const STEP_INTERVAL_MS = 900;

function iso(offsetMs: number, base: number): string {
  return new Date(base + offsetMs).toISOString();
}

export interface MockGuardianClientOptions {
  /** Fixed "now" so rendered freshness is deterministic in tests. */
  now?: () => number;
  stepIntervalMs?: number;
  /**
   * Stands in for spec §5.5 enablement. When false, both cleanup methods
   * reject with `cleanup_disabled` exactly as Guardian does before dispatch.
   */
  cleanupEnabled?: boolean;
}

/** Deterministic stand-in for the sha256 the real service computes. */
function digestOf(text: string): string {
  let hash = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  const mask = 0xffffffffffffffffn;
  for (let index = 0; index < text.length; index += 1) {
    hash = ((hash ^ BigInt(text.charCodeAt(index))) * prime) & mask;
  }
  const block = hash.toString(16).padStart(16, "0");
  return (block + block + block + block).slice(0, 64);
}

export class MockGuardianClient implements GuardianClient {
  private readonly now: () => number;
  private readonly stepIntervalMs: number;
  private readonly baseline: number;
  private runs: Record<string, RunRecord>;
  private sequence = 41;
  private policySnapshot: MonitoringPolicySnapshot;
  private timers = new Set<ReturnType<typeof setTimeout>>();
  private readonly cleanupEnabled: boolean;
  private previews = new Map<string, CleanupPreviewManifest>();

  constructor(options: MockGuardianClientOptions = {}) {
    this.now = options.now ?? (() => Date.now());
    this.stepIntervalMs = options.stepIntervalMs ?? STEP_INTERVAL_MS;
    this.cleanupEnabled = options.cleanupEnabled ?? true;
    this.baseline = this.now();
    this.runs = {
      "authorization-d70be695": {
        authorizationId: "authorization-d70be695",
        profileId: "diagnostics.bounded",
        profileVersion: 4,
        expiresAt: iso(-3_000_000, this.baseline),
        status: "succeeded",
        progress: 100,
        claimedAt: iso(-3_610_000, this.baseline),
        startedAt: iso(-3_600_000, this.baseline),
        finishedAt: iso(-3_598_650, this.baseline),
        // Canonical scan-result shape served by the Guardian service
        // (pinned by interop/fixtures/get-runs-cleanup-contract.json).
        result: {
          reportRef: "sha256:221f141cd4daa9981ee36a23bf580f5b18f93189ce1d7b0babcf4107f4586699",
          observedBytes: "1067000000",
          files: 5000,
          partial: true,
        },
      },
      "authorization-f3cb23cd": {
        authorizationId: "authorization-f3cb23cd",
        profileId: "diagnostics.bounded",
        profileVersion: 4,
        expiresAt: iso(-6_000_000, this.baseline),
        status: "succeeded",
        progress: 100,
        claimedAt: iso(-4_680_000, this.baseline),
        startedAt: iso(-4_670_000, this.baseline),
        finishedAt: iso(-4_669_400, this.baseline),
        result: {
          reportRef: "sha256:221f141cd4daa9981ee36a23bf580f5b18f93189ce1d7b0babcf4107f4586699",
          observedBytes: "36",
          files: 1,
          partial: false,
        },
      },
      "authorization-91af02be": {
        authorizationId: "authorization-91af02be",
        profileId: "diagnostics.bounded",
        profileVersion: 4,
        expiresAt: iso(45 * 60_000, this.baseline),
        status: "imported",
        progress: 0,
      },
      "authorization-2b8e40a1": {
        authorizationId: "authorization-2b8e40a1",
        profileId: "guardian.cleanup.trash",
        profileVersion: 1,
        expiresAt: iso(-2_100_000, this.baseline),
        status: "succeeded",
        progress: 100,
        claimedAt: iso(-2_400_000, this.baseline),
        startedAt: iso(-2_399_000, this.baseline),
        finishedAt: iso(-2_386_400, this.baseline),
        result: {
          kind: "cleanup",
          counts: {
            trashed: 12,
            skippedChanged: 2,
            skippedUnreadable: 0,
            skippedBound: 0,
            failed: 0,
          },
          bytesMoved: "1200000000",
          bytesMovedExact: "0",
          bytesMovedEstimated: "1200000000",
          stopReason: "completed",
          folderBytesAreEstimates: true,
        },
      },
      "authorization-5c1d77e0": {
        authorizationId: "authorization-5c1d77e0",
        profileId: "diagnostics.bounded",
        profileVersion: 3,
        expiresAt: iso(-86_400_000, this.baseline),
        status: "expired",
        progress: 0,
      },
    };
    this.policySnapshot = {
      schemaVersion: 1,
      revision: 3,
      policy: {
        warningBytes: "50000000000",
        criticalBytes: "20000000000",
        warningBasisPoints: 1000,
        criticalBasisPoints: 400,
      },
    };
  }

  /** Clears pending progress timers; used by tests and on unmount. */
  dispose(): void {
    for (const timer of this.timers) clearTimeout(timer);
    this.timers.clear();
  }

  async getStatus(): Promise<MonitoringStatus> {
    // Anchored to construction, so the sample genuinely ages and the stale
    // state becomes visible rather than being permanently fresh.
    const observedAt = iso(-95_000, this.baseline);
    return {
      schemaVersion: 1,
      generatedAt: new Date(this.now()).toISOString(),
      sample: {
        schemaVersion: 1,
        targetId: "primary-volume",
        observedAt,
        totalBytes: TOTAL_BYTES,
        availableBytes: AVAILABLE_BYTES,
        freeBytes: "6100000000",
        blockSizeBytes: "4096",
      },
      evaluation: {
        severity: "critical",
        reasons: [
          "available bytes below critical threshold of 20 GB",
          "available share 1.29% below critical basis points 4.00%",
        ],
        evaluatedAt: observedAt,
        latestSampleAt: observedAt,
        availableBytes: AVAILABLE_BYTES,
        availableBasisPoints: 129,
        trend: {
          windowMs: 21_600_000,
          dropBytes: "3100000000",
          timeToCriticalMs: "0",
        },
      },
    };
  }

  async getDiagnostics(): Promise<DiagnosticsSnapshot> {
    const observedAt = iso(-3_598_650, this.baseline);
    return {
      schemaVersion: 1,
      generatedAt: observedAt,
      report: {
        schemaVersion: 1,
        observedAt,
        scopes: [
          { id: "user.developer-builds", files: 3182, folders: 214, bytes: "486300000", readable: true },
          { id: "user.caches", files: 1544, folders: 96, bytes: "512300000", readable: true },
          { id: "user.downloads", files: 231, folders: 12, bytes: "54200000", readable: false },
          { id: "user.trash", files: 43, folders: 5, bytes: "14200000", readable: true },
        ],
        totals: { files: 5000, folders: 327, bytes: "1067000000" },
        // A real bounded scan ranks by size, so an ancestor and the single
        // heavy thing inside it both surface at the same size. Two such chains
        // are present here, plus one parent whose child is genuinely smaller.
        topCandidates: [
          {
            scope: "user.developer-builds",
            kind: "folder",
            relativePath: "Developer/Xcode/DerivedData",
            bytes: "411800000",
          },
          {
            scope: "user.developer-builds",
            kind: "folder",
            relativePath: "Developer/Xcode/DerivedData/ModuleCache.noindex",
            bytes: "62400000",
          },
          {
            scope: "user.caches",
            kind: "folder",
            relativePath: "Library/Caches/@granolaelectron-updater",
            bytes: "272000000",
          },
          {
            scope: "user.caches",
            kind: "folder",
            relativePath: "Library/Caches/@granolaelectron-updater/pending",
            bytes: "272000000",
          },
          {
            scope: "user.caches",
            kind: "file",
            relativePath:
              "Library/Caches/@granolaelectron-updater/pending/Granola-7.469.1-mac-universal.zip",
            bytes: "272000000",
          },
          {
            scope: "user.caches",
            kind: "folder",
            relativePath: "Library/Caches/Google/Chrome",
            bytes: "183600000",
          },
          {
            scope: "user.caches",
            kind: "folder",
            relativePath: "Library/Caches/Google/Chrome/Default",
            bytes: "183600000",
          },
          {
            scope: "user.caches",
            kind: "folder",
            relativePath: "Library/Caches/Google/Chrome/Default/Cache",
            bytes: "183600000",
          },
          {
            scope: "user.caches",
            kind: "folder",
            relativePath: "Library/Caches/Google/Chrome/Default/Cache/Cache_Data",
            bytes: "183600000",
          },
          { scope: "user.downloads", kind: "folder", relativePath: "Downloads/Archives", bytes: "54200000" },
          { scope: "user.trash", kind: "folder", relativePath: "Trash", bytes: "14200000" },
        ],
        partial: true,
        limitsHit: ["max_files"],
        errorCount: 2,
      },
      growth: {
        schemaVersion: 1,
        previousObservedAt: iso(-90_000_000, this.baseline),
        currentObservedAt: iso(0, this.baseline),
        totals: { filesDelta: 12, bytesDelta: "123000000" },
        scopes: {
          "user.caches": { bytesDelta: "31000000", filesDelta: 2 },
          "user.developer-builds": { bytesDelta: "92000000", filesDelta: 10 },
          "user.downloads": { bytesDelta: "0", filesDelta: 0 },
          "user.trash": { bytesDelta: "0", filesDelta: 0 },
        },
        candidates: [],
        candidateCount: 0,
      },
      preview: null,
    };
  }

  async getRuns(): Promise<RunsSnapshot> {
    return {
      schemaVersion: 1,
      sequence: this.sequence,
      runs: Object.values(structuredCloneRuns(this.runs)),
      events: [],
    };
  }

  async getSecurityStatus(): Promise<SecurityStatus> {
    return {
      schemaVersion: 1,
      reportedBy: "disk-guardian",
      execution: { status: "available" },
      personalContractsAuthority: { reachable: true, cursorAccepted: true },
      executorIdentity: { executorId: "guardian-executor", verified: true },
      profileLifecycle: { profileId: "diagnostics.bounded", version: 4, retired: false },
    };
  }

  async getMonitoringPolicy(): Promise<MonitoringPolicySnapshot> {
    return { ...this.policySnapshot, policy: { ...this.policySnapshot.policy } };
  }

  async updateMonitoringPolicy(
    expectedRevision: number,
    policy: MonitoringPolicy,
  ): Promise<MonitoringPolicySnapshot> {
    if (expectedRevision !== this.policySnapshot.revision) {
      throw new GuardianClientError(
        "revision_conflict",
        `Monitoring policy revision ${expectedRevision} is stale; current revision is ${this.policySnapshot.revision}.`,
      );
    }
    this.policySnapshot = {
      schemaVersion: 1,
      revision: this.policySnapshot.revision + 1,
      policy: { ...policy },
    };
    return { ...this.policySnapshot, policy: { ...this.policySnapshot.policy } };
  }

  async startScan(authorizationId: string): Promise<StartScanResult> {
    const run = this.runs[authorizationId];
    if (!run) {
      throw new GuardianClientError("run_not_found", `No authorization ${authorizationId} is present.`);
    }
    if (run.status !== "imported") {
      throw new GuardianClientError(
        "invalid_state",
        `Authorization ${authorizationId} is ${run.status} and cannot be started.`,
      );
    }
    if (new Date(run.expiresAt).getTime() <= this.now()) {
      throw new GuardianClientError("authorization_expired", `Authorization ${authorizationId} has expired.`);
    }

    const startedAt = new Date(this.now()).toISOString();
    this.mutate(authorizationId, {
      status: "running",
      progress: 0,
      claimedAt: startedAt,
      startedAt,
    });
    this.scheduleProgress(authorizationId, 0);
    return { authorizationId, status: "running", startedAt };
  }

  async cancelRun(authorizationId: string): Promise<CancelRunResult> {
    const run = this.runs[authorizationId];
    if (!run) {
      throw new GuardianClientError("run_not_found", `No authorization ${authorizationId} is present.`);
    }
    if (run.status !== "running") {
      throw new GuardianClientError(
        "invalid_state",
        `Authorization ${authorizationId} is ${run.status} and cannot be cancelled.`,
      );
    }
    this.mutate(authorizationId, {
      status: "cancelled",
      finishedAt: new Date(this.now()).toISOString(),
      result: { stopReason: "cancelled", partial: true, changesMade: 0 },
    });
    return { authorizationId, status: "cancelled" };
  }

  async createCleanupPreview(entries: CleanupSelectionEntry[]): Promise<CleanupPreviewSummary> {
    this.requireCleanupEnabled();
    if (entries.length === 0) {
      throw new GuardianClientError("empty_selection", "A preview needs at least one selected entry.");
    }
    const diagnostics = await this.getDiagnostics();
    const compiled: CleanupPreviewEntry[] = entries.map((entry, index) => {
      const candidate = diagnostics.report.topCandidates.find(
        (item) => item.scope === entry.scope && item.relativePath === entry.relativePath,
      );
      if (!candidate) {
        // §4.1: an unknown key fails the whole compilation, never drops silently.
        throw new GuardianClientError(
          "unknown_candidate",
          `No candidate ${entry.scope}:${entry.relativePath} is present in the referenced diagnostic report.`,
        );
      }
      if (!isSelectableScope(candidate.scope)) {
        throw new GuardianClientError(
          "scope_not_allowed",
          `${candidate.scope} is not among the cleanup profile's allowed roots.`,
        );
      }
      return {
        scopeId: candidate.scope,
        relativePath: candidate.relativePath,
        kind: candidate.kind,
        bytes: candidate.bytes,
        mtimeNs: String((this.baseline - index * 60_000) * 1_000_000),
        ownerUid: 501,
      };
    });
    compiled.sort(
      (a, b) =>
        a.scopeId.localeCompare(b.scopeId) ||
        a.relativePath.localeCompare(b.relativePath) ||
        a.kind.localeCompare(b.kind),
    );

    let estimated = 0n;
    for (const entry of compiled) estimated += BigInt(entry.bytes);
    const digest = digestOf(JSON.stringify(compiled));
    // Same shape the Guardian service serves (execution-controller.js).
    const manifest: CleanupPreviewManifest = {
      schemaVersion: 1,
      previewRef: `preview-${digest.slice(0, 12)}`,
      previewDigest: digest,
      compiledAt: new Date(this.now()).toISOString(),
      generatedFrom: new Date(this.now()).toISOString(),
      totals: { entryCount: compiled.length, estimatedBytes: estimated.toString() },
      entries: compiled,
    };
    this.previews.set(manifest.previewRef, manifest);
    return {
      schemaVersion: 1,
      previewRef: manifest.previewRef,
      previewDigest: manifest.previewDigest,
      compiledAt: manifest.compiledAt,
      totals: { ...manifest.totals },
    };
  }

  async getCleanupPreview(previewRef: string): Promise<CleanupPreviewManifest> {
    this.requireCleanupEnabled();
    const manifest = this.previews.get(previewRef);
    if (!manifest) {
      throw new GuardianClientError("preview_not_found", `No preview ${previewRef} is stored.`);
    }
    return { ...manifest, entries: manifest.entries.map((entry) => ({ ...entry })) };
  }

  private requireCleanupEnabled(): void {
    if (this.cleanupEnabled) return;
    throw new GuardianClientError(
      "cleanup_disabled",
      "Cleanup is not enabled on this Mac.",
    );
  }

  private scheduleProgress(authorizationId: string, stepIndex: number): void {
    if (stepIndex >= PROGRESS_STEPS.length) return;
    const timer = setTimeout(() => {
      this.timers.delete(timer);
      const run = this.runs[authorizationId];
      if (!run || run.status !== "running") return;
      const progress = PROGRESS_STEPS[stepIndex];
      if (progress === 100) {
        this.mutate(authorizationId, {
          progress: 100,
          status: "succeeded",
          finishedAt: new Date(this.now()).toISOString(),
          result: {
            reportRef: "sha256:221f141cd4daa9981ee36a23bf580f5b18f93189ce1d7b0babcf4107f4586699",
            observedBytes: "701300000",
            files: 5000,
            partial: true,
          },
        });
        return;
      }
      this.mutate(authorizationId, { progress });
      this.scheduleProgress(authorizationId, stepIndex + 1);
    }, this.stepIntervalMs);
    this.timers.add(timer);
  }

  private mutate(authorizationId: string, patch: Partial<RunRecord>): void {
    const run = this.runs[authorizationId];
    if (!run) return;
    this.runs = { ...this.runs, [authorizationId]: { ...run, ...patch } };
    this.sequence += 1;
  }
}

function structuredCloneRuns(runs: Record<string, RunRecord>): Record<string, RunRecord> {
  const copy: Record<string, RunRecord> = {};
  for (const [id, run] of Object.entries(runs)) copy[id] = { ...run };
  return copy;
}
