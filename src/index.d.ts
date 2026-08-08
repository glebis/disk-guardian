export type CapabilityOperation = 'scan' | 'cleanup';
export type AuthorizationStatus =
  | 'issued'
  | 'claimed'
  | 'running'
  | 'succeeded'
  | 'failed'
  | 'cancelled'
  | 'expired';

export interface CapabilityProfile {
  id: string;
  version: number;
  adapterId: 'mole-safe-adapter' | 'disk-cleanup-safe-adapter';
  operation: CapabilityOperation;
  allowedRoots: Array<
    'user.caches' | 'user.downloads' | 'user.trash' | 'user.developer-builds'
  >;
  timeoutSeconds: number;
  cancellation: 'cooperative';
  requiresPreview: boolean;
  maxEstimatedBytes?: number;
  parameterSchema: Record<
    string,
    { type: 'integer'; minimum: number; maximum: number }
  >;
}

export interface ExecutionAuthorization {
  id: string;
  contractId: string;
  profile: { id: string; version: number };
  parameters: Record<string, number>;
  executorId: string;
  expiresAt: string;
  previewRef?: string;
  estimatedBytes?: number;
  status: AuthorizationStatus;
  progress: number;
  reason?: string;
  result?: unknown;
}

export interface AuthorizationReceipt {
  schemaVersion: 1;
  issuer: { keyId: string; publicKeyFingerprint: `sha256:${string}` };
  authorization: {
    id: string;
    contractId: string;
    profile: { id: string; version: number; digest: `sha256:${string}` };
    parameters: Record<string, number>;
    executorId: string;
    expiresAt: string;
    issuedBy: string;
    issuedAt: string;
    profileLifecycleGeneration: number;
    profileLifecycleDigest: `sha256:${string}`;
    previewRef?: string;
    previewDigest?: `sha256:${string}`;
    estimatedBytes?: string;
  };
  signature: string;
}

export interface CompiledCapabilityProfile {
  id: string;
  version: number;
  adapterId: 'guardian-safe-diagnostics' | 'disk-cleanup-safe-adapter';
  operation: CapabilityOperation;
  allowedRoots: Array<
    'user.caches' | 'user.downloads' | 'user.trash' | 'user.developer-builds'
  >;
  timeoutSeconds: number;
  maxAuthorizationLifetimeSeconds: number;
  cancellation: 'cooperative';
  requiresPreview: boolean;
  maxEstimatedBytes?: string;
  parameterSchema: Record<
    string,
    { type: 'integer'; minimum: number; maximum: number }
  >;
  digest: `sha256:${string}`;
}

export const CAPABILITY_PROFILES: readonly CompiledCapabilityProfile[];
export function getCapabilityProfile(
  id: string,
  version: number,
): CompiledCapabilityProfile | null;
export function validateCapabilityParameters(
  profile: CompiledCapabilityProfile,
  parameters: unknown,
): string | null;

export interface ReceiptVerificationOptions {
  now: string;
  executorId: string;
  allowExpired?: boolean;
  trustedIssuers: Map<string, { publicKey: unknown; publicKeyFingerprint?: string } | unknown>
    | Record<string, { publicKey: unknown; publicKeyFingerprint?: string } | unknown>;
}

export interface ProfileLifecycleManifest {
  schemaVersion: 1;
  protocol: 'disk-guardian.profile-lifecycle.v1';
  issuer: { keyId: string; publicKeyFingerprint: `sha256:${string}` };
  generation: number;
  previousDigest: `sha256:${string}`;
  issuedAt: string;
  profiles: Array<{ id: string; version: number; digest: `sha256:${string}`; state: 'active' | 'retired'; reason?: string; retiredBy?: string; retiredAt?: string }>;
  signature: string;
}

export type AuthorizationReceiptAuditEntry =
  | {
      authorizationId: string;
      status: 'valid';
      receipt: AuthorizationReceipt;
    }
  | {
      authorizationId: string;
      status: 'invalid';
      error: {
        type: 'validation_error' | 'verification_error';
        message: string;
      };
    };

export function fingerprintPublicKey(publicKey: unknown): `sha256:${string}`;
export function canonicalReceiptPayload(receipt: AuthorizationReceipt): string;
export function verifyAuthorizationReceipt(
  receipt: AuthorizationReceipt,
  options: ReceiptVerificationOptions,
): AuthorizationReceipt;
export function importAuthorizationReceipt(
  registry: AuthorizationReceipt[],
  receipt: AuthorizationReceipt,
  options: ReceiptVerificationOptions,
): AuthorizationReceipt[];

export const PROFILE_LIFECYCLE_PROTOCOL: 'disk-guardian.profile-lifecycle.v1';
export const PROFILE_LIFECYCLE_GENESIS_DIGEST: `sha256:${string}`;
export function digestProfileLifecycle(manifest: ProfileLifecycleManifest | Omit<ProfileLifecycleManifest, 'issuer' | 'signature'>): `sha256:${string}`;
export class ProfileLifecycleReplica {
  constructor(path: string);
  withGate<T>(operation: () => Promise<T> | T): Promise<T>;
  read(trustedIssuers: ReceiptVerificationOptions['trustedIssuers']): Promise<Record<string, unknown> | null>;
  import(manifest: ProfileLifecycleManifest, authority: unknown,
    trustedIssuers: ReceiptVerificationOptions['trustedIssuers']): Promise<{ manifest: ProfileLifecycleManifest; digest: `sha256:${string}` }>;
  executionState(generation: number, digest: string,
    profile: { id: string; version: number; digest: string },
    trustedIssuers: ReceiptVerificationOptions['trustedIssuers']): Promise<{
      generation: number; digest: string; executableNow: boolean; state: 'active' | 'retired' | 'unknown';
    }>;
}

export class AuthorizationReceiptStore {
  constructor(path: string);
  read(): Promise<{ schemaVersion: 1; receipts: AuthorizationReceipt[] }>;
  readVerified(
    options: ReceiptVerificationOptions,
  ): Promise<{ schemaVersion: 1; receipts: AuthorizationReceipt[] }>;
  readForExecution(
    authorizationId: string,
    verificationOptions: ReceiptVerificationOptions,
  ): Promise<AuthorizationReceipt>;
  audit(options: ReceiptVerificationOptions): Promise<{
    schemaVersion: 1;
    entries: AuthorizationReceiptAuditEntry[];
  }>;
  import(
    receipt: AuthorizationReceipt,
    options: ReceiptVerificationOptions,
  ): Promise<AuthorizationReceipt>;
}

export interface AuthorizedRun {
  authorizationId: string;
  receiptSignature: string;
  profileId: string;
  profileVersion: number;
  expiresAt: string;
  status: 'claimed' | 'running' | 'succeeded' | 'failed' | 'cancelled' | 'expired';
  progress: number;
  claimedAt?: string;
  startedAt?: string;
  finishedAt?: string;
  result?: Record<string, unknown>;
}

export class AuthorizedRunStore {
  constructor(path: string);
  read(): Promise<{
    schemaVersion: 1;
    sequence: number;
    runs: Record<string, AuthorizedRun>;
    events: Array<Record<string, unknown>>;
  }>;
  readEventPage(cursor: {
    afterSequence: number;
    afterDigest: string;
    limit: number;
  }): Promise<RunEventPage>;
  claim(receipt: AuthorizationReceipt, now: string): Promise<AuthorizedRun>;
  expire(receipt: AuthorizationReceipt, now: string): Promise<AuthorizedRun>;
  start(authorizationId: string, now: string): Promise<AuthorizedRun>;
  recordProgress(authorizationId: string, progress: number, now: string): Promise<AuthorizedRun>;
  finish(
    authorizationId: string,
    outcome: 'succeeded' | 'failed' | 'cancelled',
    now: string,
    details: Record<string, unknown>,
  ): Promise<AuthorizedRun>;
  recordPreviewCompiled(
    preview: {
      previewRef: string;
      previewDigest: `sha256:${string}`;
      entryCount: number;
      estimatedBytes: string;
    },
    now: string,
  ): Promise<{ sequence: number }>;
  recordCleanupEntry(
    authorizationId: string,
    outcome: Record<string, unknown> & { outcome: 'trashed' | 'skipped' | 'failed' },
    now: string,
  ): Promise<{ sequence: number }>;
  recordCleanupStopped(
    authorizationId: string,
    result: CleanupRunResult,
    now: string,
  ): Promise<{ sequence: number }>;
  recoverInterrupted(now: string): Promise<string[]>;
}

export type CleanupOutcome =
  | 'trashed'
  | 'skipped-changed'
  | 'skipped-unreadable'
  | 'skipped-bound'
  | 'failed';

export type CleanupStopReason =
  | 'completed'
  | 'max_entries'
  | 'max_bytes'
  | 'max_duration'
  | 'expired'
  | 'cancelled'
  | 'profile_retired'
  | 'authority_revoked'
  | 'trash_failures';

export interface CleanupPreviewEntry {
  scopeId: string;
  relativePath: string;
  kind: 'file' | 'folder';
  bytes: string;
  mtimeNs: string;
  fileId: string;
  deviceId: string;
  ownerUid: number;
}

export interface CleanupPreviewManifest {
  schemaVersion: 1;
  protocol: 'guardian.cleanup-preview.v1';
  compiledAt: string;
  generatedFrom: string;
  scanReportDigest: `sha256:${string}`;
  executorId: string;
  entries: CleanupPreviewEntry[];
  totals: { entryCount: number; estimatedBytes: string };
}

export interface CleanupRunResult {
  kind: 'cleanup';
  previewRef: string;
  previewDigest: `sha256:${string}`;
  profileId: string;
  profileVersion: number;
  expiresAt: string;
  counts: {
    trashed: number;
    skippedChanged: number;
    skippedUnreadable: number;
    skippedBound: number;
    failed: number;
  };
  bytesMoved: string;
  bytesMovedExact: string;
  bytesMovedEstimated: string;
  stopReason: CleanupStopReason;
  folderBytesAreEstimates: true;
}

export const CLEANUP_PREVIEW_RETENTION_MS: number;

export class CleanupPreviewError extends Error {
  code: string;
  detail?: string;
}

export class CleanupUnavailableError extends Error {
  code: string;
}

export class CleanupRejectedError extends Error {
  code: string;
}

export class CleanupPreviewStore {
  constructor(options: {
    path: string;
    homeDirectory: string;
    executorId: string;
    retentionMs?: number;
  });
  readonly path: string;
  compile(options: {
    selection: Array<{ scope?: string; scopeId?: string; relativePath: string; kind?: 'file' | 'folder' }>;
    report: DiagnosticReport;
    now: string;
  }): Promise<{
    previewRef: string;
    previewDigest: `sha256:${string}`;
    manifest: CleanupPreviewManifest;
  }>;
  read(previewRef: string, options?: { now?: string }): Promise<{
    previewRef: string;
    previewDigest: `sha256:${string}`;
    storedAt: string;
    manifest: CleanupPreviewManifest;
  }>;
  prune(now: string): Promise<number>;
}

export function digestCleanupPreview(manifest: CleanupPreviewManifest): `sha256:${string}`;
export function previewRefForDigest(digest: string): string;

export function loadTrashAddon(options?: {
  require?: (specifier: string) => unknown;
}): (absolutePath: string) => { trashedPath: string };

export function runAuthorizedCleanup(options: {
  authorizationId: string;
  receiptStore: AuthorizationReceiptStore;
  runStore: AuthorizedRunStore;
  previewStore: CleanupPreviewStore;
  trashItem: (absolutePath: string) => { trashedPath: string };
  executorId?: string;
  homeDirectory?: string;
  now?: string;
  clock?: () => string;
  signal?: AbortSignal;
  onStarted?: (run: AuthorizedRun) => void;
  monotonicNow?: () => bigint;
  consecutiveFailureLimit?: number;
}): Promise<{
  schemaVersion: 1;
  authorizationId: string;
  result: CleanupRunResult;
  outcomes: Array<{
    index: number;
    scopeId: string;
    relativePath: string;
    outcome: CleanupOutcome;
  }>;
}>;

export function runAuthorizedScan(options: {
  authorizationId: string;
  receiptStore: AuthorizationReceiptStore;
  runStore: AuthorizedRunStore;
  paths: GuardianPaths;
  homeDirectory: string;
  now?: string;
  clock?: () => string;
  scanner?: SafeDiagnosticsScanner;
  signal?: AbortSignal;
  onStarted?: () => void;
}): Promise<{
  schemaVersion: 1;
  generatedAt: string;
  report: DiagnosticReport;
  growth: unknown | null;
  preview: unknown;
}>;

export class GuardianExecutionController {
  constructor(options: {
    paths: GuardianPaths;
    homeDirectory?: string;
    executorId?: string;
    clock?: () => string;
    scanner?: SafeDiagnosticsScanner;
    cleanupEnabled?: boolean;
    trashItem?: (absolutePath: string) => { trashedPath: string };
    previewStore?: CleanupPreviewStore;
    diagnosticStatusReader?: () => Promise<{ report: DiagnosticReport }>;
    cleanupConsecutiveFailureLimit?: number;
  });
  cleanupAvailability(): {
    schemaVersion: 1;
    available: boolean;
    enabled: boolean;
    adapterLoaded: boolean;
  };
  createCleanupPreview(entries: Array<{ scope: string; relativePath: string; kind?: 'file' | 'folder' }>): Promise<{
    schemaVersion: 1;
    previewRef: string;
    previewDigest: `sha256:${string}`;
    generatedFrom: string;
    compiledAt: string;
    totals: { entryCount: number; estimatedBytes: string };
    entries: CleanupPreviewEntry[];
  }>;
  getCleanupPreview(previewRef: string): Promise<{
    schemaVersion: 1;
    previewRef: string;
    previewDigest: `sha256:${string}`;
    compiledAt: string;
    generatedFrom: string;
    totals: { entryCount: number; estimatedBytes: string };
    entries: CleanupPreviewEntry[];
  }>;
  importReceipt(receipt: AuthorizationReceipt): Promise<{
    authorizationId: string;
    profileId: string;
    expiresAt: string;
    alreadyPresent: boolean;
  }>;
  importProfileLifecycle(manifest: ProfileLifecycleManifest): Promise<{
    generation: number;
    digest: `sha256:${string}`;
  }>;
  startScan(authorizationId: string): Promise<{
    authorizationId: string;
    status: 'running';
    startedAt: string;
  }>;
  cancelRun(authorizationId: string): Promise<{
    authorizationId: string;
    status: 'cancelled';
  }>;
  getRuns(): Promise<Record<string, unknown>>;
  getRunEvents(cursor: {
    afterSequence: number;
    afterDigest: string;
    limit: number;
    challenge: string;
  }): Promise<AttestedRunEventPage>;
  auditReceipts(): Promise<{
    schemaVersion: 1;
    entries: Array<AuthorizationReceiptAuditEntry & {
      cryptographicallyValid: boolean;
      executableNow: boolean;
      profileLifecycleState?: 'active' | 'retired' | 'unknown';
      nonExecutableReason?: 'expired' | 'issuer_not_active' | 'profile_retired' | 'profile_lifecycle_unavailable';
    }>;
    trustGeneration: number;
  }>;
  waitForRun(authorizationId: string): Promise<AuthorizedRun | null>;
  recoverInterrupted(): Promise<string[]>;
  stop(): Promise<void>;
}

export type GuardianExecutionHealth =
  | { schemaVersion: 1; status: 'available' }
  | {
      schemaVersion: 1;
      status: 'degraded';
      reason: { code: 'execution_store_lock_held' };
    };

export type GuardianSecuritySubsystemStatus =
  | 'available' | 'degraded' | 'unavailable' | 'uninitialized'
  | 'active' | 'pending_rotation' | 'revoked';
export interface GuardianSecurityKey {
  keyId: string;
  publicKeyFingerprint: `sha256:${string}`;
}
export interface GuardianSecurityStatus {
  schemaVersion: 1;
  reportedBy: 'disk-guardian';
  execution:
    | { status: 'available' }
    | { status: 'degraded'; code: 'execution_store_lock_held' }
    | { status: 'unavailable'; code: 'execution_health_unavailable' };
  personalContractsAuthority:
    | { status: 'uninitialized' }
    | { status: 'unavailable'; code: 'authority_trust_unavailable' }
    | {
        status: 'active' | 'pending_rotation' | 'revoked';
        generation: number;
        activeKey: GuardianSecurityKey | null;
        pendingKey: GuardianSecurityKey | null;
        retiredKeyCount: number;
        revokedKeyCount: number;
      };
  executorIdentity:
    | { status: 'uninitialized' }
    | { status: 'unavailable'; code: 'executor_identity_unavailable' }
    | {
        status: 'active' | 'pending_rotation' | 'revoked';
        generation: number;
        executorId: string;
        activeKey: GuardianSecurityKey | null;
        pendingKey: GuardianSecurityKey | null;
      };
  profileLifecycle:
    | { status: 'uninitialized' }
    | { status: 'unavailable'; code: 'profile_lifecycle_unavailable' }
    | {
        status: 'available';
        head: { generation: number; digest: `sha256:${string}` };
        activeProfileCount: number;
        retiredProfileCount: number;
      };
}

export function getGuardianSecurityStatus(options: {
  paths: Pick<GuardianPaths, 'authorityTrustPath' | 'executorIdentityPath' | 'profileLifecyclePath'>;
  executionHealth?: GuardianExecutionHealth;
}): Promise<GuardianSecurityStatus>;

export function initializeGuardianExecutionController(options: {
  paths: GuardianPaths;
  homeDirectory?: string;
  executorId?: string;
  clock?: () => string;
  scanner?: SafeDiagnosticsScanner;
}): Promise<{
  controller: GuardianExecutionController | null;
  health: GuardianExecutionHealth;
}>;

export interface RunEventPage {
  schemaVersion: 1;
  fromSequence: number;
  throughSequence: number;
  headSequence: number;
  fromDigest: string;
  throughDigest: string;
  events: Array<Record<string, unknown>>;
  hasMore: boolean;
}

export interface ExecutorIdentityStatus {
  schemaVersion: 1;
  generation: number;
  executorId: string;
  journalId: string;
  active: null | { keyId: string; publicKeyFingerprint: `sha256:${string}`; publicKeyPem: string; state: 'active' };
  pending: null | { keyId: string; publicKeyFingerprint: `sha256:${string}`; publicKeyPem: string; state: 'pending' };
}

export interface AttestedRunEventPage {
  schemaVersion: 2;
  protocol: 'disk-guardian.run-event-page.v2';
  challenge: string;
  executor: {
    executorId: string;
    journalId: string;
    identityGeneration: number;
    keyId: string;
    publicKeyFingerprint: `sha256:${string}`;
  };
  page: RunEventPage;
  signature: { algorithm: 'Ed25519'; value: string };
}

export function inspectExecutorPublicKey(publicKeyPem: string): {
  publicKey: unknown; publicKeyPem: string; keyId: string; publicKeyFingerprint: `sha256:${string}`;
};
export function initializeExecutorIdentity(options: {
  identityPath: string; executorId?: string; now?: string; journalId?: string;
}): Promise<ExecutorIdentityStatus>;
export function ensureExecutorIdentity(options: {
  identityPath: string; executorId?: string; now?: string; journalId?: string;
}): Promise<ExecutorIdentityStatus>;
export function getExecutorIdentityStatus(options: { identityPath: string }): Promise<ExecutorIdentityStatus | null>;
export function stageExecutorIdentityRotation(options: {
  identityPath: string; expectedGeneration: number; expectedOldFingerprint: string; now: string;
}): Promise<ExecutorIdentityStatus>;
export function commitExecutorIdentityRotation(options: {
  identityPath: string; expectedGeneration: number; expectedOldFingerprint: string;
  expectedNewFingerprint: string; now: string;
}): Promise<ExecutorIdentityStatus>;
export function revokeExecutorIdentity(options: {
  identityPath: string; expectedGeneration: number; expectedFingerprint: string; now: string;
}): Promise<ExecutorIdentityStatus>;
export function attestRunEventPage(options: {
  identityPath: string; page: RunEventPage; challenge: string;
}): Promise<AttestedRunEventPage>;

export const RUN_EVENT_GENESIS_DIGEST: `sha256:${string}`;
export function advanceRunEventDigest(previousDigest: string, event: unknown): string;
export function canonicalRunEventJson(value: unknown): string;
export function digestRunEventPrefix(events: unknown[], throughSequence?: number): string;

export function inspectAuthorityPublicKey(publicKeyPem: string): {
  publicKey: unknown;
  publicKeyPem: string;
  keyId: string;
  publicKeyFingerprint: `sha256:${string}`;
};
export type AuthorityKeyState = 'active' | 'pending' | 'retired' | 'revoked';
export interface AuthorityTrustKeyRecord {
  keyId: string;
  publicKeyFingerprint: `sha256:${string}`;
  publicKeyPem: string;
  state: AuthorityKeyState;
  addedAt: string;
  activatedAt?: string;
  retiredAt?: string;
  revokedAt?: string;
}
export interface AuthorityTrustEvent {
  sequence: number;
  type: 'trust_initialized' | 'legacy_migrated' | 'rotation_staged'
    | 'rotation_committed' | 'rotation_aborted' | 'active_revoked';
  occurredAt: string;
  keyId: string;
  previousKeyId?: string;
  reason?: string;
}
export interface AuthorityTrustRegistry {
  schemaVersion: 1;
  generation: number;
  activeKeyId: string | null;
  pendingKeyId: string | null;
  keys: AuthorityTrustKeyRecord[];
  events: AuthorityTrustEvent[];
}
export interface AuthorityTrustStatus {
  trusted: boolean;
  state: 'uninitialized' | 'active' | 'pending_rotation' | 'revoked';
  generation: number;
  active?: {
    keyId: string;
    publicKeyFingerprint: `sha256:${string}`;
    state: AuthorityKeyState;
  } | null;
  pending?: {
    keyId: string;
    publicKeyFingerprint: `sha256:${string}`;
    state: AuthorityKeyState;
  } | null;
  retiredKeyCount?: number;
  revokedKeyCount?: number;
}
export function validateAuthorityTrustRegistry(value: unknown): AuthorityTrustRegistry;
export function loadAuthorityTrustRegistry(options: {
  trustPath: string;
}): Promise<AuthorityTrustRegistry | null>;
export function loadTrustedAuthority(options: { trustPath: string }): Promise<
  | ReturnType<typeof inspectAuthorityPublicKey>
  | null
>;
export function loadAuthorityAuditKeyring(options: { trustPath: string }): Promise<{
  generation: number;
  trustedIssuers: ReceiptVerificationOptions['trustedIssuers'];
}>;
export function getAuthorityTrustStatus(options: {
  trustPath: string;
}): Promise<AuthorityTrustStatus>;
export function initializeAuthorityTrust(options: {
  trustPath: string;
  activePublicKeyPath: string;
  expectedFingerprint: string;
  now: string;
}): Promise<{
  registry: AuthorityTrustRegistry;
  authority: ReturnType<typeof inspectAuthorityPublicKey>;
}>;
export function migrateLegacyAuthorityTrust(options: {
  trustPath: string;
  legacyPublicKeyPath: string;
  expectedFingerprint: string;
  now: string;
}): ReturnType<typeof initializeAuthorityTrust>;
export function stageAuthorityRotation(options: {
  trustPath: string;
  publicKeyPem: string;
  expectedGeneration: number;
  expectedOldFingerprint: string;
  expectedNewFingerprint: string;
  now: string;
}): Promise<AuthorityTrustRegistry>;
export function commitAuthorityRotation(options: {
  trustPath: string;
  activePublicKeyPath: string;
  expectedGeneration: number;
  expectedOldFingerprint: string;
  expectedNewFingerprint: string;
  now: string;
}): Promise<AuthorityTrustRegistry>;
export function abortAuthorityRotation(options: {
  trustPath: string;
  expectedGeneration: number;
  expectedOldFingerprint: string;
  expectedNewFingerprint: string;
  reason: string;
  now: string;
}): Promise<AuthorityTrustRegistry>;
export function revokeActiveAuthority(options: {
  trustPath: string;
  expectedGeneration: number;
  expectedFingerprint: string;
  reason: string;
  now: string;
}): Promise<AuthorityTrustRegistry>;

export interface AuditDecision {
  id: string;
  commandType?: string;
  outcome: 'allow' | 'deny';
  actor: string;
  at: string;
  reason?: string;
}

export interface AuditEvent {
  id: string;
  decisionId: string;
  commandType?: string;
  outcome: 'allow' | 'deny';
  actor: string;
  at: string;
  authorizationId?: string;
  previousStatus?: AuthorizationStatus;
  nextStatus?: AuthorizationStatus;
}

export interface GuardianState {
  schemaVersion: 1;
  sequence: number;
  profiles: CapabilityProfile[];
  contracts: Array<{ id: string; status: 'active' }>;
  authorizations: ExecutionAuthorization[];
  decisions: AuditDecision[];
  events: AuditEvent[];
}

export interface ExecutionContext {
  actor: string;
  roles: Array<'policy-admin' | 'contract-admin' | 'authorizer' | 'executor'>;
  now: string;
}

export interface KernelResult {
  ok: boolean;
  decision: AuditDecision;
  event: AuditEvent;
  state: GuardianState;
}

export function emptyState(): GuardianState;
export function execute(
  state: GuardianState,
  command: Record<string, unknown>,
  context: ExecutionContext,
): KernelResult;

export class JsonFileStore {
  constructor(path: string);
  load(): Promise<GuardianState>;
  save(state: GuardianState): Promise<void>;
  execute(
    command: Record<string, unknown>,
    context: ExecutionContext,
  ): Promise<KernelResult>;
}

export interface DiskSample {
  schemaVersion: 1;
  targetId: string;
  observedAt: string;
  totalBytes: string;
  availableBytes: string;
  freeBytes: string;
  blockSizeBytes: string;
}

export interface DiskRiskPolicy {
  warningAvailableBytes: string;
  criticalAvailableBytes: string;
  warningAvailableBasisPoints: number;
  criticalAvailableBasisPoints: number;
  trendHorizonMs: number;
  minimumTrendSpanMs: number;
  minimumDropBytes: string;
  staleAfterMs: number;
}

export interface DiskRiskEvaluation {
  severity: 'healthy' | 'warning' | 'critical' | 'unknown';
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

export function sampleFromStatfs(
  stats: { bsize: bigint; blocks: bigint; bavail: bigint; bfree: bigint },
  metadata: { targetId: string; observedAt: string },
): DiskSample;

export function collectDiskSample(options: {
  targetId: string;
  targetPath: string;
  now: string;
  statfs?: (
    path: string,
    options: { bigint: true },
  ) => Promise<{ bsize: bigint; blocks: bigint; bavail: bigint; bfree: bigint }>;
}): Promise<DiskSample>;

export function evaluateDiskRisk(
  samples: DiskSample[],
  policy: DiskRiskPolicy,
  context: { now: string },
): DiskRiskEvaluation;

export function validateDiskSample(sample: DiskSample): {
  input: DiskSample;
  totalBytes: bigint;
  availableBytes: bigint;
};

export function validateDiskRiskPolicy(policy: DiskRiskPolicy): {
  warningBytes: bigint;
  criticalBytes: bigint;
  minimumDropBytes: bigint;
};

export class DiskSampleLog {
  constructor(path: string);
  append(sample: DiskSample): Promise<void>;
  readRecent(options?: { limit?: number; since?: string }): Promise<DiskSample[]>;
  compact(options: { retain: number }): Promise<number>;
}

export interface MonitoringStatus {
  schemaVersion: 1;
  generatedAt: string;
  sample: DiskSample;
  evaluation: DiskRiskEvaluation;
}

export function runMonitoringCycle(options: {
  collectSample: () => Promise<DiskSample>;
  sampleLog: DiskSampleLog;
  statusPath: string;
  policy: DiskRiskPolicy;
  now: string;
  historyLimit?: number;
}): Promise<MonitoringStatus>;

export function formatStatus(
  status: MonitoringStatus,
  options?: { format?: 'human' | 'json' | 'ndjson' },
): string;

export interface GuardianRuntimeConfig {
  schemaVersion: 1;
  target: { id: string; path: string };
  intervalMs: number;
  historyLimit: number;
  historyMaxSamples: number;
  riskPolicy: DiskRiskPolicy;
  cleanupEnabled?: boolean;
  cleanupEnabledAt?: string;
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

export function validateMonitoringPolicy(policy: MonitoringPolicy): Readonly<MonitoringPolicy>;
export function monitoringPolicyFromRuntimeConfig(config: GuardianRuntimeConfig): Readonly<MonitoringPolicy>;
export function applyMonitoringPolicy(
  config: GuardianRuntimeConfig,
  policy: MonitoringPolicy,
): GuardianRuntimeConfig;
export class MonitoringPolicyStore {
  constructor(path: string, initialPolicy: MonitoringPolicy);
  load(): Promise<MonitoringPolicySnapshot>;
  update(command: {
    expectedRevision: number;
    policy: MonitoringPolicy;
  }): Promise<MonitoringPolicySnapshot>;
}

export interface GuardianPaths {
  dataDirectory: string;
  configPath: string;
  monitoringPolicyPath: string;
  sampleLogPath: string;
  statusPath: string;
  eventLogPath: string;
  diagnosticLogPath: string;
  diagnosticStatusPath: string;
  socketPath: string;
  personalContractsTokenPath: string;
  cennoTokenPath: string;
  guardianAppTokenPath: string;
  authorityTrustPath: string;
  profileLifecyclePath: string;
  executorIdentityPath: string;
  personalContractsAuthorityPublicKeyPath: string;
  authorityPublicKeyPath: string;
  authorizationReceiptPath: string;
  authorizedRunPath: string;
  cleanupPreviewPath: string;
  stdoutPath: string;
  stderrPath: string;
}

export function resolveGuardianPaths(options?: {
  homeDirectory?: string;
  dataDirectory?: string;
}): GuardianPaths;
export function createDefaultConfig(options?: {
  homeDirectory?: string;
}): GuardianRuntimeConfig;
export function validateRuntimeConfig(config: GuardianRuntimeConfig): GuardianRuntimeConfig;
export function loadOrCreateConfig(options: {
  paths: GuardianPaths;
  homeDirectory?: string;
}): Promise<GuardianRuntimeConfig>;
export function runGuardianOnce(options: {
  config: GuardianRuntimeConfig;
  paths: GuardianPaths;
  now?: string;
  statfs?: (
    path: string,
    options: { bigint: true },
  ) => Promise<{ bsize: bigint; blocks: bigint; bavail: bigint; bfree: bigint }>;
}): Promise<MonitoringStatus>;
export function runGuardianService(options: {
  config: GuardianRuntimeConfig;
  paths: GuardianPaths;
  monitoringPolicyStore?: Pick<MonitoringPolicyStore, 'load'>;
  signal?: AbortSignal;
  clock?: () => string;
  onStatus?: (status: MonitoringStatus) => void;
  onError?: (error: unknown) => void;
  wait?: (milliseconds: number, signal?: AbortSignal) => Promise<void>;
  statfs?: (
    path: string,
    options: { bigint: true },
  ) => Promise<{ bsize: bigint; blocks: bigint; bavail: bigint; bfree: bigint }>;
}): Promise<{ cycles: number; stopped: true }>;

export type DiagnosticScope =
  | 'user.caches'
  | 'user.downloads'
  | 'user.developer-builds'
  | 'user.trash';

export interface DiagnosticCandidate {
  scope: DiagnosticScope;
  kind: 'file' | 'folder';
  relativePath: string;
  bytes: string;
}

export interface DiagnosticReport {
  schemaVersion: 1;
  observedAt: string;
  scopes: Array<{
    id: DiagnosticScope;
    root: string;
    files: number;
    folders: number;
    bytes: string;
    readable: boolean;
  }>;
  totals: { files: number; folders: number; bytes: string };
  topCandidates: DiagnosticCandidate[];
  observations: DiagnosticCandidate[];
  partial: boolean;
  limitsHit: string[];
  errors: Array<{ scope: DiagnosticScope; relativePath: string; code: string }>;
}

export class SafeDiagnosticsScanner {
  constructor(options: {
    homePath: string;
    excludedPaths?: string[];
    monotonicNow?: () => number;
  });
  resolveScope(scope: DiagnosticScope): string;
  scan(options: {
    scopes: DiagnosticScope[];
    observedAt: string;
    maxFiles: number;
    maxDepth: number;
    maxDurationMs: number;
    topLimit?: number;
    signal?: AbortSignal;
    onProgress?: (progress: {
      scope: DiagnosticScope;
      completedScopes: number;
      totalScopes: number;
      progress: number;
    }) => void | Promise<void>;
  }): Promise<DiagnosticReport>;
  createPreview(scan: DiagnosticReport, options?: { limit?: number }): {
    schemaVersion: 1;
    generatedFrom: string;
    previewRef: string;
    estimatedBytes: string;
    candidates: DiagnosticCandidate[];
  };
  compareGrowth(previous: DiagnosticReport, current: DiagnosticReport): {
    schemaVersion: 1;
    previousObservedAt: string;
    currentObservedAt: string;
    totals: { filesDelta: number; bytesDelta: string };
    candidates: Array<{
      scope: DiagnosticScope;
      relativePath: string;
      previousBytes: string;
      currentBytes: string;
      deltaBytes: string;
    }>;
  };
}

export class DiagnosticReportLog {
  constructor(path: string);
  append(report: DiagnosticReport): Promise<void>;
  readRecent(options?: { limit?: number }): Promise<DiagnosticReport[]>;
  compact(options: { retain: number }): Promise<number>;
}

export function formatDiagnosticReport(
  report: DiagnosticReport,
  options?: { format?: 'human' | 'json' | 'ndjson'; growth?: unknown },
): string;

export function runGuardianDiagnostics(options: {
  paths: GuardianPaths;
  homeDirectory?: string;
  now?: string;
  scopes?: DiagnosticScope[];
  limits?: {
    maxFiles?: number;
    maxDepth?: number;
    maxDurationMs?: number;
    topLimit?: number;
    previewLimit?: number;
  };
  signal?: AbortSignal;
  onProgress?: (progress: {
    scope: DiagnosticScope;
    completedScopes: number;
    totalScopes: number;
    progress: number;
  }) => void | Promise<void>;
  scanner?: SafeDiagnosticsScanner;
}): Promise<{
  schemaVersion: 1;
  generatedAt: string;
  report: DiagnosticReport;
  growth: unknown | null;
  preview: unknown;
}>;

export function ensureIpcToken(path: string): Promise<string>;
export function ensureGuardianIpcCredentials(options: {
  personalContractsTokenPath: string;
  cennoTokenPath: string;
  guardianAppTokenPath: string;
}): Promise<{ personalContracts: string; cenno: string; guardianApp: string }>;
export function probeGuardianSocket(options: {
  socketPath: string;
  timeoutMs?: number;
}): Promise<boolean>;

export class GuardianStatusServer {
  constructor(options: GuardianPaths & {
    maxRequestBytes?: number;
    idleTimeoutMs?: number;
    executionController?: GuardianExecutionController;
    executionHealth?: GuardianExecutionHealth;
    monitoringPolicyStore?: Pick<MonitoringPolicyStore, 'load' | 'update'>;
    securityStatusReader?: typeof getGuardianSecurityStatus;
  });
  start(): Promise<this>;
  stop(): Promise<void>;
}

export function requestGuardianStatus(options: {
  socketPath: string;
  token: string;
  type:
    | 'get_status'
    | 'get_diagnostics'
    | 'get_runs'
    | 'get_security_status'
    | 'get_monitoring_policy'
    | 'update_monitoring_policy'
    | 'get_run_events'
    | 'import_authorization'
    | 'import_profile_lifecycle'
    | 'start_scan'
    | 'cancel_run';
  requestId: string;
  timeoutMs?: number;
} & Record<string, unknown>): Promise<{
  version: 1;
  requestId: string;
  ok: true;
  data: unknown;
}>;
