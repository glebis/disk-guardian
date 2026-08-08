import { homedir } from 'node:os';

import { AuthorizationReceiptStore } from './authorization-store.js';
import { AuthorizedRunStore, runAuthorizedScan } from './authorized-scans.js';
import {
  loadAuthorityAuditKeyring,
  loadAuthorityTrustRegistry,
  loadTrustedAuthority,
} from './authority-trust.js';
import { ProfileLifecycleReplica } from './profile-lifecycle.js';
import { verifyAuthorizationReceipt } from './receipts.js';
import { attestRunEventPage, ensureExecutorIdentity } from './executor-identity.js';
import { getCapabilityProfile } from './capability-profiles.js';
import { CleanupPreviewStore } from './cleanup-preview.js';
import { runAuthorizedCleanup } from './cleanup-executor.js';

const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

function typedError(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}

export class GuardianExecutionController {
  constructor({
    paths,
    homeDirectory = homedir(),
    executorId = 'guardian.local',
    clock = () => new Date().toISOString(),
    scanner,
    // Destructive-readiness spec §5.5: both conditions are required and
    // neither is implied by the code existing.
    cleanupEnabled = false,
    trashItem = null,
    previewStore,
    diagnosticStatusReader,
    cleanupConsecutiveFailureLimit,
  }) {
    if (!paths?.authorityTrustPath || !paths?.authorizationReceiptPath
      || !paths?.authorizedRunPath || !paths?.profileLifecyclePath) {
      throw new TypeError('execution controller requires complete Guardian paths');
    }
    Object.assign(this, {
      paths, homeDirectory, executorId, clock, scanner,
      cleanupEnabled: cleanupEnabled === true,
      trashItem: typeof trashItem === 'function' ? trashItem : null,
      diagnosticStatusReader,
      cleanupConsecutiveFailureLimit,
    });
    this.previewStore = previewStore ?? (paths.cleanupPreviewPath
      ? new CleanupPreviewStore({
        path: paths.cleanupPreviewPath,
        homeDirectory,
        executorId,
      })
      : null);
    this.activeCleanup = null;
    this.receiptStore = new AuthorizationReceiptStore(paths.authorizationReceiptPath);
    this.runStore = new AuthorizedRunStore(paths.authorizedRunPath);
    this.lifecycleReplica = new ProfileLifecycleReplica(paths.profileLifecyclePath);
    this.active = new Map();
  }

  async importProfileLifecycle(manifest) {
    const authority = await loadTrustedAuthority({ trustPath: this.paths.authorityTrustPath });
    if (!authority) throw new Error('Personal Contracts authority is not pinned');
    const { trustedIssuers } = await loadAuthorityAuditKeyring({ trustPath: this.paths.authorityTrustPath });
    const imported = await this.lifecycleReplica.import(manifest, authority, trustedIssuers);
    return { generation: imported.manifest.generation, digest: imported.digest };
  }

  /**
   * §5.5 and §9.4. Cleanup is available only when the human enabled it and the
   * Trash addon loaded. Anything else fails closed while monitoring continues.
   */
  requireCleanupAvailable() {
    if (!this.cleanupEnabled) {
      throw typedError('cleanup_disabled', 'cleanup is not enabled for this Guardian');
    }
    if (!this.trashItem) {
      throw typedError('cleanup_unavailable', 'the Trash addon is not available');
    }
    if (!this.previewStore) {
      throw typedError('cleanup_unavailable', 'the cleanup preview store is not available');
    }
  }

  cleanupAvailability() {
    return {
      schemaVersion: 1,
      available: this.cleanupEnabled && Boolean(this.trashItem) && Boolean(this.previewStore),
      enabled: this.cleanupEnabled,
      adapterLoaded: Boolean(this.trashItem),
    };
  }

  async createCleanupPreview(entries) {
    this.requireCleanupAvailable();
    if (!this.diagnosticStatusReader) {
      throw typedError('preview_unavailable', 'no diagnostic report is available to compile against');
    }
    const status = await this.diagnosticStatusReader();
    const now = this.clock();
    const compiled = await this.previewStore.compile({
      selection: entries,
      report: status?.report,
      now,
    });
    await this.runStore.recordPreviewCompiled({
      previewRef: compiled.previewRef,
      previewDigest: compiled.previewDigest,
      entryCount: compiled.manifest.totals.entryCount,
      estimatedBytes: compiled.manifest.totals.estimatedBytes,
    }, now);
    return {
      schemaVersion: 1,
      previewRef: compiled.previewRef,
      previewDigest: compiled.previewDigest,
      generatedFrom: compiled.manifest.generatedFrom,
      compiledAt: compiled.manifest.compiledAt,
      totals: compiled.manifest.totals,
      entries: compiled.manifest.entries,
    };
  }

  async getCleanupPreview(previewRef) {
    this.requireCleanupAvailable();
    const stored = await this.previewStore.read(previewRef, { now: this.clock() });
    return {
      schemaVersion: 1,
      previewRef: stored.previewRef,
      previewDigest: stored.previewDigest,
      compiledAt: stored.manifest.compiledAt,
      generatedFrom: stored.manifest.generatedFrom,
      totals: stored.manifest.totals,
      entries: stored.manifest.entries,
    };
  }

  async importReceipt(receipt) {
    const operation = getCapabilityProfile(
      receipt?.authorization?.profile?.id,
      receipt?.authorization?.profile?.version,
    )?.operation;
    if (operation === 'cleanup') this.requireCleanupAvailable();
    const imported = await this.lifecycleReplica.withGate(async () => {
      const authority = await loadTrustedAuthority({ trustPath: this.paths.authorityTrustPath });
      if (!authority) throw new Error('Personal Contracts authority is not pinned');
      const verificationOptions = {
        now: this.clock(), executorId: this.executorId,
        trustedIssuers: { [authority.keyId]: {
          publicKey: authority.publicKey,
          publicKeyFingerprint: authority.publicKeyFingerprint,
        } },
      };
      const verified = verifyAuthorizationReceipt(receipt, verificationOptions);
      const { trustedIssuers } = await loadAuthorityAuditKeyring({ trustPath: this.paths.authorityTrustPath });
      const lifecycle = await this.lifecycleReplica.executionState(
        verified.authorization.profileLifecycleGeneration,
        verified.authorization.profileLifecycleDigest,
        verified.authorization.profile,
        trustedIssuers,
      );
      if (!lifecycle.executableNow) throw new Error('authorization capability profile is retired');
      return this.receiptStore.import(receipt, verificationOptions);
    });
    return {
      authorizationId: imported.receipt.authorization.id,
      profileId: imported.receipt.authorization.profile.id,
      expiresAt: imported.receipt.authorization.expiresAt,
      alreadyPresent: imported.alreadyPresent,
    };
  }

  async startScan(authorizationId) {
    if (!IDENTIFIER.test(authorizationId ?? '')) {
      throw new TypeError('authorizationId is invalid');
    }
    if (this.active.has(authorizationId)) {
      throw new Error('authorization scan is already active');
    }
    return this.lifecycleReplica.withGate(async () => {
      if (this.active.has(authorizationId)) throw new Error('authorization scan is already active');
      const authority = await loadTrustedAuthority({ trustPath: this.paths.authorityTrustPath });
      if (!authority) throw new Error('Personal Contracts authority is not pinned');
      const now = this.clock();
      const verifiedReceipt = await this.receiptStore.readForExecution(authorizationId, {
        now, executorId: this.executorId,
        allowExpired: true,
        trustedIssuers: { [authority.keyId]: {
          publicKey: authority.publicKey,
          publicKeyFingerprint: authority.publicKeyFingerprint,
        } },
      });
      if (now >= verifiedReceipt.authorization.expiresAt) {
        await this.runStore.expire(verifiedReceipt, now);
        throw new Error('authorization expired before claim or start');
      }
      const { trustedIssuers } = await loadAuthorityAuditKeyring({ trustPath: this.paths.authorityTrustPath });
      const lifecycle = await this.lifecycleReplica.executionState(
        verifiedReceipt.authorization.profileLifecycleGeneration,
        verifiedReceipt.authorization.profileLifecycleDigest,
        verifiedReceipt.authorization.profile,
        trustedIssuers,
      );
      if (!lifecycle.executableNow) throw new Error('authorization capability profile is retired');
      const operation = getCapabilityProfile(
        verifiedReceipt.authorization.profile.id,
        verifiedReceipt.authorization.profile.version,
      )?.operation;
      if (operation === 'cleanup') {
        this.requireCleanupAvailable();
        // §8.4, resolved in favour of global single-flight: one cleanup run at
        // a time per Guardian process, so overlapping trees cannot interleave.
        if (this.activeCleanup) {
          throw typedError('cleanup_run_active', 'another cleanup run is already active');
        }
      }
      const verifiedReceiptStore = { read: async () => ({
        schemaVersion: 1, receipts: [structuredClone(verifiedReceipt)],
      }) };
      const controller = new AbortController();
      let markStarted;
      let markFailed;
      const started = new Promise((resolve, reject) => {
        markStarted = resolve; markFailed = reject;
      });
      if (operation === 'cleanup') this.activeCleanup = authorizationId;
      const execute = operation === 'cleanup'
        ? runAuthorizedCleanup({
          authorizationId, receiptStore: verifiedReceiptStore, runStore: this.runStore,
          previewStore: this.previewStore, trashItem: this.trashItem,
          executorId: this.executorId,
          homeDirectory: this.homeDirectory, now, clock: this.clock,
          signal: controller.signal, onStarted: markStarted,
          ...(this.cleanupConsecutiveFailureLimit !== undefined
            ? { consecutiveFailureLimit: this.cleanupConsecutiveFailureLimit }
            : {}),
        })
        : runAuthorizedScan({
          authorizationId, receiptStore: verifiedReceiptStore, runStore: this.runStore,
          paths: this.paths, homeDirectory: this.homeDirectory, now, clock: this.clock,
          signal: controller.signal, onStarted: markStarted,
          ...(this.scanner ? { scanner: this.scanner } : {}),
        });
      const promise = execute.catch((error) => { markFailed(error); throw error; }).finally(() => {
        this.active.delete(authorizationId);
        if (this.activeCleanup === authorizationId) this.activeCleanup = null;
      });
      promise.catch(() => {});
      this.active.set(authorizationId, { controller, promise });
      const startedRun = await started;
      return { authorizationId, status: 'running', startedAt: startedRun.startedAt };
    });
  }

  async cancelRun(authorizationId) {
    if (!IDENTIFIER.test(authorizationId ?? '')) {
      throw new TypeError('authorizationId is invalid');
    }
    const active = this.active.get(authorizationId);
    if (!active) throw new Error('authorization scan is not active');
    active.controller.abort();
    await active.promise.catch((error) => {
      if (error?.name !== 'AbortError') throw error;
    });
    return { authorizationId, status: 'cancelled' };
  }

  async getRuns() {
    const [receiptState, state] = await Promise.all([
      this.receiptStore.read(),
      this.runStore.read(),
    ]);
    return {
      schemaVersion: 1,
      sequence: state.sequence,
      runs: receiptState.receipts.map((receipt) => {
        const authorization = receipt.authorization;
        const run = state.runs[authorization.id];
        return {
          authorizationId: authorization.id,
          profileId: authorization.profile.id,
          profileVersion: authorization.profile.version,
          expiresAt: authorization.expiresAt,
          status: run?.status ?? 'imported',
          progress: run?.progress ?? 0,
          ...(run?.claimedAt ? { claimedAt: run.claimedAt } : {}),
          ...(run?.startedAt ? { startedAt: run.startedAt } : {}),
          ...(run?.finishedAt ? { finishedAt: run.finishedAt } : {}),
          ...(run?.result ? { result: structuredClone(run.result) } : {}),
        };
      }),
      events: state.events.slice(-100),
    };
  }

  async getRunEvents(cursor) {
    await ensureExecutorIdentity({
      identityPath: this.paths.executorIdentityPath
        ?? `${this.paths.authorizedRunPath}.executor-identity.json`,
      executorId: this.executorId,
      now: this.clock(),
    });
    const page = await this.runStore.readEventPage(cursor);
    return attestRunEventPage({
      identityPath: this.paths.executorIdentityPath
        ?? `${this.paths.authorizedRunPath}.executor-identity.json`,
      page,
      challenge: cursor.challenge,
    });
  }

  async auditReceipts() {
    const auditNow = this.clock();
    const { generation, trustedIssuers } = await loadAuthorityAuditKeyring({
      trustPath: this.paths.authorityTrustPath,
    });
    const trust = await loadAuthorityTrustRegistry({ trustPath: this.paths.authorityTrustPath });
    const audit = await this.receiptStore.audit({
      now: auditNow,
      executorId: this.executorId,
      trustedIssuers,
    });
    const entries = await Promise.all(audit.entries.map(async (entry) => {
      if (entry.status !== 'valid') return { ...entry, cryptographicallyValid: false, executableNow: false };
      try {
        const lifecycle = await this.lifecycleReplica.executionState(
          entry.receipt.authorization.profileLifecycleGeneration,
          entry.receipt.authorization.profileLifecycleDigest,
          entry.receipt.authorization.profile,
          trustedIssuers,
        );
        const expired = auditNow >= entry.receipt.authorization.expiresAt;
        const currentAuthority = trust?.pendingKeyId === null
          && trust?.activeKeyId === entry.receipt.issuer.keyId;
        return { ...entry, cryptographicallyValid: true,
          executableNow: lifecycle.executableNow && !expired && currentAuthority,
          profileLifecycleState: lifecycle.state,
          ...(expired ? { nonExecutableReason: 'expired' }
            : !currentAuthority ? { nonExecutableReason: 'issuer_not_active' }
              : !lifecycle.executableNow ? { nonExecutableReason: 'profile_retired' } : {}) };
      } catch {
        return { ...entry, cryptographicallyValid: true, executableNow: false,
          profileLifecycleState: 'unknown',
          nonExecutableReason: 'profile_lifecycle_unavailable' };
      }
    }));
    return { ...audit, entries, trustGeneration: generation };
  }

  async waitForRun(authorizationId) {
    const active = this.active.get(authorizationId);
    if (active) await active.promise.catch(() => {});
    const state = await this.runStore.read();
    return state.runs[authorizationId] ?? null;
  }

  async stop() {
    const active = [...this.active.values()];
    for (const { controller } of active) controller.abort();
    await Promise.allSettled(active.map(({ promise }) => promise));
  }

  async recoverInterrupted() {
    return this.runStore.recoverInterrupted(this.clock());
  }
}

export async function initializeGuardianExecutionController(options) {
  const controller = new GuardianExecutionController(options);
  try {
    await controller.recoverInterrupted();
    return {
      controller,
      health: { schemaVersion: 1, status: 'available' },
    };
  } catch (error) {
    if (error?.code !== 'EXECUTION_STORE_LOCK_HELD') throw error;
    await controller.stop().catch(() => {});
    return {
      controller: null,
      health: {
        schemaVersion: 1,
        status: 'degraded',
        reason: { code: 'execution_store_lock_held' },
      },
    };
  }
}
