import { createRequire } from 'node:module';
import { homedir } from 'node:os';

import {
  CLEANUP_TRASH_ADAPTER_ID,
  CLEANUP_TRASH_PROFILE_ID,
  getCapabilityProfile,
} from './capability-profiles.js';
import {
  CleanupPathError,
  isValidRelativePath,
  validateCleanupPreviewManifest,
  walkToEntry,
} from './cleanup-preview.js';
import { resolveDiagnosticScopeRoot } from './diagnostics.js';

const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const DEFAULT_CONSECUTIVE_FAILURE_LIMIT = 10;

export class CleanupUnavailableError extends Error {
  constructor(message, code = 'cleanup_unavailable') {
    super(message);
    this.name = 'CleanupUnavailableError';
    this.code = code;
  }
}

export class CleanupRejectedError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'CleanupRejectedError';
    this.code = code;
  }
}

/**
 * Destructive-readiness spec §9.4: there is no fallback. If the addon is absent
 * or does not export exactly `trashItem`, cleanup is unavailable and read-only
 * monitoring continues untouched.
 */
export function loadTrashAddon({ require: requireModule } = {}) {
  const load = requireModule ?? createRequire(import.meta.url);
  let addon;
  try {
    addon = load('@disk-guardian/trash');
  } catch (error) {
    throw new CleanupUnavailableError(
      `Trash addon could not be loaded: ${error?.message ?? 'unknown error'}`,
      'trash_addon_unavailable',
    );
  }
  if (typeof addon?.trashItem !== 'function') {
    throw new CleanupUnavailableError(
      'Trash addon does not export trashItem',
      'trash_addon_unavailable',
    );
  }
  return addon.trashItem;
}

function abortError() {
  const error = new Error('cleanup run aborted');
  error.name = 'AbortError';
  return error;
}

/**
 * Destructive-readiness spec §7.3. Compares one fresh `lstat` result against
 * the manifest entry with no tolerance, and names the first property that
 * differs. Returns null when the entry is exactly what was authorized.
 */
export function revalidateEntry(entry, metadata, { uid }) {
  if (metadata.isSymbolicLink()) return 'type';
  if (entry.kind === 'file' && !metadata.isFile()) return 'type';
  if (entry.kind === 'folder' && !metadata.isDirectory()) return 'type';
  if (uid !== null && metadata.uid !== BigInt(uid)) return 'ownerUid';
  if (metadata.uid !== BigInt(entry.ownerUid)) return 'ownerUid';
  if (String(metadata.ino) !== entry.fileId) return 'fileId';
  if (String(metadata.dev) !== entry.deviceId) return 'deviceId';
  if (String(metadata.mtimeNs) !== entry.mtimeNs) return 'mtimeNs';
  if (entry.kind === 'file') {
    if (String(metadata.size) !== entry.bytes) return 'bytes';
    if (metadata.nlink !== 1n) return 'nlink';
  }
  return null;
}

/**
 * Destructive-readiness spec §5.4. Every check runs before the durable start,
 * and every failure is terminal.
 */
export function verifyPreviewBinding({ authorization, profile, manifest, previewDigest, executorId }) {
  if (previewDigest !== authorization.previewDigest) {
    throw new CleanupRejectedError('preview_digest_mismatch', 'cleanup preview digest does not match the authorization');
  }
  validateCleanupPreviewManifest(manifest);
  if (manifest.executorId !== executorId) {
    throw new CleanupRejectedError('preview_executor_mismatch', 'cleanup preview names a different executor');
  }
  if (manifest.totals.entryCount > authorization.parameters.maxEntries) {
    throw new CleanupRejectedError('preview_exceeds_bounds', 'cleanup preview exceeds maxEntries');
  }
  if (manifest.totals.estimatedBytes !== authorization.estimatedBytes) {
    throw new CleanupRejectedError('preview_exceeds_bounds', 'cleanup preview totals do not match the authorization');
  }
  if (BigInt(manifest.totals.estimatedBytes) > BigInt(authorization.parameters.maxBytes)) {
    throw new CleanupRejectedError('preview_exceeds_bounds', 'cleanup preview exceeds maxBytes');
  }
  for (const entry of manifest.entries) {
    if (!profile.allowedRoots.includes(entry.scopeId)) {
      throw new CleanupRejectedError('preview_scope_not_allowed', `cleanup preview names a forbidden scope: ${entry.scopeId}`);
    }
  }
  return manifest;
}

export async function runAuthorizedCleanup({
  authorizationId,
  receiptStore,
  runStore,
  previewStore,
  trashItem,
  executorId,
  homeDirectory = homedir(),
  now,
  clock = () => now ?? new Date().toISOString(),
  signal,
  onStarted,
  monotonicNow = () => process.hrtime.bigint(),
  consecutiveFailureLimit = DEFAULT_CONSECUTIVE_FAILURE_LIMIT,
}) {
  if (!IDENTIFIER.test(authorizationId ?? '')) throw new TypeError('authorizationId is invalid');
  if (typeof trashItem !== 'function') {
    throw new CleanupUnavailableError('cleanup requires a trashItem implementation');
  }
  if (!previewStore) throw new CleanupUnavailableError('cleanup requires a preview store');

  const snapshot = await receiptStore.read();
  const receipt = snapshot.receipts.find(
    (candidate) => candidate.authorization.id === authorizationId,
  );
  if (!receipt) throw new Error('imported authorization receipt was not found');
  const authorization = receipt.authorization;
  const profile = getCapabilityProfile(authorization.profile.id, authorization.profile.version);
  if (!profile
    || profile.operation !== 'cleanup'
    || profile.id !== CLEANUP_TRASH_PROFILE_ID
    || profile.adapterId !== CLEANUP_TRASH_ADAPTER_ID) {
    throw new Error('only the compiled Trash cleanup capability is executable');
  }

  const claimedAt = now ?? clock();
  // §5.4 checks run before anything durable is claimed.
  const stored = await previewStore.read(authorization.previewRef, { now: claimedAt });
  const manifest = verifyPreviewBinding({
    authorization,
    profile,
    manifest: stored.manifest,
    previewDigest: stored.previewDigest,
    executorId: executorId ?? authorization.executorId,
  });

  if (claimedAt >= authorization.expiresAt) {
    await runStore.expire(receipt, claimedAt);
    throw new Error('authorization expired before claim or start');
  }
  await runStore.claim(receipt, claimedAt);
  const startedAt = clock();
  const startedRun = await runStore.start(authorizationId, startedAt);
  onStarted?.(startedRun);

  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  const { maxEntries, maxBytes, maxDurationMs } = authorization.parameters;
  const entries = manifest.entries;
  const counts = { trashed: 0, skippedChanged: 0, skippedUnreadable: 0, skippedBound: 0, failed: 0 };
  const outcomes = [];
  const startedMonotonic = monotonicNow();
  const scopeDevices = new Map();
  let bytesExact = 0n;
  let bytesEstimated = 0n;
  let consecutiveFailures = 0;
  let stopReason = 'completed';
  let index = 0;

  const record = async (entry, outcome, details) => {
    outcomes.push({ index, scopeId: entry.scopeId, relativePath: entry.relativePath, outcome, ...details });
    await runStore.recordCleanupEntry(authorizationId, {
      outcome: outcome === 'trashed' ? 'trashed' : outcome === 'failed' ? 'failed' : 'skipped',
      index,
      scopeId: entry.scopeId,
      relativePath: entry.relativePath,
      ...(outcome === 'trashed' ? { bytes: details.bytes, trashedPath: details.trashedPath } : {}),
      ...(outcome === 'failed' ? { errorCode: details.errorCode } : {}),
      ...(outcome.startsWith('skipped') ? { reason: outcome, ...(details.property ? { property: details.property } : {}) } : {}),
    }, clock());
    // §7.5 progress is entries attempted over entries total, so every outcome
    // — including a skip — advances it.
    await runStore.recordProgress(
      authorizationId,
      Math.min(100, Math.floor(((index + 1) * 100) / entries.length)),
      clock(),
    );
  };

  const report = () => ({
    kind: 'cleanup',
    previewRef: stored.previewRef,
    previewDigest: stored.previewDigest,
    profileId: profile.id,
    profileVersion: profile.version,
    expiresAt: authorization.expiresAt,
    counts: { ...counts },
    bytesMoved: String(bytesExact + bytesEstimated),
    bytesMovedExact: String(bytesExact),
    bytesMovedEstimated: String(bytesEstimated),
    stopReason,
    folderBytesAreEstimates: true,
  });

  try {
    for (; index < entries.length; index += 1) {
      const entry = entries[index];

      // §8.1: every stop condition is evaluated between entries, never inside
      // a mutation. §8.3 makes cancellation cooperative for the same reason.
      if (stopReason === 'completed') {
        if (signal?.aborted) stopReason = 'cancelled';
        else if (counts.trashed >= maxEntries) stopReason = 'max_entries';
        else if (Number((monotonicNow() - startedMonotonic) / 1_000_000n) > maxDurationMs) {
          stopReason = 'max_duration';
        } else if (clock() >= authorization.expiresAt) stopReason = 'expired';
        else if (consecutiveFailures >= consecutiveFailureLimit) stopReason = 'trash_failures';
      }
      if (stopReason !== 'completed') {
        counts.skippedBound += 1;
        await record(entry, 'skipped-bound', {});
        continue;
      }

      let walked;
      try {
        walked = await walkToEntry({
          scopeRoot: resolveDiagnosticScopeRoot(homeDirectory, entry.scopeId),
          relativePath: entry.relativePath,
          expectedDeviceId: scopeDevices.get(entry.scopeId) ?? entry.deviceId,
        });
      } catch (error) {
        if (!(error instanceof CleanupPathError)) throw error;
        if (error.outcome === 'skipped-unreadable') counts.skippedUnreadable += 1;
        else counts.skippedChanged += 1;
        await record(entry, error.outcome, { property: error.detail.slice(0, 64) });
        continue;
      }
      scopeDevices.set(entry.scopeId, walked.deviceId);
      if (!isValidRelativePath(entry.relativePath)) {
        counts.skippedChanged += 1;
        await record(entry, 'skipped-changed', { property: 'relativePath' });
        continue;
      }

      const mismatch = revalidateEntry(entry, walked.metadata, { uid });
      if (mismatch) {
        counts.skippedChanged += 1;
        await record(entry, 'skipped-changed', { property: mismatch });
        continue;
      }

      // §8.1: the byte bound is checked with the revalidated size, so the sum
      // actually moved can never exceed maxBytes.
      const entryBytes = entry.kind === 'file'
        ? BigInt(walked.metadata.size)
        : BigInt(entry.bytes);
      if (bytesExact + bytesEstimated + entryBytes > BigInt(maxBytes)) {
        stopReason = 'max_bytes';
        counts.skippedBound += 1;
        await record(entry, 'skipped-bound', {});
        continue;
      }

      let trashedPath;
      try {
        trashedPath = trashItem(walked.entryPath)?.trashedPath;
        if (typeof trashedPath !== 'string' || trashedPath.length === 0) {
          throw Object.assign(new Error('Trash API returned no resulting item'), {
            code: 'trash_failed',
          });
        }
      } catch (error) {
        consecutiveFailures += 1;
        counts.failed += 1;
        await record(entry, 'failed', {
          errorCode: (typeof error?.code === 'string' ? error.code : 'trash_failed').slice(0, 64),
        });
        continue;
      }
      consecutiveFailures = 0;
      counts.trashed += 1;
      if (entry.kind === 'file') bytesExact += entryBytes;
      else bytesEstimated += entryBytes;
      await record(entry, 'trashed', {
        bytes: String(entryBytes),
        // §10.2: only the location within Trash, never an absolute path.
        trashedPath: trashedPath.split('/').pop() || trashedPath,
      });
    }

    const terminal = report();
    await runStore.recordCleanupStopped(authorizationId, terminal, clock());
    if (stopReason === 'cancelled') {
      await runStore.finish(authorizationId, 'cancelled', clock(), {
        code: 'cancelled',
        message: 'cleanup run was cancelled between entries',
      });
      throw abortError();
    }
    if (stopReason === 'trash_failures') {
      await runStore.finish(authorizationId, 'failed', clock(), {
        code: 'cleanup_failed',
        message: 'cleanup stopped after repeated Trash API failures',
      });
      const error = new Error('cleanup stopped after repeated Trash API failures');
      error.code = 'cleanup_failed';
      error.result = terminal;
      throw error;
    }
    await runStore.finish(authorizationId, 'succeeded', clock(), terminal);
    return { schemaVersion: 1, authorizationId, result: terminal, outcomes };
  } catch (error) {
    if (error?.name === 'AbortError' || error?.code === 'cleanup_failed') throw error;
    await runStore.finish(authorizationId, 'failed', clock(), {
      code: 'cleanup_failed',
      message: (error instanceof Error ? error.message : String(error)).slice(0, 400) || 'cleanup failed',
    }).catch(() => {});
    throw error;
  }
}
