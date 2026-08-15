import assert from 'node:assert/strict';
import { execFile as execFileCallback } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { renameSync } from 'node:fs';
import { link, mkdir, mkdtemp, rm, stat, symlink, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';

import { CAPABILITY_PROFILES, getCapabilityProfile } from '../src/capability-profiles.js';
import { GuardianExecutionController } from '../src/execution-controller.js';
import { initializeAuthorityTrust } from '../src/authority-trust.js';
import { canonicalReceiptPayload, fingerprintPublicKey } from '../src/receipts.js';
import { resolveGuardianPaths } from '../src/runtime.js';
import {
  CleanupPreviewStore,
  digestCleanupPreview,
  previewRefForDigest,
} from '../src/cleanup-preview.js';
import { loadTrashAddon, revalidateEntry, runAuthorizedCleanup } from '../src/cleanup-executor.js';
import {
  GuardianStatusServer,
  ensureIpcToken,
  requestGuardianStatus,
} from '../src/index.js';
import { digestProfileLifecycle, PROFILE_LIFECYCLE_GENESIS_DIGEST } from '../src/profile-lifecycle.js';

const execFile = promisify(execFileCallback);
const NOW = '2026-08-08T10:01:00.000Z';
const ISSUED_AT = '2026-08-08T10:00:00.000Z';
const EXPIRES_AT = '2026-08-08T10:10:00.000Z';
const CLEANUP_PROFILE = getCapabilityProfile('guardian.cleanup.trash', 1);
const PARAMETERS = { maxEntries: 10, maxBytes: 1_000_000, maxDurationMs: 60_000 };

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

// The Trash cleanup profile is active here; guardian.cleanup.safe stays retired,
// as spec §5.3 requires it never to be the vehicle for cleanup.
const lifecycleBody = {
  schemaVersion: 1,
  protocol: 'disk-guardian.profile-lifecycle.v1',
  generation: 1,
  previousDigest: PROFILE_LIFECYCLE_GENESIS_DIGEST,
  issuedAt: '1970-01-01T00:00:00.000Z',
  profiles: CAPABILITY_PROFILES.map(({ id, version, digest }) => (id === 'guardian.cleanup.safe'
    ? {
      id, version, digest, state: 'retired',
      reason: 'Cleanup execution adapter is not available in this MVP.',
      retiredBy: 'system:migration',
      retiredAt: '1970-01-01T00:00:00.000Z',
    }
    : { id, version, digest, state: 'active' })),
};
const lifecycleDigest = digestProfileLifecycle(lifecycleBody);

function signedLifecycle(privateKey, publicKey) {
  const publicKeyFingerprint = fingerprintPublicKey(publicKey);
  const payload = {
    ...lifecycleBody,
    issuer: { keyId: `pc-ed25519-${publicKeyFingerprint.slice(7, 39)}`, publicKeyFingerprint },
  };
  return {
    ...payload,
    signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString('base64url'),
  };
}

function signedReceipt(privateKey, publicKey, id, extra = {}) {
  const publicKeyFingerprint = fingerprintPublicKey(publicKey);
  const profile = extra.profile ?? CLEANUP_PROFILE;
  const payload = {
    schemaVersion: 1,
    issuer: { keyId: `pc-ed25519-${publicKeyFingerprint.slice(7, 39)}`, publicKeyFingerprint },
    authorization: {
      id,
      contractId: `contract-${id}`,
      profile: { id: profile.id, version: profile.version, digest: profile.digest },
      parameters: extra.parameters ?? PARAMETERS,
      executorId: 'guardian.local',
      expiresAt: extra.expiresAt ?? EXPIRES_AT,
      issuedBy: 'owner@example.com',
      issuedAt: ISSUED_AT,
      profileLifecycleGeneration: 1,
      profileLifecycleDigest: lifecycleDigest,
      ...(profile.operation === 'cleanup'
        ? {
          previewRef: extra.previewRef,
          previewDigest: extra.previewDigest,
          estimatedBytes: extra.estimatedBytes,
        }
        : {}),
    },
  };
  return {
    ...payload,
    signature: sign(null, Buffer.from(canonicalReceiptPayload(payload), 'utf8'), privateKey)
      .toString('base64url'),
  };
}

function diagnosticReport(candidates) {
  return {
    schemaVersion: 1,
    observedAt: '2026-08-08T10:00:30.000Z',
    scopes: [],
    totals: { files: candidates.length, folders: 0, bytes: '0' },
    topCandidates: candidates,
    observations: candidates.filter(({ kind }) => kind === 'file'),
    partial: false,
    limitsHit: [],
    errors: [],
  };
}

async function fixture(t, { cleanupEnabled = true, withTrash = true, files } = {}) {
  const root = await mkdtemp(join(tmpdir(), 'guardian-cleanup-'));
  t.after(() => execFile('/usr/bin/trash', [root]).catch(() => {}));
  const homeDirectory = join(root, 'home');
  for (const relative of [['Library', 'Caches'], ['Downloads'], ['Library', 'Developer', 'Xcode', 'DerivedData'], ['.Trash']]) {
    await mkdir(join(homeDirectory, ...relative), { recursive: true });
  }
  const written = files ?? { 'a.bin': 'a'.repeat(100), 'b.bin': 'b'.repeat(100) };
  for (const [relativePath, content] of Object.entries(written)) {
    const absolute = join(homeDirectory, 'Downloads', relativePath);
    await mkdir(dirname(absolute), { recursive: true });
    await writeFile(absolute, content);
  }
  const candidates = Object.entries(written).map(([relativePath, content]) => ({
    scope: 'user.downloads', kind: 'file', relativePath, bytes: String(content.length),
  }));

  const paths = resolveGuardianPaths({ homeDirectory, dataDirectory: join(root, 'data') });
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  await mkdir(dirname(paths.personalContractsAuthorityPublicKeyPath), { recursive: true, mode: 0o700 });
  await writeFile(paths.personalContractsAuthorityPublicKeyPath, publicKeyPem, { mode: 0o600 });
  await initializeAuthorityTrust({
    trustPath: paths.authorityTrustPath,
    activePublicKeyPath: paths.personalContractsAuthorityPublicKeyPath,
    expectedFingerprint: fingerprintPublicKey(publicKey),
    now: NOW,
  });

  const trashed = [];
  // §9.2 addon contract, injected. No test ever loads the real native addon.
  const trashItem = (absolutePath) => {
    trashed.push(absolutePath);
    const destination = join(homeDirectory, '.Trash', absolutePath.split('/').pop());
    // Synchronous effect, exactly as the addon promises.
    renameSync(absolutePath, destination);
    return { trashedPath: destination };
  };
  const controller = new GuardianExecutionController({
    paths,
    homeDirectory,
    clock: () => NOW,
    cleanupEnabled,
    ...(withTrash ? { trashItem } : {}),
    diagnosticStatusReader: async () => ({ report: diagnosticReport(candidates) }),
  });
  await controller.importProfileLifecycle(signedLifecycle(privateKey, publicKey));
  return {
    root, homeDirectory, paths, controller, privateKey, publicKey, trashed, trashItem,
    candidates, report: diagnosticReport(candidates),
  };
}

async function preparedRun(t, options = {}) {
  const context = await fixture(t, options);
  const selection = options.selection
    ?? context.candidates.map(({ scope, relativePath }) => ({ scope, relativePath }));
  const preview = await context.controller.createCleanupPreview(selection);
  const receipt = signedReceipt(context.privateKey, context.publicKey, options.id ?? 'authorization-cleanup', {
    previewRef: preview.previewRef,
    previewDigest: preview.previewDigest,
    estimatedBytes: preview.totals.estimatedBytes,
    ...(options.parameters ? { parameters: options.parameters } : {}),
  });
  return { ...context, preview, receipt };
}

// --- preview compilation -----------------------------------------------------

test('cleanup preview compiles a content-addressed manifest with a stable digest', async (t) => {
  const { controller, paths, homeDirectory, report } = await fixture(t);
  const preview = await controller.createCleanupPreview([
    { scope: 'user.downloads', relativePath: 'b.bin' },
    { scope: 'user.downloads', relativePath: 'a.bin' },
  ]);

  assert.match(preview.previewRef, /^preview-[0-9a-f]{16}$/);
  assert.equal(preview.previewRef, previewRefForDigest(preview.previewDigest));
  assert.equal(preview.totals.entryCount, 2);
  assert.equal(preview.totals.estimatedBytes, '200');
  // Canonical order (§4.4) is independent of the order the user selected in.
  assert.deepEqual(preview.entries.map(({ relativePath }) => relativePath), ['a.bin', 'b.bin']);
  for (const entry of preview.entries) {
    assert.equal(entry.kind, 'file');
    assert.match(entry.fileId, /^\d+$/);
    assert.match(entry.deviceId, /^\d+$/);
    assert.match(entry.mtimeNs, /^\d+$/);
    assert.equal(entry.ownerUid, process.getuid());
  }

  // Recompiling the same selection against the same state yields the same identity.
  const store = new CleanupPreviewStore({
    path: join(paths.dataDirectory, 'second-previews.json'),
    homeDirectory,
    executorId: 'guardian.local',
  });
  const again = await store.compile({
    selection: [{ scope: 'user.downloads', relativePath: 'a.bin' }, { scope: 'user.downloads', relativePath: 'b.bin' }],
    report,
    now: NOW,
  });
  assert.equal(again.previewDigest, preview.previewDigest);
  assert.equal(digestCleanupPreview(again.manifest), preview.previewDigest);

  const stored = await controller.getCleanupPreview(preview.previewRef);
  assert.equal(stored.previewDigest, preview.previewDigest);
  assert.equal((await stat(paths.cleanupPreviewPath)).mode & 0o777, 0o600);
});

test('cleanup preview rejects selections the current report does not contain', async (t) => {
  const { controller } = await fixture(t);
  const rejects = async (selection, pattern) => {
    await assert.rejects(() => controller.createCleanupPreview(selection), pattern);
  };
  await rejects([{ scope: 'user.downloads', relativePath: 'never-scanned.bin' }], /not a candidate/);
  await rejects([{ scope: 'user.trash', relativePath: 'a.bin' }], /scope is not permitted/);
  await rejects([{ scope: 'user.downloads', relativePath: '../escape' }], /relativePath is invalid/);
  await rejects(
    [{ scope: 'user.downloads', relativePath: 'a.bin' }, { scope: 'user.downloads', relativePath: 'a.bin' }],
    /duplicate entry/,
  );
  await rejects([], /non-empty/);
});

test('cleanup preview rejects overlapping selections at the separator boundary', async (t) => {
  const { homeDirectory } = await fixture(t, {
    files: {
      'Cache/inner.bin': 'x'.repeat(10),
      'CacheOther/inner.bin': 'y'.repeat(10),
    },
  });
  const store = new CleanupPreviewStore({
    path: join(homeDirectory, 'overlap-previews.json'),
    homeDirectory,
    executorId: 'guardian.local',
  });
  // Diagnostics emits the ancestor chain as separate candidates with the same
  // bytes, which is exactly the shape a selection must not contain.
  const report = diagnosticReport([
    { scope: 'user.downloads', kind: 'folder', relativePath: 'Cache', bytes: '10' },
    { scope: 'user.downloads', kind: 'file', relativePath: 'Cache/inner.bin', bytes: '10' },
    { scope: 'user.downloads', kind: 'folder', relativePath: 'CacheOther', bytes: '10' },
    { scope: 'user.downloads', kind: 'file', relativePath: 'CacheOther/inner.bin', bytes: '10' },
  ]);
  const compile = (selection) => store.compile({ selection, report, now: NOW });
  const overlaps = async (selection) => {
    await assert.rejects(() => compile(selection), (error) => {
      assert.equal(error.code, 'preview_invalid_selection');
      assert.match(error.message, /^selection overlaps: /);
      return true;
    });
  };

  // Parent before child, and child before parent — order must not matter.
  await overlaps([
    { scope: 'user.downloads', relativePath: 'Cache' },
    { scope: 'user.downloads', relativePath: 'Cache/inner.bin' },
  ]);
  await overlaps([
    { scope: 'user.downloads', relativePath: 'Cache/inner.bin' },
    { scope: 'user.downloads', relativePath: 'Cache' },
  ]);
  // The same path selected under both kinds is one object, not two entries.
  // This also proves the check runs before any lstat: no file named Cache
  // exists on disk, and the rejection happens anyway.
  await assert.rejects(
    () => store.compile({
      selection: [
        { scope: 'user.downloads', relativePath: 'Cache', kind: 'folder' },
        { scope: 'user.downloads', relativePath: 'Cache', kind: 'file' },
      ],
      report: diagnosticReport([
        { scope: 'user.downloads', kind: 'folder', relativePath: 'Cache', bytes: '10' },
        { scope: 'user.downloads', kind: 'file', relativePath: 'Cache', bytes: '10' },
      ]),
      now: NOW,
    }),
    (error) => error.code === 'preview_invalid_selection'
      && /^selection overlaps: /.test(error.message),
  );

  // An exact duplicate keeps its own, more specific rejection.
  await assert.rejects(
    () => compile([
      { scope: 'user.downloads', relativePath: 'Cache' },
      { scope: 'user.downloads', relativePath: 'Cache' },
    ]),
    (error) => error.code === 'preview_invalid_selection'
      && error.message === 'selection contains a duplicate entry',
  );

  // Siblings sharing a name prefix are not an overlap: the check respects the
  // separator boundary, so Cache does not swallow CacheOther.
  const siblings = await compile([
    { scope: 'user.downloads', relativePath: 'Cache' },
    { scope: 'user.downloads', relativePath: 'CacheOther' },
  ]);
  assert.equal(siblings.manifest.totals.entryCount, 2);
  assert.equal(siblings.manifest.totals.estimatedBytes, '20');

  // A shared prefix across different scopes is likewise untouched.
  await mkdir(join(homeDirectory, 'Library', 'Caches', 'Cache'), { recursive: true });
  const crossScope = await store.compile({
    selection: [
      { scope: 'user.downloads', relativePath: 'Cache' },
      { scope: 'user.caches', relativePath: 'Cache' },
    ],
    report: diagnosticReport([
      { scope: 'user.downloads', kind: 'folder', relativePath: 'Cache', bytes: '10' },
      { scope: 'user.caches', kind: 'folder', relativePath: 'Cache', bytes: '0' },
    ]),
    now: NOW,
  });
  assert.equal(crossScope.manifest.totals.entryCount, 2);
});

// --- enablement --------------------------------------------------------------

test('cleanup stays unavailable until the human enables it and the addon loads', async (t) => {
  const disabled = await fixture(t, { cleanupEnabled: false });
  assert.deepEqual(disabled.controller.cleanupAvailability(), {
    schemaVersion: 1, available: false, enabled: false, adapterLoaded: true,
  });
  await assert.rejects(
    () => disabled.controller.createCleanupPreview([{ scope: 'user.downloads', relativePath: 'a.bin' }]),
    (error) => error.code === 'cleanup_disabled',
  );

  const receipt = signedReceipt(disabled.privateKey, disabled.publicKey, 'authorization-cleanup-disabled', {
    previewRef: 'preview-0123456789abcdef',
    previewDigest: `sha256:${'0'.repeat(64)}`,
    estimatedBytes: '100',
  });
  await assert.rejects(
    () => disabled.controller.importReceipt(receipt),
    (error) => error.code === 'cleanup_disabled',
  );
});

test('a missing Trash addon disables cleanup while read-only scanning still runs', async (t) => {
  const context = await fixture(t, { withTrash: false });
  assert.equal(context.controller.cleanupAvailability().adapterLoaded, false);
  await assert.rejects(
    () => context.controller.createCleanupPreview([{ scope: 'user.downloads', relativePath: 'a.bin' }]),
    (error) => error.code === 'cleanup_unavailable',
  );
  // §9.4: there is no fallback mechanism. Absence is simulated through the
  // injected loader (the built addon may or may not be present in this repo):
  // a module that cannot be required, or one that does not export exactly
  // `trashItem`, produces the typed unavailable reason.
  const missingModule = () => {
    throw new Error("Cannot find module '@disk-guardian/trash'");
  };
  assert.throws(
    () => loadTrashAddon({ require: missingModule }),
    (error) => error.code === 'trash_addon_unavailable',
  );
  assert.throws(
    () => loadTrashAddon({ require: () => ({}) }),
    (error) => error.code === 'trash_addon_unavailable',
  );

  const scanReceipt = signedReceipt(context.privateKey, context.publicKey, 'authorization-scan-still-works', {
    profile: getCapabilityProfile('guardian.scan.safe', 1),
    parameters: { maxFiles: 100, maxDepth: 4, maxDurationMs: 5000, topLimit: 5 },
    expiresAt: '2026-08-08T10:30:00.000Z',
  });
  await context.controller.importReceipt(scanReceipt);
  assert.equal((await context.controller.startScan(scanReceipt.authorization.id)).status, 'running');
  assert.equal((await context.controller.waitForRun(scanReceipt.authorization.id)).status, 'succeeded');
});

// --- exact-match revalidation ------------------------------------------------

test('revalidation names the exact property that differs, with no tolerance', () => {
  const entry = {
    scopeId: 'user.downloads', relativePath: 'a.bin', kind: 'file',
    bytes: '100', mtimeNs: '1700000000000000000', fileId: '42', deviceId: '7',
    ownerUid: 501,
  };
  const base = {
    isSymbolicLink: () => false, isFile: () => true, isDirectory: () => false,
    uid: 501n, ino: 42n, dev: 7n, mtimeNs: 1700000000000000000n, size: 100n, nlink: 1n,
  };
  const uid = 501;
  assert.equal(revalidateEntry(entry, base, { uid }), null);
  assert.equal(revalidateEntry(entry, { ...base, isSymbolicLink: () => true }, { uid }), 'type');
  assert.equal(revalidateEntry(entry, { ...base, isFile: () => false }, { uid }), 'type');
  assert.equal(revalidateEntry(entry, { ...base, uid: 502n }, { uid }), 'ownerUid');
  assert.equal(revalidateEntry({ ...entry, ownerUid: 502 }, base, { uid }), 'ownerUid');
  assert.equal(revalidateEntry(entry, { ...base, ino: 43n }, { uid }), 'fileId');
  assert.equal(revalidateEntry(entry, { ...base, dev: 8n }, { uid }), 'deviceId');
  assert.equal(revalidateEntry(entry, { ...base, mtimeNs: 1700000000000000001n }, { uid }), 'mtimeNs');
  assert.equal(revalidateEntry(entry, { ...base, size: 101n }, { uid }), 'bytes');
  assert.equal(revalidateEntry(entry, { ...base, nlink: 2n }, { uid }), 'nlink');
  // A folder is bound by identity only (§7.3): its size is never revalidated.
  const folder = { ...entry, kind: 'folder' };
  const folderStat = { ...base, isFile: () => false, isDirectory: () => true, size: 999n, nlink: 5n };
  assert.equal(revalidateEntry(folder, folderStat, { uid }), null);
});

test('a run skips entries whose filesystem identity moved after the preview', async (t) => {
  const { controller, homeDirectory, receipt, trashed } = await preparedRun(t, {
    files: {
      'a.bin': 'a'.repeat(100),
      'b.bin': 'b'.repeat(100),
      'c.bin': 'c'.repeat(100),
      'nested/d.bin': 'd'.repeat(100),
    },
  });
  const downloads = join(homeDirectory, 'Downloads');
  // mtime drift
  await utimes(join(downloads, 'a.bin'), new Date(0), new Date(0));
  // symlink swap of the entry itself
  await rm(join(downloads, 'b.bin'));
  await symlink(join(homeDirectory, '.Trash'), join(downloads, 'b.bin'));
  // a second hard link makes the file shared state
  await link(join(downloads, 'c.bin'), join(homeDirectory, 'Downloads', 'c-link.bin'));
  // ancestor replaced by a symlink
  await rm(join(downloads, 'nested'), { recursive: true });
  await symlink(join(homeDirectory, '.Trash'), join(downloads, 'nested'));

  await controller.importReceipt(receipt);
  await controller.startScan(receipt.authorization.id);
  const run = await controller.waitForRun(receipt.authorization.id);

  assert.equal(run.status, 'succeeded');
  assert.deepEqual(run.result.counts, {
    trashed: 0, skippedChanged: 3, skippedUnreadable: 1, skippedBound: 0, failed: 0,
  });
  assert.equal(run.result.bytesMoved, '0');
  assert.deepEqual(trashed, []);

  const events = (await controller.getRuns()).events
    .filter(({ type }) => type === 'cleanup.entry.skipped');
  const byPath = Object.fromEntries(events.map((event) => [event.relativePath, event]));
  assert.equal(byPath['a.bin'].property, 'mtimeNs');
  assert.equal(byPath['b.bin'].property, 'type');
  assert.equal(byPath['c.bin'].property, 'nlink');
  assert.equal(byPath['nested/d.bin'].reason, 'skipped-unreadable');
  assert.match(byPath['nested/d.bin'].property, /^ancestor:/);
});

// --- bounds and cancellation -------------------------------------------------

test('an over-budget preview is refused before anything durable starts', async (t) => {
  // With exact-size revalidation the §5.4 pre-check is the binding one: a
  // preview whose total exceeds maxBytes never reaches the mutation loop, so
  // the in-loop bound of §8.1 is defence in depth rather than the first line.
  const { controller, receipt, trashed } = await preparedRun(t, {
    parameters: { ...PARAMETERS, maxBytes: 150 },
  });
  await controller.importReceipt(receipt);
  await assert.rejects(
    () => controller.startScan(receipt.authorization.id),
    (error) => error.code === 'preview_exceeds_bounds',
  );
  assert.deepEqual(trashed, []);
  assert.equal((await controller.getRuns()).runs
    .find(({ authorizationId }) => authorizationId === receipt.authorization.id).status, 'imported');

  const exact = await preparedRun(t, { parameters: { ...PARAMETERS, maxBytes: 200 } });
  await exact.controller.importReceipt(exact.receipt);
  await exact.controller.startScan(exact.receipt.authorization.id);
  const run = await exact.controller.waitForRun(exact.receipt.authorization.id);
  assert.equal(run.result.bytesMoved, '200');
  assert.ok(BigInt(run.result.bytesMoved) <= 200n);
});

test('the mutation loop stops on the monotonic duration bound between entries', async (t) => {
  const { controller, receipt, trashed, homeDirectory } = await preparedRun(t);
  await controller.importReceipt(receipt);
  let ticks = 0;
  const run = await runAuthorizedCleanup({
    authorizationId: receipt.authorization.id,
    receiptStore: controller.receiptStore,
    runStore: controller.runStore,
    previewStore: controller.previewStore,
    trashItem: controller.trashItem,
    executorId: 'guardian.local',
    homeDirectory,
    now: NOW,
    clock: () => NOW,
    // Wall-clock time is irrelevant; only this monotonic source advances.
    monotonicNow: () => (ticks++ < 2 ? 0n : 600_000_000_000n),
  });

  assert.equal(run.result.stopReason, 'max_duration');
  assert.deepEqual(run.result.counts, {
    trashed: 1, skippedChanged: 0, skippedUnreadable: 0, skippedBound: 1, failed: 0,
  });
  assert.equal(trashed.length, 1);
  assert.equal(run.outcomes.at(-1).outcome, 'skipped-bound');
});

test('a run stops after repeated Trash API failures instead of grinding the manifest', async (t) => {
  const context = await fixture(t, {
    files: Object.fromEntries(Array.from({ length: 5 }, (_, index) => [`f${index}.bin`, 'z'.repeat(10)])),
  });
  const preview = await context.controller.createCleanupPreview(
    context.candidates.map(({ scope, relativePath }) => ({ scope, relativePath })),
  );
  const receipt = signedReceipt(context.privateKey, context.publicKey, 'authorization-cleanup-failures', {
    previewRef: preview.previewRef,
    previewDigest: preview.previewDigest,
    estimatedBytes: preview.totals.estimatedBytes,
  });
  await context.controller.importReceipt(receipt);
  context.controller.trashItem = () => {
    throw Object.assign(new Error('NSCocoaErrorDomain 513'), { code: 'trash_failed' });
  };
  context.controller.cleanupConsecutiveFailureLimit = 2;
  await context.controller.startScan(receipt.authorization.id);
  const run = await context.controller.waitForRun(receipt.authorization.id);

  assert.equal(run.status, 'failed');
  assert.deepEqual(run.result, {
    code: 'cleanup_failed',
    message: 'cleanup stopped after repeated Trash API failures',
  });
  const stopped = (await context.controller.getRuns()).events
    .find(({ type }) => type === 'cleanup.stopped');
  assert.equal(stopped.result.stopReason, 'trash_failures');
  assert.equal(stopped.result.counts.failed, 2);
  assert.equal(stopped.result.counts.skippedBound, 3);
  const failures = (await context.controller.getRuns()).events
    .filter(({ type }) => type === 'cleanup.entry.failed');
  assert.equal(failures.length, 2);
  assert.equal(failures[0].errorCode, 'trash_failed');
});

test('cancellation is observed between entries and never interrupts a mutation', async (t) => {
  const context = await fixture(t);
  const authorizationId = 'authorization-cleanup-cancel';
  const finished = [];
  context.controller.trashItem = (absolutePath) => {
    const result = context.trashItem(absolutePath);
    finished.push(absolutePath);
    // Cancel while the first mutation has already completed.
    context.controller.active.get(authorizationId)?.controller.abort();
    return result;
  };
  const preview = await context.controller.createCleanupPreview(
    context.candidates.map(({ scope, relativePath }) => ({ scope, relativePath })),
  );
  const receipt = signedReceipt(context.privateKey, context.publicKey, authorizationId, {
    previewRef: preview.previewRef,
    previewDigest: preview.previewDigest,
    estimatedBytes: preview.totals.estimatedBytes,
  });
  await context.controller.importReceipt(receipt);
  await context.controller.startScan(authorizationId);
  const run = await context.controller.waitForRun(authorizationId);

  assert.equal(run.status, 'cancelled');
  assert.equal(finished.length, 1, 'the in-flight mutation ran to completion');
  const stopped = (await context.controller.getRuns()).events
    .find(({ type }) => type === 'cleanup.stopped');
  assert.equal(stopped.result.stopReason, 'cancelled');
  assert.deepEqual(stopped.result.counts, {
    trashed: 1, skippedChanged: 0, skippedUnreadable: 0, skippedBound: 1, failed: 0,
  });
  await context.controller.stop();
});

// --- happy path --------------------------------------------------------------

test('a full cleanup run records outcomes, progress, and an acceptable event chain', async (t) => {
  const { controller, homeDirectory, receipt, preview, trashed } = await preparedRun(t);
  await controller.importReceipt(receipt);
  assert.equal((await controller.startScan(receipt.authorization.id)).status, 'running');
  const run = await controller.waitForRun(receipt.authorization.id);

  assert.equal(run.status, 'succeeded');
  assert.equal(run.progress, 100);
  assert.deepEqual(run.result.counts, {
    trashed: 2, skippedChanged: 0, skippedUnreadable: 0, skippedBound: 0, failed: 0,
  });
  assert.equal(run.result.stopReason, 'completed');
  assert.equal(run.result.bytesMoved, '200');
  assert.equal(run.result.bytesMovedExact, '200');
  assert.equal(run.result.bytesMovedEstimated, '0');
  assert.equal(run.result.folderBytesAreEstimates, true);
  assert.equal(run.result.previewRef, preview.previewRef);
  assert.equal(run.result.profileId, 'guardian.cleanup.trash');
  assert.equal(run.result.expiresAt, EXPIRES_AT);
  assert.equal(trashed.length, 2);
  await assert.rejects(() => stat(join(homeDirectory, 'Downloads', 'a.bin')));
  await stat(join(homeDirectory, '.Trash', 'a.bin'));

  const state = await controller.getRuns();
  const types = state.events.map(({ type }) => type);
  assert.deepEqual(types, [
    'cleanup.preview.compiled',
    'authorization.claimed',
    'authorization.started',
    'cleanup.entry.trashed',
    'authorization.progress',
    'cleanup.entry.trashed',
    'authorization.progress',
    'cleanup.stopped',
    'authorization.succeeded',
  ]);
  const compiled = state.events[0];
  assert.equal(compiled.previewRef, preview.previewRef);
  assert.equal(compiled.previewDigest, preview.previewDigest);
  assert.equal(Object.hasOwn(compiled, 'authorizationId'), false);
  // §10.2: only the location within Trash, never an absolute path.
  for (const event of state.events.filter(({ type }) => type === 'cleanup.entry.trashed')) {
    assert.equal(event.trashedPath.includes('/'), false);
    assert.equal(event.relativePath.startsWith('/'), false);
  }

  // The whole chain re-verifies and attests, exactly as a scan chain does.
  const page = await controller.getRunEvents({
    afterSequence: 0,
    afterDigest: 'sha256:11bec68d1239d9bbeece99e4486ef88691f1517e8467acff0b27a51dbfc0de79',
    limit: 100,
    challenge: 'b'.repeat(64),
  });
  assert.equal(page.page.events.length, 9);
  assert.equal(page.page.hasMore, false);
});

test('a second cleanup run cannot start while one is active', async (t) => {
  const context = await fixture(t);
  let release;
  const paused = new Promise((resolve) => { release = resolve; });
  let blocked = false;
  context.controller.trashItem = (absolutePath) => {
    if (!blocked) {
      blocked = true;
      // Hold the first run inside its loop by blocking the event loop turn.
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 30);
    }
    return context.trashItem(absolutePath);
  };
  const first = await context.controller.createCleanupPreview([
    { scope: 'user.downloads', relativePath: 'a.bin' },
  ]);
  const second = await context.controller.createCleanupPreview([
    { scope: 'user.downloads', relativePath: 'b.bin' },
  ]);
  const receiptOne = signedReceipt(context.privateKey, context.publicKey, 'authorization-cleanup-one', {
    previewRef: first.previewRef, previewDigest: first.previewDigest,
    estimatedBytes: first.totals.estimatedBytes,
  });
  const receiptTwo = signedReceipt(context.privateKey, context.publicKey, 'authorization-cleanup-two', {
    previewRef: second.previewRef, previewDigest: second.previewDigest,
    estimatedBytes: second.totals.estimatedBytes,
  });
  await context.controller.importReceipt(receiptOne);
  await context.controller.importReceipt(receiptTwo);
  await context.controller.startScan('authorization-cleanup-one');
  context.controller.activeCleanup = 'authorization-cleanup-one';
  await assert.rejects(
    () => context.controller.startScan('authorization-cleanup-two'),
    (error) => error.code === 'cleanup_run_active',
  );
  release?.();
  await context.controller.waitForRun('authorization-cleanup-one');
});

test('a receipt whose preview digest was altered fails the run closed', async (t) => {
  const context = await fixture(t);
  const preview = await context.controller.createCleanupPreview([
    { scope: 'user.downloads', relativePath: 'a.bin' },
  ]);
  const receipt = signedReceipt(context.privateKey, context.publicKey, 'authorization-cleanup-tampered', {
    previewRef: preview.previewRef,
    previewDigest: `sha256:${'c'.repeat(64)}`,
    estimatedBytes: preview.totals.estimatedBytes,
  });
  await context.controller.importReceipt(receipt);
  await assert.rejects(
    () => context.controller.startScan(receipt.authorization.id),
    /preview digest does not match/,
  );
  assert.equal((await context.controller.getRuns()).runs
    .find(({ authorizationId }) => authorizationId === receipt.authorization.id).status, 'imported');
});

// --- IPC ---------------------------------------------------------------------

test('cleanup IPC methods are allowlisted for the app and Cenno but not Personal Contracts', async (t) => {
  const context = await fixture(t);
  await writeFile(context.paths.statusPath, JSON.stringify({ schemaVersion: 1 }), { mode: 0o600 });
  await writeFile(context.paths.diagnosticStatusPath, JSON.stringify({ schemaVersion: 1 }), { mode: 0o600 });
  const server = new GuardianStatusServer({
    ...context.paths,
    executionController: context.controller,
  });
  await server.start();
  t.after(() => server.stop());
  const cenno = await ensureIpcToken(context.paths.cennoTokenPath);
  const app = await ensureIpcToken(context.paths.guardianAppTokenPath);
  const personalContracts = await ensureIpcToken(context.paths.personalContractsTokenPath);
  const call = (token, request) => requestGuardianStatus({
    socketPath: context.paths.socketPath, token, ...request,
  });

  const created = await call(app, {
    type: 'create_cleanup_preview',
    requestId: 'cleanup-1',
    entries: [{ scope: 'user.downloads', relativePath: 'a.bin' }],
  });
  assert.match(created.data.previewRef, /^preview-[0-9a-f]{16}$/);
  assert.equal(created.data.totals.entryCount, 1);

  const fetched = await call(cenno, {
    type: 'get_cleanup_preview',
    requestId: 'cleanup-2',
    previewRef: created.data.previewRef,
  });
  assert.equal(fetched.data.previewDigest, created.data.previewDigest);

  await assert.rejects(
    () => call(personalContracts, {
      type: 'get_cleanup_preview', requestId: 'cleanup-3', previewRef: created.data.previewRef,
    }),
    (error) => error.code === 'authorization_failed',
  );
  await assert.rejects(
    () => call(personalContracts, {
      type: 'create_cleanup_preview', requestId: 'cleanup-4', entries: [],
    }),
    (error) => error.code === 'authorization_failed',
  );
  await assert.rejects(
    () => call(app, {
      type: 'create_cleanup_preview', requestId: 'cleanup-5',
      entries: [{ scope: 'user.downloads', relativePath: 'a.bin' }],
      authorizationId: 'unexpected',
    }),
    (error) => error.code === 'unsupported_field',
  );
  await assert.rejects(
    () => call(app, { type: 'get_cleanup_preview', requestId: 'cleanup-6', previewRef: 'nope' }),
    (error) => error.code === 'preview_unavailable',
  );
  await assert.rejects(
    () => call(app, {
      type: 'create_cleanup_preview', requestId: 'cleanup-7',
      entries: [{ scope: 'user.downloads', relativePath: 'never-scanned.bin' }],
    }),
    (error) => error.code === 'preview_invalid_selection',
  );
});

test('cleanup IPC reports the typed disabled reason rather than hiding the method', async (t) => {
  const context = await fixture(t, { cleanupEnabled: false });
  await writeFile(context.paths.statusPath, JSON.stringify({ schemaVersion: 1 }), { mode: 0o600 });
  await writeFile(context.paths.diagnosticStatusPath, JSON.stringify({ schemaVersion: 1 }), { mode: 0o600 });
  const server = new GuardianStatusServer({
    ...context.paths,
    executionController: context.controller,
  });
  await server.start();
  t.after(() => server.stop());
  const app = await ensureIpcToken(context.paths.guardianAppTokenPath);
  await assert.rejects(
    () => requestGuardianStatus({
      socketPath: context.paths.socketPath,
      token: app,
      type: 'create_cleanup_preview',
      requestId: 'cleanup-disabled-1',
      entries: [{ scope: 'user.downloads', relativePath: 'a.bin' }],
    }),
    (error) => error.code === 'cleanup_disabled',
  );
});

test('an unconsumed preview manifest is collected after its retention window', async (t) => {
  const { controller, paths, homeDirectory, report } = await fixture(t);
  assert.ok(controller);
  const store = new CleanupPreviewStore({
    path: join(paths.dataDirectory, 'retention-previews.json'),
    homeDirectory,
    executorId: 'guardian.local',
  });
  const compiled = await store.compile({
    selection: [{ scope: 'user.downloads', relativePath: 'a.bin' }],
    report,
    now: NOW,
  });
  assert.equal(await store.prune('2026-08-14T10:01:00.000Z'), 1);
  assert.equal(await store.prune('2026-08-16T10:01:00.000Z'), 0);
  await assert.rejects(
    () => store.read(compiled.previewRef),
    (error) => error.code === 'preview_unavailable',
  );
});
