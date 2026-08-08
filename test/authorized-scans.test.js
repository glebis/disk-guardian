import assert from 'node:assert/strict';
import { chmod, mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { AuthorizedRunStore, runAuthorizedScan } from '../src/authorized-scans.js';
import { getCapabilityProfile } from '../src/capability-profiles.js';
import { resolveGuardianPaths } from '../src/runtime.js';
import { RUN_EVENT_GENESIS_DIGEST, advanceRunEventDigest } from '../src/run-event-chain.js';

const NOW = '2026-08-08T10:01:00.000Z';
const EXPIRES = '2026-08-08T10:30:00.000Z';

function receipt(id, operation = 'scan') {
  const profile = getCapabilityProfile(`guardian.${operation}.safe`, 1);
  return {
    schemaVersion: 1,
    issuer: {
      keyId: `pc-ed25519-${'1'.repeat(32)}`,
      publicKeyFingerprint: `sha256:${'1'.repeat(64)}`,
    },
    authorization: {
      id,
      contractId: `contract-${id}`,
      profile: { id: profile.id, version: profile.version, digest: profile.digest },
      parameters: operation === 'scan'
        ? { maxFiles: 1000, maxDepth: 8, maxDurationMs: 10000, topLimit: 20 }
        : { maxEntries: 20 },
      executorId: 'guardian.local',
      expiresAt: EXPIRES,
      issuedBy: 'owner@example.com',
      issuedAt: '2026-08-08T10:00:00.000Z',
      profileLifecycleGeneration: 1,
      profileLifecycleDigest: `sha256:${'c'.repeat(64)}`,
      ...(operation === 'cleanup'
        ? {
            previewRef: 'preview-1',
            previewDigest: `sha256:${'2'.repeat(64)}`,
            estimatedBytes: '1000',
          }
        : {}),
    },
    signature: 'signed-receipt-fixture',
  };
}

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'guardian-authorized-scan-'));
  t.after(async () => {
    const { execFile } = await import('node:child_process');
    await new Promise((resolve) => execFile('/usr/bin/trash', [root], () => resolve()));
  });
  const homeDirectory = join(root, 'home');
  await mkdir(join(homeDirectory, 'Library', 'Caches', 'example'), { recursive: true });
  await mkdir(join(homeDirectory, 'Downloads'), { recursive: true });
  await mkdir(join(homeDirectory, 'Library', 'Developer', 'Xcode', 'DerivedData'), { recursive: true });
  await mkdir(join(homeDirectory, '.Trash'), { recursive: true });
  await writeFile(join(homeDirectory, 'Library', 'Caches', 'example', 'cache.bin'), '1234567890');
  const paths = resolveGuardianPaths({
    homeDirectory,
    dataDirectory: join(root, 'guardian-data'),
  });
  const runStore = new AuthorizedRunStore(paths.authorizedRunPath);
  return { root, homeDirectory, paths, runStore };
}

test('authorized scan claims once, runs only fixed diagnostics, and records its report', async (t) => {
  const { homeDirectory, paths, runStore } = await fixture(t);
  const authorization = receipt('authorization-scan-success');
  const receiptStore = { read: async () => ({ schemaVersion: 1, receipts: [authorization] }) };

  const status = await runAuthorizedScan({
    authorizationId: authorization.authorization.id,
    receiptStore,
    runStore,
    paths,
    homeDirectory,
    now: NOW,
  });
  assert.equal(status.report.totals.bytes, '10');
  const state = await runStore.read();
  const run = state.runs[authorization.authorization.id];
  assert.equal(run.status, 'succeeded');
  assert.equal(run.progress, 100);
  assert.equal(run.result.observedBytes, '10');
  assert.match(run.result.reportRef, /^sha256:[0-9a-f]{64}$/);
  assert.deepEqual(
    state.events.map(({ type }) => type),
    [
      'authorization.claimed',
      'authorization.started',
      'authorization.progress',
      'authorization.progress',
      'authorization.progress',
      'authorization.progress',
      'authorization.succeeded',
    ],
  );
  assert.deepEqual(
    state.events.filter(({ type }) => type === 'authorization.progress').map(({ progress }) => progress),
    [25, 50, 75, 100],
  );
  await assert.rejects(
    runAuthorizedScan({
      authorizationId: authorization.authorization.id,
      receiptStore,
      runStore,
      paths,
      homeDirectory,
      now: NOW,
    }),
    /already claimed/,
  );
});

test('authorized scan records cooperative abort as cancellation', async (t) => {
  const { homeDirectory, paths, runStore } = await fixture(t);
  const authorization = receipt('authorization-scan-cancel');
  const receiptStore = { read: async () => ({ schemaVersion: 1, receipts: [authorization] }) };
  const controller = new AbortController();
  controller.abort();

  await assert.rejects(
    runAuthorizedScan({
      authorizationId: authorization.authorization.id,
      receiptStore,
      runStore,
      paths,
      homeDirectory,
      now: NOW,
      signal: controller.signal,
    }),
    { name: 'AbortError' },
  );
  const run = (await runStore.read()).runs[authorization.authorization.id];
  assert.equal(run.status, 'cancelled');
  assert.equal(run.result.code, 'cancelled');
});

test('expired imported authorization is durably recorded exactly once without a claim', async (t) => {
  const { paths, runStore } = await fixture(t);
  const authorization = receipt('authorization-expired-imported');
  authorization.authorization.expiresAt = NOW;
  const observedAt = '2026-08-08T10:01:00.001Z';

  const first = await runStore.expire(authorization, observedAt);
  const restartedStore = new AuthorizedRunStore(paths.authorizedRunPath);
  const replay = await restartedStore.expire(authorization, '2026-08-08T10:02:00.000Z');

  assert.deepEqual(replay, first);
  assert.equal(first.status, 'expired');
  assert.equal(first.claimedAt, undefined);
  assert.equal(first.finishedAt, observedAt);
  assert.deepEqual(first.result, { code: 'authorization_expired' });
  const state = await runStore.read();
  assert.equal(state.sequence, 1);
  assert.deepEqual(state.events, [{
    id: 'run-event-000001',
    type: 'authorization.expired',
    authorizationId: authorization.authorization.id,
    occurredAt: observedAt,
    result: { code: 'authorization_expired' },
  }]);
});

test('authorized scan rechecks expiry before claim and persists the observation', async (t) => {
  const { homeDirectory, paths, runStore } = await fixture(t);
  const authorization = receipt('authorization-expired-scan');
  authorization.authorization.expiresAt = NOW;

  await assert.rejects(
    runAuthorizedScan({
      authorizationId: authorization.authorization.id,
      receiptStore: { read: async () => ({ schemaVersion: 1, receipts: [authorization] }) },
      runStore,
      paths,
      homeDirectory,
      now: NOW,
    }),
    /expired before claim or start/,
  );
  const state = await runStore.read();
  assert.equal(state.runs[authorization.authorization.id].status, 'expired');
  assert.equal(state.events.length, 1);
});

test('expiry and claim/start are serialized with deterministic first-writer semantics', async (t) => {
  const { paths } = await fixture(t);
  const authorization = receipt('authorization-expiry-race');
  authorization.authorization.expiresAt = '2026-08-08T10:01:00.001Z';
  const first = new AuthorizedRunStore(paths.authorizedRunPath);
  const second = new AuthorizedRunStore(paths.authorizedRunPath);

  await first.claim(authorization, NOW);
  const expiry = first.expire(authorization, '2026-08-08T10:01:00.001Z');
  const start = second.start(
    authorization.authorization.id,
    '2026-08-08T10:01:00.001Z',
  );
  const [expiryResult, startResult] = await Promise.allSettled([expiry, start]);

  assert.equal(expiryResult.status, 'fulfilled');
  assert.equal(startResult.status, 'rejected');
  assert.match(startResult.reason.message, /expired before start/);
  const state = await first.read();
  assert.equal(state.runs[authorization.authorization.id].status, 'expired');
  assert.deepEqual(state.events.map(({ type }) => type), [
    'authorization.claimed',
    'authorization.expired',
  ]);
});

test('expiry refuses a receipt that diverges from an existing claimed run', async (t) => {
  const { runStore } = await fixture(t);
  const authorization = receipt('authorization-expiry-identity');
  await runStore.claim(authorization, NOW);
  const divergent = structuredClone(authorization);
  divergent.signature = 'different-verified-signature';

  await assert.rejects(
    runStore.expire(divergent, EXPIRES),
    /diverges from the durable run/,
  );
  assert.equal(
    (await runStore.read()).runs[authorization.authorization.id].status,
    'claimed',
  );
});

test('legacy run state remains readable and expiry event tampering fails closed', async (t) => {
  const { paths, runStore } = await fixture(t);
  const legacy = receipt('authorization-legacy-state');
  await runStore.claim(legacy, NOW);
  assert.equal((await runStore.read()).schemaVersion, 1);

  const expired = receipt('authorization-expiry-tamper');
  expired.authorization.expiresAt = NOW;
  await runStore.expire(expired, '2026-08-08T10:01:00.001Z');
  const state = JSON.parse(await readFile(paths.authorizedRunPath, 'utf8'));
  state.events.at(-1).result.message = '/private/path/raw failure';
  await writeFile(paths.authorizedRunPath, `${JSON.stringify(state)}\n`, { mode: 0o600 });

  await assert.rejects(runStore.read(), /invalid event/);

  delete state.events.at(-1).result.message;
  state.events.at(-1).occurredAt = '2026-08-08T10:00:59.999Z';
  state.runs[expired.authorization.id].finishedAt = '2026-08-08T10:00:59.999Z';
  await writeFile(paths.authorizedRunPath, `${JSON.stringify(state)}\n`, { mode: 0o600 });
  await assert.rejects(runStore.read(), /invalid event/);
});

test('cleanup receipts remain non-executable and restart recovery consumes interrupted scans', async (t) => {
  const { homeDirectory, paths, runStore } = await fixture(t);
  const cleanup = receipt('authorization-cleanup-disabled', 'cleanup');
  await assert.rejects(
    runAuthorizedScan({
      authorizationId: cleanup.authorization.id,
      receiptStore: { read: async () => ({ schemaVersion: 1, receipts: [cleanup] }) },
      runStore,
      paths,
      homeDirectory,
      now: NOW,
    }),
    /only the compiled read-only scan capability/,
  );
  assert.deepEqual((await runStore.read()).runs, {});

  const interrupted = receipt('authorization-interrupted');
  await runStore.claim(interrupted, NOW);
  await runStore.start(interrupted.authorization.id, NOW);
  assert.deepEqual(
    await runStore.recoverInterrupted('2026-08-08T10:02:00.000Z'),
    [interrupted.authorization.id],
  );
  const recovered = (await runStore.read()).runs[interrupted.authorization.id];
  assert.equal(recovered.status, 'failed');
  assert.equal(recovered.result.code, 'process_restarted');

  const expiredClaim = receipt('authorization-claimed-expired-on-restart');
  expiredClaim.authorization.expiresAt = '2026-08-08T10:03:00.000Z';
  await runStore.claim(expiredClaim, '2026-08-08T10:02:59.999Z');
  assert.deepEqual(
    await runStore.recoverInterrupted('2026-08-08T10:03:00.000Z'),
    [expiredClaim.authorization.id],
  );
  const expiredAfterRestart = (await runStore.read()).runs[expiredClaim.authorization.id];
  assert.equal(expiredAfterRestart.status, 'expired');
  assert.deepEqual(expiredAfterRestart.result, { code: 'authorization_expired' });
  const sequenceAfterExpiry = (await runStore.read()).sequence;
  assert.deepEqual(
    await runStore.recoverInterrupted('2026-08-08T10:04:00.000Z'),
    [],
  );
  assert.equal((await runStore.read()).sequence, sequenceAfterExpiry);
});

test('authorized run store rejects a permissive state file', async (t) => {
  const { paths, runStore } = await fixture(t);
  await runStore.claim(receipt('authorization-run-mode'), NOW);
  await chmod(paths.authorizedRunPath, 0o644);
  await assert.rejects(runStore.read(), /owner-only regular 0600/);
});

test('authorized run store rejects regressive, fractional, and non-running progress', async (t) => {
  const { runStore } = await fixture(t);
  const authorization = receipt('authorization-progress-validation');
  await runStore.claim(authorization, NOW);
  await assert.rejects(runStore.recordProgress(authorization.authorization.id, 10, NOW), /running/);
  await runStore.start(authorization.authorization.id, NOW);
  await runStore.recordProgress(authorization.authorization.id, 50, NOW);
  await assert.rejects(runStore.recordProgress(authorization.authorization.id, 49, NOW), /monotonic/);
  assert.throws(() => runStore.recordProgress(authorization.authorization.id, 50.5, NOW), /integer/);
  const state = await runStore.read();
  assert.equal(state.runs[authorization.authorization.id].progress, 50);
  assert.deepEqual(
    state.events.filter(({ type }) => type === 'authorization.progress').map(({ progress }) => progress),
    [50],
  );
});

test('authorized run store serves lossless contiguous hash-chained pages beyond 100 events', async (t) => {
  const { runStore } = await fixture(t);
  for (let index = 0; index < 51; index += 1) {
    const authorization = receipt(`authorization-page-${index}`);
    await runStore.claim(authorization, NOW);
    await runStore.start(authorization.authorization.id, NOW);
    await runStore.finish(authorization.authorization.id, 'failed', NOW, { code: 'scan_failed' });
  }
  const first = await runStore.readEventPage({
    afterSequence: 0,
    afterDigest: RUN_EVENT_GENESIS_DIGEST,
    limit: 100,
  });
  assert.equal(first.events.length, 100);
  assert.equal(first.throughSequence, 100);
  assert.equal(first.headSequence, 153);
  assert.equal(first.hasMore, true);
  let digest = RUN_EVENT_GENESIS_DIGEST;
  for (const event of first.events) digest = advanceRunEventDigest(digest, event);
  assert.equal(first.throughDigest, digest);

  const second = await runStore.readEventPage({
    afterSequence: first.throughSequence,
    afterDigest: first.throughDigest,
    limit: 100,
  });
  assert.equal(second.fromSequence, 101);
  assert.equal(second.throughSequence, 153);
  assert.equal(second.events.length, 53);
  assert.equal(second.hasMore, false);
  await assert.rejects(
    runStore.readEventPage({ afterSequence: 100, afterDigest: RUN_EVENT_GENESIS_DIGEST, limit: 100 }),
    /digest does not match/,
  );
  await assert.rejects(
    runStore.readEventPage({ afterSequence: 154, afterDigest: second.throughDigest, limit: 100 }),
    /ahead/,
  );
});

test('authorized run store rejects cross-event timestamp regression', async (t) => {
  const { paths, runStore } = await fixture(t);
  const authorization = receipt('authorization-event-time');
  await runStore.claim(authorization, '2026-08-08T10:01:00.002Z');
  await runStore.start(authorization.authorization.id, '2026-08-08T10:01:00.003Z');
  const state = JSON.parse(await readFile(paths.authorizedRunPath, 'utf8'));
  state.events[1].occurredAt = '2026-08-08T10:01:00.001Z';
  await writeFile(paths.authorizedRunPath, `${JSON.stringify(state)}\n`, { mode: 0o600 });

  await assert.rejects(runStore.read(), /not chronologically ordered/);
});

test('authorized run store rejects lifecycle events appended after a terminal event', async (t) => {
  const { paths, runStore } = await fixture(t);
  const authorization = receipt('authorization-event-order');
  await runStore.claim(authorization, '2026-08-08T10:01:00.001Z');
  await runStore.start(authorization.authorization.id, '2026-08-08T10:01:00.002Z');
  await runStore.finish(
    authorization.authorization.id,
    'failed',
    '2026-08-08T10:01:00.003Z',
    { code: 'scan_failed' },
  );
  const state = JSON.parse(await readFile(paths.authorizedRunPath, 'utf8'));
  state.sequence += 1;
  state.events.push({
    id: `run-event-${String(state.sequence).padStart(6, '0')}`,
    type: 'authorization.started',
    authorizationId: authorization.authorization.id,
    occurredAt: '2026-08-08T10:01:00.004Z',
  });
  await writeFile(paths.authorizedRunPath, `${JSON.stringify(state)}\n`, { mode: 0o600 });

  await assert.rejects(runStore.read(), /start event is out of order/);
});

test('authorized run store rejects unbounded or extended terminal results before paging', async (t) => {
  const { paths, runStore } = await fixture(t);
  const authorization = receipt('authorization-terminal-schema');
  await runStore.claim(authorization, NOW);
  await runStore.start(authorization.authorization.id, NOW);
  await runStore.finish(authorization.authorization.id, 'failed', NOW, { code: 'scan_failed' });
  const state = JSON.parse(await readFile(paths.authorizedRunPath, 'utf8'));
  state.runs[authorization.authorization.id].result.path = '/tmp/forbidden';
  state.events.at(-1).result.path = '/tmp/forbidden';
  await writeFile(paths.authorizedRunPath, `${JSON.stringify(state)}\n`, { mode: 0o600 });
  await assert.rejects(
    runStore.readEventPage({
      afterSequence: 0,
      afterDigest: RUN_EVENT_GENESIS_DIGEST,
      limit: 100,
    }),
    /invalid run|invalid event/,
  );
});

test('authorized scan timestamps each durable transition with the live clock', async (t) => {
  const { homeDirectory, paths, runStore } = await fixture(t);
  const authorization = receipt('authorization-live-clock');
  const receiptStore = { read: async () => ({ schemaVersion: 1, receipts: [authorization] }) };
  let tick = 0;
  const clock = () => {
    tick += 1;
    return `2026-08-08T10:01:00.${String(tick).padStart(3, '0')}Z`;
  };

  await runAuthorizedScan({
    authorizationId: authorization.authorization.id,
    receiptStore,
    runStore,
    paths,
    homeDirectory,
    clock,
  });
  const state = await runStore.read();
  const run = state.runs[authorization.authorization.id];
  assert.equal(run.claimedAt, '2026-08-08T10:01:00.001Z');
  assert.equal(run.startedAt, '2026-08-08T10:01:00.002Z');
  assert.equal(run.finishedAt, '2026-08-08T10:01:00.007Z');
  assert.deepEqual(
    state.events.map(({ occurredAt }) => occurredAt),
    [...state.events.map(({ occurredAt }) => occurredAt)].sort(),
  );
});
