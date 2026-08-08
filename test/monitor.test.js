import assert from 'node:assert/strict';
import test from 'node:test';

import {
  collectDiskSample,
  evaluateDiskRisk,
  sampleFromStatfs,
} from '../src/index.js';

const GIB = 1024n ** 3n;
const T0 = '2026-08-07T08:00:00.000Z';
const T1 = '2026-08-07T09:00:00.000Z';
const T2 = '2026-08-07T10:00:00.000Z';
const T3 = '2026-08-07T11:00:00.000Z';

function sample(availableBytes, observedAt = T0, totalBytes = 500n * GIB) {
  return {
    schemaVersion: 1,
    targetId: 'user.home-volume',
    observedAt,
    totalBytes: String(totalBytes),
    availableBytes: String(availableBytes),
    freeBytes: String(availableBytes),
    blockSizeBytes: '4096',
  };
}

const policy = {
  warningAvailableBytes: String(50n * GIB),
  criticalAvailableBytes: String(20n * GIB),
  warningAvailableBasisPoints: 1000,
  criticalAvailableBasisPoints: 400,
  trendHorizonMs: 24 * 60 * 60 * 1000,
  minimumTrendSpanMs: 60 * 60 * 1000,
  minimumDropBytes: String(5n * GIB),
  staleAfterMs: 6 * 60 * 60 * 1000,
};

test('normalizes bigint statfs data into a lossless JSON-safe disk sample', () => {
  const result = sampleFromStatfs(
    { bsize: 4096n, blocks: 1000n, bavail: 250n, bfree: 300n },
    { targetId: 'user.home-volume', observedAt: T0 },
  );

  assert.deepEqual(result, {
    schemaVersion: 1,
    targetId: 'user.home-volume',
    observedAt: T0,
    totalBytes: '4096000',
    availableBytes: '1024000',
    freeBytes: '1228800',
    blockSizeBytes: '4096',
  });
  assert.doesNotThrow(() => JSON.stringify(result));
});

test('collects user-available space through statfs without a process', async () => {
  const calls = [];
  const result = await collectDiskSample({
    targetId: 'user.home-volume',
    targetPath: '/Users/example',
    now: T0,
    statfs: async (path, options) => {
      calls.push({ path, options });
      return { bsize: 1024n, blocks: 100n, bavail: 40n, bfree: 45n };
    },
  });

  assert.deepEqual(calls, [{ path: '/Users/example', options: { bigint: true } }]);
  assert.equal(result.availableBytes, '40960');
  assert.equal(result.freeBytes, '46080');
});

test('rejects ambiguous targets, clocks, and malformed statfs values', async () => {
  await assert.rejects(
    () => collectDiskSample({ targetId: 'user.home-volume', targetPath: 'relative', now: T0 }),
    /absolute|target/i,
  );
  await assert.rejects(
    () => collectDiskSample({ targetId: 'user.home-volume', targetPath: '/', now: 'now' }),
    /ISO|clock|time/i,
  );
  for (const stats of [
    { bsize: -1n, blocks: 100n, bavail: 10n, bfree: 10n },
    { bsize: 4096n, blocks: 100n, bavail: 101n, bfree: 101n },
    { bsize: 4096, blocks: 100n, bavail: 10n, bfree: 10n },
  ]) {
    assert.throws(
      () => sampleFromStatfs(stats, { targetId: 'user.home-volume', observedAt: T0 }),
      /statfs|block|value/i,
    );
  }
});

test('evaluates inclusive warning and critical thresholds without floats', () => {
  const healthy = evaluateDiskRisk(
    [sample(100n * GIB)],
    policy,
    { now: T1 },
  );
  assert.equal(healthy.severity, 'healthy');
  assert.deepEqual(healthy.reasons, []);
  assert.equal(healthy.availableBasisPoints, 2000);

  const warning = evaluateDiskRisk(
    [sample(50n * GIB)],
    policy,
    { now: T1 },
  );
  assert.equal(warning.severity, 'warning');
  assert.deepEqual(warning.reasons, [
    'available_bytes_below_warning',
    'available_ratio_below_warning',
  ]);

  const critical = evaluateDiskRisk(
    [sample(20n * GIB)],
    policy,
    { now: T1 },
  );
  assert.equal(critical.severity, 'critical');
  assert.deepEqual(critical.reasons, [
    'available_bytes_below_critical',
    'available_ratio_below_critical',
  ]);
});

test('projects a warning from three ordered declining samples', () => {
  const result = evaluateDiskRisk(
    [
      sample(100n * GIB, T0),
      sample(90n * GIB, T1),
      sample(80n * GIB, T2),
    ],
    policy,
    { now: T3 },
  );

  assert.equal(result.severity, 'warning');
  assert.deepEqual(result.reasons, ['projected_critical']);
  assert.deepEqual(result.trend, {
    windowMs: 2 * 60 * 60 * 1000,
    dropBytes: String(20n * GIB),
    timeToCriticalMs: String(6 * 60 * 60 * 1000),
  });
});

test('does not extrapolate ambiguous, recovering, or insufficient history', () => {
  const recovering = evaluateDiskRisk(
    [sample(80n * GIB, T0), sample(90n * GIB, T1), sample(100n * GIB, T2)],
    policy,
    { now: T3 },
  );
  assert.equal(recovering.severity, 'healthy');
  assert.equal(recovering.trend, undefined);

  const insufficient = evaluateDiskRisk(
    [sample(100n * GIB, T0), sample(80n * GIB, T2)],
    policy,
    { now: T3 },
  );
  assert.equal(insufficient.trend, undefined);

  assert.throws(
    () => evaluateDiskRisk([
      sample(100n * GIB, T0),
      sample(90n * GIB, T1, 501n * GIB),
      sample(80n * GIB, T2),
    ], policy, { now: T3 }),
    /capacity|total/i,
  );
});

test('returns unknown for stale data and rejects invalid policies or history', () => {
  const stale = evaluateDiskRisk(
    [sample(100n * GIB, T0)],
    policy,
    { now: '2026-08-08T08:00:00.000Z' },
  );
  assert.equal(stale.severity, 'unknown');
  assert.deepEqual(stale.reasons, ['stale_sample']);

  assert.throws(() => evaluateDiskRisk([], policy, { now: T1 }), /sample|history/i);
  assert.throws(
    () => evaluateDiskRisk([sample(100n * GIB)], {
      ...policy,
      criticalAvailableBytes: String(60n * GIB),
    }, { now: T1 }),
    /threshold|critical|warning/i,
  );
  assert.throws(
    () => evaluateDiskRisk(
      [sample(100n * GIB, T1), sample(90n * GIB, T0), sample(80n * GIB, T2)],
      policy,
      { now: T3 },
    ),
    /order|increasing|time/i,
  );
  assert.throws(
    () => evaluateDiskRisk([
      { ...sample(100n * GIB), availableBytes: ' 100' },
    ], policy, { now: T1 }),
    /decimal|sample|bytes/i,
  );
});
