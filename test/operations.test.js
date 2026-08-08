import assert from 'node:assert/strict';
import { execFile as execFileCallback } from 'node:child_process';
import {
  mkdtemp,
  readFile,
  readdir,
  stat,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';

import * as guardian from '../src/index.js';

const execFile = promisify(execFileCallback);
const T0 = '2026-08-07T08:00:00.000Z';
const T1 = '2026-08-07T09:00:00.000Z';
const T2 = '2026-08-07T10:00:00.000Z';

const policy = {
  warningAvailableBytes: '50000000000',
  criticalAvailableBytes: '20000000000',
  warningAvailableBasisPoints: 1000,
  criticalAvailableBasisPoints: 400,
  trendHorizonMs: 24 * 60 * 60 * 1000,
  minimumTrendSpanMs: 60 * 60 * 1000,
  minimumDropBytes: '5000000000',
  staleAfterMs: 6 * 60 * 60 * 1000,
};

function sample(availableBytes, observedAt, totalBytes = '500000000000') {
  return {
    schemaVersion: 1,
    targetId: 'user.home-volume',
    observedAt,
    totalBytes,
    availableBytes,
    freeBytes: availableBytes,
    blockSizeBytes: '4096',
  };
}

async function temporaryDirectory(t) {
  const directory = await mkdtemp(join(tmpdir(), 'disk-guardian-operations-'));
  t.after(async () => {
    await execFile('/usr/bin/trash', [directory]);
  });
  return directory;
}

test('DiskSampleLog appends owner-only NDJSON and reads recent samples in order', async (t) => {
  const directory = await temporaryDirectory(t);
  const path = join(directory, 'samples.ndjson');
  const log = new guardian.DiskSampleLog(path);
  const samples = [
    sample('100000000000', T0),
    sample('90000000000', T1),
    sample('80000000000', T2),
  ];

  for (const entry of samples) await log.append(entry);

  const raw = await readFile(path, 'utf8');
  assert.equal(raw, `${samples.map((entry) => JSON.stringify(entry)).join('\n')}\n`);
  assert.equal((await stat(path)).mode & 0o777, 0o600);
  assert.deepEqual(await log.readRecent({ limit: 2 }), samples.slice(1));
  assert.deepEqual(await log.readRecent({ since: T1 }), samples.slice(1));
  assert.deepEqual(await log.readRecent({ limit: 1, since: T1 }), samples.slice(2));
  await assert.rejects(() => log.append(samples.at(-1)), /later|order|time/i);
  assert.deepEqual(await log.readRecent({ limit: 10 }), samples);
});

test('DiskSampleLog fails closed on invalid or truncated records', async (t) => {
  const directory = await temporaryDirectory(t);
  const invalidPath = join(directory, 'invalid.ndjson');
  const truncatedPath = join(directory, 'truncated.ndjson');
  const valid = sample('100000000000', T0);
  await writeFile(invalidPath, `${JSON.stringify(valid)}\nnot-json\n`, { mode: 0o600 });
  await writeFile(truncatedPath, `${JSON.stringify(valid)}\n{"schemaVersion":1`, { mode: 0o600 });

  await assert.rejects(
    () => new guardian.DiskSampleLog(invalidPath).readRecent({ limit: 10 }),
    /invalid|corrupt|JSON|record/i,
  );
  await assert.rejects(
    () => new guardian.DiskSampleLog(truncatedPath).readRecent({ limit: 10 }),
    /invalid|corrupt|truncat|JSON|record/i,
  );
});

test('DiskSampleLog compacts retention through a complete owner-only rewrite', async (t) => {
  const directory = await temporaryDirectory(t);
  const path = join(directory, 'samples.ndjson');
  const log = new guardian.DiskSampleLog(path);
  const samples = [
    sample('100000000000', T0),
    sample('90000000000', T1),
    sample('80000000000', T2),
  ];
  for (const entry of samples) await log.append(entry);

  await log.compact({ retain: 2 });

  assert.deepEqual(await log.readRecent({ limit: 10 }), samples.slice(1));
  assert.equal(
    await readFile(path, 'utf8'),
    `${samples.slice(1).map((entry) => JSON.stringify(entry)).join('\n')}\n`,
  );
  assert.equal((await stat(path)).mode & 0o777, 0o600);
  assert.deepEqual(await readdir(directory), ['samples.ndjson']);
});

test('runMonitoringCycle persists the sample and evaluation from same-capacity history', async (t) => {
  const directory = await temporaryDirectory(t);
  const log = new guardian.DiskSampleLog(join(directory, 'samples.ndjson'));
  const statusPath = join(directory, 'status.json');
  const history = [sample('100000000000', T0), sample('90000000000', T1)];
  for (const entry of history) await log.append(entry);
  const current = sample('80000000000', T2);
  let collections = 0;

  const status = await guardian.runMonitoringCycle({
    collectSample: async () => {
      collections += 1;
      return current;
    },
    sampleLog: log,
    statusPath,
    policy,
    now: T2,
    historyLimit: 100,
  });

  const expectedEvaluation = guardian.evaluateDiskRisk(
    [...history, current],
    policy,
    { now: T2 },
  );
  assert.equal(collections, 1);
  assert.deepEqual(await log.readRecent({ limit: 100 }), [...history, current]);
  assert.deepEqual(status.sample, current);
  assert.deepEqual(status.evaluation, expectedEvaluation);
  assert.deepEqual(JSON.parse(await readFile(statusPath, 'utf8')), status);
  assert.equal((await stat(statusPath)).mode & 0o777, 0o600);
  assert.deepEqual((await readdir(directory)).sort(), ['samples.ndjson', 'status.json']);
});

test('runMonitoringCycle resets trend history when total capacity changes', async (t) => {
  const directory = await temporaryDirectory(t);
  const log = new guardian.DiskSampleLog(join(directory, 'samples.ndjson'));
  const statusPath = join(directory, 'status.json');
  await log.append(sample('100000000000', T0, '400000000000'));
  await log.append(sample('90000000000', T1, '400000000000'));
  const current = sample('80000000000', T2, '500000000000');

  const status = await guardian.runMonitoringCycle({
    collectSample: async () => current,
    sampleLog: log,
    statusPath,
    policy,
    now: T2,
    historyLimit: 100,
  });

  assert.deepEqual(
    status.evaluation,
    guardian.evaluateDiskRisk([current], policy, { now: T2 }),
  );
  assert.equal(status.evaluation.trend, undefined);
  assert.deepEqual(JSON.parse(await readFile(statusPath, 'utf8')), status);
});

test('formatStatus is compact for humans and lossless for JSON or NDJSON', () => {
  const current = sample('20000000000', T2);
  const status = {
    schemaVersion: 1,
    generatedAt: T2,
    sample: current,
    evaluation: guardian.evaluateDiskRisk([current], policy, { now: T2 }),
  };

  const human = guardian.formatStatus(status);
  assert.equal(human.trim().split('\n').length, 1);
  assert.match(human, /critical/i);
  assert.match(human, /20(?:\.0)?\s*GB/i);
  assert.match(human, /4(?:\.0)?%/);
  assert.match(human, /available_bytes_below_critical/);
  assert.match(human, /available_ratio_below_critical/);

  const json = guardian.formatStatus(status, { format: 'json' });
  const ndjson = guardian.formatStatus(status, { format: 'ndjson' });
  assert.deepEqual(JSON.parse(json), status);
  assert.deepEqual(JSON.parse(ndjson.trim()), status);
  assert.equal(ndjson.endsWith('\n'), true);
  assert.equal(ndjson.trim().includes('\n'), false);
});
