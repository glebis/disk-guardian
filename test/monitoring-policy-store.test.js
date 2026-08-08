import assert from 'node:assert/strict';
import { execFile as execFileCallback } from 'node:child_process';
import { mkdtemp, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';

import * as guardian from '../src/index.js';

const execFile = promisify(execFileCallback);
const INITIAL_POLICY = Object.freeze({
  warningBytes: '53687091200',
  criticalBytes: '21474836480',
  warningBasisPoints: 1000,
  criticalBasisPoints: 400,
});

async function fixture(t) {
  const directory = await mkdtemp(join(tmpdir(), 'guardian-monitoring-policy-'));
  t.after(() => execFile('/usr/bin/trash', [directory]));
  const path = join(directory, 'monitoring-policy.json');
  assert.equal(typeof guardian.MonitoringPolicyStore, 'function');
  return { path, store: new guardian.MonitoringPolicyStore(path, INITIAL_POLICY) };
}

test('monitoring policy store creates an owner-only revisioned snapshot and survives reload', async (t) => {
  const { path, store } = await fixture(t);

  assert.deepEqual(await store.load(), {
    schemaVersion: 1,
    revision: 0,
    policy: INITIAL_POLICY,
  });
  assert.equal((await stat(path)).mode & 0o777, 0o600);

  const updated = await store.update({
    expectedRevision: 0,
    policy: {
      warningBytes: '64424509440',
      criticalBytes: '32212254720',
      warningBasisPoints: 1200,
      criticalBasisPoints: 600,
    },
  });
  assert.equal(updated.revision, 1);
  await assert.rejects(
    store.update({ expectedRevision: 0, policy: INITIAL_POLICY }),
    /revision|conflict|compare-and-swap/i,
  );
  assert.deepEqual(
    await new guardian.MonitoringPolicyStore(path, INITIAL_POLICY).load(),
    updated,
  );
});

test('monitoring policy updates use atomic CAS so exactly one writer wins a revision', async (t) => {
  const { store } = await fixture(t);
  await store.load();

  const attempts = await Promise.allSettled([
    store.update({ expectedRevision: 0, policy: { ...INITIAL_POLICY, warningBytes: '60000000000' } }),
    store.update({ expectedRevision: 0, policy: { ...INITIAL_POLICY, warningBytes: '70000000000' } }),
  ]);

  assert.equal(attempts.filter(({ status }) => status === 'fulfilled').length, 1);
  const rejection = attempts.find(({ status }) => status === 'rejected');
  assert.match(String(rejection?.reason), /revision|conflict|compare-and-swap/i);
  assert.equal((await store.load()).revision, 1);
});

test('monitoring policy accepts only the four threshold scalars', async (t) => {
  const { store } = await fixture(t);
  await store.load();

  for (const [field, value] of [
    ['path', '/'],
    ['target', { id: 'other-volume' }],
    ['interval', 1],
    ['retention', 1],
    ['trend', false],
    ['cleanup', true],
    ['warningAvailableBytes', '1'],
  ]) {
    await assert.rejects(
      store.update({
        expectedRevision: 0,
        policy: { ...INITIAL_POLICY, [field]: value },
      }),
      /unknown|unsupported|policy field/i,
      field,
    );
  }
});

test('monitoring policy validates canonical decimals, bounded integers, and critical <= warning', async (t) => {
  const invalidPolicies = [
    { ...INITIAL_POLICY, warningBytes: ' 10' },
    { ...INITIAL_POLICY, warningBytes: '+10' },
    { ...INITIAL_POLICY, warningBytes: '01' },
    { ...INITIAL_POLICY, criticalBytes: '-1' },
    { ...INITIAL_POLICY, warningBasisPoints: 10.5 },
    { ...INITIAL_POLICY, warningBasisPoints: 10_001 },
    { ...INITIAL_POLICY, criticalBasisPoints: -1 },
    { ...INITIAL_POLICY, criticalBytes: '53687091201' },
    { ...INITIAL_POLICY, criticalBasisPoints: 1001 },
  ];

  for (const policy of invalidPolicies) {
    const { store } = await fixture(t);
    await store.load();
    await assert.rejects(
      store.update({ expectedRevision: 0, policy }),
      /decimal|integer|basis points|critical|warning|range/i,
    );
  }
});

test('monitoring policy refuses to advance beyond the safe integer revision range', async (t) => {
  const { path, store } = await fixture(t);
  await writeFile(path, `${JSON.stringify({
    schemaVersion: 1,
    revision: Number.MAX_SAFE_INTEGER,
    policy: INITIAL_POLICY,
  })}\n`, { mode: 0o600 });

  await assert.rejects(
    store.update({ expectedRevision: Number.MAX_SAFE_INTEGER, policy: INITIAL_POLICY }),
    /revision limit/i,
  );
  assert.equal((await store.load()).revision, Number.MAX_SAFE_INTEGER);
});
