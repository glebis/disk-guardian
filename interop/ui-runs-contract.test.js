// Contract test: pins the real get_runs response shape (captured live from the
// running Guardian service) against the service's own validators, so the
// desktop app and the service cannot drift apart silently again.
//
// The fixture is verbatim service output — regenerate it by calling the
// get_runs IPC method as the guardian-app principal and saving the reply.

import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

import { isCleanupTerminalResult } from '../src/authorized-scans.js';

const fixture = JSON.parse(
  await readFile(new URL('./fixtures/get-runs-cleanup-contract.json', import.meta.url), 'utf8'),
);

const RUN_FIELDS = new Set([
  'authorizationId',
  'profileId',
  'profileVersion',
  'expiresAt',
  'status',
  'progress',
  'claimedAt',
  'startedAt',
  'finishedAt',
  'result',
]);

const REQUIRED_RUN_FIELDS = [
  'authorizationId',
  'profileId',
  'profileVersion',
  'expiresAt',
  'status',
  'progress',
];

const COUNT_FIELDS = ['trashed', 'skippedChanged', 'skippedUnreadable', 'skippedBound', 'failed'];

const SCAN_RESULT_KEYS = ['files', 'observedBytes', 'partial', 'reportRef'];

test('get_runs contract fixture matches the service schema', () => {
  assert.equal(fixture.schemaVersion, 1);
  assert.ok(Number.isSafeInteger(fixture.sequence));
  assert.ok(Array.isArray(fixture.runs), 'runs must be an array, not a keyed map');
  assert.ok(Array.isArray(fixture.events));
  assert.ok(fixture.runs.length > 0, 'fixture must contain at least one run');
});

test('every run record carries exactly the wire fields the UI consumes', () => {
  for (const run of fixture.runs) {
    for (const key of Object.keys(run)) {
      assert.ok(RUN_FIELDS.has(key), `unexpected run field ${key}`);
    }
    for (const field of REQUIRED_RUN_FIELDS) {
      assert.ok(Object.hasOwn(run, field), `run ${run.authorizationId} missing ${field}`);
    }
    assert.equal(typeof run.authorizationId, 'string');
    assert.equal(typeof run.profileId, 'string');
    assert.ok(Number.isSafeInteger(run.profileVersion));
    assert.equal(typeof run.expiresAt, 'string');
    assert.equal(typeof run.status, 'string');
    assert.ok(Number.isSafeInteger(run.progress));
  }
});

test('cleanup run results validate under the service terminal-result validator', () => {
  const cleanupRuns = fixture.runs.filter((run) => run.profileId.startsWith('guardian.cleanup.'));
  assert.ok(cleanupRuns.length > 0, 'fixture must contain at least one cleanup run');
  for (const run of cleanupRuns) {
    assert.equal(
      isCleanupTerminalResult(run.result),
      true,
      `cleanup run ${run.authorizationId} result failed service validation`,
    );
    for (const field of COUNT_FIELDS) {
      assert.ok(
        Number.isSafeInteger(run.result.counts[field]),
        `counts.${field} missing or not an integer`,
      );
    }
    assert.equal(typeof run.result.bytesMoved, 'string');
    assert.equal(typeof run.result.stopReason, 'string');
  }
});

test('scan run results keep the exact key set the UI reads', () => {
  const scanRuns = fixture.runs.filter((run) => run.profileId.startsWith('guardian.scan.'));
  assert.ok(scanRuns.length > 0, 'fixture must contain at least one scan run');
  for (const run of scanRuns) {
    assert.deepEqual(Object.keys(run.result).sort(), [...SCAN_RESULT_KEYS].sort());
  }
});
