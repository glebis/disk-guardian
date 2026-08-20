// Contract test: pins the real get_diagnostics wire shape (captured live from
// the Guardian service) against what the desktop app reads. The growth payload
// once arrived unbounded — 5.6 MB on a real disk — which the app's bridge
// truncates at its 1 MB guard, surfacing as an unexplained protocol_error.
// The size assertion below is the regression guard for that failure.

import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

import { MAX_GROWTH_CANDIDATES } from '../src/diagnostics.js';

const fixture = JSON.parse(
  await readFile(new URL('./fixtures/get-diagnostics-contract.json', import.meta.url), 'utf8'),
);

/** The app bridge refuses responses larger than this (guardian.rs). */
const BRIDGE_MAX_RESPONSE_BYTES = 1_048_576;

const REPORT_KEYS = [
  'errorCount',
  'limitsHit',
  'observedAt',
  'partial',
  'schemaVersion',
  'scopes',
  'topCandidates',
  'totals',
];

const GROWTH_KEYS = [
  'candidateCount',
  'candidates',
  'currentObservedAt',
  'previousObservedAt',
  'schemaVersion',
  'scopes',
  'totals',
];

test('get_diagnostics fits within the app bridge response budget', () => {
  const bytes = Buffer.byteLength(JSON.stringify(fixture));
  assert.ok(
    bytes < BRIDGE_MAX_RESPONSE_BYTES,
    `diagnostics response is ${bytes} bytes; the bridge truncates at ${BRIDGE_MAX_RESPONSE_BYTES}`,
  );
});

test('diagnostics snapshot carries exactly the wire keys the UI consumes', () => {
  assert.deepEqual(
    Object.keys(fixture).sort(),
    ['generatedAt', 'growth', 'preview', 'report', 'schemaVersion'],
  );
  assert.equal(fixture.schemaVersion, 1);
  assert.deepEqual(Object.keys(fixture.report).sort(), REPORT_KEYS);
});

test('growth comparison is bounded and per-scope deltas are exact totals', () => {
  const { growth } = fixture;
  assert.ok(growth, 'fixture must contain a growth comparison');
  assert.deepEqual(Object.keys(growth).sort(), GROWTH_KEYS);
  assert.ok(!Number.isNaN(Date.parse(growth.previousObservedAt)));
  assert.ok(growth.candidates.length <= MAX_GROWTH_CANDIDATES);
  assert.ok(growth.candidateCount >= growth.candidates.length);
  for (const [scope, delta] of Object.entries(growth.scopes)) {
    assert.equal(typeof scope, 'string');
    assert.match(delta.bytesDelta, /^-?\d+$/);
    assert.ok(Number.isSafeInteger(delta.filesDelta));
  }
  for (const candidate of growth.candidates) {
    assert.deepEqual(
      Object.keys(candidate).sort(),
      ['currentBytes', 'deltaBytes', 'previousBytes', 'relativePath', 'scope'],
    );
    assert.ok(BigInt(candidate.deltaBytes) > 0n);
  }
});

test('top candidates keep the fields the Sources view renders', () => {
  assert.ok(fixture.report.topCandidates.length > 0);
  for (const candidate of fixture.report.topCandidates) {
    assert.deepEqual(Object.keys(candidate).sort(), ['bytes', 'kind', 'relativePath', 'scope']);
    assert.ok(['file', 'folder'].includes(candidate.kind));
  }
});
