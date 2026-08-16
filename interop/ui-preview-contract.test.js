// Contract test: pins the real cleanup-preview wire shapes (captured live from
// the Guardian service) against the service's own manifest validator. The app
// crashed on this drift once already — the service nests entryCount and
// estimatedBytes under `totals` and stamps `compiledAt`, while the app once
// read them flat and as `createdAt`.

import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

import {
  CLEANUP_PREVIEW_PROTOCOL,
  validateCleanupPreviewManifest,
} from '../src/cleanup-preview.js';

const fixture = JSON.parse(
  await readFile(new URL('./fixtures/cleanup-preview-contract.json', import.meta.url), 'utf8'),
);
const preview = fixture.getCleanupPreview;

const WIRE_KEYS = [
  'compiledAt',
  'entries',
  'generatedFrom',
  'previewDigest',
  'previewRef',
  'schemaVersion',
  'totals',
];

test('get_cleanup_preview wire response carries exactly the keys the UI consumes', () => {
  assert.deepEqual(Object.keys(preview).sort(), WIRE_KEYS);
  assert.equal(preview.schemaVersion, 1);
  assert.match(preview.previewRef, /^preview-[0-9a-f]{16}$/);
  assert.match(preview.previewDigest, /^sha256:[0-9a-f]{64}$/);
  assert.ok(!Number.isNaN(Date.parse(preview.compiledAt)));
  assert.ok(!Number.isNaN(Date.parse(preview.generatedFrom)));
});

test('preview totals are nested and self-consistent', () => {
  assert.deepEqual(Object.keys(preview.totals).sort(), ['entryCount', 'estimatedBytes']);
  assert.equal(preview.totals.entryCount, preview.entries.length);
  const sum = preview.entries.reduce((total, entry) => total + BigInt(entry.bytes), 0n);
  assert.equal(preview.totals.estimatedBytes, String(sum));
});

test('preview entries pass the service manifest validator', () => {
  // The wire response is a projection of the stored manifest; the validator
  // also requires the protocol marker that stays server-side.
  const manifest = { ...preview, protocol: CLEANUP_PREVIEW_PROTOCOL };
  assert.equal(validateCleanupPreviewManifest(manifest), manifest);
  for (const entry of preview.entries) {
    assert.ok(
      ['file', 'folder'].includes(entry.kind),
      `entry ${entry.relativePath} has unexpected kind`,
    );
    assert.equal(typeof entry.scopeId, 'string');
    assert.equal(typeof entry.relativePath, 'string');
  }
});
