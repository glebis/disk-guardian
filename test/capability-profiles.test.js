import assert from 'node:assert/strict';
import test from 'node:test';

import {
  getCapabilityProfile,
  validateCapabilityParameters,
} from '../src/capability-profiles.js';

test('compiled profiles select fixed direct adapters and deterministic scope', () => {
  const scan = getCapabilityProfile('guardian.scan.safe', 1);
  const cleanup = getCapabilityProfile('guardian.cleanup.safe', 1);

  assert.equal(scan.adapterId, 'guardian-safe-diagnostics');
  assert.equal(scan.operation, 'scan');
  assert.equal(scan.requiresPreview, false);
  assert.match(scan.digest, /^sha256:[0-9a-f]{64}$/);
  assert.equal(cleanup.adapterId, 'disk-cleanup-safe-adapter');
  assert.equal(cleanup.operation, 'cleanup');
  assert.equal(cleanup.requiresPreview, true);
  assert.equal(cleanup.maxEstimatedBytes, '100000000000');
  assert.match(cleanup.digest, /^sha256:[0-9a-f]{64}$/);
  assert.equal(JSON.stringify([scan, cleanup]).includes('command'), false);
  assert.equal(JSON.stringify([scan, cleanup]).includes('executable'), false);
});

test('compiled profile parameters reject omitted, extra, and unbounded values', () => {
  const scan = getCapabilityProfile('guardian.scan.safe', 1);
  const valid = {
    maxFiles: 1000,
    maxDepth: 8,
    maxDurationMs: 10000,
    topLimit: 20,
  };
  assert.equal(validateCapabilityParameters(scan, valid), null);
  assert.equal(validateCapabilityParameters(scan, { ...valid, path: '/tmp' }), 'parameters_invalid');
  assert.equal(validateCapabilityParameters(scan, { ...valid, maxDepth: 21 }), 'parameters_invalid');
  assert.equal(validateCapabilityParameters(scan, { maxFiles: 1000 }), 'parameters_invalid');
});
