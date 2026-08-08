import assert from 'node:assert/strict';
import { chmod, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import {
  readGuardianClientCredentials,
  requireAttestedLifecyclePage,
  requireExecutionHealth,
  requireGuardianSecurityStatus,
  requireMonitoringPolicySnapshot,
  verifySourceSafety,
} from '../e2e/live-verifier.js';

test('live verifier accepts only bounded execution health states', () => {
  assert.deepEqual(requireExecutionHealth({ schemaVersion: 1, status: 'available' }), {
    schemaVersion: 1,
    status: 'available',
  });
  assert.deepEqual(requireExecutionHealth({
    schemaVersion: 1,
    status: 'degraded',
    reason: { code: 'execution_store_lock_held' },
  }), {
    schemaVersion: 1,
    status: 'degraded',
    reason: { code: 'execution_store_lock_held' },
  });
  assert.throws(
    () => requireExecutionHealth({
      schemaVersion: 1,
      status: 'degraded',
      reason: { code: 'execution_store_lock_held', message: '/Users/private/authorized-runs.json.lock' },
    }),
    /execution health schema/i,
  );
});

test('live verifier requires a challenge-bound signed lifecycle envelope', () => {
  const challenge = 'a'.repeat(64);
  const envelope = {
    schemaVersion: 2,
    protocol: 'disk-guardian.run-event-page.v2',
    challenge,
    executor: {
      executorId: 'guardian.local',
      journalId: 'guardian-journal-test',
      identityGeneration: 1,
      keyId: `guardian-ed25519-${'b'.repeat(32)}`,
      publicKeyFingerprint: `sha256:${'b'.repeat(64)}`,
    },
    page: { schemaVersion: 1, fromSequence: 1, headSequence: 0, events: [] },
    signature: { algorithm: 'Ed25519', value: 'A'.repeat(86) + '==' },
  };
  assert.equal(requireAttestedLifecyclePage(envelope, challenge), envelope);
  assert.throws(
    () => requireAttestedLifecyclePage({ ...envelope, challenge: 'c'.repeat(64) }, challenge),
    /attested lifecycle cursor schema/i,
  );
});

test('live verifier accepts only a revisioned four-threshold monitoring policy', () => {
  const snapshot = {
    schemaVersion: 1,
    revision: 0,
    policy: {
      warningBytes: '53687091200',
      criticalBytes: '21474836480',
      warningBasisPoints: 1000,
      criticalBasisPoints: 400,
    },
  };
  assert.equal(requireMonitoringPolicySnapshot(snapshot), snapshot);
  assert.throws(
    () => requireMonitoringPolicySnapshot({
      ...snapshot,
      policy: { ...snapshot.policy, intervalMs: 1 },
    }),
    /monitoring policy schema/i,
  );
});

test('live verifier accepts only redacted Guardian-reported security status', () => {
  const status = {
    schemaVersion: 1,
    reportedBy: 'disk-guardian',
    execution: { status: 'available' },
    personalContractsAuthority: { status: 'uninitialized' },
    executorIdentity: { status: 'active', generation: 1, executorId: 'guardian.local' },
    profileLifecycle: { status: 'uninitialized' },
  };
  assert.equal(requireGuardianSecurityStatus(status), status);
  assert.throws(
    () => requireGuardianSecurityStatus({
      ...status,
      executorIdentity: { ...status.executorIdentity, privateKeyPem: 'leak' },
    }),
    /security status schema|leaks private/i,
  );
});

test('live source gate accepts the current production source tree', async () => {
  const result = await verifySourceSafety(new URL('../src', import.meta.url).pathname);
  assert.deepEqual(result.violations, []);
});

test('live source gate rejects process, shell, privilege, and recursive deletion surfaces', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'guardian-live-source-gate-'));
  await writeFile(join(directory, 'unsafe.js'), [
    "import { spawn } from 'node:child_process';",
    "const shell = '/bin/sh';",
    "const privilege = 'sudo';",
    "const deletion = 'rm -rf';",
  ].join('\n'));
  await assert.rejects(
    verifySourceSafety(directory),
    /process execution import.*shell executable path.*privilege escalation.*recursive deletion command/,
  );
});

test('live verifier requires two distinct owner-only client credentials', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'guardian-live-credentials-'));
  const paths = {
    personalContractsTokenPath: join(directory, 'personal-contracts.ipc-token'),
    cennoTokenPath: join(directory, 'cenno.ipc-token'),
  };
  await writeFile(paths.personalContractsTokenPath, `${'a'.repeat(64)}\n`, { mode: 0o600 });
  await writeFile(paths.cennoTokenPath, `${'b'.repeat(64)}\n`, { mode: 0o600 });
  const uid = process.getuid();
  assert.deepEqual(await readGuardianClientCredentials(paths, uid), {
    personalContracts: 'a'.repeat(64),
    cenno: 'b'.repeat(64),
  });

  await writeFile(paths.cennoTokenPath, `${'a'.repeat(64)}\n`);
  await assert.rejects(
    readGuardianClientCredentials(paths, uid),
    /credentials must be distinct/i,
  );
  await writeFile(paths.cennoTokenPath, `${'b'.repeat(64)}\n`);
  await chmod(paths.cennoTokenPath, 0o644);
  await assert.rejects(
    readGuardianClientCredentials(paths, uid),
    /600/i,
  );
});
