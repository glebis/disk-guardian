import assert from 'node:assert/strict';
import { execFile as execFileCallback } from 'node:child_process';
import { chmod, mkdir, mkdtemp, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:net';
import test from 'node:test';
import { promisify } from 'node:util';

import {
  GuardianStatusServer,
  RUN_EVENT_GENESIS_DIGEST,
  ensureIpcToken,
  probeGuardianSocket,
  requestGuardianStatus,
  resolveGuardianPaths,
} from '../src/index.js';

const execFile = promisify(execFileCallback);

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'disk-guardian-ipc-'));
  t.after(() => execFile('/usr/bin/trash', [root]));
  const paths = resolveGuardianPaths({ homeDirectory: root, dataDirectory: join(root, 'data') });
  await mkdir(paths.dataDirectory, { mode: 0o700 });
  const status = {
    schemaVersion: 1,
    generatedAt: '2026-08-08T10:00:00.000Z',
    sample: { availableBytes: '123', totalBytes: '1000' },
    evaluation: { severity: 'warning' },
  };
  const diagnosticStatus = {
    schemaVersion: 1,
    generatedAt: '2026-08-08T09:00:00.000Z',
    report: {
      schemaVersion: 1,
      observedAt: '2026-08-08T09:00:00.000Z',
      totals: { files: 2, folders: 1, bytes: '50' },
      scopes: [],
      partial: false,
      limitsHit: [],
      errors: [],
      topCandidates: [
        { scope: 'user.downloads', kind: 'file', relativePath: 'large.bin', bytes: '40' },
      ],
      observations: Array.from({ length: 100 }, (_, index) => ({ relativePath: `${index}.bin` })),
    },
    growth: null,
    preview: { previewRef: 'sha256:test' },
  };
  await writeFile(paths.statusPath, JSON.stringify(status), { mode: 0o600 });
  await writeFile(paths.diagnosticStatusPath, JSON.stringify(diagnosticStatus), { mode: 0o600 });
  return { paths, status };
}

test('Guardian IPC uses distinct owner-only client credentials and exposes Cenno status methods', async (t) => {
  const { paths, status } = await fixture(t);
  const personalContractsToken = await ensureIpcToken(paths.personalContractsTokenPath);
  const cennoToken = await ensureIpcToken(paths.cennoTokenPath);
  assert.match(personalContractsToken, /^[a-f0-9]{64}$/);
  assert.match(cennoToken, /^[a-f0-9]{64}$/);
  assert.notEqual(personalContractsToken, cennoToken);
  assert.equal((await stat(paths.personalContractsTokenPath)).mode & 0o777, 0o600);
  assert.equal((await stat(paths.cennoTokenPath)).mode & 0o777, 0o600);

  const server = new GuardianStatusServer(paths);
  await server.start();
  t.after(() => server.stop());
  assert.equal((await stat(paths.socketPath)).mode & 0o777, 0o600);
  await assert.rejects(
    () => new GuardianStatusServer(paths).start(),
    /already running/i,
  );

  const current = await requestGuardianStatus({
    socketPath: paths.socketPath,
    token: cennoToken,
    type: 'get_status',
    requestId: 'request-1',
  });
  assert.deepEqual(current.data, status);

  const diagnostics = await requestGuardianStatus({
    socketPath: paths.socketPath,
    token: cennoToken,
    type: 'get_diagnostics',
    requestId: 'request-2',
  });
  assert.equal(diagnostics.data.report.totals.bytes, '50');
  assert.equal('observations' in diagnostics.data.report, false);
  assert.equal(diagnostics.data.report.topCandidates.length, 1);
});

test('degraded execution stays visible while status and diagnostics remain available', async (t) => {
  const { paths, status } = await fixture(t);
  const personalContractsToken = await ensureIpcToken(paths.personalContractsTokenPath);
  const cennoToken = await ensureIpcToken(paths.cennoTokenPath);
  const executionHealth = {
    schemaVersion: 1,
    status: 'degraded',
    reason: { code: 'execution_store_lock_held' },
  };
  const server = new GuardianStatusServer({ ...paths, executionHealth });
  await server.start();
  t.after(() => server.stop());

  const current = await requestGuardianStatus({
    socketPath: paths.socketPath,
    token: cennoToken,
    type: 'get_status',
    requestId: 'degraded-status',
  });
  assert.deepEqual(current.data, { ...status, execution: executionHealth });
  const diagnostics = await requestGuardianStatus({
    socketPath: paths.socketPath,
    token: cennoToken,
    type: 'get_diagnostics',
    requestId: 'degraded-diagnostics',
  });
  assert.equal(diagnostics.data.report.schemaVersion, 1);

  const cennoBlocked = [
    ['get_runs', {}],
    ['start_scan', { authorizationId: 'authorization-degraded' }],
    ['cancel_run', { authorizationId: 'authorization-degraded' }],
  ];
  for (const [type, fields] of cennoBlocked) {
    await assert.rejects(() => requestGuardianStatus({
      socketPath: paths.socketPath,
      token: cennoToken,
      type,
      requestId: `degraded-${type}`,
      ...fields,
    }), (error) => error.code === 'execution_degraded');
  }
  for (const [type, fields] of [
    ['import_profile_lifecycle', { manifest: {} }],
    ['import_authorization', { receipt: {} }],
    ['get_run_events', {
      afterSequence: 0,
      afterDigest: RUN_EVENT_GENESIS_DIGEST,
      limit: 1,
      challenge: 'a'.repeat(64),
    }],
  ]) {
    await assert.rejects(() => requestGuardianStatus({
      socketPath: paths.socketPath,
      token: personalContractsToken,
      type,
      requestId: `degraded-${type}`,
      ...fields,
    }), (error) => error.code === 'execution_degraded');
  }
});

test('Cenno can read independently redacted security status and Personal Contracts cannot', async (t) => {
  const { paths } = await fixture(t);
  const personalContractsToken = await ensureIpcToken(paths.personalContractsTokenPath);
  const cennoToken = await ensureIpcToken(paths.cennoTokenPath);
  const securityStatus = {
    schemaVersion: 1,
    reportedBy: 'disk-guardian',
    execution: { status: 'available' },
    personalContractsAuthority: { status: 'uninitialized' },
    executorIdentity: { status: 'uninitialized' },
    profileLifecycle: { status: 'uninitialized' },
  };
  const calls = [];
  const server = new GuardianStatusServer({
    ...paths,
    securityStatusReader: async (options) => {
      calls.push(options);
      return securityStatus;
    },
  });
  await server.start();
  t.after(() => server.stop());

  const response = await requestGuardianStatus({
    socketPath: paths.socketPath,
    token: cennoToken,
    type: 'get_security_status',
    requestId: 'security-status-1',
  });
  assert.deepEqual(response.data, securityStatus);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].paths.authorityTrustPath, paths.authorityTrustPath);

  await assert.rejects(() => requestGuardianStatus({
    socketPath: paths.socketPath,
    token: personalContractsToken,
    type: 'get_security_status',
    requestId: 'security-status-pc',
  }), (error) => error.code === 'authorization_failed');
});

test('security status failures are redacted at the IPC boundary', async (t) => {
  const { paths } = await fixture(t);
  const cennoToken = await ensureIpcToken(paths.cennoTokenPath);
  await ensureIpcToken(paths.personalContractsTokenPath);
  const server = new GuardianStatusServer({
    ...paths,
    securityStatusReader: async () => {
      throw new Error('/Users/alice/private trust parser failed');
    },
  });
  await server.start();
  t.after(() => server.stop());

  await assert.rejects(() => requestGuardianStatus({
    socketPath: paths.socketPath,
    token: cennoToken,
    type: 'get_security_status',
    requestId: 'security-status-error',
  }), (error) => error.code === 'security_status_unavailable'
    && error.message === 'security status is unavailable');
});

test('Guardian IPC routes only typed signed-authorization and scan lifecycle messages', async (t) => {
  const { paths } = await fixture(t);
  const personalContractsToken = await ensureIpcToken(paths.personalContractsTokenPath);
  const cennoToken = await ensureIpcToken(paths.cennoTokenPath);
  const calls = [];
  const executionController = {
    getRuns: async () => ({ schemaVersion: 1, runs: [], events: [] }),
    getRunEvents: async (cursor) => ({ schemaVersion: 1, ...cursor, events: [] }),
    importReceipt: async (receipt) => {
      calls.push(['import', receipt]);
      return { authorizationId: receipt.authorization.id };
    },
    startScan: async (authorizationId) => {
      calls.push(['start', authorizationId]);
      return { authorizationId, status: 'running' };
    },
    cancelRun: async (authorizationId) => {
      calls.push(['cancel', authorizationId]);
      return { authorizationId, status: 'cancelled' };
    },
  };
  const server = new GuardianStatusServer({ ...paths, executionController });
  await server.start();
  t.after(() => server.stop());
  const receipt = { authorization: { id: 'authorization-ipc' } };

  const imported = await requestGuardianStatus({
    socketPath: paths.socketPath,
    token: personalContractsToken,
    type: 'import_authorization',
    requestId: 'import-1',
    receipt,
  });
  assert.equal(imported.data.authorizationId, 'authorization-ipc');
  const started = await requestGuardianStatus({
    socketPath: paths.socketPath,
    token: cennoToken,
    type: 'start_scan',
    requestId: 'start-1',
    authorizationId: 'authorization-ipc',
  });
  assert.equal(started.data.status, 'running');
  const runs = await requestGuardianStatus({
    socketPath: paths.socketPath,
    token: cennoToken,
    type: 'get_runs',
    requestId: 'runs-1',
  });
  assert.deepEqual(runs.data.runs, []);
  const eventPage = await requestGuardianStatus({
    socketPath: paths.socketPath,
    token: personalContractsToken,
    type: 'get_run_events',
    requestId: 'events-1',
    afterSequence: 0,
    afterDigest: RUN_EVENT_GENESIS_DIGEST,
    limit: 100,
    challenge: 'a'.repeat(64),
  });
  assert.equal(eventPage.data.afterSequence, 0);
  const cancelled = await requestGuardianStatus({
    socketPath: paths.socketPath,
    token: cennoToken,
    type: 'cancel_run',
    requestId: 'cancel-1',
    authorizationId: 'authorization-ipc',
  });
  assert.equal(cancelled.data.status, 'cancelled');
  assert.deepEqual(calls, [
    ['import', receipt],
    ['start', 'authorization-ipc'],
    ['cancel', 'authorization-ipc'],
  ]);

  await assert.rejects(() => requestGuardianStatus({
    socketPath: paths.socketPath,
    token: cennoToken,
    type: 'start_scan',
    requestId: 'start-extra',
    authorizationId: 'authorization-ipc',
    path: '/tmp',
  }), /unsupported request field/i);
  await assert.rejects(() => requestGuardianStatus({
    socketPath: paths.socketPath,
    token: cennoToken,
    type: 'cleanup',
    requestId: 'cleanup-disabled',
  }), /unsupported request type/i);
});

test('Guardian IPC enforces the complete principal-to-method permission matrix', async (t) => {
  const { paths } = await fixture(t);
  const personalContractsToken = await ensureIpcToken(paths.personalContractsTokenPath);
  const cennoToken = await ensureIpcToken(paths.cennoTokenPath);
  const executionController = {
    getRuns: async () => ({ schemaVersion: 1, sequence: 0, runs: [], events: [] }),
    getRunEvents: async () => ({ schemaVersion: 1, events: [] }),
    importReceipt: async () => ({ authorizationId: 'authorization-matrix' }),
    startScan: async (authorizationId) => ({ authorizationId }),
    cancelRun: async (authorizationId) => ({ authorizationId }),
  };
  const monitoringPolicyStore = {
    load: async () => ({
      schemaVersion: 1,
      revision: 7,
      policy: {
        warningBytes: '53687091200',
        criticalBytes: '21474836480',
        warningBasisPoints: 1000,
        criticalBasisPoints: 400,
      },
    }),
    update: async ({ expectedRevision, policy }) => ({
      schemaVersion: 1,
      revision: expectedRevision + 1,
      policy,
    }),
  };
  const server = new GuardianStatusServer({ ...paths, executionController, monitoringPolicyStore });
  await server.start();
  t.after(() => server.stop());
  const request = (token, type, fields = {}) => requestGuardianStatus({
    socketPath: paths.socketPath,
    token,
    type,
    requestId: `${type}-${crypto.randomUUID()}`,
    ...fields,
  });

  await request(personalContractsToken, 'import_authorization', { receipt: {} });
  await assert.rejects(request(personalContractsToken, 'get_runs'), /not authorized/i);
  await request(personalContractsToken, 'get_run_events', {
    afterSequence: 0,
    afterDigest: RUN_EVENT_GENESIS_DIGEST,
    limit: 100,
    challenge: 'b'.repeat(64),
  });
  for (const type of ['get_status', 'get_diagnostics', 'start_scan', 'cancel_run']) {
    await assert.rejects(
      request(personalContractsToken, type, { authorizationId: 'authorization-matrix' }),
      /not authorized/i,
    );
  }
  await assert.rejects(
    request(personalContractsToken, 'get_monitoring_policy'),
    /not authorized/i,
  );
  await assert.rejects(
    request(personalContractsToken, 'update_monitoring_policy', {
      expectedRevision: 7,
      policy: {
        warningBytes: '60000000000',
        criticalBytes: '30000000000',
        warningBasisPoints: 1200,
        criticalBasisPoints: 600,
      },
    }),
    /not authorized/i,
  );

  for (const type of ['get_status', 'get_diagnostics', 'get_runs', 'get_monitoring_policy']) {
    await request(cennoToken, type);
  }
  const updatedPolicy = await request(cennoToken, 'update_monitoring_policy', {
    expectedRevision: 7,
    policy: {
      warningBytes: '60000000000',
      criticalBytes: '30000000000',
      warningBasisPoints: 1200,
      criticalBasisPoints: 600,
    },
  });
  assert.equal(updatedPolicy.data.revision, 8);
  await request(cennoToken, 'start_scan', { authorizationId: 'authorization-matrix' });
  await request(cennoToken, 'cancel_run', { authorizationId: 'authorization-matrix' });
  await assert.rejects(
    request(cennoToken, 'import_authorization', { receipt: {} }),
    /not authorized/i,
  );
  await assert.rejects(
    request(cennoToken, 'get_run_events', {
      afterSequence: 0,
      afterDigest: RUN_EVENT_GENESIS_DIGEST,
      limit: 100,
    }),
    /not authorized/i,
  );
  await assert.rejects(request(cennoToken, 'health'), /unsupported request type/i);
});

test('Cenno policy IPC has an exact request schema and returns the revisioned Guardian snapshot', async (t) => {
  const { paths } = await fixture(t);
  const token = await ensureIpcToken(paths.cennoTokenPath);
  const calls = [];
  const snapshot = {
    schemaVersion: 1,
    revision: 3,
    policy: {
      warningBytes: '50000000000',
      criticalBytes: '20000000000',
      warningBasisPoints: 1000,
      criticalBasisPoints: 400,
    },
  };
  const monitoringPolicyStore = {
    load: async () => snapshot,
    update: async (request) => {
      calls.push(request);
      return { ...snapshot, revision: 4, policy: request.policy };
    },
  };
  const server = new GuardianStatusServer({ ...paths, monitoringPolicyStore });
  await server.start();
  t.after(() => server.stop());

  const current = await requestGuardianStatus({
    socketPath: paths.socketPath,
    token,
    type: 'get_monitoring_policy',
    requestId: 'policy-get',
  });
  assert.deepEqual(current.data, snapshot);

  const policy = { ...snapshot.policy, warningBytes: '60000000000' };
  const updated = await requestGuardianStatus({
    socketPath: paths.socketPath,
    token,
    type: 'update_monitoring_policy',
    requestId: 'policy-update',
    expectedRevision: 3,
    policy,
  });
  assert.deepEqual(calls, [{ expectedRevision: 3, policy }]);
  assert.deepEqual(updated.data, { ...snapshot, revision: 4, policy });

  for (const extra of [
    { path: '/' },
    { target: 'other' },
    { interval: 1 },
    { retention: 1 },
    { trend: true },
    { cleanup: true },
  ]) {
    await assert.rejects(() => requestGuardianStatus({
      socketPath: paths.socketPath,
      token,
      type: 'update_monitoring_policy',
      requestId: `policy-extra-${Object.keys(extra)[0]}`,
      expectedRevision: 3,
      policy,
      ...extra,
    }), /unsupported request field/i);
  }
});

test('policy revision conflicts surface the revision_conflict wire code', async (t) => {
  const { paths } = await fixture(t);
  const token = await ensureIpcToken(paths.cennoTokenPath);
  const monitoringPolicyStore = {
    load: async () => {
      throw new Error('unused');
    },
    update: async () => {
      throw Object.assign(
        new Error('monitoring policy revision conflict: expected 3, current 5'),
        { code: 'revision_conflict' },
      );
    },
  };
  const server = new GuardianStatusServer({ ...paths, monitoringPolicyStore });
  await server.start();
  t.after(() => server.stop());

  await assert.rejects(
    () => requestGuardianStatus({
      socketPath: paths.socketPath,
      token,
      type: 'update_monitoring_policy',
      requestId: 'policy-conflict',
      expectedRevision: 3,
      policy: {
        warningBytes: '50000000000',
        criticalBytes: '20000000000',
        warningBasisPoints: 1000,
        criticalBasisPoints: 400,
      },
    }),
    (error) => error.code === 'revision_conflict' && /revision conflict/.test(error.message),
  );
});

test('Guardian IPC refuses duplicate client credentials', async (t) => {
  const { paths } = await fixture(t);
  const duplicate = `${'a'.repeat(64)}\n`;
  await writeFile(paths.personalContractsTokenPath, duplicate, { mode: 0o600 });
  await writeFile(paths.cennoTokenPath, duplicate, { mode: 0o600 });
  await assert.rejects(
    () => new GuardianStatusServer(paths).start(),
    /credentials must be distinct/i,
  );
});

test('Guardian IPC refuses a guardian-app credential that duplicates another principal', async (t) => {
  const { paths } = await fixture(t);
  const duplicate = `${'c'.repeat(64)}\n`;
  await writeFile(paths.cennoTokenPath, duplicate, { mode: 0o600 });
  await writeFile(paths.guardianAppTokenPath, duplicate, { mode: 0o600 });
  await assert.rejects(
    () => new GuardianStatusServer(paths).start(),
    /credentials must be distinct/i,
  );
});

test('guardian-app holds the Cenno status and execution methods and nothing more', async (t) => {
  const { paths, status } = await fixture(t);
  const guardianAppToken = await ensureIpcToken(paths.guardianAppTokenPath);
  assert.match(guardianAppToken, /^[a-f0-9]{64}$/);
  assert.equal((await stat(paths.guardianAppTokenPath)).mode & 0o777, 0o600);
  assert.notEqual(guardianAppToken, await ensureIpcToken(paths.cennoTokenPath));
  const executionController = {
    startScan: async (authorizationId) => ({ runId: 'run-1', authorizationId }),
    importReceipt: async () => ({ imported: true }),
  };
  const server = new GuardianStatusServer({ ...paths, executionController });
  await server.start();
  t.after(() => server.stop());

  const current = await requestGuardianStatus({
    socketPath: paths.socketPath,
    token: guardianAppToken,
    type: 'get_status',
    requestId: 'guardian-app-status',
  });
  assert.deepEqual(current.data, status);

  const started = await requestGuardianStatus({
    socketPath: paths.socketPath,
    token: guardianAppToken,
    type: 'start_scan',
    requestId: 'guardian-app-scan',
    authorizationId: 'authorization-1',
  });
  assert.deepEqual(started.data, { runId: 'run-1', authorizationId: 'authorization-1' });

  await assert.rejects(() => requestGuardianStatus({
    socketPath: paths.socketPath,
    token: guardianAppToken,
    type: 'import_authorization',
    requestId: 'guardian-app-import',
    receipt: {},
  }), /not authorized/i);
});

test('Guardian IPC credential reads reject symbolic-link substitution', async (t) => {
  const { paths } = await fixture(t);
  const target = join(paths.dataDirectory, 'attacker-token');
  await writeFile(target, `${'a'.repeat(64)}\n`, { mode: 0o600 });
  await symlink(target, paths.cennoTokenPath);
  await assert.rejects(
    ensureIpcToken(paths.cennoTokenPath),
    /symbolic|ELOOP|too many symbolic links/i,
  );
});

test('Guardian IPC liveness probe detects active and absent sockets without application methods', async (t) => {
  const { paths } = await fixture(t);
  assert.equal(await probeGuardianSocket({ socketPath: paths.socketPath }), false);
  const server = createServer((socket) => socket.end());
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(paths.socketPath, resolve);
  });
  t.after(() => new Promise((resolve) => server.close(resolve)));
  assert.equal(await probeGuardianSocket({ socketPath: paths.socketPath }), true);
});

test('status IPC rejects unauthenticated, malformed, privileged, and oversized requests', async (t) => {
  const { paths } = await fixture(t);
  const token = await ensureIpcToken(paths.cennoTokenPath);
  const server = new GuardianStatusServer({ ...paths, maxRequestBytes: 256 });
  await server.start();
  t.after(() => server.stop());

  await assert.rejects(() => requestGuardianStatus({
    socketPath: paths.socketPath,
    token: '0'.repeat(64),
    type: 'get_status',
    requestId: 'bad-token',
  }), /authentication failed/i);
  await assert.rejects(() => requestGuardianStatus({
    socketPath: paths.socketPath,
    token,
    type: 'cleanup',
    requestId: 'bad-method',
  }), /unsupported request type/i);
  await assert.rejects(() => requestGuardianStatus({
    socketPath: paths.socketPath,
    token,
    type: 'get_status',
    requestId: 'extra-fields',
    extra: { role: 'admin', path: '/tmp' },
  }), /unsupported request field/i);
  await assert.rejects(() => requestGuardianStatus({
    socketPath: paths.socketPath,
    token,
    type: 'get_status',
    requestId: 'x'.repeat(400),
  }), /too large|requestId/i);

  await chmod(paths.cennoTokenPath, 0o644);
  await assert.rejects(() => ensureIpcToken(paths.cennoTokenPath), /0600|permissions/i);
});
