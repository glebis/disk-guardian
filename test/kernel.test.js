import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, readdir, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';

import { emptyState, execute, JsonFileStore } from '../src/index.js';

const moveToTrash = promisify(execFile);

const T0 = '2026-08-07T08:00:00.000Z';
const T1 = '2026-08-07T08:01:00.000Z';
const T2 = '2026-08-07T08:02:00.000Z';
const T3 = '2026-08-07T08:03:00.000Z';
const T4 = '2026-08-07T08:04:00.000Z';

const admin = { actor: 'policy-owner', roles: ['policy-admin'], now: T0 };
const authorizer = { actor: 'gleb', roles: ['authorizer'], now: T1 };
const executorA = { actor: 'guardian-a', roles: ['executor'], now: T2 };
const executorB = { actor: 'guardian-b', roles: ['executor'], now: T2 };

const scanProfile = {
  id: 'mole.scan.safe',
  version: 1,
  adapterId: 'mole-safe-adapter',
  operation: 'scan',
  allowedRoots: ['user.caches', 'user.downloads'],
  timeoutSeconds: 300,
  cancellation: 'cooperative',
  requiresPreview: false,
  parameterSchema: {
    maxDepth: { type: 'integer', minimum: 1, maximum: 8 },
  },
};

const cleanupProfile = {
  id: 'disk-cleanup.safe',
  version: 1,
  adapterId: 'disk-cleanup-safe-adapter',
  operation: 'cleanup',
  allowedRoots: ['user.caches'],
  timeoutSeconds: 120,
  cancellation: 'cooperative',
  requiresPreview: true,
  maxEstimatedBytes: 10_000_000_000,
  parameterSchema: {
    olderThanDays: { type: 'integer', minimum: 1, maximum: 365 },
  },
};

function run(state, command, context) {
  return execute(state, command, context);
}

function allowed(state, command, context) {
  const result = run(state, command, context);
  assert.equal(result.ok, true, result.decision?.reason);
  assert.equal(result.decision.outcome, 'allow');
  return result;
}

function denied(state, command, context, reason) {
  const result = run(state, command, context);
  assert.equal(result.ok, false);
  assert.equal(result.decision.outcome, 'deny');
  if (reason) assert.match(result.decision.reason, reason);
  return result;
}

function assertOneAuditPair(before, result, commandType) {
  assert.equal(result.state.decisions.length, before.decisions.length + 1);
  assert.equal(result.state.events.length, before.events.length + 1);
  assert.equal(result.state.decisions.at(-1).commandType, commandType);
  assert.equal(result.state.events.at(-1).commandType, commandType);
  assert.equal(result.state.decisions.at(-1).outcome, result.ok ? 'allow' : 'deny');
}

function publish(state, profile = scanProfile, context = admin) {
  return allowed(state, { type: 'profile.publish', profile }, context).state;
}

function activateContract(state, contractId = 'contract-1') {
  return allowed(
    state,
    { type: 'contract.activate', contractId },
    { actor: 'contract-owner', roles: ['contract-admin'], now: T0 },
  ).state;
}

function readyState(profile = scanProfile) {
  return activateContract(publish(emptyState(), profile));
}

function issueCommand(overrides = {}, profile = scanProfile) {
  return {
    type: 'authorization.issue',
    authorizationId: 'auth-1',
    contractId: 'contract-1',
    profile: { id: profile.id, version: profile.version },
    parameters: profile.operation === 'cleanup' ? { olderThanDays: 30 } : { maxDepth: 3 },
    executorId: 'guardian-a',
    expiresAt: '2026-08-07T09:00:00.000Z',
    ...(profile.operation === 'cleanup' ? { previewRef: 'preview-42' } : {}),
    ...(profile.operation === 'cleanup' ? { estimatedBytes: 2_000_000_000 } : {}),
    ...overrides,
  };
}

function issuedState(profile = scanProfile, overrides = {}) {
  const state = readyState(profile);
  return allowed(state, issueCommand(overrides, profile), authorizer).state;
}

function claimedState() {
  const state = issuedState();
  return allowed(
    state,
    { type: 'authorization.claim', authorizationId: 'auth-1' },
    executorA,
  ).state;
}

function runningState() {
  const state = claimedState();
  return allowed(
    state,
    { type: 'authorization.start', authorizationId: 'auth-1' },
    { ...executorA, now: T3 },
  ).state;
}

test('publishes immutable, versioned, data-only capability profiles', () => {
  const initial = emptyState();
  const result = allowed(initial, { type: 'profile.publish', profile: scanProfile }, admin);

  assertOneAuditPair(initial, result, 'profile.publish');
  assert.equal(initial.profiles.length, 0, 'execute must not mutate its input state');
  assert.deepEqual(result.state.profiles, [scanProfile]);

  scanProfile.allowedRoots.push('user.trash');
  assert.deepEqual(result.state.profiles[0].allowedRoots, ['user.caches', 'user.downloads']);
  scanProfile.allowedRoots.pop();

  const changedSameVersion = { ...scanProfile, timeoutSeconds: 30 };
  const rejected = denied(
    result.state,
    { type: 'profile.publish', profile: changedSameVersion },
    { ...admin, now: T1 },
    /version|already|immutable/i,
  );
  assertOneAuditPair(result.state, rejected, 'profile.publish');
  assert.deepEqual(rejected.state.profiles, [scanProfile]);

  const v2 = { ...scanProfile, version: 2, timeoutSeconds: 180 };
  const upgraded = allowed(
    rejected.state,
    { type: 'profile.publish', profile: v2 },
    { ...admin, now: T2 },
  );
  assert.deepEqual(upgraded.state.profiles.map(({ id, version }) => ({ id, version })), [
    { id: scanProfile.id, version: 1 },
    { id: scanProfile.id, version: 2 },
  ]);
});

test('rejects executable profiles, arbitrary paths, unsafe operations, bad timeouts, and non-cooperative cancellation', () => {
  const invalidProfiles = [
    { ...scanProfile, executable: '/bin/rm' },
    { ...scanProfile, command: 'du' },
    { ...scanProfile, args: ['-rf', '/'] },
    { ...scanProfile, allowedRoots: ['/Users/gleb/Library/Caches'] },
    { ...scanProfile, allowedRoots: ['../Library'] },
    { ...scanProfile, parameterSchema: { path: { type: 'string' } } },
    { ...scanProfile, operation: 'shell' },
    { ...scanProfile, timeoutSeconds: 0 },
    { ...scanProfile, cancellation: 'kill' },
    { ...cleanupProfile, requiresPreview: false },
  ];

  let state = emptyState();
  for (const [index, profile] of invalidProfiles.entries()) {
    const result = denied(
      state,
      { type: 'profile.publish', profile },
      { ...admin, now: `2026-08-07T08:${String(index).padStart(2, '0')}:00.000Z` },
    );
    assertOneAuditPair(state, result, 'profile.publish');
    state = result.state;
  }
  assert.deepEqual(state.profiles, []);
});

test('issues a one-time authorization bound to its exact approved scope', () => {
  const state = readyState(cleanupProfile);
  const command = issueCommand({}, cleanupProfile);
  const result = allowed(state, command, authorizer);

  assertOneAuditPair(state, result, 'authorization.issue');
  assert.deepEqual(result.state.authorizations, [{
    id: 'auth-1',
    contractId: 'contract-1',
    profile: { id: cleanupProfile.id, version: 1 },
    parameters: { olderThanDays: 30 },
    executorId: 'guardian-a',
    expiresAt: '2026-08-07T09:00:00.000Z',
    previewRef: 'preview-42',
    estimatedBytes: 2_000_000_000,
    status: 'issued',
    progress: 0,
  }]);

  const duplicate = denied(
    result.state,
    command,
    { ...authorizer, now: T2 },
    /one.?time|already|authorization/i,
  );
  assert.equal(duplicate.state.authorizations.length, 1);
});

test('denies issuance without role, against inactive or wrong profile versions, with invalid parameters, after expiry, or without cleanup preview', () => {
  const cleanupReady = readyState(cleanupProfile);
  const cases = [
    [cleanupReady, issueCommand({}, cleanupProfile), { ...authorizer, roles: [] }, /role|authoriz/i],
    [cleanupReady, issueCommand({ contractId: 'contract-other' }, cleanupProfile), authorizer, /contract|active/i],
    [cleanupReady, issueCommand({ profile: { id: cleanupProfile.id, version: 2 } }, cleanupProfile), authorizer, /profile|version/i],
    [cleanupReady, issueCommand({ parameters: { olderThanDays: 0 } }, cleanupProfile), authorizer, /parameter/i],
    [cleanupReady, issueCommand({ parameters: { path: '/tmp' } }, cleanupProfile), authorizer, /parameter|path/i],
    [cleanupReady, issueCommand({ parameters: { olderThanDays: () => 30 } }, cleanupProfile), authorizer, /JSON|parameter/i],
    [cleanupReady, issueCommand({ expiresAt: T0 }, cleanupProfile), authorizer, /expir/i],
    [cleanupReady, issueCommand({ previewRef: undefined }, cleanupProfile), authorizer, /preview/i],
    [cleanupReady, issueCommand({ estimatedBytes: 20_000_000_000 }, cleanupProfile), authorizer, /estimate|limit/i],
  ];

  for (const [state, command, context, reason] of cases) {
    const result = denied(state, command, context, reason);
    assertOneAuditPair(state, result, 'authorization.issue');
    assert.equal(result.state.authorizations.length, 0);
  }
});

test('enforces issue → claim → start → monotonic progress → succeed and exact executor ownership', () => {
  let state = issuedState();

  const wrongExecutor = denied(
    state,
    { type: 'authorization.claim', authorizationId: 'auth-1' },
    executorB,
    /executor|owner/i,
  );
  assertOneAuditPair(state, wrongExecutor, 'authorization.claim');
  state = wrongExecutor.state;

  const claim = allowed(
    state,
    { type: 'authorization.claim', authorizationId: 'auth-1' },
    executorA,
  );
  assert.equal(claim.state.authorizations[0].status, 'claimed');
  state = claim.state;

  const secondClaim = denied(
    state,
    { type: 'authorization.claim', authorizationId: 'auth-1' },
    { ...executorA, now: T3 },
    /claim|state|already/i,
  );
  assert.equal(secondClaim.state.authorizations[0].status, 'claimed');
  state = secondClaim.state;

  const start = allowed(
    state,
    { type: 'authorization.start', authorizationId: 'auth-1' },
    { ...executorA, now: T3 },
  );
  assert.equal(start.state.authorizations[0].status, 'running');
  state = start.state;

  const progressed = allowed(
    state,
    { type: 'authorization.progress', authorizationId: 'auth-1', progress: 40 },
    { ...executorA, now: T4 },
  );
  assert.equal(progressed.state.authorizations[0].progress, 40);

  const regressed = denied(
    progressed.state,
    { type: 'authorization.progress', authorizationId: 'auth-1', progress: 39 },
    { ...executorA, now: '2026-08-07T08:05:00.000Z' },
    /monotonic|progress/i,
  );
  assert.equal(regressed.state.authorizations[0].progress, 40);

  const success = allowed(
    regressed.state,
    {
      type: 'authorization.succeed',
      authorizationId: 'auth-1',
      result: { reclaimedBytes: 2048 },
    },
    { ...executorA, now: '2026-08-07T08:06:00.000Z' },
  );
  assert.equal(success.state.authorizations[0].status, 'succeeded');
  assert.deepEqual(success.state.authorizations[0].result, { reclaimedBytes: 2048 });

  const afterTerminal = denied(
    success.state,
    { type: 'authorization.cancel', authorizationId: 'auth-1', reason: 'too late' },
    { ...executorA, now: '2026-08-07T08:07:00.000Z' },
    /terminal|state/i,
  );
  assert.equal(afterTerminal.state.authorizations[0].status, 'succeeded');
  assert.deepEqual(afterTerminal.state.authorizations[0].result, { reclaimedBytes: 2048 });
});

test('supports cancellation or failure only while running and explicit expiry only before start', () => {
  const running = runningState();
  const cancelled = allowed(
    running,
    { type: 'authorization.cancel', authorizationId: 'auth-1', reason: 'user requested' },
    { ...executorA, now: T4 },
  );
  assert.equal(cancelled.state.authorizations[0].status, 'cancelled');
  assert.equal(cancelled.state.authorizations[0].reason, 'user requested');

  const failed = allowed(
    runningState(),
    { type: 'authorization.fail', authorizationId: 'auth-1', reason: 'adapter error' },
    { ...executorA, now: T4 },
  );
  assert.equal(failed.state.authorizations[0].status, 'failed');

  const issued = issuedState(scanProfile, { expiresAt: T2 });
  const expired = allowed(
    issued,
    { type: 'authorization.expire', authorizationId: 'auth-1' },
    { actor: 'guardian-a', roles: ['executor'], now: T3 },
  );
  assert.equal(expired.state.authorizations[0].status, 'expired');

  const cannotExpireRunning = denied(
    running,
    { type: 'authorization.expire', authorizationId: 'auth-1' },
    { ...executorA, now: T4 },
    /start|running|state/i,
  );
  assert.equal(cannotExpireRunning.state.authorizations[0].status, 'running');
});

test('denies and audits unknown commands, and requires an explicit deterministic ISO clock', () => {
  const state = emptyState();
  const unknown = denied(
    state,
    { type: 'runner.shell', command: 'rm -rf /' },
    admin,
    /unknown|unsupported/i,
  );
  assertOneAuditPair(state, unknown, 'runner.shell');

  for (const context of [
    { actor: 'x', roles: [] },
    { actor: 'x', roles: [], now: 'now' },
    { actor: 'x', roles: [], now: new Date(T0) },
  ]) {
    assert.throws(
      () => execute(emptyState(), { type: 'unknown' }, context),
      /ISO|clock|now/i,
    );
  }
});

test('JsonFileStore atomically persists complete snapshots', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'disk-guardian-'));
  t.after(() => moveToTrash('/usr/bin/trash', [directory]));
  const path = join(directory, 'state.json');
  const store = new JsonFileStore(path);
  const state = readyState();

  await store.save(state);

  assert.deepEqual(await store.load(), state);
  assert.deepEqual(JSON.parse(await readFile(path, 'utf8')), state);
  assert.equal((await stat(path)).mode & 0o777, 0o600);
  assert.deepEqual(await readdir(directory), ['state.json'], 'temporary files must not remain');

  const reopened = new JsonFileStore(path);
  assert.deepEqual(await reopened.load(), state);
});

test('JsonFileStore serializes concurrent commands so an authorization can be claimed only once', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'disk-guardian-'));
  t.after(() => moveToTrash('/usr/bin/trash', [directory]));
  const path = join(directory, 'state.json');
  const store = new JsonFileStore(path);
  await store.save(issuedState());

  const [a, b] = await Promise.all([
    store.execute(
      { type: 'authorization.claim', authorizationId: 'auth-1' },
      executorA,
    ),
    store.execute(
      { type: 'authorization.claim', authorizationId: 'auth-1' },
      executorB,
    ),
  ]);

  assert.equal([a, b].filter((result) => result.ok).length, 1);
  assert.equal([a, b].filter((result) => !result.ok).length, 1);
  const persisted = await store.load();
  assert.equal(persisted.authorizations[0].status, 'claimed');
  assert.equal(persisted.authorizations[0].executorId, 'guardian-a');
  assert.equal(persisted.decisions.at(-2).outcome, 'allow');
  assert.equal(persisted.decisions.at(-1).outcome, 'deny');
  assert.equal(persisted.events.length, persisted.decisions.length);
});

test('JsonFileStore coordinates separate instances for the same state file', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'disk-guardian-shared-'));
  t.after(() => moveToTrash('/usr/bin/trash', [directory]));
  const path = join(directory, 'state.json');
  const first = new JsonFileStore(path);
  const second = new JsonFileStore(path);
  await first.save(issuedState());

  const [a, b] = await Promise.all([
    first.execute({ type: 'authorization.claim', authorizationId: 'auth-1' }, executorA),
    second.execute({ type: 'authorization.claim', authorizationId: 'auth-1' }, executorB),
  ]);

  assert.equal([a, b].filter(({ ok }) => ok).length, 1);
  assert.equal((await first.load()).authorizations[0].status, 'claimed');
});

test('rejects non-finite or fractional progress without corrupting state', () => {
  const state = runningState();
  for (const progress of [Number.NaN, Number.POSITIVE_INFINITY, 0.5]) {
    const result = denied(
      state,
      { type: 'authorization.progress', authorizationId: 'auth-1', progress },
      { ...executorA, now: T4 },
      /progress|finite|integer/i,
    );
    assert.equal(result.state.authorizations[0].progress, 0);
  }
});

test('rejects invalid identifiers, calendar instants, reasons, roots, and adapters', () => {
  const ready = readyState();
  const badExpiry = denied(
    ready,
    issueCommand({ expiresAt: '2026-99-07T09:00:00.000Z' }),
    authorizer,
    /expir|ISO|instant/i,
  );
  assert.equal(badExpiry.state.authorizations.length, 0);

  const emptyId = denied(
    ready,
    issueCommand({ authorizationId: '' }),
    authorizer,
    /authorization.*id/i,
  );
  assert.equal(emptyId.state.authorizations.length, 0);

  for (const profile of [
    { ...scanProfile, allowedRoots: ['user.secrets'] },
    { ...scanProfile, adapterId: 'arbitrary-adapter' },
  ]) {
    denied(emptyState(), { type: 'profile.publish', profile }, admin, /root|adapter|allow/i);
  }

  for (const reason of [undefined, { message: 'no' }, 'x'.repeat(1025)]) {
    const result = denied(
      runningState(),
      { type: 'authorization.cancel', authorizationId: 'auth-1', reason },
      { ...executorA, now: T4 },
      /reason/i,
    );
    assert.equal(result.state.authorizations[0].status, 'running');
  }
});

test('audit events link decisions to authorization state transitions', () => {
  const issued = issuedState();
  const result = allowed(
    issued,
    { type: 'authorization.claim', authorizationId: 'auth-1' },
    executorA,
  );
  const decision = result.state.decisions.at(-1);
  const event = result.state.events.at(-1);
  assert.match(decision.id, /^decision-/);
  assert.match(event.id, /^event-/);
  assert.equal(event.decisionId, decision.id);
  assert.equal(event.authorizationId, 'auth-1');
  assert.equal(event.previousStatus, 'issued');
  assert.equal(event.nextStatus, 'claimed');
});

test('JsonFileStore rejects malformed snapshots on save and load', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'disk-guardian-invalid-'));
  t.after(() => moveToTrash('/usr/bin/trash', [directory]));
  const path = join(directory, 'state.json');
  const store = new JsonFileStore(path);

  await assert.rejects(() => store.save({}), /state|schema/i);
  await writeFile(path, '{"profiles":"forged"}\n', { mode: 0o600 });
  await assert.rejects(() => store.load(), /state|schema/i);
});
