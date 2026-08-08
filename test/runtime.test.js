import assert from 'node:assert/strict';
import { execFile as execFileCallback } from 'node:child_process';
import { mkdtemp, readFile, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';

import {
  createDefaultConfig,
  emptyState,
  execute,
  loadOrCreateConfig,
  resolveGuardianPaths,
  runGuardianOnce,
  runGuardianService,
  sampleFromStatfs,
} from '../src/index.js';

const execFile = promisify(execFileCallback);
const T0 = '2026-08-08T08:00:00.000Z';
const T1 = '2026-08-08T08:05:00.000Z';

async function temporaryDirectory(t) {
  const directory = await mkdtemp(join(tmpdir(), 'disk-guardian-runtime-'));
  t.after(() => execFile('/usr/bin/trash', [directory]));
  return directory;
}

function fakeStats(availableBlocks = 20n) {
  return {
    bsize: 1_000_000_000n,
    blocks: 500n,
    bavail: availableBlocks,
    bfree: availableBlocks,
  };
}

test('strict clocks reject calendar-normalized dates', () => {
  assert.throws(
    () => sampleFromStatfs(fakeStats(), {
      targetId: 'user.home-volume',
      observedAt: '2026-02-31T08:00:00.000Z',
    }),
    /ISO|instant/i,
  );
  assert.throws(
    () => execute(emptyState(), { type: 'unknown' }, {
      actor: 'owner',
      roles: [],
      now: '2026-02-31T08:00:00.000Z',
    }),
    /ISO|clock/i,
  );
});

test('creates owner-only operational config and runs a durable live cycle', async (t) => {
  const dataDirectory = await temporaryDirectory(t);
  const homeDirectory = '/Users/example';
  const paths = resolveGuardianPaths({ homeDirectory, dataDirectory });
  assert.equal(paths.personalContractsTokenPath, join(dataDirectory, 'personal-contracts.ipc-token'));
  assert.equal(paths.cennoTokenPath, join(dataDirectory, 'cenno.ipc-token'));
  assert.equal(paths.guardianAppTokenPath, join(dataDirectory, 'guardian-app.ipc-token'));
  assert.equal(paths.authorityTrustPath, join(dataDirectory, 'authority-trust.json'));
  assert.equal(
    paths.personalContractsAuthorityPublicKeyPath,
    join(homeDirectory, 'Library', 'Application Support', 'app.personal-contracts', 'authority', 'execution-authority-public.pem'),
  );
  assert.equal('tokenPath' in paths, false);
  const config = await loadOrCreateConfig({ paths, homeDirectory });

  assert.deepEqual(config, createDefaultConfig({ homeDirectory }));
  assert.equal((await stat(dataDirectory)).mode & 0o777, 0o700);
  assert.equal((await stat(paths.configPath)).mode & 0o777, 0o600);

  const status = await runGuardianOnce({
    config,
    paths,
    now: T0,
    statfs: async () => fakeStats(),
  });
  assert.equal(status.evaluation.severity, 'critical');
  assert.deepEqual(JSON.parse(await readFile(paths.statusPath, 'utf8')), status);
  assert.equal((await readFile(paths.sampleLogPath, 'utf8')).trim().split('\n').length, 1);
});

test('service runs sequential cycles, persists history, and stops on abort', async (t) => {
  const dataDirectory = await temporaryDirectory(t);
  const paths = resolveGuardianPaths({ homeDirectory: '/Users/example', dataDirectory });
  const config = {
    ...createDefaultConfig({ homeDirectory: '/Users/example' }),
    intervalMs: 1_000,
  };
  const controller = new AbortController();
  const times = [T0, T1];
  const statuses = [];
  let samples = 0;

  const result = await runGuardianService({
    config,
    paths,
    signal: controller.signal,
    clock: () => times[samples],
    statfs: async () => fakeStats(20n - BigInt(samples++)),
    onStatus: (status) => statuses.push(status),
    onError: (error) => assert.fail(error),
    wait: async () => {
      if (statuses.length === 2) controller.abort();
    },
  });

  assert.deepEqual(result, { cycles: 2, stopped: true });
  assert.equal(statuses.length, 2);
  assert.equal((await readFile(paths.sampleLogPath, 'utf8')).trim().split('\n').length, 2);
  assert.equal(JSON.parse(await readFile(paths.statusPath, 'utf8')).generatedAt, T1);
});

test('service logs a collection error and recovers on the next cycle', async (t) => {
  const dataDirectory = await temporaryDirectory(t);
  const paths = resolveGuardianPaths({ homeDirectory: '/Users/example', dataDirectory });
  const config = {
    ...createDefaultConfig({ homeDirectory: '/Users/example' }),
    intervalMs: 1_000,
  };
  const controller = new AbortController();
  const errors = [];
  const statuses = [];
  let attempt = 0;

  await runGuardianService({
    config,
    paths,
    signal: controller.signal,
    clock: () => (attempt === 0 ? T0 : T1),
    statfs: async () => {
      attempt += 1;
      if (attempt === 1) throw Object.assign(new Error('volume unavailable'), { code: 'EIO' });
      return fakeStats();
    },
    onStatus: (status) => statuses.push(status),
    onError: (error) => errors.push(error),
    wait: async () => {
      if (attempt === 2) controller.abort();
    },
  });

  assert.equal(errors.length, 1);
  assert.equal(statuses.length, 1);
  assert.equal(statuses[0].generatedAt, T1);
  assert.match(await readFile(paths.eventLogPath, 'utf8'), /collection_error/);
  assert.equal(JSON.parse(await readFile(paths.statusPath, 'utf8')).generatedAt, T1);
});

test('service reloads Guardian-owned monitoring policy for the next cycle without restart', async (t) => {
  const dataDirectory = await temporaryDirectory(t);
  const paths = resolveGuardianPaths({ homeDirectory: '/Users/example', dataDirectory });
  const config = {
    ...createDefaultConfig({ homeDirectory: '/Users/example' }),
    intervalMs: 1_000,
  };
  const controller = new AbortController();
  const statuses = [];
  let revision = 0;
  const policies = [
    {
      warningBytes: '30000000000',
      criticalBytes: '10000000000',
      warningBasisPoints: 600,
      criticalBasisPoints: 200,
    },
    {
      warningBytes: '30000000000',
      criticalBytes: '25000000000',
      warningBasisPoints: 600,
      criticalBasisPoints: 500,
    },
  ];
  const monitoringPolicyStore = {
    load: async () => ({ schemaVersion: 1, revision, policy: policies[revision] }),
  };

  await runGuardianService({
    config,
    paths,
    monitoringPolicyStore,
    signal: controller.signal,
    clock: () => (statuses.length === 0 ? T0 : T1),
    statfs: async () => fakeStats(20n),
    onStatus: (status) => statuses.push(status),
    onError: (error) => assert.fail(error),
    wait: async () => {
      if (statuses.length === 1) revision = 1;
      else controller.abort();
    },
  });

  assert.deepEqual(statuses.map(({ evaluation }) => evaluation.severity), ['warning', 'critical']);
});
