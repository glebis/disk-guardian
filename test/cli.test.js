import assert from 'node:assert/strict';
import { execFile as execFileCallback, spawn } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { access, mkdir, mkdtemp, readFile, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';
import { setTimeout as delay } from 'node:timers/promises';

import { getCapabilityProfile } from '../src/capability-profiles.js';
import { canonicalReceiptPayload, fingerprintPublicKey } from '../src/receipts.js';
import {
  createDefaultConfig,
  ensureIpcToken,
  requestGuardianStatus,
  resolveGuardianPaths,
} from '../src/index.js';
import { existsSync } from 'node:fs';

// The authority-ceremony CLI test exercises the real Personal Contracts
// signing helpers when the sibling checkout exists; elsewhere (for example
// CI, where only this repository is present) it skips explicitly.
const personalContractsUrl = new URL('../../personal-contracts/src/index.js', import.meta.url);
const personalContracts = existsSync(personalContractsUrl) ? await import(personalContractsUrl) : null;
const skipWithoutPersonalContracts = personalContracts
  ? false
  : 'requires the personal-contracts sibling checkout';
const emptyContractState = personalContracts?.emptyState;
const digestContractProfileLifecycle = personalContracts?.digestProfileLifecycle;
const signContractProfileLifecycleManifest = personalContracts?.signProfileLifecycleManifest;

const execFile = promisify(execFileCallback);
const cliPath = resolve('src/cli.js');

async function waitForPath(path, timeoutMs = 8_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      await access(path);
      return;
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error;
      await delay(25);
    }
  }
  throw new Error(`timed out waiting for ${path}`);
}

function runCliWithInput(args, input, env) {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(process.execPath, [cliPath, ...args], { env });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.once('error', reject);
    child.once('close', (code) => {
      if (code === 0) resolvePromise({ stdout, stderr });
      else reject(new Error(stderr || `CLI exited ${code}`));
    });
    child.stdin.end(input);
  });
}

test('CLI performs a real sample, status read, and lossless history export', async (t) => {
  const dataDirectory = await mkdtemp(join(tmpdir(), 'disk-guardian-cli-'));
  t.after(() => execFile('/usr/bin/trash', [dataDirectory]));

  const once = await execFile(process.execPath, [
    cliPath,
    'once',
    '--json',
    '--data-dir',
    dataDirectory,
  ]);
  const status = JSON.parse(once.stdout);
  assert.equal(status.schemaVersion, 1);
  assert.equal(status.sample.targetId, 'user.home-volume');
  assert.ok(BigInt(status.sample.totalBytes) > 0n);
  assert.ok(BigInt(status.sample.availableBytes) >= 0n);
  assert.match(status.evaluation.severity, /^(healthy|warning|critical)$/);

  const current = await execFile(process.execPath, [
    cliPath,
    'status',
    '--json',
    '--data-dir',
    dataDirectory,
  ]);
  assert.deepEqual(JSON.parse(current.stdout), status);

  const history = await execFile(process.execPath, [
    cliPath,
    'history',
    '--ndjson',
    '--limit',
    '5',
    '--data-dir',
    dataDirectory,
  ]);
  assert.deepEqual(JSON.parse(history.stdout.trim()), status.sample);
  assert.equal((await stat(dataDirectory)).mode & 0o777, 0o700);
  for (const filename of ['config.json', 'samples.ndjson', 'status.json']) {
    assert.equal((await stat(join(dataDirectory, filename))).mode & 0o777, 0o600);
  }
});

test('daemon restart with a held execution lock keeps monitoring live and execution fail-closed', async (t) => {
  const homeDirectory = await mkdtemp('/tmp/dg-degraded-');
  const dataDirectory = join(homeDirectory, 'guardian-data');
  const paths = resolveGuardianPaths({ homeDirectory, dataDirectory });
  await mkdir(dataDirectory, { recursive: true, mode: 0o700 });
  t.after(() => execFile('/usr/bin/trash', [homeDirectory]));
  const config = { ...createDefaultConfig({ homeDirectory }), intervalMs: 1_000 };
  await writeFile(paths.configPath, `${JSON.stringify(config)}\n`, { mode: 0o600 });
  const diagnosticStatus = {
    schemaVersion: 1,
    generatedAt: '2026-08-08T09:00:00.000Z',
    report: {
      schemaVersion: 1,
      observedAt: '2026-08-08T09:00:00.000Z',
      scopes: [],
      totals: { files: 0, folders: 0, bytes: '0' },
      topCandidates: [],
      partial: false,
      limitsHit: [],
      errors: [],
    },
    growth: null,
    preview: { previewRef: `sha256:${'0'.repeat(64)}` },
  };
  await writeFile(paths.diagnosticStatusPath, `${JSON.stringify(diagnosticStatus)}\n`, { mode: 0o600 });
  const runState = { schemaVersion: 1, sequence: 0, runs: {}, events: [] };
  await writeFile(paths.authorizedRunPath, `${JSON.stringify(runState)}\n`, { mode: 0o600 });
  const lockPath = `${paths.authorizedRunPath}.lock`;
  await writeFile(lockPath, '{"pid":999999}\n', { mode: 0o600 });

  const child = spawn(process.execPath, [cliPath, 'run', '--data-dir', dataDirectory], {
    env: { ...process.env, HOME: homeDirectory },
  });
  let stderr = '';
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  t.after(() => {
    if (child.exitCode === null) child.kill('SIGTERM');
  });
  try {
    await waitForPath(paths.socketPath);
  } catch (error) {
    throw new Error(`${error.message}; daemon stderr: ${stderr || '(empty)'}`);
  }
  await waitForPath(paths.statusPath);
  const token = await ensureIpcToken(paths.cennoTokenPath);
  const status = await requestGuardianStatus({
    socketPath: paths.socketPath,
    token,
    type: 'get_status',
    requestId: 'daemon-degraded-status',
  });
  assert.equal(status.data.sample.schemaVersion, 1);
  assert.deepEqual(status.data.execution, {
    schemaVersion: 1,
    status: 'degraded',
    reason: { code: 'execution_store_lock_held' },
  });
  const diagnostics = await requestGuardianStatus({
    socketPath: paths.socketPath,
    token,
    type: 'get_diagnostics',
    requestId: 'daemon-degraded-diagnostics',
  });
  assert.equal(diagnostics.data.report.schemaVersion, 1);
  await assert.rejects(() => requestGuardianStatus({
    socketPath: paths.socketPath,
    token,
    type: 'get_runs',
    requestId: 'daemon-degraded-runs',
  }), (error) => error.code === 'execution_degraded');

  child.kill('SIGTERM');
  const exitCode = await new Promise((resolvePromise, reject) => {
    child.once('error', reject);
    child.once('close', resolvePromise);
  });
  assert.equal(exitCode, 0, stderr);
  await access(lockPath);
  assert.deepEqual(JSON.parse(await readFile(paths.authorizedRunPath, 'utf8')), runState);
});

test('CLI explicitly pins Personal Contracts and imports a signed receipt once', { skip: skipWithoutPersonalContracts }, async (t) => {
  const homeDirectory = await mkdtemp(join(tmpdir(), 'disk-guardian-authority-home-'));
  const dataDirectory = join(homeDirectory, 'guardian-data');
  t.after(() => execFile('/usr/bin/trash', [homeDirectory]));
  const authorityDirectory = join(
    homeDirectory,
    'Library',
    'Application Support',
    'app.personal-contracts',
    'authority',
  );
  await mkdir(authorityDirectory, { recursive: true, mode: 0o700 });
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  await writeFile(
    join(authorityDirectory, 'execution-authority-public.pem'),
    publicKeyPem,
    { mode: 0o600 },
  );
  const publicKeyFingerprint = fingerprintPublicKey(publicKey);
  const keyId = `pc-ed25519-${publicKeyFingerprint.slice(7, 39)}`;
  const profile = getCapabilityProfile('guardian.scan.safe', 1);
  const lifecycle = emptyContractState().profileLifecycle;
  const lifecycleDigest = digestContractProfileLifecycle(lifecycle);
  const manifest = signContractProfileLifecycleManifest(lifecycle, {
    issuerKeyId: keyId,
    publicKeyFingerprint,
    privateKey,
  });
  const now = new Date();
  const issuedAt = new Date(now.getTime() - 60_000).toISOString();
  const expiresAt = new Date(now.getTime() + 30 * 60_000).toISOString();
  const payload = {
    schemaVersion: 1,
    issuer: { keyId, publicKeyFingerprint },
    authorization: {
      id: 'authorization-cli-import',
      contractId: 'contract-cli-import',
      profile: { id: profile.id, version: profile.version, digest: profile.digest },
      parameters: {
        maxFiles: 1000,
        maxDepth: 8,
        maxDurationMs: 10000,
        topLimit: 20,
      },
      executorId: 'guardian.local',
      expiresAt,
      issuedBy: 'owner@example.com',
      issuedAt,
      profileLifecycleGeneration: lifecycle.generation,
      profileLifecycleDigest: lifecycleDigest,
    },
  };
  const receipt = {
    ...payload,
    signature: sign(
      null,
      Buffer.from(canonicalReceiptPayload(payload), 'utf8'),
      privateKey,
    ).toString('base64url'),
  };
  const env = { ...process.env, HOME: homeDirectory };

  const trusted = await execFile(process.execPath, [
    cliPath,
    'authority-trust',
    '--json',
    '--fingerprint',
    publicKeyFingerprint,
    '--data-dir',
    dataDirectory,
  ], { env });
  assert.equal(JSON.parse(trusted.stdout).state, 'active');
  assert.equal(JSON.parse(trusted.stdout).generation, 1);

  const lifecycleImported = await runCliWithInput([
    'profile-lifecycle-import', '--json', '--data-dir', dataDirectory,
  ], JSON.stringify(manifest), env);
  assert.equal(JSON.parse(lifecycleImported.stdout).generation, 1);

  const imported = await runCliWithInput([
    'authorization-import',
    '--json',
    '--data-dir',
    dataDirectory,
  ], JSON.stringify(receipt), env);
  assert.equal(JSON.parse(imported.stdout).authorizationId, 'authorization-cli-import');
  const executed = await execFile(process.execPath, [
    cliPath,
    'authorization-run',
    '--authorization',
    'authorization-cli-import',
    '--json',
    '--data-dir',
    dataDirectory,
  ], { env });
  assert.equal(JSON.parse(executed.stdout).report.schemaVersion, 1);
  const runs = await execFile(process.execPath, [
    cliPath,
    'runs',
    '--json',
    '--data-dir',
    dataDirectory,
  ], { env });
  assert.equal(
    JSON.parse(runs.stdout).runs['authorization-cli-import'].status,
    'succeeded',
  );
  const repeated = await runCliWithInput([
    'authorization-import',
    '--json',
    '--data-dir',
    dataDirectory,
  ], JSON.stringify(receipt), env);
  assert.equal(JSON.parse(repeated.stdout).alreadyPresent, true);
  assert.equal((await stat(join(dataDirectory, 'authority-trust.json'))).mode & 0o777, 0o600);
  assert.equal((await stat(join(dataDirectory, 'authorization-receipts.json'))).mode & 0o777, 0o600);
  assert.equal((await stat(join(dataDirectory, 'authorized-runs.json'))).mode & 0o777, 0o600);
});
