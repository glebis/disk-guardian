import { constants } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { lstat, open, readFile, readdir } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

import { requestGuardianStatus } from '../src/ipc.js';
import { RUN_EVENT_GENESIS_DIGEST } from '../src/run-event-chain.js';
import { resolveGuardianPaths, validateRuntimeConfig } from '../src/runtime.js';

const SOURCE_DENYLIST = [
  { pattern: /node:child_process|['"]child_process['"]/, reason: 'process execution import' },
  { pattern: /\/bin\/(?:ba|z|c)?sh\b/, reason: 'shell executable path' },
  { pattern: /\bsudo\b/, reason: 'privilege escalation' },
  { pattern: /\brm\s+-rf\b/, reason: 'recursive deletion command' },
];

function ownerUid() {
  const uid = process.getuid?.();
  if (!Number.isInteger(uid) || uid === 0) {
    throw new Error('live verification requires a non-root logged-in user');
  }
  return uid;
}

function requireNode(metadata, { kind, mode, uid, label }) {
  const correctKind = kind === 'directory'
    ? metadata.isDirectory()
    : kind === 'socket'
      ? metadata.isSocket()
      : metadata.isFile();
  if (
    !correctKind
    || metadata.isSymbolicLink()
    || (metadata.mode & 0o777) !== mode
    || metadata.uid !== uid
  ) {
    throw new Error(`${label} must be an owner-only real ${mode.toString(8)} ${kind}`);
  }
}

async function readSecureToken(path, uid) {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    requireNode(await handle.stat(), {
      kind: 'file', mode: 0o600, uid, label: 'Guardian IPC token',
    });
    const token = (await handle.readFile('utf8')).trim();
    if (!/^[0-9a-f]{64}$/.test(token)) throw new Error('Guardian IPC token is malformed');
    return token;
  } finally {
    await handle.close();
  }
}

export async function readGuardianClientCredentials(paths, uid) {
  const personalContracts = await readSecureToken(paths.personalContractsTokenPath, uid);
  const cenno = await readSecureToken(paths.cennoTokenPath, uid);
  if (personalContracts === cenno) {
    throw new Error('Guardian IPC client credentials must be distinct');
  }
  return { personalContracts, cenno };
}

function requireEnvelope(response, type) {
  if (
    !response
    || response.version !== 1
    || response.ok !== true
    || !response.data
    || Array.isArray(response.data)
    || typeof response.data !== 'object'
  ) {
    throw new Error(`Guardian ${type} response is malformed`);
  }
  return response.data;
}

export function requireAttestedLifecyclePage(value, challenge) {
  const page = value?.page;
  if (
    value?.schemaVersion !== 2
    || value.protocol !== 'disk-guardian.run-event-page.v2'
    || value.challenge !== challenge
    || value.executor?.executorId !== 'guardian.local'
    || !/^guardian-journal-[A-Za-z0-9-]+$/.test(value.executor?.journalId ?? '')
    || !/^guardian-ed25519-[0-9a-f]{32}$/.test(value.executor?.keyId ?? '')
    || !/^sha256:[0-9a-f]{64}$/.test(value.executor?.publicKeyFingerprint ?? '')
    || !Number.isSafeInteger(value.executor?.identityGeneration)
    || value.executor.identityGeneration < 1
    || value.signature?.algorithm !== 'Ed25519'
    || !/^[A-Za-z0-9+/]+={0,2}$/.test(value.signature?.value ?? '')
    || page?.schemaVersion !== 1
    || page.fromSequence !== 1
    || !Number.isSafeInteger(page.headSequence)
    || !Array.isArray(page.events)
    || page.events.length > 1
  ) {
    throw new Error('Guardian attested lifecycle cursor schema is unsupported');
  }
  return value;
}

export function requireMonitoringPolicySnapshot(value) {
  const policy = value?.policy;
  if (
    !value || Object.keys(value).sort().join(',') !== 'policy,revision,schemaVersion'
    || !policy || Object.keys(policy).sort().join(',') !== 'criticalBasisPoints,criticalBytes,warningBasisPoints,warningBytes'
    ||
    value?.schemaVersion !== 1
    || !Number.isSafeInteger(value.revision)
    || value.revision < 0
    || !/^(0|[1-9]\d*)$/.test(policy?.warningBytes ?? '')
    || !/^(0|[1-9]\d*)$/.test(policy?.criticalBytes ?? '')
    || !Number.isInteger(policy?.warningBasisPoints)
    || policy.warningBasisPoints < 0
    || policy.warningBasisPoints > 10_000
    || !Number.isInteger(policy?.criticalBasisPoints)
    || policy.criticalBasisPoints < 0
    || policy.criticalBasisPoints > 10_000
    || BigInt(policy.criticalBytes) > BigInt(policy.warningBytes)
    || policy.criticalBasisPoints > policy.warningBasisPoints
  ) {
    throw new Error('Guardian monitoring policy schema is unsupported');
  }
  return value;
}

export function requireGuardianSecurityStatus(value) {
  const forbidden = /private|pem|path|journal|reason/i;
  const serialized = JSON.stringify(value);
  if (
    !value
    || Object.keys(value).sort().join(',') !== 'execution,executorIdentity,personalContractsAuthority,profileLifecycle,reportedBy,schemaVersion'
    || value.schemaVersion !== 1
    || value.reportedBy !== 'disk-guardian'
    || !['available', 'degraded', 'unavailable'].includes(value.execution?.status)
    || !['uninitialized', 'active', 'pending_rotation', 'revoked', 'unavailable']
      .includes(value.personalContractsAuthority?.status)
    || !['uninitialized', 'active', 'pending_rotation', 'revoked', 'unavailable']
      .includes(value.executorIdentity?.status)
    || !['uninitialized', 'available', 'unavailable'].includes(value.profileLifecycle?.status)
    || forbidden.test(serialized)
  ) {
    throw new Error('Guardian security status schema is unsupported or leaks private details');
  }
  return value;
}

export function requireExecutionHealth(value) {
  const keys = value && typeof value === 'object' && !Array.isArray(value)
    ? Object.keys(value).sort().join(',')
    : '';
  const available = value?.schemaVersion === 1
    && value.status === 'available'
    && keys === 'schemaVersion,status';
  const degraded = value?.schemaVersion === 1
    && value.status === 'degraded'
    && keys === 'reason,schemaVersion,status'
    && value.reason
    && Object.keys(value.reason).join(',') === 'code'
    && value.reason.code === 'execution_store_lock_held';
  if (!available && !degraded) {
    throw new Error('Guardian execution health schema is unsupported');
  }
  return value;
}

async function request(paths, token, type, fields = {}) {
  const response = await requestGuardianStatus({
    socketPath: paths.socketPath,
    token,
    type,
    requestId: `live-${type}-${crypto.randomUUID()}`,
    timeoutMs: 5_000,
    ...fields,
  });
  return requireEnvelope(response, type);
}

export async function verifySourceSafety(srcDirectory) {
  const violations = [];
  for (const entry of await readdir(srcDirectory, { withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.endsWith('.js')) continue;
    const source = await readFile(join(srcDirectory, entry.name), 'utf8');
    for (const rule of SOURCE_DENYLIST) {
      if (rule.pattern.test(source)) violations.push(`${entry.name}: ${rule.reason}`);
    }
  }
  if (violations.length) {
    throw new Error(`production source safety gate failed: ${violations.join(', ')}`);
  }
  return { checkedDirectory: srcDirectory, violations: [] };
}

export async function verifyLiveGuardian({
  homeDirectory = homedir(),
  projectDirectory = resolve(import.meta.dirname, '..'),
  observe = false,
  execFile,
  wait = delay,
  now = () => Date.now(),
}) {
  if (process.platform !== 'darwin') throw new Error('live verification requires macOS');
  if (typeof execFile !== 'function') throw new TypeError('execFile is required');
  const uid = ownerUid();
  const paths = resolveGuardianPaths({ homeDirectory });
  const launchAgentPath = join(homeDirectory, 'Library', 'LaunchAgents', 'app.disk-guardian.plist');

  requireNode(await lstat(paths.dataDirectory), {
    kind: 'directory', mode: 0o700, uid, label: 'Guardian data directory',
  });
  requireNode(await lstat(paths.socketPath), {
    kind: 'socket', mode: 0o600, uid, label: 'Guardian IPC socket',
  });
  requireNode(await lstat(launchAgentPath), {
    kind: 'file', mode: 0o600, uid, label: 'Guardian LaunchAgent plist',
  });
  const credentials = await readGuardianClientCredentials(paths, uid);
  const { stdout: launchd } = await execFile('/bin/launchctl', [
    'print',
    `gui/${uid}/app.disk-guardian`,
  ]);
  if (!/\bstate = running\b/.test(launchd) || !launchd.includes(projectDirectory)) {
    throw new Error('Guardian LaunchAgent is not running the expected project');
  }

  const status = await request(paths, credentials.cenno, 'get_status');
  const diagnostics = await request(paths, credentials.cenno, 'get_diagnostics');
  const monitoringPolicy = requireMonitoringPolicySnapshot(
    await request(paths, credentials.cenno, 'get_monitoring_policy'),
  );
  const securityStatus = requireGuardianSecurityStatus(
    await request(paths, credentials.cenno, 'get_security_status'),
  );
  if (status.schemaVersion !== 1 || status.sample?.schemaVersion !== 1) {
    throw new Error('Guardian status schema is unsupported');
  }
  const execution = requireExecutionHealth(status.execution);
  if (diagnostics.schemaVersion !== 1 || diagnostics.report?.schemaVersion !== 1) {
    throw new Error('Guardian diagnostics schema is unsupported');
  }
  let runs = null;
  let lifecycle = null;
  if (execution.status === 'available') {
    runs = await request(paths, credentials.cenno, 'get_runs');
    if (runs.schemaVersion !== 1 || !Array.isArray(runs.runs) || !Array.isArray(runs.events)) {
      throw new Error('Guardian runs schema is unsupported');
    }
    const challenge = randomBytes(32).toString('hex');
    lifecycle = requireAttestedLifecyclePage(await request(
      paths,
      credentials.personalContracts,
      'get_run_events',
      { afterSequence: 0, afterDigest: RUN_EVENT_GENESIS_DIGEST, limit: 1, challenge },
    ), challenge);
  }
  const config = validateRuntimeConfig(JSON.parse(await readFile(paths.configPath, 'utf8')));
  const observedAtMs = Date.parse(status.sample.observedAt);
  if (!Number.isFinite(observedAtMs) || now() - observedAtMs > config.intervalMs * 2 + 60_000) {
    throw new Error('Guardian status sample is stale');
  }
  let advancedTo = null;
  if (observe) {
    await wait(config.intervalMs + 15_000);
    const next = await request(paths, credentials.cenno, 'get_status');
    if (Date.parse(next.sample?.observedAt) <= observedAtMs) {
      throw new Error('Guardian sample timestamp did not advance after one interval');
    }
    advancedTo = next.sample.observedAt;
  }
  const sourceSafety = await verifySourceSafety(join(projectDirectory, 'src'));
  return {
    schemaVersion: 1,
    launchAgent: { label: 'app.disk-guardian', state: 'running' },
    permissions: {
      dataDirectory: '0700',
      socket: '0600',
      personalContractsToken: '0600',
      cennoToken: '0600',
      plist: '0600',
    },
    ipc: {
      authenticatedPrincipals: ['cenno', 'personal-contracts'],
      cennoMethods: [
        'get_status', 'get_diagnostics', 'get_runs', 'get_monitoring_policy', 'get_security_status',
      ],
      personalContractsMethods: ['get_run_events'],
    },
    telemetry: {
      observedAt: status.sample.observedAt,
      severity: status.evaluation?.severity,
      availableBytes: status.sample.availableBytes,
      ...(advancedTo ? { advancedTo } : {}),
    },
    monitoringPolicy: {
      revision: monitoringPolicy.revision,
      policy: monitoringPolicy.policy,
    },
    security: securityStatus,
    diagnostics: {
      observedAt: diagnostics.report.observedAt,
      partial: diagnostics.report.partial,
    },
    runs: {
      available: execution.status === 'available',
      ...(runs ? {
        count: runs.runs.length,
        sequence: runs.sequence,
        lifecycleHeadSequence: lifecycle.page.headSequence,
      } : { reason: execution.reason.code }),
    },
    execution,
    sourceSafety,
  };
}
