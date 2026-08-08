import {
  appendFile,
  chmod,
  mkdir,
  readFile,
  rename,
  unlink,
  writeFile,
} from 'node:fs/promises';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

import { collectDiskSample, validateDiskRiskPolicy } from './monitor.js';
import { DiskSampleLog, formatStatus, runMonitoringCycle } from './operations.js';
import { DiagnosticReportLog, SafeDiagnosticsScanner } from './diagnostics.js';
import { applyMonitoringPolicy } from './monitoring-policy.js';

const IDENTIFIER = /^[a-z0-9][a-z0-9._-]{0,127}$/;

function clone(value) {
  return structuredClone(value);
}

async function atomicWrite(path, content) {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const temporary = join(dirname(path), `.${basename(path)}.${crypto.randomUUID()}.tmp`);
  try {
    await writeFile(temporary, content, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
    await rename(temporary, path);
    await chmod(path, 0o600);
  } catch (error) {
    await unlink(temporary).catch(() => {});
    throw error;
  }
}

export function resolveGuardianPaths({
  homeDirectory = homedir(),
  dataDirectory,
} = {}) {
  if (typeof homeDirectory !== 'string' || !isAbsolute(homeDirectory)) {
    throw new TypeError('homeDirectory must be absolute');
  }
  const root = resolve(
    dataDirectory ?? join(homeDirectory, 'Library', 'Application Support', 'app.disk-guardian'),
  );
  return {
    dataDirectory: root,
    configPath: join(root, 'config.json'),
    monitoringPolicyPath: join(root, 'monitoring-policy.json'),
    sampleLogPath: join(root, 'samples.ndjson'),
    statusPath: join(root, 'status.json'),
    eventLogPath: join(root, 'events.ndjson'),
    diagnosticLogPath: join(root, 'diagnostics.ndjson'),
    diagnosticStatusPath: join(root, 'diagnostics-status.json'),
    socketPath: join(root, 'guardian.sock'),
    personalContractsTokenPath: join(root, 'personal-contracts.ipc-token'),
    cennoTokenPath: join(root, 'cenno.ipc-token'),
    guardianAppTokenPath: join(root, 'guardian-app.ipc-token'),
    authorityTrustPath: join(root, 'authority-trust.json'),
    profileLifecyclePath: join(root, 'profile-lifecycle.json'),
    executorIdentityPath: join(root, 'executor-identity.json'),
    personalContractsAuthorityPublicKeyPath: join(
      resolve(homeDirectory),
      'Library',
      'Application Support',
      'app.personal-contracts',
      'authority',
      'execution-authority-public.pem',
    ),
    // Legacy evidence only. New trust ceremonies never overwrite or remove it.
    authorityPublicKeyPath: join(root, 'personal-contracts-authority.pem'),
    authorizationReceiptPath: join(root, 'authorization-receipts.json'),
    authorizedRunPath: join(root, 'authorized-runs.json'),
    cleanupPreviewPath: join(root, 'cleanup-previews.json'),
    stdoutPath: join(root, 'guardian.stdout.log'),
    stderrPath: join(root, 'guardian.stderr.log'),
  };
}

export async function runGuardianDiagnostics({
  paths,
  homeDirectory = homedir(),
  now = new Date().toISOString(),
  scopes = ['user.caches', 'user.downloads', 'user.developer-builds', 'user.trash'],
  limits = {},
  signal,
  onProgress,
  scanner = new SafeDiagnosticsScanner({ homePath: homeDirectory }),
}) {
  const log = new DiagnosticReportLog(paths.diagnosticLogPath);
  const recent = await log.readRecent({ limit: 2 });
  const latest = recent.at(-1);
  const isStatusRecovery = latest?.observedAt === now;
  const previous = isStatusRecovery ? recent.at(-2) : latest;
  const report = isStatusRecovery ? latest : await scanner.scan({
    scopes,
    observedAt: now,
    maxFiles: limits.maxFiles ?? 100_000,
    maxDepth: limits.maxDepth ?? 12,
    maxDurationMs: limits.maxDurationMs ?? 30_000,
    topLimit: limits.topLimit ?? 50,
    signal,
    onProgress,
  });
  if (!isStatusRecovery) await log.append(report);
  const compatible = previous
    && JSON.stringify(previous.scopes.map(({ id }) => id).sort())
      === JSON.stringify(report.scopes.map(({ id }) => id).sort());
  const growth = compatible ? scanner.compareGrowth(previous, report) : null;
  const preview = scanner.createPreview(report, { limit: Math.min(limits.previewLimit ?? 20, report.topCandidates.length || 1) });
  const status = { schemaVersion: 1, generatedAt: now, report, growth, preview };
  await atomicWrite(paths.diagnosticStatusPath, `${JSON.stringify(status)}\n`);
  const retained = await log.readRecent({ limit: 91 });
  if (retained.length > 90) await log.compact({ retain: 90 });
  return status;
}

export function createDefaultConfig({ homeDirectory = homedir() } = {}) {
  return {
    schemaVersion: 1,
    target: {
      id: 'user.home-volume',
      path: resolve(homeDirectory),
    },
    // Destructive-readiness spec §5.5: cleanup is off until a human turns it on.
    cleanupEnabled: false,
    intervalMs: 5 * 60 * 1000,
    historyLimit: 288,
    historyMaxSamples: 8_640,
    riskPolicy: {
      warningAvailableBytes: '50000000000',
      criticalAvailableBytes: '20000000000',
      warningAvailableBasisPoints: 1000,
      criticalAvailableBasisPoints: 400,
      trendHorizonMs: 24 * 60 * 60 * 1000,
      minimumTrendSpanMs: 60 * 60 * 1000,
      minimumDropBytes: '5000000000',
      staleAfterMs: 15 * 60 * 1000,
    },
  };
}

export function validateRuntimeConfig(config) {
  if (!config || Array.isArray(config) || typeof config !== 'object' || config.schemaVersion !== 1) {
    throw new TypeError('unsupported runtime config schema');
  }
  if (config.cleanupEnabled !== undefined && typeof config.cleanupEnabled !== 'boolean') {
    throw new TypeError('cleanupEnabled must be a boolean');
  }
  if (config.cleanupEnabledAt !== undefined
    && (typeof config.cleanupEnabledAt !== 'string'
      || Number.isNaN(Date.parse(config.cleanupEnabledAt))
      || new Date(config.cleanupEnabledAt).toISOString() !== config.cleanupEnabledAt)) {
    throw new TypeError('cleanupEnabledAt must be a canonical ISO instant');
  }
  if (config.cleanupEnabled === true && config.cleanupEnabledAt === undefined) {
    throw new TypeError('cleanupEnabled requires the instant of enablement');
  }
  if (!config.target || !IDENTIFIER.test(config.target.id) || !isAbsolute(config.target.path)) {
    throw new TypeError('runtime target requires a stable id and absolute path');
  }
  if (!Number.isSafeInteger(config.intervalMs)
    || config.intervalMs < 1_000
    || config.intervalMs > 24 * 60 * 60 * 1000) {
    throw new RangeError('intervalMs must be between 1000 and 86400000');
  }
  if (!Number.isSafeInteger(config.historyLimit)
    || config.historyLimit < 3
    || config.historyLimit > 100_000) {
    throw new RangeError('historyLimit must be between 3 and 100000');
  }
  if (!Number.isSafeInteger(config.historyMaxSamples)
    || config.historyMaxSamples < config.historyLimit
    || config.historyMaxSamples > 99_999) {
    throw new RangeError('historyMaxSamples must be at least historyLimit and at most 99999');
  }
  validateDiskRiskPolicy(config.riskPolicy);
  return config;
}

export async function loadOrCreateConfig({ paths, homeDirectory = homedir() }) {
  if (!paths?.configPath || !paths?.dataDirectory) throw new TypeError('runtime paths are required');
  await mkdir(paths.dataDirectory, { recursive: true, mode: 0o700 });
  await chmod(paths.dataDirectory, 0o700);
  try {
    return validateRuntimeConfig(JSON.parse(await readFile(paths.configPath, 'utf8')));
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error;
    const config = createDefaultConfig({ homeDirectory });
    await atomicWrite(paths.configPath, `${JSON.stringify(config, null, 2)}\n`);
    return config;
  }
}

async function appendEvent(path, event) {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  await appendFile(path, `${JSON.stringify(event)}\n`, { encoding: 'utf8', mode: 0o600 });
  await chmod(path, 0o600);
}

async function writeErrorStatus(paths, now, error) {
  const event = {
    schemaVersion: 1,
    type: 'collection_error',
    occurredAt: now,
    error: {
      code: typeof error?.code === 'string' ? error.code : 'collection_failed',
      message: error instanceof Error ? error.message : String(error),
    },
  };
  await appendEvent(paths.eventLogPath, event);
  await atomicWrite(paths.statusPath, `${JSON.stringify({
    schemaVersion: 1,
    generatedAt: now,
    health: 'error',
    error: event.error,
  })}\n`);
  return event;
}

export async function runGuardianOnce({
  config,
  paths,
  now = new Date().toISOString(),
  statfs,
}) {
  validateRuntimeConfig(config);
  const sampleLog = new DiskSampleLog(paths.sampleLogPath);
  const status = await runMonitoringCycle({
    collectSample: () => collectDiskSample({
      targetId: config.target.id,
      targetPath: config.target.path,
      now,
      ...(statfs ? { statfs } : {}),
    }),
    sampleLog,
    statusPath: paths.statusPath,
    policy: config.riskPolicy,
    now,
    historyLimit: config.historyLimit,
  });
  const retained = await sampleLog.readRecent({ limit: config.historyMaxSamples + 1 });
  if (retained.length > config.historyMaxSamples) {
    await sampleLog.compact({ retain: config.historyMaxSamples });
  }
  return status;
}

export async function runGuardianService({
  config,
  paths,
  monitoringPolicyStore,
  signal,
  clock = () => new Date().toISOString(),
  onStatus = (status) => console.log(formatStatus(status)),
  onError = (error) => console.error(error),
  wait = (milliseconds, abortSignal) => delay(milliseconds, undefined, { signal: abortSignal }),
  statfs,
}) {
  validateRuntimeConfig(config);
  let cycles = 0;
  while (!signal?.aborted) {
    const now = clock();
    try {
      const cycleConfig = monitoringPolicyStore
        ? applyMonitoringPolicy(config, (await monitoringPolicyStore.load()).policy)
        : config;
      const status = await runGuardianOnce({ config: cycleConfig, paths, now, statfs });
      cycles += 1;
      onStatus(status);
    } catch (error) {
      onError(error);
      try {
        await writeErrorStatus(paths, now, error);
      } catch (reportingError) {
        onError(new AggregateError(
          [error, reportingError],
          'collection and durable error reporting both failed',
        ));
      }
    }
    if (signal?.aborted) break;
    try {
      await wait(config.intervalMs, signal);
    } catch (error) {
      if (error?.name !== 'AbortError') throw error;
    }
  }
  return { cycles, stopped: true };
}
