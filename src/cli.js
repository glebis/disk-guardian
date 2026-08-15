#!/usr/bin/env node

import { readFile } from 'node:fs/promises';
import { homedir } from 'node:os';

import {
  DiskSampleLog,
  AuthorizationReceiptStore,
  AuthorizedRunStore,
  DiagnosticReportLog,
  GuardianStatusServer,
  GuardianExecutionController,
  initializeGuardianExecutionController,
  MonitoringPolicyStore,
  applyMonitoringPolicy,
  abortAuthorityRotation,
  commitAuthorityRotation,
  commitExecutorIdentityRotation,
  getAuthorityTrustStatus,
  getExecutorIdentityStatus,
  initializeAuthorityTrust,
  initializeExecutorIdentity,
  loadAuthorityAuditKeyring,
  loadTrustedAuthority,
  migrateLegacyAuthorityTrust,
  revokeActiveAuthority,
  revokeExecutorIdentity,
  stageAuthorityRotation,
  stageExecutorIdentityRotation,
  formatStatus,
  formatDiagnosticReport,
  loadOrCreateConfig,
  loadTrashAddon,
  monitoringPolicyFromRuntimeConfig,
  resolveGuardianPaths,
  runGuardianOnce,
  runGuardianDiagnostics,
  runGuardianService,
  runAuthorizedScan,
} from './index.js';

function usage() {
  return `Disk Guardian

Usage:
  disk-guardian once [--json|--ndjson] [--data-dir PATH]
  disk-guardian status [--json|--ndjson] [--data-dir PATH]
  disk-guardian history [--json|--ndjson] [--limit N] [--data-dir PATH]
  disk-guardian scan [--json|--ndjson] [--data-dir PATH]
  disk-guardian diagnostics [--json|--ndjson] [--limit N] [--data-dir PATH]
  disk-guardian authority-status [--json] [--data-dir PATH]
  disk-guardian authority-trust --fingerprint sha256:HEX [--data-dir PATH]
  disk-guardian authority-migrate-legacy --fingerprint sha256:HEX [--data-dir PATH]
  disk-guardian authority-rotation-stage --generation N --old-fingerprint sha256:HEX --new-fingerprint sha256:HEX [--json] [--data-dir PATH] < public.pem
  disk-guardian authority-rotation-commit --generation N --old-fingerprint sha256:HEX --new-fingerprint sha256:HEX [--json] [--data-dir PATH]
  disk-guardian authority-rotation-abort --generation N --old-fingerprint sha256:HEX --new-fingerprint sha256:HEX --reason TEXT [--json] [--data-dir PATH]
  disk-guardian authority-revoke --generation N --fingerprint sha256:HEX --reason TEXT [--json] [--data-dir PATH]
  disk-guardian executor-status [--json] [--data-dir PATH]
  disk-guardian executor-initialize --executor-id ID --journal-id ID [--json] [--data-dir PATH]
  disk-guardian executor-export --fingerprint sha256:HEX [--data-dir PATH]
  disk-guardian executor-rotation-stage --generation N --old-fingerprint sha256:HEX [--json] [--data-dir PATH]
  disk-guardian executor-rotation-commit --generation N --old-fingerprint sha256:HEX --new-fingerprint sha256:HEX [--json] [--data-dir PATH]
  disk-guardian executor-revoke --generation N --fingerprint sha256:HEX [--json] [--data-dir PATH]
  disk-guardian authorization-import [--json] [--data-dir PATH] < receipt.json
  disk-guardian profile-lifecycle-import [--json] [--data-dir PATH] < manifest.json
  disk-guardian authorization-run --authorization ID [--json] [--data-dir PATH]
  disk-guardian authorization-audit [--json] [--data-dir PATH]
  disk-guardian runs [--json] [--data-dir PATH]
  disk-guardian run [--data-dir PATH]
`;
}

function parseArguments(argv) {
  const command = argv[0] ?? 'status';
  const options = { format: 'human', limit: 48 };
  for (let index = 1; index < argv.length; index += 1) {
    const value = argv[index];
    if (value === '--json') options.format = 'json';
    else if (value === '--ndjson') options.format = 'ndjson';
    else if (value === '--data-dir') options.dataDirectory = argv[++index];
    else if (value === '--limit') options.limit = Number(argv[++index]);
    else if (value === '--fingerprint') options.fingerprint = argv[++index];
    else if (value === '--old-fingerprint') options.oldFingerprint = argv[++index];
    else if (value === '--new-fingerprint') options.newFingerprint = argv[++index];
    else if (value === '--generation') options.generation = Number(argv[++index]);
    else if (value === '--reason') options.reason = argv[++index];
    else if (value === '--authorization') options.authorizationId = argv[++index];
    else if (value === '--executor-id') options.executorId = argv[++index];
    else if (value === '--journal-id') options.journalId = argv[++index];
    else throw new Error(`Unknown option: ${value}`);
  }
  if (![
    'once',
    'status',
    'history',
    'scan',
    'diagnostics',
    'authority-status',
    'authority-trust',
    'authority-migrate-legacy',
    'authority-rotation-stage',
    'authority-rotation-commit',
    'authority-rotation-abort',
    'authority-revoke',
    'executor-status',
    'executor-initialize',
    'executor-export',
    'executor-rotation-stage',
    'executor-rotation-commit',
    'executor-revoke',
    'authorization-import',
    'profile-lifecycle-import',
    'authorization-run',
    'authorization-audit',
    'runs',
    'run',
    'help',
  ].includes(command)) {
    throw new Error(`Unknown command: ${command}`);
  }
  const maximumLimit = command === 'diagnostics' ? 10_000 : 100_000;
  if (!Number.isSafeInteger(options.limit) || options.limit <= 0 || options.limit > maximumLimit) {
    throw new Error(`--limit must be between 1 and ${maximumLimit}`);
  }
  return { command, options };
}

async function readBoundedStdin(maxBytes = 1_048_576) {
  const chunks = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += bytes.length;
    if (size > maxBytes) throw new Error('authorization receipt input exceeds 1048576 bytes');
    chunks.push(bytes);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) throw new Error('authorization receipt JSON is required on stdin');
  return JSON.parse(raw);
}

async function readBoundedTextStdin(maxBytes = 16_384) {
  const chunks = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += bytes.length;
    if (size > maxBytes) throw new Error(`authority public key input exceeds ${maxBytes} bytes`);
    chunks.push(bytes);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  if (!raw.trim()) throw new Error('authority public key PEM is required on stdin');
  return raw;
}

function requireFingerprintOption(value, option) {
  if (!/^sha256:[0-9a-f]{64}$/.test(value ?? '')) {
    throw new Error(`${option} must be the confirmed lowercase sha256 fingerprint`);
  }
}

function requireGenerationOption(value) {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new Error('--generation must be a positive safe integer');
  }
}

function writeTrustStatus(status, format, action) {
  if (format === 'json') {
    process.stdout.write(`${JSON.stringify({ action, ...status }, null, 2)}\n`);
    return;
  }
  const active = status.active
    ? `${status.active.keyId} (${status.active.publicKeyFingerprint})`
    : 'none';
  const pending = status.pending
    ? `; pending ${status.pending.keyId} (${status.pending.publicKeyFingerprint})`
    : '';
  process.stdout.write(`${action}: ${status.state}, generation ${status.generation}, active ${active}${pending}\n`);
}

function executorIdentityOutput(status) {
  if (!status) return { state: 'uninitialized' };
  return {
    state: status.pending ? 'pending' : status.active ? 'active' : 'revoked',
    ...status,
  };
}

function writeExecutorIdentityStatus(status, format, action = 'Executor identity') {
  const output = executorIdentityOutput(status);
  if (format === 'json') {
    process.stdout.write(`${JSON.stringify(output, null, 2)}\n`);
    return;
  }
  if (output.state === 'uninitialized') {
    process.stdout.write(`${action}: uninitialized\n`);
    return;
  }
  const active = output.active
    ? `${output.active.keyId} (${output.active.publicKeyFingerprint})`
    : 'none';
  const pending = output.pending
    ? `; pending ${output.pending.keyId} (${output.pending.publicKeyFingerprint})`
    : '';
  process.stdout.write(
    `${action}: ${output.state}, generation ${output.generation}, executor ${output.executorId}, journal ${output.journalId}, active ${active}${pending}\n`,
  );
}

function requireIdentifierOption(value, option) {
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value ?? '')) {
    throw new Error(`${option} must be an explicit valid identifier`);
  }
}

function formatHistory(samples, format) {
  if (format === 'json') return JSON.stringify(samples, null, 2);
  if (format === 'ndjson') {
    return samples.length === 0 ? '' : `${samples.map((sample) => JSON.stringify(sample)).join('\n')}\n`;
  }
  return samples.map((sample) => {
    const availableGb = Number(BigInt(sample.availableBytes) / 100_000_000n) / 10;
    const totalGb = Number(BigInt(sample.totalBytes) / 100_000_000n) / 10;
    const percent = Number((BigInt(sample.availableBytes) * 1_000n) / BigInt(sample.totalBytes)) / 10;
    return `${sample.observedAt}  ${availableGb.toFixed(1)} GB / ${totalGb.toFixed(1)} GB available (${percent.toFixed(1)}%)`;
  }).join('\n');
}

async function main() {
  const { command, options } = parseArguments(process.argv.slice(2));
  if (command === 'help') {
    process.stdout.write(usage());
    return;
  }
  const homeDirectory = homedir();
  const paths = resolveGuardianPaths({ homeDirectory, dataDirectory: options.dataDirectory });
  const config = await loadOrCreateConfig({ paths, homeDirectory });
  const monitoringPolicyStore = new MonitoringPolicyStore(
    paths.monitoringPolicyPath,
    monitoringPolicyFromRuntimeConfig(config),
  );
  const currentMonitoringConfig = async () => applyMonitoringPolicy(
    config,
    (await monitoringPolicyStore.load()).policy,
  );

  if (command === 'once') {
    const status = await runGuardianOnce({ config: await currentMonitoringConfig(), paths });
    process.stdout.write(`${formatStatus(status, { format: options.format })}${options.format === 'ndjson' ? '' : '\n'}`);
    return;
  }
  if (command === 'status') {
    try {
      const status = JSON.parse(await readFile(paths.statusPath, 'utf8'));
      if (status.health === 'error') {
        process.stdout.write(`${status.generatedAt} ERROR: ${status.error.code}: ${status.error.message}\n`);
      } else {
        process.stdout.write(`${formatStatus(status, { format: options.format })}${options.format === 'ndjson' ? '' : '\n'}`);
      }
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error;
      const status = await runGuardianOnce({ config: await currentMonitoringConfig(), paths });
      process.stdout.write(`${formatStatus(status, { format: options.format })}${options.format === 'ndjson' ? '' : '\n'}`);
    }
    return;
  }
  if (command === 'history') {
    const samples = await new DiskSampleLog(paths.sampleLogPath).readRecent({ limit: options.limit });
    const output = formatHistory(samples, options.format);
    process.stdout.write(output && !output.endsWith('\n') ? `${output}\n` : output);
    return;
  }
  if (command === 'scan') {
    const status = await runGuardianDiagnostics({ paths, homeDirectory });
    const output = formatDiagnosticReport(status.report, {
      format: options.format,
      growth: status.growth,
    });
    process.stdout.write(output.endsWith('\n') ? output : `${output}\n`);
    return;
  }
  if (command === 'diagnostics') {
    const reports = await new DiagnosticReportLog(paths.diagnosticLogPath).readRecent({ limit: options.limit });
    if (options.format === 'json') process.stdout.write(`${JSON.stringify(reports, null, 2)}\n`);
    else if (options.format === 'ndjson') {
      process.stdout.write(reports.length ? `${reports.map(JSON.stringify).join('\n')}\n` : '');
    } else {
      const output = reports.map((report) => formatDiagnosticReport(report)).join('\n\n');
      process.stdout.write(output ? `${output}\n` : '');
    }
    return;
  }
  if (command === 'authority-status') {
    const status = await getAuthorityTrustStatus({ trustPath: paths.authorityTrustPath });
    writeTrustStatus(status, options.format, 'Authority trust');
    return;
  }
  if (command === 'authority-trust') {
    requireFingerprintOption(options.fingerprint, '--fingerprint');
    await initializeAuthorityTrust({
      trustPath: paths.authorityTrustPath,
      activePublicKeyPath: paths.personalContractsAuthorityPublicKeyPath,
      expectedFingerprint: options.fingerprint,
      now: new Date().toISOString(),
    });
    writeTrustStatus(
      await getAuthorityTrustStatus({ trustPath: paths.authorityTrustPath }),
      options.format,
      'Initialized authority trust',
    );
    return;
  }
  if (command === 'authority-migrate-legacy') {
    requireFingerprintOption(options.fingerprint, '--fingerprint');
    await migrateLegacyAuthorityTrust({
      trustPath: paths.authorityTrustPath,
      legacyPublicKeyPath: paths.authorityPublicKeyPath,
      expectedFingerprint: options.fingerprint,
      now: new Date().toISOString(),
    });
    writeTrustStatus(
      await getAuthorityTrustStatus({ trustPath: paths.authorityTrustPath }),
      options.format,
      'Migrated legacy authority trust',
    );
    return;
  }
  if (command === 'authority-rotation-stage') {
    requireGenerationOption(options.generation);
    requireFingerprintOption(options.oldFingerprint, '--old-fingerprint');
    requireFingerprintOption(options.newFingerprint, '--new-fingerprint');
    await stageAuthorityRotation({
      trustPath: paths.authorityTrustPath,
      publicKeyPem: await readBoundedTextStdin(),
      expectedGeneration: options.generation,
      expectedOldFingerprint: options.oldFingerprint,
      expectedNewFingerprint: options.newFingerprint,
      now: new Date().toISOString(),
    });
    writeTrustStatus(
      await getAuthorityTrustStatus({ trustPath: paths.authorityTrustPath }),
      options.format,
      'Staged authority rotation',
    );
    return;
  }
  if (command === 'authority-rotation-commit') {
    requireGenerationOption(options.generation);
    requireFingerprintOption(options.oldFingerprint, '--old-fingerprint');
    requireFingerprintOption(options.newFingerprint, '--new-fingerprint');
    await commitAuthorityRotation({
      trustPath: paths.authorityTrustPath,
      activePublicKeyPath: paths.personalContractsAuthorityPublicKeyPath,
      expectedGeneration: options.generation,
      expectedOldFingerprint: options.oldFingerprint,
      expectedNewFingerprint: options.newFingerprint,
      now: new Date().toISOString(),
    });
    writeTrustStatus(
      await getAuthorityTrustStatus({ trustPath: paths.authorityTrustPath }),
      options.format,
      'Committed authority rotation',
    );
    return;
  }
  if (command === 'authority-rotation-abort') {
    requireGenerationOption(options.generation);
    requireFingerprintOption(options.oldFingerprint, '--old-fingerprint');
    requireFingerprintOption(options.newFingerprint, '--new-fingerprint');
    await abortAuthorityRotation({
      trustPath: paths.authorityTrustPath,
      expectedGeneration: options.generation,
      expectedOldFingerprint: options.oldFingerprint,
      expectedNewFingerprint: options.newFingerprint,
      reason: options.reason,
      now: new Date().toISOString(),
    });
    writeTrustStatus(
      await getAuthorityTrustStatus({ trustPath: paths.authorityTrustPath }),
      options.format,
      'Aborted authority rotation',
    );
    return;
  }
  if (command === 'authority-revoke') {
    requireGenerationOption(options.generation);
    requireFingerprintOption(options.fingerprint, '--fingerprint');
    await revokeActiveAuthority({
      trustPath: paths.authorityTrustPath,
      expectedGeneration: options.generation,
      expectedFingerprint: options.fingerprint,
      reason: options.reason,
      now: new Date().toISOString(),
    });
    writeTrustStatus(
      await getAuthorityTrustStatus({ trustPath: paths.authorityTrustPath }),
      options.format,
      'Revoked authority trust',
    );
    return;
  }
  if (command === 'executor-status') {
    writeExecutorIdentityStatus(
      await getExecutorIdentityStatus({ identityPath: paths.executorIdentityPath }),
      options.format,
    );
    return;
  }
  if (command === 'executor-initialize') {
    requireIdentifierOption(options.executorId, '--executor-id');
    requireIdentifierOption(options.journalId, '--journal-id');
    const status = await initializeExecutorIdentity({
      identityPath: paths.executorIdentityPath,
      executorId: options.executorId,
      journalId: options.journalId,
      now: new Date().toISOString(),
    });
    writeExecutorIdentityStatus(status, options.format, 'Initialized executor identity');
    return;
  }
  if (command === 'executor-export') {
    requireFingerprintOption(options.fingerprint, '--fingerprint');
    const status = await getExecutorIdentityStatus({ identityPath: paths.executorIdentityPath });
    if (!status) throw new Error('executor identity is not initialized');
    const selected = [status.active, status.pending]
      .find((key) => key?.publicKeyFingerprint === options.fingerprint);
    if (!selected) throw new Error('confirmed fingerprint does not match an active or pending executor key');
    process.stdout.write(selected.publicKeyPem);
    return;
  }
  if (command === 'executor-rotation-stage') {
    requireGenerationOption(options.generation);
    requireFingerprintOption(options.oldFingerprint, '--old-fingerprint');
    const status = await stageExecutorIdentityRotation({
      identityPath: paths.executorIdentityPath,
      expectedGeneration: options.generation,
      expectedOldFingerprint: options.oldFingerprint,
      now: new Date().toISOString(),
    });
    writeExecutorIdentityStatus(status, options.format, 'Staged executor identity rotation');
    return;
  }
  if (command === 'executor-rotation-commit') {
    requireGenerationOption(options.generation);
    requireFingerprintOption(options.oldFingerprint, '--old-fingerprint');
    requireFingerprintOption(options.newFingerprint, '--new-fingerprint');
    const status = await commitExecutorIdentityRotation({
      identityPath: paths.executorIdentityPath,
      expectedGeneration: options.generation,
      expectedOldFingerprint: options.oldFingerprint,
      expectedNewFingerprint: options.newFingerprint,
      now: new Date().toISOString(),
    });
    writeExecutorIdentityStatus(status, options.format, 'Committed executor identity rotation');
    return;
  }
  if (command === 'executor-revoke') {
    requireGenerationOption(options.generation);
    requireFingerprintOption(options.fingerprint, '--fingerprint');
    const status = await revokeExecutorIdentity({
      identityPath: paths.executorIdentityPath,
      expectedGeneration: options.generation,
      expectedFingerprint: options.fingerprint,
      now: new Date().toISOString(),
    });
    writeExecutorIdentityStatus(status, options.format, 'Revoked executor identity');
    return;
  }
  if (command === 'profile-lifecycle-import' || command === 'authorization-import') {
    const execution = new GuardianExecutionController({ paths, homeDirectory });
    const input = await readBoundedStdin();
    if (command === 'profile-lifecycle-import') {
      const lifecycle = await execution.importProfileLifecycle(input);
      process.stdout.write(options.format === 'json'
        ? `${JSON.stringify(lifecycle, null, 2)}\n`
        : `Imported profile lifecycle generation ${lifecycle.generation} (${lifecycle.digest})\n`);
      return;
    }
    const receipt = input;
    const acknowledgement = await execution.importReceipt(receipt);
    const result = {
      imported: true,
      ...acknowledgement,
    };
    process.stdout.write(options.format === 'json'
      ? `${JSON.stringify(result, null, 2)}\n`
      : `Imported ${result.authorizationId} (${result.profileId}), expires ${result.expiresAt}\n`);
    return;
  }
  if (command === 'runs') {
    const state = await new AuthorizedRunStore(paths.authorizedRunPath).read();
    if (options.format === 'json') {
      process.stdout.write(`${JSON.stringify(state, null, 2)}\n`);
    } else {
      const runs = Object.values(state.runs);
      process.stdout.write(runs.length === 0
        ? 'No authorized runs recorded.\n'
        : `${runs.map((run) => (
            `${run.authorizationId}  ${run.status}  ${run.profileId} v${run.profileVersion}`
          )).join('\n')}\n`);
    }
    return;
  }
  if (command === 'authorization-audit') {
    const result = await new GuardianExecutionController({ paths, homeDirectory }).auditReceipts();
    if (options.format === 'json') process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    else {
      process.stdout.write(result.entries.length === 0
        ? 'No authorization receipts recorded.\n'
        : `${result.entries.map((entry) => `${entry.authorizationId}  ${entry.status}`).join('\n')}\n`);
    }
    return;
  }
  if (command === 'authorization-run') {
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(options.authorizationId ?? '')) {
      throw new Error('--authorization must be a valid imported authorization id');
    }
    const execution = new GuardianExecutionController({ paths, homeDirectory });
    const cancel = () => execution.cancelRun(options.authorizationId).catch(() => {});
    process.once('SIGINT', cancel);
    process.once('SIGTERM', cancel);
    await execution.startScan(options.authorizationId);
    const run = await execution.waitForRun(options.authorizationId);
    if (run?.status !== 'succeeded') throw new Error(`Authorized scan ended as ${run?.status ?? 'unknown'}`);
    const reports = await new DiagnosticReportLog(paths.diagnosticLogPath).readRecent({ limit: 100 });
    const report = reports.at(-1);
    if (!report) throw new Error('Authorized scan report is missing');
    const output = formatDiagnosticReport(report, {
      format: options.format,
    });
    process.stdout.write(output.endsWith('\n') ? output : `${output}\n`);
    return;
  }

  const controller = new AbortController();
  process.once('SIGINT', () => controller.abort());
  process.once('SIGTERM', () => controller.abort());
  // Destructive-readiness spec §5.5/§9.4: cleanup activates only when the
  // owner-only config records explicit enablement AND the native Trash addon
  // loads. An addon failure must never take monitoring down; it degrades to
  // cleanup_unavailable with a note in the operational log instead.
  let trashItem = null;
  if (config.cleanupEnabled === true) {
    try {
      trashItem = loadTrashAddon();
    } catch (error) {
      process.stderr.write(`Disk Guardian: cleanup stays unavailable: ${error instanceof Error ? error.message : String(error)}\n`);
    }
  }
  const execution = await initializeGuardianExecutionController({
    paths,
    homeDirectory,
    cleanupEnabled: config.cleanupEnabled === true,
    trashItem,
    // Cleanup previews compile against the latest bounded diagnostic report,
    // the same owner-only snapshot the IPC diagnostics read uses.
    diagnosticStatusReader: async () => {
      try {
        return JSON.parse(await readFile(paths.diagnosticStatusPath, 'utf8'));
      } catch (error) {
        if (error?.code === 'ENOENT') return null;
        throw error;
      }
    },
  });
  const statusServer = new GuardianStatusServer({
    ...paths,
    executionController: execution.controller,
    executionHealth: execution.health,
    monitoringPolicyStore,
  });
  await statusServer.start();
  try {
    await runGuardianService({
      config,
      paths,
      monitoringPolicyStore,
      signal: controller.signal,
    });
  } finally {
    await execution.controller?.stop();
    await statusServer.stop();
  }
}

main().catch((error) => {
  process.stderr.write(`Disk Guardian: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
});
