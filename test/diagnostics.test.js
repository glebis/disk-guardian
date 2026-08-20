import assert from 'node:assert/strict';
import { execFile as execFileCallback } from 'node:child_process';
import {
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  stat,
  symlink,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';

import * as guardian from '../src/index.js';

const execFile = promisify(execFileCallback);
const T0 = '2026-08-08T08:00:00.000Z';
const T1 = '2026-08-08T09:00:00.000Z';

async function temporaryHome(t) {
  const root = await mkdtemp(join(tmpdir(), 'disk-guardian-diagnostics-'));
  const homePath = join(root, 'home');
  await mkdir(homePath);
  t.after(async () => {
    await chmod(root, 0o700).catch(() => {});
    await execFile('/usr/bin/trash', [root]);
  });
  return { root, homePath };
}

async function writeBytes(path, size) {
  await mkdir(join(path, '..'), { recursive: true });
  await writeFile(path, Buffer.alloc(size, 120));
}

function diagnosticReport(observedAt, bytes = '0') {
  return {
    schemaVersion: 1,
    observedAt,
    scopes: [{
      id: 'user.downloads',
      root: '/trusted-home/Downloads',
      files: bytes === '0' ? 0 : 1,
      folders: 0,
      bytes,
      readable: true,
    }],
    totals: { files: bytes === '0' ? 0 : 1, folders: 0, bytes },
    topCandidates: bytes === '0' ? [] : [{
      scope: 'user.downloads',
      kind: 'file',
      relativePath: 'file.bin',
      bytes,
    }],
    observations: bytes === '0' ? [] : [{
      scope: 'user.downloads',
      kind: 'file',
      relativePath: 'file.bin',
      bytes,
    }],
    partial: false,
    limitsHit: [],
    errors: [],
  };
}

async function snapshotTree(root, relative = '') {
  const path = relative ? join(root, relative) : root;
  const entries = await readdir(path, { withFileTypes: true });
  const snapshot = [];
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    const childRelative = relative ? join(relative, entry.name) : entry.name;
    const childPath = join(root, childRelative);
    const metadata = await lstat(childPath);
    if (metadata.isSymbolicLink()) {
      snapshot.push({ path: childRelative, kind: 'symlink' });
    } else if (metadata.isDirectory()) {
      snapshot.push({ path: childRelative, kind: 'folder' });
      snapshot.push(...await snapshotTree(root, childRelative));
    } else {
      snapshot.push({
        path: childRelative,
        kind: 'file',
        bytes: String(metadata.size),
        contents: (await readFile(childPath)).toString('hex'),
      });
    }
  }
  return snapshot;
}

test('SafeDiagnosticsScanner maps fixed scopes and returns deterministic totals without following symlinks', async (t) => {
  const { root, homePath } = await temporaryHome(t);
  const caches = join(homePath, 'Library', 'Caches');
  const downloads = join(homePath, 'Downloads');
  const developerBuilds = join(homePath, 'Library', 'Developer', 'Xcode', 'DerivedData');
  const trash = join(homePath, '.Trash');
  await writeBytes(join(caches, 'cache.bin'), 3);
  await writeBytes(join(downloads, 'alpha.bin'), 10);
  await writeBytes(join(downloads, 'folder', 'bravo.bin'), 20);
  await writeBytes(join(downloads, 'folder', 'charlie.bin'), 5);
  await writeBytes(join(developerBuilds, 'build.bin'), 7);
  await writeBytes(join(trash, 'trash.bin'), 11);

  const outside = join(root, 'outside');
  await writeBytes(join(outside, 'must-not-be-counted.bin'), 99);
  await symlink(outside, join(downloads, 'outside-link'));
  await writeBytes(join(downloads, '.hidden', 'secret.bin'), 101);
  const excludedPath = join(downloads, 'sensitive');
  await writeBytes(join(excludedPath, 'private.bin'), 103);

  const scanner = new guardian.SafeDiagnosticsScanner({
    homePath,
    excludedPaths: [excludedPath],
  });
  const progress = [];
  const report = await scanner.scan({
    scopes: [
      'user.caches',
      'user.downloads',
      'user.developer-builds',
      'user.trash',
    ],
    observedAt: T0,
    maxFiles: 100,
    maxDepth: 10,
    maxDurationMs: 10_000,
    topLimit: 10,
    onProgress: (update) => progress.push(update),
  });

  assert.deepEqual(
    report.scopes.map(({ id, root: scopeRoot }) => ({ id, root: scopeRoot })),
    [
      { id: 'user.caches', root: caches },
      { id: 'user.downloads', root: downloads },
      { id: 'user.developer-builds', root: developerBuilds },
      { id: 'user.trash', root: trash },
    ],
  );
  assert.deepEqual(report.totals, { files: 6, folders: 1, bytes: '56' });
  assert.deepEqual(report.topCandidates.slice(0, 4), [
    { scope: 'user.downloads', kind: 'folder', relativePath: 'folder', bytes: '25' },
    { scope: 'user.downloads', kind: 'file', relativePath: 'folder/bravo.bin', bytes: '20' },
    { scope: 'user.trash', kind: 'file', relativePath: 'trash.bin', bytes: '11' },
    { scope: 'user.downloads', kind: 'file', relativePath: 'alpha.bin', bytes: '10' },
  ]);
  assert.equal(report.partial, false);
  assert.deepEqual(report.errors, []);
  assert.equal(JSON.stringify(report).includes('must-not-be-counted'), false);
  assert.equal(JSON.stringify(report).includes('secret.bin'), false);
  assert.equal(JSON.stringify(report).includes('private.bin'), false);
  assert.deepEqual(progress, [
    { scope: 'user.caches', completedScopes: 1, totalScopes: 4, progress: 25 },
    { scope: 'user.downloads', completedScopes: 2, totalScopes: 4, progress: 50 },
    { scope: 'user.developer-builds', completedScopes: 3, totalScopes: 4, progress: 75 },
    { scope: 'user.trash', completedScopes: 4, totalScopes: 4, progress: 100 },
  ]);
});

test('SafeDiagnosticsScanner enforces file and depth limits with explicit partial results', async (t) => {
  const { homePath } = await temporaryHome(t);
  const downloads = join(homePath, 'Downloads');
  await writeBytes(join(downloads, 'a.bin'), 1);
  await writeBytes(join(downloads, 'b.bin'), 2);
  await writeBytes(join(downloads, 'deep', 'deeper', 'c.bin'), 4);
  const scanner = new guardian.SafeDiagnosticsScanner({ homePath });

  const fileLimited = await scanner.scan({
    scopes: ['user.downloads'],
    observedAt: T0,
    maxFiles: 2,
    maxDepth: 10,
    maxDurationMs: 10_000,
  });
  assert.equal(fileLimited.partial, true);
  assert.deepEqual(fileLimited.limitsHit, ['max_files']);
  assert.equal(fileLimited.totals.files, 2);

  const depthLimited = await scanner.scan({
    scopes: ['user.downloads'],
    observedAt: T0,
    maxFiles: 100,
    maxDepth: 1,
    maxDurationMs: 10_000,
  });
  assert.equal(depthLimited.partial, true);
  assert.deepEqual(depthLimited.limitsHit, ['max_depth']);
  assert.equal(depthLimited.topCandidates.some(({ relativePath }) => relativePath === 'deep/deeper/c.bin'), false);
});

test('SafeDiagnosticsScanner enforces duration and cancellation without a shell', async (t) => {
  const { homePath } = await temporaryHome(t);
  await writeBytes(join(homePath, 'Downloads', 'a.bin'), 1);
  let tick = 0;
  const scanner = new guardian.SafeDiagnosticsScanner({
    homePath,
    monotonicNow: () => {
      tick += 10;
      return tick;
    },
  });
  const timed = await scanner.scan({
    scopes: ['user.downloads'],
    observedAt: T0,
    maxFiles: 100,
    maxDepth: 10,
    maxDurationMs: 5,
  });
  assert.equal(timed.partial, true);
  assert.deepEqual(timed.limitsHit, ['max_duration']);

  const controller = new AbortController();
  controller.abort();
  await assert.rejects(
    () => scanner.scan({
      scopes: ['user.downloads'],
      observedAt: T0,
      maxFiles: 100,
      maxDepth: 10,
      maxDurationMs: 10_000,
      signal: controller.signal,
    }),
    /abort|cancel/i,
  );
});

test('SafeDiagnosticsScanner reports permission failures without discarding readable totals', async (t) => {
  const { homePath } = await temporaryHome(t);
  const downloads = join(homePath, 'Downloads');
  const denied = join(downloads, 'z-denied');
  await writeBytes(join(downloads, 'a-readable.bin'), 4);
  await writeBytes(join(denied, 'unreadable.bin'), 20);
  await chmod(denied, 0o000);
  t.after(async () => {
    await chmod(denied, 0o700).catch(() => {});
  });

  const scanner = new guardian.SafeDiagnosticsScanner({ homePath });
  const report = await scanner.scan({
    scopes: ['user.downloads'],
    observedAt: T0,
    maxFiles: 100,
    maxDepth: 10,
    maxDurationMs: 10_000,
  });

  assert.equal(report.partial, true);
  assert.deepEqual(report.totals, { files: 1, folders: 0, bytes: '4' });
  assert.equal(report.errors.length, 1);
  assert.equal(report.errors[0].scope, 'user.downloads');
  assert.equal(report.errors[0].relativePath, 'z-denied');
  assert.match(report.errors[0].code, /EACCES|EPERM/);
});

test('SafeDiagnosticsScanner creates a data-only preview without filesystem mutation', async (t) => {
  const { homePath } = await temporaryHome(t);
  await writeBytes(join(homePath, 'Downloads', 'large.bin'), 20);
  await writeBytes(join(homePath, 'Downloads', 'small.bin'), 5);
  const scanner = new guardian.SafeDiagnosticsScanner({ homePath });
  const before = await snapshotTree(homePath);
  const scan = await scanner.scan({
    scopes: ['user.downloads'],
    observedAt: T0,
    maxFiles: 100,
    maxDepth: 10,
    maxDurationMs: 10_000,
    topLimit: 10,
  });

  const preview = scanner.createPreview(scan, { limit: 2 });

  assert.equal(preview.schemaVersion, 1);
  assert.equal(preview.generatedFrom, T0);
  assert.deepEqual(preview.candidates, scan.topCandidates.slice(0, 2));
  assert.doesNotThrow(() => JSON.stringify(preview));
  assert.deepEqual(await snapshotTree(homePath), before);
});

test('SafeDiagnosticsScanner compares growth across two scans deterministically', async (t) => {
  const { homePath } = await temporaryHome(t);
  const downloads = join(homePath, 'Downloads');
  const growing = join(downloads, 'growing.bin');
  await writeBytes(growing, 10);
  const scanner = new guardian.SafeDiagnosticsScanner({ homePath });
  const options = {
    scopes: ['user.downloads'],
    maxFiles: 100,
    maxDepth: 10,
    maxDurationMs: 10_000,
    topLimit: 10,
  };
  const previous = await scanner.scan({ ...options, observedAt: T0 });
  await writeBytes(growing, 15);
  await writeBytes(join(downloads, 'new.bin'), 7);
  const current = await scanner.scan({ ...options, observedAt: T1 });

  const growth = scanner.compareGrowth(previous, current);

  assert.deepEqual(growth.totals, { filesDelta: 1, bytesDelta: '12' });
  assert.deepEqual(growth.scopes, {
    'user.downloads': { bytesDelta: '12', filesDelta: 1 },
  });
  assert.equal(growth.candidateCount, 2);
  assert.deepEqual(growth.candidates, [
    {
      scope: 'user.downloads',
      relativePath: 'new.bin',
      previousBytes: '0',
      currentBytes: '7',
      deltaBytes: '7',
    },
    {
      scope: 'user.downloads',
      relativePath: 'growing.bin',
      previousBytes: '10',
      currentBytes: '15',
      deltaBytes: '5',
    },
  ]);

  // The wire cap keeps the top growers and still reports the true total.
  const capped = scanner.compareGrowth(previous, current, { limit: 1 });
  assert.equal(capped.candidateCount, 2);
  assert.equal(capped.candidates.length, 1);
  assert.equal(capped.candidates[0].relativePath, 'new.bin');
});

test('DiagnosticReportLog durably appends ordered owner-only NDJSON and reopens it', async (t) => {
  const { root } = await temporaryHome(t);
  const path = join(root, 'state', 'diagnostics.ndjson');
  const reports = [diagnosticReport(T0, '10'), diagnosticReport(T1, '15')];
  const log = new guardian.DiagnosticReportLog(path);

  for (const report of reports) await log.append(report);

  assert.equal(
    await readFile(path, 'utf8'),
    `${reports.map((report) => JSON.stringify(report)).join('\n')}\n`,
  );
  assert.equal((await stat(path)).mode & 0o777, 0o600);
  assert.deepEqual(await new guardian.DiagnosticReportLog(path).readRecent({ limit: 10 }), reports);
  await assert.rejects(
    () => log.append(diagnosticReport(T1, '20')),
    /later|order|time/i,
  );
});

test('DiagnosticReportLog compacts retention through an owner-only atomic rewrite', async (t) => {
  const { root } = await temporaryHome(t);
  const directory = join(root, 'state');
  const path = join(directory, 'diagnostics.ndjson');
  const reports = [
    diagnosticReport(T0, '10'),
    diagnosticReport(T1, '15'),
    diagnosticReport('2026-08-08T10:00:00.000Z', '20'),
  ];
  const log = new guardian.DiagnosticReportLog(path);
  for (const report of reports) await log.append(report);

  assert.equal(await log.compact({ retain: 2 }), 2);

  assert.deepEqual(await log.readRecent({ limit: 10 }), reports.slice(1));
  assert.equal(
    await readFile(path, 'utf8'),
    `${reports.slice(1).map((report) => JSON.stringify(report)).join('\n')}\n`,
  );
  assert.equal((await stat(path)).mode & 0o777, 0o600);
  assert.deepEqual(await readdir(directory), ['diagnostics.ndjson']);
});

test('DiagnosticReportLog fails closed on truncated, invalid, or malformed records', async (t) => {
  const { root } = await temporaryHome(t);
  const valid = diagnosticReport(T0, '10');
  const cases = [
    [`${JSON.stringify(valid)}\n{"schemaVersion":1`, /truncat/i],
    [`${JSON.stringify(valid)}\nnot-json\n`, /invalid|JSON|record/i],
    [`${JSON.stringify({
      ...valid,
      totals: { bytes: '10' },
      topCandidates: [{ scope: 'user.downloads', kind: 'file', relativePath: '../escape', bytes: 'NaN' }],
    })}\n`, /invalid|report|record/i],
  ];

  for (const [index, [content, reason]] of cases.entries()) {
    const path = join(root, `corrupt-${index}.ndjson`);
    await writeFile(path, content, { mode: 0o600 });
    await assert.rejects(
      () => new guardian.DiagnosticReportLog(path).readRecent({ limit: 10 }),
      reason,
    );
  }
});

test('runGuardianDiagnostics persists reports, growth, preview, and owner-only status', async (t) => {
  const { root, homePath } = await temporaryHome(t);
  const dataDirectory = join(root, 'state');
  const paths = guardian.resolveGuardianPaths({ homeDirectory: homePath, dataDirectory });
  const growing = join(homePath, 'Downloads', 'growing.bin');
  await writeBytes(growing, 10);
  const limits = {
    maxFiles: 100,
    maxDepth: 10,
    maxDurationMs: 10_000,
    topLimit: 10,
    previewLimit: 2,
  };

  const first = await guardian.runGuardianDiagnostics({
    paths,
    homeDirectory: homePath,
    now: T0,
    scopes: ['user.downloads'],
    limits,
  });
  await writeBytes(growing, 15);
  await writeBytes(join(homePath, 'Downloads', 'new.bin'), 7);
  const second = await guardian.runGuardianDiagnostics({
    paths,
    homeDirectory: homePath,
    now: T1,
    scopes: ['user.downloads'],
    limits,
  });

  const reports = await new guardian.DiagnosticReportLog(paths.diagnosticLogPath).readRecent({ limit: 10 });
  assert.deepEqual(reports, [first.report, second.report]);
  assert.deepEqual(second.growth.totals, { filesDelta: 1, bytesDelta: '12' });
  assert.deepEqual(second.growth.candidates.map(({ relativePath, deltaBytes }) => ({
    relativePath,
    deltaBytes,
  })), [
    { relativePath: 'new.bin', deltaBytes: '7' },
    { relativePath: 'growing.bin', deltaBytes: '5' },
  ]);
  assert.equal(second.preview.generatedFrom, T1);
  assert.deepEqual(JSON.parse(await readFile(paths.diagnosticStatusPath, 'utf8')), second);
  assert.equal((await stat(paths.diagnosticStatusPath)).mode & 0o777, 0o600);
  assert.equal((await stat(paths.diagnosticLogPath)).mode & 0o777, 0o600);
  assert.deepEqual(
    (await readdir(dataDirectory)).sort(),
    ['diagnostics-status.json', 'diagnostics.ndjson'],
  );
});
