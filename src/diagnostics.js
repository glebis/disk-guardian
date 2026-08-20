import { createHash } from 'node:crypto';
import { appendFile, chmod, lstat, mkdir, open, readFile, readdir, rename, unlink, writeFile } from 'node:fs/promises';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { performance } from 'node:perf_hooks';
import { setTimeout as delay } from 'node:timers/promises';

const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const SCOPE_PATHS = Object.freeze({
  'user.caches': ['Library', 'Caches'],
  'user.downloads': ['Downloads'],
  'user.developer-builds': ['Library', 'Developer', 'Xcode', 'DerivedData'],
  'user.trash': ['.Trash'],
});
const LIMIT_CODES = new Set(['max_files', 'max_depth', 'max_duration']);
export const DIAGNOSTIC_SCOPE_IDS = Object.freeze(Object.keys(SCOPE_PATHS));
/**
 * Growth candidates travel over the local IPC socket inside get_diagnostics.
 * An unbounded list of growers made that response several megabytes on real
 * disks; the wire needs the top growers, not every one of them.
 */
export const MAX_GROWTH_CANDIDATES = 25;
const LOG_QUEUES = new Map();

function compareText(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function requirePositiveInteger(value, name) {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new TypeError(`${name} must be a positive safe integer`);
  }
}

function requireObservedAt(value) {
  if (typeof value !== 'string'
    || !ISO_INSTANT.test(value)
    || Number.isNaN(Date.parse(value))
    || new Date(value).toISOString() !== value) {
    throw new TypeError('observedAt must be a canonical ISO instant');
  }
}

function isWithin(parent, child) {
  const suffix = relative(parent, child);
  return suffix === '' || (!suffix.startsWith(`..${sep}`) && suffix !== '..' && !isAbsolute(suffix));
}

export function resolveDiagnosticScopeRoot(homePath, scope) {
  if (typeof homePath !== 'string' || !isAbsolute(homePath)) {
    throw new TypeError('homePath must be a trusted absolute path');
  }
  const segments = SCOPE_PATHS[scope];
  if (!segments) throw new TypeError(`unsupported diagnostic scope: ${scope}`);
  const home = resolve(homePath);
  const root = resolve(home, ...segments);
  if (!isWithin(home, root)) throw new TypeError('diagnostic scope escaped the trusted home');
  return root;
}

function errorCode(error) {
  return typeof error?.code === 'string' ? error.code : 'FS_ERROR';
}

function asCandidate(scope, kind, relativePath, bytes) {
  return { scope, kind, relativePath, bytes: String(bytes) };
}

function sortCandidates(left, right) {
  const byteOrder = BigInt(right.bytes) - BigInt(left.bytes);
  if (byteOrder !== 0n) return byteOrder > 0n ? 1 : -1;
  return compareText(`${left.scope}/${left.relativePath}/${left.kind}`, `${right.scope}/${right.relativePath}/${right.kind}`);
}

function validateReport(report) {
  requireObservedAt(report?.observedAt);
  const decimal = (value) => typeof value === 'string' && /^\d+$/.test(value);
  const count = (value) => Number.isSafeInteger(value) && value >= 0;
  const relativePath = (value, allowEmpty = false) => typeof value === 'string'
    && (allowEmpty || value.length > 0)
    && !isAbsolute(value)
    && !value.includes('\0')
    && value.split('/').every((part) => part !== '.' && part !== '..');
  const scopeIds = new Set();
  const validScope = (scope) => scope && typeof scope === 'object'
    && Object.hasOwn(SCOPE_PATHS, scope.id)
    && typeof scope.root === 'string' && isAbsolute(scope.root)
    && count(scope.files) && count(scope.folders) && decimal(scope.bytes)
    && typeof scope.readable === 'boolean'
    && !scopeIds.has(scope.id) && Boolean(scopeIds.add(scope.id));
  const validCandidate = (candidate, requiredKind) => candidate && typeof candidate === 'object'
    && scopeIds.has(candidate.scope)
    && ['file', 'folder'].includes(candidate.kind)
    && (requiredKind === undefined || candidate.kind === requiredKind)
    && relativePath(candidate.relativePath)
    && decimal(candidate.bytes);
  if (report?.schemaVersion !== 1
    || !Array.isArray(report.scopes) || !report.scopes.every(validScope)
    || !count(report.totals?.files) || !count(report.totals?.folders) || !decimal(report.totals?.bytes)
    || !Array.isArray(report.topCandidates) || !report.topCandidates.every((item) => validCandidate(item))
    || !Array.isArray(report.observations) || !report.observations.every((item) => validCandidate(item, 'file'))
    || report.observations.length !== report.totals.files
    || report.observations.reduce((sum, item) => sum + BigInt(item.bytes), 0n) !== BigInt(report.totals.bytes)
    || typeof report.partial !== 'boolean'
    || !Array.isArray(report.limitsHit)
    || new Set(report.limitsHit).size !== report.limitsHit.length
    || report.limitsHit.some((code) => !LIMIT_CODES.has(code))
    || !Array.isArray(report.errors)
    || report.errors.some((error) => !scopeIds.has(error?.scope)
      || !relativePath(error.relativePath, true)
      || typeof error.code !== 'string' || !/^[A-Z0-9_]{1,64}$/.test(error.code))) {
    throw new TypeError('invalid diagnostic report');
  }
  return report;
}

async function withLogLock(path, operation) {
  const prior = LOG_QUEUES.get(path) ?? Promise.resolve();
  const current = prior.catch(() => {}).then(async () => {
    await mkdir(dirname(path), { recursive: true, mode: 0o700 });
    const lockPath = `${path}.lock`;
    let handle;
    for (let attempt = 0; attempt < 200; attempt += 1) {
      try {
        handle = await open(lockPath, 'wx', 0o600);
        break;
      } catch (error) {
        if (error?.code !== 'EEXIST') throw error;
        await delay(10);
      }
    }
    if (!handle) throw new Error(`diagnostic log lock is already held: ${path}`);
    try {
      return await operation();
    } finally {
      await handle.close();
      await unlink(lockPath).catch(() => {});
    }
  });
  LOG_QUEUES.set(path, current);
  current.finally(() => {
    if (LOG_QUEUES.get(path) === current) LOG_QUEUES.delete(path);
  }).catch(() => {});
  return current;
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

export class SafeDiagnosticsScanner {
  constructor({ homePath, excludedPaths = [], monotonicNow = () => performance.now() }) {
    if (typeof homePath !== 'string' || !isAbsolute(homePath)) {
      throw new TypeError('homePath must be a trusted absolute path');
    }
    if (!Array.isArray(excludedPaths) || excludedPaths.some((path) => typeof path !== 'string' || !isAbsolute(path))) {
      throw new TypeError('excludedPaths must contain absolute paths');
    }
    if (typeof monotonicNow !== 'function') throw new TypeError('monotonicNow must be a function');
    this.homePath = resolve(homePath);
    this.excludedPaths = excludedPaths.map((path) => resolve(path));
    this.monotonicNow = monotonicNow;
  }

  resolveScope(scope) {
    return resolveDiagnosticScopeRoot(this.homePath, scope);
  }

  async scan({
    scopes,
    observedAt,
    maxFiles,
    maxDepth,
    maxDurationMs,
    topLimit = 20,
    signal,
    onProgress,
  }) {
    requireObservedAt(observedAt);
    if (!Array.isArray(scopes) || scopes.length === 0 || new Set(scopes).size !== scopes.length) {
      throw new TypeError('scopes must be a non-empty unique list');
    }
    requirePositiveInteger(maxFiles, 'maxFiles');
    if (!Number.isSafeInteger(maxDepth) || maxDepth < 0) throw new TypeError('maxDepth must be a non-negative safe integer');
    requirePositiveInteger(maxDurationMs, 'maxDurationMs');
    requirePositiveInteger(topLimit, 'topLimit');
    if (onProgress !== undefined && typeof onProgress !== 'function') {
      throw new TypeError('onProgress must be a function');
    }
    for (const scope of scopes) this.resolveScope(scope);

    const startedAt = this.monotonicNow();
    const limitsHit = new Set();
    const errors = [];
    const candidates = [];
    let files = 0;
    let folders = 0;
    let bytes = 0n;
    let stopped = false;

    const checkpoint = () => {
      if (signal?.aborted) {
        const error = new Error('diagnostic scan aborted');
        error.name = 'AbortError';
        throw error;
      }
      if (this.monotonicNow() - startedAt > maxDurationMs) {
        limitsHit.add('max_duration');
        stopped = true;
        return false;
      }
      return !stopped;
    };

    const excluded = (path) => this.excludedPaths.some((excludedPath) => isWithin(excludedPath, path));

    const visitDirectory = async (scope, root, path, depth, relativePath, countFolder) => {
      if (!checkpoint()) return { bytes: 0n, counted: false };
      let entries;
      try {
        entries = await readdir(path, { withFileTypes: true });
      } catch (error) {
        errors.push({ scope, relativePath, code: errorCode(error) });
        return { bytes: 0n, counted: false };
      }
      if (countFolder) folders += 1;
      let directoryBytes = 0n;
      entries.sort((left, right) => compareText(left.name, right.name));
      for (const entry of entries) {
        if (!checkpoint()) break;
        if (entry.name.startsWith('.')) continue;
        const childPath = join(path, entry.name);
        const childRelative = relativePath ? `${relativePath}/${entry.name}` : entry.name;
        if (excluded(childPath)) continue;
        let metadata;
        try {
          metadata = await lstat(childPath);
        } catch (error) {
          errors.push({ scope, relativePath: childRelative, code: errorCode(error) });
          continue;
        }
        if (metadata.isSymbolicLink()) continue;
        if (metadata.isDirectory()) {
          if (depth >= maxDepth) {
            limitsHit.add('max_depth');
            continue;
          }
          const nested = await visitDirectory(scope, root, childPath, depth + 1, childRelative, true);
          if (nested.counted) {
            directoryBytes += nested.bytes;
            candidates.push(asCandidate(scope, 'folder', childRelative, nested.bytes));
          }
          continue;
        }
        if (!metadata.isFile()) continue;
        if (files >= maxFiles) {
          limitsHit.add('max_files');
          stopped = true;
          break;
        }
        files += 1;
        const size = BigInt(metadata.size);
        bytes += size;
        directoryBytes += size;
        candidates.push(asCandidate(scope, 'file', childRelative, size));
      }
      return { bytes: directoryBytes, counted: true };
    };

    const scopeReports = [];
    for (const [scopeIndex, scope] of scopes.entries()) {
      const root = this.resolveScope(scope);
      const beforeFiles = files;
      const beforeFolders = folders;
      const beforeBytes = bytes;
      const result = stopped
        ? { bytes: 0n, counted: false }
        : await visitDirectory(scope, root, root, 0, '', false);
      scopeReports.push({
        id: scope,
        root,
        files: files - beforeFiles,
        folders: folders - beforeFolders,
        bytes: String(bytes - beforeBytes),
        readable: result.counted,
      });
      await onProgress?.({
        scope,
        completedScopes: scopeIndex + 1,
        totalScopes: scopes.length,
        progress: Math.floor(((scopeIndex + 1) * 100) / scopes.length),
      });
      if (stopped) break;
    }

    candidates.sort(sortCandidates);
    return {
      schemaVersion: 1,
      observedAt,
      scopes: scopeReports,
      totals: { files, folders, bytes: String(bytes) },
      topCandidates: candidates.slice(0, topLimit),
      observations: candidates.filter(({ kind }) => kind === 'file'),
      partial: limitsHit.size > 0 || errors.length > 0,
      limitsHit: [...limitsHit].sort(compareText),
      errors,
    };
  }

  createPreview(scan, { limit = 20 } = {}) {
    requirePositiveInteger(limit, 'limit');
    if (!scan || scan.schemaVersion !== 1 || !Array.isArray(scan.topCandidates)) {
      throw new TypeError('scan must be a diagnostic report');
    }
    const candidates = [];
    for (const candidate of scan.topCandidates) {
      const covered = candidates.some((selected) => selected.scope === candidate.scope
        && selected.kind === 'folder'
        && (candidate.relativePath === selected.relativePath
          || candidate.relativePath.startsWith(`${selected.relativePath}/`)));
      if (!covered) candidates.push(structuredClone(candidate));
      if (candidates.length === limit) break;
    }
    const estimatedBytes = candidates.reduce((sum, candidate) => sum + BigInt(candidate.bytes), 0n);
    const digestInput = JSON.stringify({ generatedFrom: scan.observedAt, candidates });
    return {
      schemaVersion: 1,
      generatedFrom: scan.observedAt,
      previewRef: `sha256:${createHash('sha256').update(digestInput).digest('hex')}`,
      estimatedBytes: String(estimatedBytes),
      candidates,
    };
  }

  compareGrowth(previous, current, { limit = MAX_GROWTH_CANDIDATES } = {}) {
    if (!previous || !current || previous.schemaVersion !== 1 || current.schemaVersion !== 1) {
      throw new TypeError('two diagnostic reports are required');
    }
    requirePositiveInteger(limit, 'limit');
    const previousScopes = previous.scopes.map(({ id }) => id).sort(compareText);
    const currentScopes = current.scopes.map(({ id }) => id).sort(compareText);
    if (JSON.stringify(previousScopes) !== JSON.stringify(currentScopes)) {
      throw new Error('diagnostic reports have incompatible scopes');
    }
    const key = ({ scope, relativePath }) => `${scope}\u0000${relativePath}`;
    const previousFiles = new Map((previous.observations ?? []).map((entry) => [key(entry), entry]));
    const currentFiles = new Map((current.observations ?? []).map((entry) => [key(entry), entry]));
    const candidates = [];
    for (const [id, entry] of currentFiles) {
      const before = previousFiles.get(id);
      const previousBytes = BigInt(before?.bytes ?? '0');
      const currentBytes = BigInt(entry.bytes);
      const deltaBytes = currentBytes - previousBytes;
      if (deltaBytes <= 0n) continue;
      candidates.push({
        scope: entry.scope,
        relativePath: entry.relativePath,
        previousBytes: String(previousBytes),
        currentBytes: String(currentBytes),
        deltaBytes: String(deltaBytes),
      });
    }
    candidates.sort((left, right) => {
      const byteOrder = BigInt(right.deltaBytes) - BigInt(left.deltaBytes);
      if (byteOrder !== 0n) return byteOrder > 0n ? 1 : -1;
      return compareText(`${left.scope}/${left.relativePath}`, `${right.scope}/${right.relativePath}`);
    });
    // Exact per-scope deltas from the reports' own totals — bounded by the
    // fixed scope count, unlike the per-entry candidate list.
    const previousByScope = new Map(previous.scopes.map((scope) => [scope.id, scope]));
    const scopes = {};
    for (const scope of current.scopes) {
      const before = previousByScope.get(scope.id);
      scopes[scope.id] = {
        bytesDelta: String(BigInt(scope.bytes) - BigInt(before?.bytes ?? '0')),
        filesDelta: scope.files - (before?.files ?? 0),
      };
    }
    return {
      schemaVersion: 1,
      previousObservedAt: previous.observedAt,
      currentObservedAt: current.observedAt,
      totals: {
        filesDelta: current.totals.files - previous.totals.files,
        bytesDelta: String(BigInt(current.totals.bytes) - BigInt(previous.totals.bytes)),
      },
      scopes,
      candidates: candidates.slice(0, limit),
      candidateCount: candidates.length,
    };
  }
}

export class DiagnosticReportLog {
  constructor(path) {
    if (typeof path !== 'string' || path.length === 0) throw new TypeError('diagnostic log path is required');
    this.path = resolve(path);
  }

  async readRecent({ limit = 30 } = {}) {
    requirePositiveInteger(limit, 'limit');
    if (limit > 10_000) throw new RangeError('limit must be at most 10000');
    let raw;
    try {
      raw = await readFile(this.path, 'utf8');
    } catch (error) {
      if (error?.code === 'ENOENT') return [];
      throw error;
    }
    if (raw !== '' && !raw.endsWith('\n')) throw new Error(`truncated NDJSON record in ${this.path}`);
    const records = raw === '' ? [] : raw.slice(0, -1).split('\n').map((line, index) => {
      try {
        return validateReport(JSON.parse(line));
      } catch (error) {
        throw new Error(`invalid diagnostic record ${index + 1}: ${error.message}`);
      }
    });
    for (let index = 1; index < records.length; index += 1) {
      if (records[index].observedAt <= records[index - 1].observedAt) {
        throw new Error(`diagnostic log is not strictly ordered at record ${index + 1}`);
      }
    }
    return records.slice(-limit);
  }

  async append(report) {
    validateReport(report);
    await withLogLock(this.path, async () => {
      const latest = (await this.readRecent({ limit: 1 })).at(-1);
      if (latest && report.observedAt <= latest.observedAt) {
        throw new Error('new diagnostic report time must be later than the existing log');
      }
      await appendFile(this.path, `${JSON.stringify(report)}\n`, { encoding: 'utf8', mode: 0o600 });
      await chmod(this.path, 0o600);
    });
  }

  async compact({ retain }) {
    requirePositiveInteger(retain, 'retain');
    return withLogLock(this.path, async () => {
      const records = await this.readRecent({ limit: Math.min(retain, 10_000) });
      await atomicWrite(this.path, records.length ? `${records.map(JSON.stringify).join('\n')}\n` : '');
      return records.length;
    });
  }
}

export function formatDiagnosticReport(report, { format = 'human', growth } = {}) {
  validateReport(report);
  if (format === 'json') return JSON.stringify({ report, ...(growth ? { growth } : {}) }, null, 2);
  if (format === 'ndjson') return `${JSON.stringify({ report, ...(growth ? { growth } : {}) })}\n`;
  if (format !== 'human') throw new TypeError(`unsupported diagnostic format: ${format}`);
  const formatBytes = (value) => {
    const bytes = BigInt(value);
    if (bytes >= 1_000_000_000n) return `${(Number(bytes / 100_000_000n) / 10).toFixed(1)} GB`;
    if (bytes >= 1_000_000n) return `${(Number(bytes / 100_000n) / 10).toFixed(1)} MB`;
    if (bytes >= 1_000n) return `${(Number(bytes / 100n) / 10).toFixed(1)} KB`;
    return `${bytes} B`;
  };
  const partial = report.partial ? ' (partial)' : '';
  const lines = [
    `${report.observedAt}  ${formatBytes(report.totals.bytes)} across ${report.totals.files} files${partial}`,
  ];
  if (growth) {
    const delta = BigInt(growth.totals.bytesDelta);
    lines.push(`Growth since ${growth.previousObservedAt}: ${delta >= 0n ? '+' : '-'}${formatBytes(delta < 0n ? -delta : delta)}`);
  }
  for (const candidate of report.topCandidates.slice(0, 10)) {
    lines.push(`${formatBytes(candidate.bytes)}  ${candidate.scope}:${candidate.relativePath} [${candidate.kind}]`);
  }
  return lines.join('\n');
}
