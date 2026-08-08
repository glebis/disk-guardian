import {
  appendFile,
  chmod,
  mkdir,
  open,
  readFile,
  rename,
  unlink,
  writeFile,
} from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

import { evaluateDiskRisk, validateDiskSample } from './monitor.js';

const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const FILE_QUEUES = new Map();

function isIsoInstant(value) {
  return typeof value === 'string'
    && ISO_INSTANT.test(value)
    && !Number.isNaN(Date.parse(value))
    && new Date(value).toISOString() === value;
}

async function acquireLock(path) {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    try {
      return await open(path, 'wx', 0o600);
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error;
      await delay(10);
    }
  }
  throw new Error(`monitoring log lock is already held: ${path}`);
}

function serialize(path, operation) {
  const previous = FILE_QUEUES.get(path) ?? Promise.resolve();
  const current = previous.catch(() => {}).then(operation);
  FILE_QUEUES.set(path, current);
  current.finally(() => {
    if (FILE_QUEUES.get(path) === current) FILE_QUEUES.delete(path);
  }).catch(() => {});
  return current;
}

async function withFileLock(path, operation) {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  return serialize(path, async () => {
    const lockPath = `${path}.lock`;
    const handle = await acquireLock(lockPath);
    try {
      return await operation();
    } finally {
      await handle.close();
      await unlink(lockPath).catch(() => {});
    }
  });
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

function parseRecords(raw, path) {
  if (raw === '') return [];
  if (!raw.endsWith('\n')) throw new Error(`truncated NDJSON record in ${path}`);
  return raw.slice(0, -1).split('\n').map((line, index) => {
    try {
      const record = JSON.parse(line);
      validateDiskSample(record);
      return record;
    } catch (error) {
      throw new Error(`invalid NDJSON record ${index + 1} in ${path}: ${error.message}`);
    }
  });
}

export class DiskSampleLog {
  #path;

  constructor(path) {
    if (typeof path !== 'string' || path.length === 0) {
      throw new TypeError('sample log path is required');
    }
    this.#path = resolve(path);
  }

  append(sample) {
    validateDiskSample(sample);
    return withFileLock(this.#path, async () => {
      const existing = await this.#readAll();
      const latest = existing.at(-1);
      if (latest && Date.parse(sample.observedAt) <= Date.parse(latest.observedAt)) {
        throw new Error('new sample time must be later than the existing log');
      }
      await appendFile(this.#path, `${JSON.stringify(sample)}\n`, {
        encoding: 'utf8',
        mode: 0o600,
      });
      await chmod(this.#path, 0o600);
    });
  }

  async #readAll() {
    let raw;
    try {
      raw = await readFile(this.#path, 'utf8');
    } catch (error) {
      if (error?.code === 'ENOENT') return [];
      throw error;
    }
    const records = parseRecords(raw, this.#path);
    for (let index = 1; index < records.length; index += 1) {
      if (Date.parse(records[index].observedAt) <= Date.parse(records[index - 1].observedAt)) {
        throw new Error(`sample log is not strictly ordered at record ${index + 1}`);
      }
    }
    return records;
  }

  async readRecent({ limit = 288, since } = {}) {
    if (!Number.isSafeInteger(limit) || limit <= 0 || limit > 100_000) {
      throw new RangeError('history limit must be between 1 and 100000');
    }
    if (since !== undefined && !isIsoInstant(since)) {
      throw new TypeError('history since must be an ISO instant');
    }
    const records = await this.#readAll();
    const filtered = since === undefined
      ? records
      : records.filter((sample) => sample.observedAt >= since);
    return filtered.slice(-limit);
  }

  compact({ retain }) {
    if (!Number.isSafeInteger(retain) || retain <= 0 || retain > 100_000) {
      throw new RangeError('retained sample count must be between 1 and 100000');
    }
    return withFileLock(this.#path, async () => {
      const records = await this.#readAll();
      const kept = records.slice(-retain);
      const content = kept.length === 0
        ? ''
        : `${kept.map((sample) => JSON.stringify(sample)).join('\n')}\n`;
      await atomicWrite(this.#path, content);
      return kept.length;
    });
  }
}

function sameCapacitySuffix(samples, current) {
  const suffix = [];
  for (let index = samples.length - 1; index >= 0; index -= 1) {
    const candidate = samples[index];
    if (candidate.targetId !== current.targetId || candidate.totalBytes !== current.totalBytes) break;
    suffix.unshift(candidate);
  }
  return suffix;
}

export async function runMonitoringCycle({
  collectSample,
  sampleLog,
  statusPath,
  policy,
  now,
  historyLimit = 288,
}) {
  if (typeof collectSample !== 'function') throw new TypeError('collectSample is required');
  if (!(sampleLog instanceof DiskSampleLog)) throw new TypeError('sampleLog is required');
  if (!isIsoInstant(now)) throw new TypeError('monitoring cycle now must be an ISO instant');
  const sample = await collectSample();
  validateDiskSample(sample);
  if (sample.observedAt !== now) throw new Error('sample time must match the monitoring cycle clock');
  await sampleLog.append(sample);
  const recent = await sampleLog.readRecent({ limit: historyLimit });
  const comparable = sameCapacitySuffix(recent, sample);
  const evaluation = evaluateDiskRisk(comparable, policy, { now });
  const status = {
    schemaVersion: 1,
    generatedAt: now,
    sample,
    evaluation,
  };
  await withFileLock(resolve(statusPath), () => atomicWrite(
    resolve(statusPath),
    `${JSON.stringify(status)}\n`,
  ));
  return status;
}

export function formatStatus(status, { format = 'human' } = {}) {
  if (!status || status.schemaVersion !== 1 || !status.sample || !status.evaluation) {
    throw new TypeError('valid monitoring status is required');
  }
  if (format === 'json') return JSON.stringify(status, null, 2);
  if (format === 'ndjson') return `${JSON.stringify(status)}\n`;
  if (format !== 'human') throw new TypeError(`unsupported status format: ${format}`);

  const availableGb = Number(BigInt(status.sample.availableBytes) / 100_000_000n) / 10;
  const availablePercent = status.evaluation.availableBasisPoints / 100;
  const reasons = status.evaluation.reasons.length > 0
    ? ` — ${status.evaluation.reasons.join(', ')}`
    : '';
  return `${status.evaluation.severity.toUpperCase()}: ${availableGb.toFixed(1)} GB (${availablePercent.toFixed(1)}%) available${reasons}`;
}
