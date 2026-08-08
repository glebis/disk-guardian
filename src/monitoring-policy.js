import { constants } from 'node:fs';
import { chmod, lstat, mkdir, open, rename, unlink } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

const POLICY_FIELDS = Object.freeze([
  'warningBytes',
  'criticalBytes',
  'warningBasisPoints',
  'criticalBasisPoints',
]);
const DECIMAL_BYTES = /^(0|[1-9]\d*)$/;
const MAX_BYTES_DIGITS = 40;
const MAX_FILE_BYTES = 4_096;
const LOCK_ATTEMPTS = 200;

function exact(value, fields, label) {
  if (!value || Array.isArray(value) || typeof value !== 'object') {
    throw new TypeError(`${label} must be an object`);
  }
  const actual = Object.keys(value).sort();
  const expected = [...fields].sort();
  if (actual.length !== expected.length || actual.some((field, index) => field !== expected[index])) {
    throw new TypeError(`${label} contains an unknown or unsupported field`);
  }
}

function parseBytes(value, field) {
  if (typeof value !== 'string' || value.length > MAX_BYTES_DIGITS || !DECIMAL_BYTES.test(value)) {
    throw new TypeError(`${field} must be a canonical decimal byte string`);
  }
  return BigInt(value);
}

function basisPoints(value, field) {
  if (!Number.isInteger(value) || value < 0 || value > 10_000) {
    throw new TypeError(`${field} must be an integer from 0 to 10000 basis points`);
  }
  return value;
}

export function validateMonitoringPolicy(policy) {
  exact(policy, POLICY_FIELDS, 'monitoring policy');
  const warningBytes = parseBytes(policy.warningBytes, 'warningBytes');
  const criticalBytes = parseBytes(policy.criticalBytes, 'criticalBytes');
  const warningBasisPoints = basisPoints(policy.warningBasisPoints, 'warningBasisPoints');
  const criticalBasisPoints = basisPoints(policy.criticalBasisPoints, 'criticalBasisPoints');
  if (criticalBytes > warningBytes) {
    throw new RangeError('critical byte threshold must not exceed warning threshold');
  }
  if (criticalBasisPoints > warningBasisPoints) {
    throw new RangeError('critical ratio threshold must not exceed warning threshold');
  }
  return Object.freeze({
    warningBytes: String(warningBytes),
    criticalBytes: String(criticalBytes),
    warningBasisPoints,
    criticalBasisPoints,
  });
}

function validateSnapshot(value) {
  exact(value, ['schemaVersion', 'revision', 'policy'], 'monitoring policy snapshot');
  if (value.schemaVersion !== 1) throw new TypeError('unsupported monitoring policy schema');
  if (!Number.isSafeInteger(value.revision) || value.revision < 0) {
    throw new TypeError('monitoring policy revision must be a non-negative safe integer');
  }
  return {
    schemaVersion: 1,
    revision: value.revision,
    policy: validateMonitoringPolicy(value.policy),
  };
}

async function secureDirectory(path) {
  await mkdir(path, { recursive: true, mode: 0o700 });
  const metadata = await lstat(path);
  if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
    throw new Error('monitoring policy directory must be a real directory');
  }
  if (typeof process.getuid === 'function' && metadata.uid !== process.getuid()) {
    throw new Error('monitoring policy directory owner does not match the Guardian user');
  }
  await chmod(path, 0o700);
}

async function readSecure(path) {
  let handle;
  try {
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
    const metadata = await handle.stat();
    if (!metadata.isFile() || (metadata.mode & 0o777) !== 0o600) {
      throw new Error('monitoring policy must be an owner-only regular 0600 file');
    }
    if (typeof process.getuid === 'function' && metadata.uid !== process.getuid()) {
      throw new Error('monitoring policy owner does not match the Guardian user');
    }
    if (metadata.size > MAX_FILE_BYTES) throw new Error('monitoring policy file is too large');
    const raw = await handle.readFile('utf8');
    if (!raw.endsWith('\n')) throw new Error('monitoring policy file is truncated');
    return validateSnapshot(JSON.parse(raw));
  } finally {
    await handle?.close();
  }
}

async function atomicWrite(path, snapshot) {
  const directory = dirname(path);
  const temporary = join(directory, `.${basename(path)}.${crypto.randomUUID()}.tmp`);
  let handle;
  try {
    handle = await open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
    await handle.writeFile(`${JSON.stringify(snapshot, null, 2)}\n`, 'utf8');
    await handle.sync();
    await handle.close();
    handle = null;
    await rename(temporary, path);
    await chmod(path, 0o600);
    const directoryHandle = await open(directory, constants.O_RDONLY);
    try {
      await directoryHandle.sync();
    } finally {
      await directoryHandle.close();
    }
  } catch (error) {
    await handle?.close().catch(() => {});
    await unlink(temporary).catch(() => {});
    throw error;
  }
}

export function monitoringPolicyFromRuntimeConfig(config) {
  return validateMonitoringPolicy({
    warningBytes: config?.riskPolicy?.warningAvailableBytes,
    criticalBytes: config?.riskPolicy?.criticalAvailableBytes,
    warningBasisPoints: config?.riskPolicy?.warningAvailableBasisPoints,
    criticalBasisPoints: config?.riskPolicy?.criticalAvailableBasisPoints,
  });
}

export function applyMonitoringPolicy(config, policy) {
  const accepted = validateMonitoringPolicy(policy);
  return {
    ...config,
    riskPolicy: {
      ...config.riskPolicy,
      warningAvailableBytes: accepted.warningBytes,
      criticalAvailableBytes: accepted.criticalBytes,
      warningAvailableBasisPoints: accepted.warningBasisPoints,
      criticalAvailableBasisPoints: accepted.criticalBasisPoints,
    },
  };
}

export class MonitoringPolicyStore {
  constructor(path, initialPolicy) {
    if (typeof path !== 'string' || path.length === 0) {
      throw new TypeError('monitoring policy path is required');
    }
    this.path = path;
    this.lockPath = `${path}.lock`;
    this.initialPolicy = validateMonitoringPolicy(initialPolicy);
  }

  async #withLock(callback) {
    await secureDirectory(dirname(this.path));
    let lock;
    for (let attempt = 0; attempt < LOCK_ATTEMPTS; attempt += 1) {
      try {
        lock = await open(this.lockPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
        break;
      } catch (error) {
        if (error?.code !== 'EEXIST') throw error;
        await delay(10);
      }
    }
    if (!lock) throw new Error('monitoring policy update lock is busy');
    try {
      return await callback();
    } finally {
      await lock.close();
      await unlink(this.lockPath).catch((error) => {
        if (error?.code !== 'ENOENT') throw error;
      });
    }
  }

  async #loadExisting() {
    await secureDirectory(dirname(this.path));
    return readSecure(this.path);
  }

  async load() {
    try {
      return structuredClone(await this.#loadExisting());
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error;
    }
    return this.#withLock(async () => {
      try {
        return structuredClone(await readSecure(this.path));
      } catch (error) {
        if (error?.code !== 'ENOENT') throw error;
      }
      const snapshot = { schemaVersion: 1, revision: 0, policy: this.initialPolicy };
      await atomicWrite(this.path, snapshot);
      return structuredClone(snapshot);
    });
  }

  async update(command) {
    exact(command, ['expectedRevision', 'policy'], 'monitoring policy update');
    if (!Number.isSafeInteger(command.expectedRevision) || command.expectedRevision < 0) {
      throw new TypeError('expectedRevision must be a non-negative safe integer');
    }
    const policy = validateMonitoringPolicy(command.policy);
    return this.#withLock(async () => {
      let current;
      try {
        current = await readSecure(this.path);
      } catch (error) {
        if (error?.code !== 'ENOENT') throw error;
        current = { schemaVersion: 1, revision: 0, policy: this.initialPolicy };
      }
      if (current.revision !== command.expectedRevision) {
        throw Object.assign(
          new Error(`monitoring policy revision conflict: expected ${command.expectedRevision}, current ${current.revision}`),
          { code: 'revision_conflict' },
        );
      }
      if (current.revision === Number.MAX_SAFE_INTEGER) {
        throw new Error('monitoring policy revision limit reached');
      }
      const next = { schemaVersion: 1, revision: current.revision + 1, policy };
      await atomicWrite(this.path, next);
      return structuredClone(next);
    });
  }
}
