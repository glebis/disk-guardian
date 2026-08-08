import { constants } from 'node:fs';
import {
  chmod,
  lstat,
  mkdir,
  open,
  rename,
  unlink,
  writeFile,
} from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { isDeepStrictEqual } from 'node:util';

import {
  importAuthorizationReceipt,
  verifyAuthorizationReceipt,
} from './receipts.js';

const STORE_QUEUES = new Map();
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const MAX_AUDIT_ERROR_MESSAGE_LENGTH = 200;

function boundedAuditError(error) {
  const message = error instanceof Error ? error.message : String(error);
  return {
    type: error instanceof TypeError ? 'validation_error' : 'verification_error',
    message: (message || 'receipt verification failed').slice(
      0,
      MAX_AUDIT_ERROR_MESSAGE_LENGTH,
    ),
  };
}

async function ensureStoreDirectory(path) {
  await mkdir(path, { recursive: true, mode: 0o700 });
  let metadata = await lstat(path);
  if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
    throw new Error('authorization receipt store directory must be a real directory');
  }
  await chmod(path, 0o700);
  metadata = await lstat(path);
  if (
    (metadata.mode & 0o777) !== 0o700
    || (typeof process.getuid === 'function' && metadata.uid !== process.getuid())
  ) {
    throw new Error('authorization receipt store directory must be owner-only mode 0700');
  }
}

function serialize(path, operation) {
  const prior = STORE_QUEUES.get(path) ?? Promise.resolve();
  const current = prior.catch(() => {}).then(operation);
  STORE_QUEUES.set(path, current);
  current.finally(() => {
    if (STORE_QUEUES.get(path) === current) STORE_QUEUES.delete(path);
  }).catch(() => {});
  return current;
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
  throw new Error('authorization receipt store lock is already held');
}

async function atomicWrite(path, value) {
  await ensureStoreDirectory(dirname(path));
  const temporary = join(
    dirname(path),
    `.${basename(path)}.${crypto.randomUUID()}.tmp`,
  );
  try {
    await writeFile(temporary, `${JSON.stringify(value)}\n`, {
      encoding: 'utf8',
      flag: 'wx',
      mode: 0o600,
    });
    await rename(temporary, path);
    await chmod(path, 0o600);
  } catch (error) {
    await unlink(temporary).catch(() => {});
    throw error;
  }
}

function validateSnapshot(value) {
  if (
    !value
    || Array.isArray(value)
    || typeof value !== 'object'
    || value.schemaVersion !== 1
    || !Array.isArray(value.receipts)
    || Object.keys(value).some((key) => !['schemaVersion', 'receipts'].includes(key))
  ) {
    throw new TypeError('authorization receipt store is malformed');
  }
  const ids = new Set();
  for (const receipt of value.receipts) {
    const id = receipt?.authorization?.id;
    if (typeof id !== 'string' || ids.has(id)) {
      throw new TypeError('authorization receipt store contains invalid or duplicate ids');
    }
    ids.add(id);
  }
  return structuredClone(value);
}

export class AuthorizationReceiptStore {
  #path;

  constructor(path) {
    if (typeof path !== 'string' || path.length === 0) {
      throw new TypeError('authorization receipt store path is required');
    }
    this.#path = resolve(path);
  }

  async #read() {
    let handle;
    try {
      handle = await open(this.#path, constants.O_RDONLY | constants.O_NOFOLLOW);
    } catch (error) {
      if (error?.code === 'ENOENT') return { schemaVersion: 1, receipts: [] };
      throw error;
    }
    try {
      const metadata = await handle.stat();
      if (
        !metadata.isFile()
        || (metadata.mode & 0o777) !== 0o600
        || (typeof process.getuid === 'function' && metadata.uid !== process.getuid())
      ) {
        throw new Error('authorization receipt store must be an owner-only regular 0600 file');
      }
      const raw = await handle.readFile('utf8');
      if (!raw.endsWith('\n')) {
        throw new Error('authorization receipt store is truncated');
      }
      return validateSnapshot(JSON.parse(raw));
    } finally {
      await handle.close();
    }
  }

  read() {
    return serialize(this.#path, () => this.#read());
  }

  readVerified(options) {
    return serialize(this.#path, async () => {
      const snapshot = await this.#read();
      return {
        schemaVersion: 1,
        receipts: snapshot.receipts.map((receipt) => (
          verifyAuthorizationReceipt(receipt, options)
        )),
      };
    });
  }

  readForExecution(authorizationId, verificationOptions) {
    return serialize(this.#path, async () => {
      if (!IDENTIFIER.test(authorizationId ?? '')) {
        throw new TypeError('authorizationId is invalid');
      }
      const snapshot = await this.#read();
      const receipt = snapshot.receipts.find((candidate) => (
        candidate.authorization.id === authorizationId
      ));
      if (!receipt) throw new Error('imported authorization receipt was not found');
      return verifyAuthorizationReceipt(receipt, verificationOptions);
    });
  }

  audit(options) {
    return serialize(this.#path, async () => {
      const snapshot = await this.#read();
      return {
        schemaVersion: 1,
        entries: snapshot.receipts.map((receipt) => {
          const authorizationId = receipt.authorization.id;
          try {
            return {
              authorizationId,
              status: 'valid',
              receipt: verifyAuthorizationReceipt(receipt, { ...options, allowExpired: true }),
            };
          } catch (error) {
            return {
              authorizationId,
              status: 'invalid',
              error: boundedAuditError(error),
            };
          }
        }),
      };
    });
  }

  import(receipt, options) {
    return serialize(this.#path, async () => {
      await ensureStoreDirectory(dirname(this.#path));
      const lockPath = `${this.#path}.lock`;
      const lock = await acquireLock(lockPath);
      try {
        const snapshot = await this.#read();
        const verified = verifyAuthorizationReceipt(receipt, options);
        const existing = snapshot.receipts.find((candidate) => (
          candidate.authorization.id === verified.authorization.id
        ));
        if (existing) {
          const verifiedExisting = verifyAuthorizationReceipt(existing, options);
          if (!isDeepStrictEqual(verifiedExisting, verified)) {
            throw new TypeError(
              'authorization id is already present with a different receipt',
            );
          }
          return { receipt: structuredClone(verifiedExisting), alreadyPresent: true };
        }
        const receipts = importAuthorizationReceipt(
          snapshot.receipts,
          verified,
          options,
        );
        const updated = { schemaVersion: 1, receipts };
        await atomicWrite(this.#path, updated);
        return { receipt: structuredClone(verified), alreadyPresent: false };
      } finally {
        await lock.close();
        await unlink(lockPath).catch(() => {});
      }
    });
  }
}
