import { setTimeout as delay } from 'node:timers/promises';
import { lstat } from 'node:fs/promises';

export async function inspectLegacyIpcToken({ legacyTokenPath, uid }) {
  if (typeof legacyTokenPath !== 'string' || legacyTokenPath.length === 0) {
    throw new TypeError('legacyTokenPath is required');
  }
  if (!Number.isInteger(uid) || uid <= 0) throw new TypeError('a non-root uid is required');
  let metadata;
  try {
    metadata = await lstat(legacyTokenPath);
  } catch (error) {
    if (error?.code === 'ENOENT') return { exists: false };
    throw error;
  }
  if (
    !metadata.isFile()
    || metadata.isSymbolicLink()
    || metadata.uid !== uid
    || (metadata.mode & 0o777) !== 0o600
  ) {
    throw new Error('legacy IPC token is not a verified owner-only regular file');
  }
  return { exists: true };
}

export async function retireLegacyIpcToken({ execFile, legacyTokenPath, uid }) {
  if (typeof execFile !== 'function') throw new TypeError('execFile is required');
  const inspection = await inspectLegacyIpcToken({ legacyTokenPath, uid });
  if (!inspection.exists) return { retired: false };
  await execFile('/usr/bin/trash', [legacyTokenPath]);
  return { retired: true };
}

export async function waitForGuardianSocket({
  probe,
  attempts = 50,
  intervalMs = 100,
  delayFn = delay,
}) {
  if (typeof probe !== 'function') throw new TypeError('probe is required');
  if (!Number.isSafeInteger(attempts) || attempts < 1 || attempts > 100) {
    throw new TypeError('attempts must be an integer from 1 through 100');
  }
  if (!Number.isSafeInteger(intervalMs) || intervalMs < 10 || intervalMs > 1_000) {
    throw new TypeError('intervalMs must be an integer from 10 through 1000');
  }
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    if (await probe()) return;
    if (attempt < attempts - 1) await delayFn(intervalMs);
  }
  throw new Error('Guardian IPC socket did not become ready after launch');
}

export async function bootstrapLaunchAgent({
  execFile,
  uid,
  launchAgentPath,
  attempts = 5,
  delayFn = delay,
}) {
  if (typeof execFile !== 'function') throw new TypeError('execFile is required');
  if (!Number.isInteger(uid) || uid <= 0) throw new TypeError('a non-root uid is required');
  if (typeof launchAgentPath !== 'string' || launchAgentPath.length === 0) {
    throw new TypeError('launchAgentPath is required');
  }
  if (!Number.isSafeInteger(attempts) || attempts < 1 || attempts > 10) {
    throw new TypeError('attempts must be an integer from 1 through 10');
  }
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    try {
      await execFile('/bin/launchctl', [
        'bootstrap',
        `gui/${uid}`,
        launchAgentPath,
      ]);
      return;
    } catch (error) {
      if (error?.code !== 5 || attempt === attempts - 1) throw error;
      await delayFn(250 * (attempt + 1));
    }
  }
}
