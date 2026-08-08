import assert from 'node:assert/strict';
import { execFile as execFileCallback } from 'node:child_process';
import { chmod, mkdtemp, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';

import {
  bootstrapLaunchAgent,
  inspectLegacyIpcToken,
  retireLegacyIpcToken,
  waitForGuardianSocket,
} from '../scripts/launch-agent-commands.js';

const execFile = promisify(execFileCallback);

test('LaunchAgent bootstrap retries only transient launchd code 5', async () => {
  const calls = [];
  const delays = [];
  let remainingFailures = 2;
  await bootstrapLaunchAgent({
    uid: 501,
    launchAgentPath: '/Users/example/Library/LaunchAgents/app.disk-guardian.plist',
    execFile: async (...args) => {
      calls.push(args);
      if (remainingFailures > 0) {
        remainingFailures -= 1;
        throw Object.assign(new Error('launchd label is still unloading'), { code: 5 });
      }
    },
    delayFn: async (milliseconds) => delays.push(milliseconds),
  });
  assert.equal(calls.length, 3);
  assert.deepEqual(delays, [250, 500]);
  assert.deepEqual(calls[0], [
    '/bin/launchctl',
    ['bootstrap', 'gui/501', '/Users/example/Library/LaunchAgents/app.disk-guardian.plist'],
  ]);
});

test('LaunchAgent bootstrap does not retry non-transient errors', async () => {
  let calls = 0;
  const error = Object.assign(new Error('invalid plist'), { code: 78 });
  await assert.rejects(
    bootstrapLaunchAgent({
      uid: 501,
      launchAgentPath: '/tmp/app.disk-guardian.plist',
      execFile: async () => {
        calls += 1;
        throw error;
      },
      delayFn: async () => assert.fail('non-transient error must not delay'),
    }),
    error,
  );
  assert.equal(calls, 1);
});

test('LaunchAgent cutover moves only a verified legacy token to Trash', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'guardian-token-cutover-'));
  t.after(() => execFile('/usr/bin/trash', [directory]));
  const legacyTokenPath = join(directory, 'ipc-token');
  await writeFile(legacyTokenPath, `${'a'.repeat(64)}\n`, { mode: 0o600 });
  const calls = [];
  assert.deepEqual(await retireLegacyIpcToken({
    uid: process.getuid(),
    legacyTokenPath,
    execFile: async (...args) => calls.push(args),
  }), { retired: true });
  assert.deepEqual(calls, [['/usr/bin/trash', [legacyTokenPath]]]);

  await chmod(legacyTokenPath, 0o644);
  await assert.rejects(
    inspectLegacyIpcToken({ uid: process.getuid(), legacyTokenPath }),
    /verified owner-only regular file/i,
  );
  assert.equal((await stat(legacyTokenPath)).mode & 0o777, 0o644);
});

test('LaunchAgent cutover is a no-op when no legacy token exists', async () => {
  assert.deepEqual(await retireLegacyIpcToken({
    uid: process.getuid(),
    legacyTokenPath: join(tmpdir(), `missing-guardian-token-${crypto.randomUUID()}`),
    execFile: async () => assert.fail('Trash must not run for a missing token'),
  }), { retired: false });
});

test('LaunchAgent install waits until the Guardian socket accepts connections', async () => {
  const delays = [];
  let probes = 0;
  await waitForGuardianSocket({
    probe: async () => {
      probes += 1;
      return probes === 3;
    },
    attempts: 4,
    intervalMs: 25,
    delayFn: async (milliseconds) => delays.push(milliseconds),
  });
  assert.equal(probes, 3);
  assert.deepEqual(delays, [25, 25]);

  await assert.rejects(
    waitForGuardianSocket({
      probe: async () => false,
      attempts: 2,
      intervalMs: 10,
      delayFn: async () => {},
    }),
    /did not become ready/,
  );
});
