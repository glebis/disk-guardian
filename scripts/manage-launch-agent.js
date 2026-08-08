#!/usr/bin/env node

import { execFile as execFileCallback } from 'node:child_process';
import { chmod, mkdir, open, rename, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

import { ensureGuardianIpcCredentials, probeGuardianSocket } from '../src/ipc.js';
import { loadOrCreateConfig, resolveGuardianPaths } from '../src/runtime.js';
import {
  bootstrapLaunchAgent,
  inspectLegacyIpcToken,
  retireLegacyIpcToken,
  waitForGuardianSocket,
} from './launch-agent-commands.js';

const execFile = promisify(execFileCallback);
const LABEL = 'app.disk-guardian';

function escapeXml(value) {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;');
}

function launchDomain(uid) {
  return `gui/${uid}`;
}

function serviceTarget(uid) {
  return `${launchDomain(uid)}/${LABEL}`;
}

function renderPlist({ nodePath, cliPath, projectDirectory, paths }) {
  const argumentsXml = [nodePath, cliPath, 'run', '--data-dir', paths.dataDirectory]
    .map((value) => `      <string>${escapeXml(value)}</string>`)
    .join('\n');
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${LABEL}</string>
  <key>ProgramArguments</key>
  <array>
${argumentsXml}
  </array>
  <key>WorkingDirectory</key>
  <string>${escapeXml(projectDirectory)}</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ProcessType</key>
  <string>Background</string>
  <key>LowPriorityIO</key>
  <true/>
  <key>Nice</key>
  <integer>10</integer>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>StandardOutPath</key>
  <string>${escapeXml(paths.stdoutPath)}</string>
  <key>StandardErrorPath</key>
  <string>${escapeXml(paths.stderrPath)}</string>
</dict>
</plist>
`;
}

async function writePlist(path, content) {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const temporary = `${path}.${crypto.randomUUID()}.tmp`;
  await writeFile(temporary, content, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
  await rename(temporary, path);
  await chmod(path, 0o600);
}

async function ensureOwnerOnlyFile(path) {
  const handle = await open(path, 'a', 0o600);
  await handle.close();
  await chmod(path, 0o600);
}

async function bootout(uid) {
  try {
    await execFile('/bin/launchctl', ['bootout', serviceTarget(uid)]);
  } catch (error) {
    if (![3, 113].includes(error?.code)) throw error;
  }
}

async function main() {
  if (process.platform !== 'darwin') throw new Error('LaunchAgent management requires macOS');
  const uid = process.getuid?.();
  if (!Number.isInteger(uid) || uid === 0) {
    throw new Error('Disk Guardian must be installed as a non-root logged-in user');
  }
  const command = process.argv[2] ?? 'status';
  const userHome = homedir();
  const paths = resolveGuardianPaths({ homeDirectory: userHome });
  const launchAgentPath = join(userHome, 'Library', 'LaunchAgents', `${LABEL}.plist`);
  const projectDirectory = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const cliPath = join(projectDirectory, 'src', 'cli.js');

  if (command === 'install') {
    await loadOrCreateConfig({ paths, homeDirectory: userHome });
    await ensureGuardianIpcCredentials(paths);
    await ensureOwnerOnlyFile(paths.stdoutPath);
    await ensureOwnerOnlyFile(paths.stderrPath);
    await writePlist(launchAgentPath, renderPlist({
      nodePath: process.execPath,
      cliPath,
      projectDirectory,
      paths,
    }));
    const legacyTokenPath = join(paths.dataDirectory, 'ipc-token');
    await inspectLegacyIpcToken({ legacyTokenPath, uid });
    await bootout(uid);
    await retireLegacyIpcToken({
      execFile,
      legacyTokenPath,
      uid,
    });
    await bootstrapLaunchAgent({ execFile, uid, launchAgentPath });
    await execFile('/bin/launchctl', ['kickstart', '-k', serviceTarget(uid)]);
    await waitForGuardianSocket({
      probe: () => probeGuardianSocket({ socketPath: paths.socketPath }),
    });
    process.stdout.write(`Installed and started ${LABEL}\n`);
    return;
  }
  if (command === 'uninstall') {
    await bootout(uid);
    await execFile('/usr/bin/trash', [launchAgentPath]).catch((error) => {
      if (error?.code !== 1) throw error;
    });
    process.stdout.write(`Stopped and moved ${LABEL} plist to Trash\n`);
    return;
  }
  if (command === 'status') {
    const { stdout } = await execFile('/bin/launchctl', ['print', serviceTarget(uid)]);
    process.stdout.write(stdout);
    return;
  }
  throw new Error('Usage: node scripts/manage-launch-agent.js install|status|uninstall');
}

main().catch((error) => {
  process.stderr.write(`Disk Guardian LaunchAgent: ${error.message}\n`);
  process.exitCode = 1;
});
