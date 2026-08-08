#!/usr/bin/env node

import { execFile as execFileCallback } from 'node:child_process';
import { promisify } from 'node:util';

import { verifyLiveGuardian } from './live-verifier.js';

const args = process.argv.slice(2);
if (args.some((arg) => arg !== '--observe')) {
  process.stderr.write('Usage: npm run verify:live [-- --observe]\n');
  process.exitCode = 2;
} else {
  verifyLiveGuardian({
    observe: args.includes('--observe'),
    execFile: promisify(execFileCallback),
  }).then((result) => {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  }).catch((error) => {
    process.stderr.write(`Disk Guardian live verification: ${error.message}\n`);
    process.exitCode = 1;
  });
}
