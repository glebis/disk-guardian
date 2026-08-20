#!/usr/bin/env node
// Captures the real get_diagnostics wire shape from the running Guardian
// service into interop/fixtures/, for the diagnostics contract tests.

import { constants } from 'node:fs';
import { open, writeFile, mkdir } from 'node:fs/promises';
import { homedir } from 'node:os';

import { requestGuardianStatus } from '../src/ipc.js';
import { resolveGuardianPaths } from '../src/runtime.js';

const paths = resolveGuardianPaths({ homeDirectory: homedir() });
const handle = await open(paths.guardianAppTokenPath, constants.O_RDONLY | constants.O_NOFOLLOW);
const token = (await handle.readFile('utf8')).trim();
await handle.close();

const response = await requestGuardianStatus({
  socketPath: paths.socketPath,
  token,
  type: 'get_diagnostics',
  requestId: `capture-diagnostics-${crypto.randomUUID()}`,
  timeoutMs: 10_000,
});
if (!response || response.version !== 1 || response.ok !== true) {
  throw new Error(`Guardian refused get_diagnostics: ${response?.error?.code ?? 'malformed response'}`);
}

await mkdir(new URL('./fixtures/', import.meta.url), { recursive: true });
const out = new URL('./fixtures/get-diagnostics-contract.json', import.meta.url);
await writeFile(out, `${JSON.stringify(response.data, null, 2)}\n`);
console.log(`wrote ${out.pathname} (${Buffer.byteLength(JSON.stringify(response.data))} bytes)`);
