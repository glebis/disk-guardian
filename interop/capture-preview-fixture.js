#!/usr/bin/env node
// Captures the real create_cleanup_preview / get_cleanup_preview wire shapes
// from the running Guardian service into interop/fixtures/, for the preview
// contract tests. Reuses the already-compiled preview when given its ref.

import { constants } from 'node:fs';
import { open, writeFile, mkdir } from 'node:fs/promises';
import { homedir } from 'node:os';

import { requestGuardianStatus } from '../src/ipc.js';
import { resolveGuardianPaths } from '../src/runtime.js';

const previewRef = process.argv[2];
if (!previewRef) throw new Error('usage: capture-preview-fixture.js <previewRef>');

const paths = resolveGuardianPaths({ homeDirectory: homedir() });
const handle = await open(paths.guardianAppTokenPath, constants.O_RDONLY | constants.O_NOFOLLOW);
const token = (await handle.readFile('utf8')).trim();
await handle.close();

async function call(type, fields = {}) {
  const response = await requestGuardianStatus({
    socketPath: paths.socketPath,
    token,
    type,
    requestId: `capture-${type}-${crypto.randomUUID()}`,
    timeoutMs: 10_000,
    ...fields,
  });
  if (!response || response.version !== 1 || response.ok !== true) {
    throw new Error(`Guardian refused ${type}: ${response?.error?.code ?? 'malformed response'}`);
  }
  return response.data;
}

const fixture = { getCleanupPreview: await call('get_cleanup_preview', { previewRef }) };
await mkdir(new URL('./fixtures/', import.meta.url), { recursive: true });
const out = new URL('./fixtures/cleanup-preview-contract.json', import.meta.url);
await writeFile(out, `${JSON.stringify(fixture, null, 2)}\n`);
console.log(`wrote ${out.pathname}`);
console.log(JSON.stringify(fixture.getCleanupPreview, (key, value) =>
  key === 'entries' ? `[${value.length} entries]` : value, 2));
