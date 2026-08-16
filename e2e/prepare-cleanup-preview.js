#!/usr/bin/env node
// Compiles a cleanup preview exactly the way the desktop app's "Verified safe"
// preset does: the selectable cluster roots of user.caches and
// user.developer-builds from the latest bounded diagnostic report, submitted
// over IPC as the guardian-app principal. Approval still happens in Personal
// Contracts — this script only compiles the preview.

import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { homedir } from 'node:os';

import { requestGuardianStatus } from '../src/ipc.js';
import { resolveGuardianPaths } from '../src/runtime.js';

const PRESET_SCOPES = new Set(['user.caches', 'user.developer-builds']);
const SELECTABLE_SCOPES = new Set(['user.caches', 'user.downloads', 'user.developer-builds']);
const NEAR_EQUAL_PERCENT = 95n;

async function readToken(path) {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const token = (await handle.readFile('utf8')).trim();
    if (!/^[0-9a-f]{64}$/.test(token)) throw new Error('guardian-app IPC token is malformed');
    return token;
  } finally {
    await handle.close();
  }
}

// Port of app/src/guardian/grouping.ts groupCandidates + CleanupReview presetKeys.
function presetEntries(candidates) {
  const byScope = new Map();
  for (const candidate of candidates) {
    if (!byScope.has(candidate.scope)) byScope.set(candidate.scope, []);
    byScope.get(candidate.scope).push(candidate);
  }
  const entries = [];
  for (const [scope, scoped] of byScope) {
    if (!PRESET_SCOPES.has(scope) || !SELECTABLE_SCOPES.has(scope)) continue;
    const sorted = [...scoped].sort((a, b) => (a.relativePath < b.relativePath ? -1 : 1));
    const clusters = [];
    for (const candidate of sorted) {
      const current = clusters[clusters.length - 1];
      if (current && candidate.relativePath.startsWith(`${current[0].relativePath}/`)) {
        current.push(candidate);
      } else {
        clusters.push([candidate]);
      }
    }
    // Only the cluster root is selectable; descendants are covered by it.
    for (const [root] of clusters) {
      entries.push({ scope: root.scope, relativePath: root.relativePath });
    }
  }
  return entries;
}

const paths = resolveGuardianPaths({ homeDirectory: homedir() });
const token = await readToken(paths.guardianAppTokenPath);

async function call(type, fields = {}) {
  const response = await requestGuardianStatus({
    socketPath: paths.socketPath,
    token,
    type,
    requestId: `preview-${type}-${crypto.randomUUID()}`,
    timeoutMs: 10_000,
    ...fields,
  });
  if (!response || response.version !== 1) throw new Error(`Guardian ${type} response is malformed`);
  if (response.ok !== true) {
    const code = response.error?.code ?? 'unknown';
    throw new Error(`Guardian refused ${type}: ${code}`);
  }
  return response.data;
}

const diagnostics = await call('get_diagnostics');
const candidates = diagnostics.report?.topCandidates ?? [];
if (candidates.length === 0) throw new Error('the latest diagnostic report names no candidates');

const entries = presetEntries(candidates);
if (entries.length === 0) throw new Error('the Verified safe preset selects nothing in this report');

console.log(`Verified safe selection (${entries.length} entries):`);
for (const entry of entries) console.log(`  ${entry.scope}:${entry.relativePath}`);

const summary = await call('create_cleanup_preview', { entries });
console.log('\nPreview compiled:');
console.log(`  previewRef:    ${summary.previewRef}`);
console.log(`  previewDigest: ${summary.previewDigest}`);
console.log(`  entries:       ${summary.totals.entryCount}`);
console.log(`  estimated:     ${summary.totals.estimatedBytes} bytes`);

const manifest = await call('get_cleanup_preview', { previewRef: summary.previewRef });
console.log(`  manifest entries verified: ${manifest.entries.length}`);
