import { createHash } from 'node:crypto';

const DEFINITIONS = [
  {
    id: 'guardian.scan.safe',
    version: 1,
    operation: 'scan',
    adapterId: 'guardian-safe-diagnostics',
    allowedRoots: [
      'user.caches',
      'user.downloads',
      'user.developer-builds',
      'user.trash',
    ],
    timeoutSeconds: 30,
    maxAuthorizationLifetimeSeconds: 3600,
    cancellation: 'cooperative',
    requiresPreview: false,
    parameterSchema: {
      maxFiles: { type: 'integer', minimum: 1, maximum: 100000 },
      maxDepth: { type: 'integer', minimum: 0, maximum: 20 },
      maxDurationMs: { type: 'integer', minimum: 100, maximum: 30000 },
      topLimit: { type: 'integer', minimum: 1, maximum: 100 },
    },
  },
  {
    id: 'guardian.cleanup.safe',
    version: 1,
    operation: 'cleanup',
    adapterId: 'disk-cleanup-safe-adapter',
    allowedRoots: [
      'user.caches',
      'user.downloads',
      'user.developer-builds',
      'user.trash',
    ],
    timeoutSeconds: 300,
    maxAuthorizationLifetimeSeconds: 3600,
    cancellation: 'cooperative',
    requiresPreview: true,
    maxEstimatedBytes: '100000000000',
    parameterSchema: {
      maxEntries: { type: 'integer', minimum: 1, maximum: 10000 },
    },
  },
  {
    // Destructive-readiness spec §5.2. Compiled here, but never enabled by the
    // registry alone: `config.cleanupEnabled` and a loadable Trash addon are
    // both required before an authorization against it can be imported (§5.5).
    id: 'guardian.cleanup.trash',
    version: 1,
    operation: 'cleanup',
    adapterId: 'guardian-trash-direct',
    allowedRoots: [
      'user.caches',
      'user.downloads',
      'user.developer-builds',
    ],
    timeoutSeconds: 300,
    maxAuthorizationLifetimeSeconds: 900,
    cancellation: 'cooperative',
    requiresPreview: true,
    maxEstimatedBytes: '100000000000',
    parameterSchema: {
      maxEntries: { type: 'integer', minimum: 1, maximum: 5000 },
      maxBytes: { type: 'integer', minimum: 1, maximum: 100000000000 },
      maxDurationMs: { type: 'integer', minimum: 1000, maximum: 300000 },
    },
  },
];

export const CLEANUP_TRASH_PROFILE_ID = 'guardian.cleanup.trash';
export const CLEANUP_TRASH_ADAPTER_ID = 'guardian-trash-direct';

function canonicalize(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value);
}

function withDigest(definition) {
  const digest = `sha256:${createHash('sha256')
    .update(canonicalize(definition))
    .digest('hex')}`;
  return Object.freeze({
    ...structuredClone(definition),
    allowedRoots: Object.freeze([...definition.allowedRoots]),
    parameterSchema: Object.freeze(structuredClone(definition.parameterSchema)),
    digest,
  });
}

export const CAPABILITY_PROFILES = Object.freeze(DEFINITIONS.map(withDigest));

export function getCapabilityProfile(id, version) {
  const profile = CAPABILITY_PROFILES.find(
    (candidate) => candidate.id === id && candidate.version === version,
  );
  return profile ? structuredClone(profile) : null;
}

export function validateCapabilityParameters(profile, parameters) {
  if (!parameters || Array.isArray(parameters) || typeof parameters !== 'object') {
    return 'parameters_invalid';
  }
  const expected = Object.keys(profile.parameterSchema);
  if (
    Object.keys(parameters).length !== expected.length
    || expected.some((name) => !Object.hasOwn(parameters, name))
  ) {
    return 'parameters_invalid';
  }
  for (const [name, rule] of Object.entries(profile.parameterSchema)) {
    const value = parameters[name];
    if (
      !Number.isSafeInteger(value)
      || value < rule.minimum
      || value > rule.maximum
    ) {
      return 'parameters_invalid';
    }
  }
  return null;
}
