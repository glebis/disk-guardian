import { statfs as nodeStatfs } from 'node:fs/promises';
import { isAbsolute } from 'node:path';

const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const IDENTIFIER = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const DECIMAL_BYTES = /^(0|[1-9]\d*)$/;

function isIsoInstant(value) {
  return typeof value === 'string'
    && ISO_INSTANT.test(value)
    && !Number.isNaN(Date.parse(value))
    && new Date(value).toISOString() === value;
}

function requireInstant(value, field) {
  if (!isIsoInstant(value)) throw new TypeError(`${field} must be an ISO instant`);
}

function parseBytes(value, field) {
  if (typeof value !== 'string' || value.length > 40 || !DECIMAL_BYTES.test(value)) {
    throw new TypeError(`${field} must be a canonical decimal byte string`);
  }
  return BigInt(value);
}

function requirePositiveInteger(value, field) {
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new TypeError(`${field} must be a positive safe integer`);
  }
}

function requireBasisPoints(value, field) {
  if (!Number.isInteger(value) || value < 0 || value > 10_000) {
    throw new TypeError(`${field} must be an integer from 0 to 10000`);
  }
}

function validateMetadata({ targetId, observedAt }) {
  if (typeof targetId !== 'string' || !IDENTIFIER.test(targetId)) {
    throw new TypeError('targetId must be a stable identifier');
  }
  requireInstant(observedAt, 'observedAt');
}

export function sampleFromStatfs(stats, metadata) {
  validateMetadata(metadata);
  for (const field of ['bsize', 'blocks', 'bavail', 'bfree']) {
    if (typeof stats?.[field] !== 'bigint') {
      throw new TypeError(`statfs ${field} must be a bigint value`);
    }
  }
  if (
    stats.bsize <= 0n
    || stats.blocks <= 0n
    || stats.bavail < 0n
    || stats.bfree < 0n
    || stats.bavail > stats.bfree
    || stats.bfree > stats.blocks
  ) {
    throw new RangeError('statfs block values are inconsistent');
  }

  return {
    schemaVersion: 1,
    targetId: metadata.targetId,
    observedAt: metadata.observedAt,
    totalBytes: String(stats.blocks * stats.bsize),
    availableBytes: String(stats.bavail * stats.bsize),
    freeBytes: String(stats.bfree * stats.bsize),
    blockSizeBytes: String(stats.bsize),
  };
}

export async function collectDiskSample({
  targetId,
  targetPath,
  now,
  statfs = nodeStatfs,
}) {
  validateMetadata({ targetId, observedAt: now });
  if (typeof targetPath !== 'string' || !isAbsolute(targetPath)) {
    throw new TypeError('targetPath must be an absolute volume path');
  }
  if (typeof statfs !== 'function') throw new TypeError('statfs provider is required');
  const stats = await statfs(targetPath, { bigint: true });
  return sampleFromStatfs(stats, { targetId, observedAt: now });
}

export function validateDiskSample(input) {
  if (!input || Array.isArray(input) || typeof input !== 'object' || input.schemaVersion !== 1) {
    throw new TypeError('sample uses an unsupported schema');
  }
  validateMetadata({ targetId: input.targetId, observedAt: input.observedAt });
  const totalBytes = parseBytes(input.totalBytes, 'sample.totalBytes');
  const availableBytes = parseBytes(input.availableBytes, 'sample.availableBytes');
  const freeBytes = parseBytes(input.freeBytes, 'sample.freeBytes');
  const blockSizeBytes = parseBytes(input.blockSizeBytes, 'sample.blockSizeBytes');
  if (
    totalBytes <= 0n
    || blockSizeBytes <= 0n
    || availableBytes > freeBytes
    || freeBytes > totalBytes
  ) {
    throw new RangeError('sample byte values are inconsistent');
  }
  return { input, totalBytes, availableBytes };
}

export function validateDiskRiskPolicy(policy) {
  if (!policy || Array.isArray(policy) || typeof policy !== 'object') {
    throw new TypeError('risk policy is required');
  }
  const warningBytes = parseBytes(policy.warningAvailableBytes, 'warning threshold');
  const criticalBytes = parseBytes(policy.criticalAvailableBytes, 'critical threshold');
  if (criticalBytes > warningBytes) {
    throw new RangeError('critical byte threshold must not exceed warning threshold');
  }
  requireBasisPoints(policy.warningAvailableBasisPoints, 'warning ratio threshold');
  requireBasisPoints(policy.criticalAvailableBasisPoints, 'critical ratio threshold');
  if (policy.criticalAvailableBasisPoints > policy.warningAvailableBasisPoints) {
    throw new RangeError('critical ratio threshold must not exceed warning threshold');
  }
  requirePositiveInteger(policy.trendHorizonMs, 'trendHorizonMs');
  requirePositiveInteger(policy.minimumTrendSpanMs, 'minimumTrendSpanMs');
  requirePositiveInteger(policy.staleAfterMs, 'staleAfterMs');
  const minimumDropBytes = parseBytes(policy.minimumDropBytes, 'minimumDropBytes');
  if (minimumDropBytes <= 0n) throw new RangeError('minimumDropBytes must be positive');
  return { warningBytes, criticalBytes, minimumDropBytes };
}

function ceilingRatioBytes(totalBytes, basisPoints) {
  return (totalBytes * BigInt(basisPoints) + 9_999n) / 10_000n;
}

export function evaluateDiskRisk(samples, policy, { now } = {}) {
  requireInstant(now, 'evaluation clock');
  if (!Array.isArray(samples) || samples.length === 0) {
    throw new TypeError('sample history must not be empty');
  }
  const thresholds = validateDiskRiskPolicy(policy);
  const parsed = samples.map(validateDiskSample);
  const targetId = parsed[0].input.targetId;
  const totalBytes = parsed[0].totalBytes;
  for (let index = 0; index < parsed.length; index += 1) {
    const current = parsed[index];
    if (current.input.targetId !== targetId) throw new TypeError('sample target changed');
    if (current.totalBytes !== totalBytes) throw new TypeError('sample total capacity changed');
    if (Date.parse(current.input.observedAt) > Date.parse(now)) {
      throw new RangeError('sample time is after the evaluation clock');
    }
    if (index > 0
      && Date.parse(current.input.observedAt) <= Date.parse(parsed[index - 1].input.observedAt)) {
      throw new RangeError('sample time must be strictly increasing');
    }
  }

  const latest = parsed.at(-1);
  const latestAgeMs = Date.parse(now) - Date.parse(latest.input.observedAt);
  const base = {
    evaluatedAt: now,
    latestSampleAt: latest.input.observedAt,
    availableBytes: latest.input.availableBytes,
    availableBasisPoints: Number((latest.availableBytes * 10_000n) / totalBytes),
  };
  if (latestAgeMs > policy.staleAfterMs) {
    return { severity: 'unknown', reasons: ['stale_sample'], ...base };
  }

  const criticalReasons = [];
  if (latest.availableBytes <= thresholds.criticalBytes) {
    criticalReasons.push('available_bytes_below_critical');
  }
  if (latest.availableBytes * 10_000n
    <= totalBytes * BigInt(policy.criticalAvailableBasisPoints)) {
    criticalReasons.push('available_ratio_below_critical');
  }
  if (criticalReasons.length > 0) {
    return { severity: 'critical', reasons: criticalReasons, ...base };
  }

  const warningReasons = [];
  if (latest.availableBytes <= thresholds.warningBytes) {
    warningReasons.push('available_bytes_below_warning');
  }
  if (latest.availableBytes * 10_000n
    <= totalBytes * BigInt(policy.warningAvailableBasisPoints)) {
    warningReasons.push('available_ratio_below_warning');
  }

  let trend;
  if (parsed.length >= 3) {
    const oldest = parsed[0];
    const windowMs = Date.parse(latest.input.observedAt) - Date.parse(oldest.input.observedAt);
    const monotonicallyDeclining = parsed.every((current, index) => (
      index === 0 || current.availableBytes <= parsed[index - 1].availableBytes
    ));
    const dropBytes = oldest.availableBytes - latest.availableBytes;
    if (
      monotonicallyDeclining
      && windowMs >= policy.minimumTrendSpanMs
      && dropBytes >= thresholds.minimumDropBytes
    ) {
      const ratioCriticalBytes = ceilingRatioBytes(
        totalBytes,
        policy.criticalAvailableBasisPoints,
      );
      const effectiveCritical = ratioCriticalBytes > thresholds.criticalBytes
        ? ratioCriticalBytes
        : thresholds.criticalBytes;
      if (latest.availableBytes > effectiveCritical) {
        const timeToCritical = (
          (latest.availableBytes - effectiveCritical) * BigInt(windowMs)
        ) / dropBytes;
        trend = {
          windowMs,
          dropBytes: String(dropBytes),
          timeToCriticalMs: String(timeToCritical),
        };
        if (timeToCritical <= BigInt(policy.trendHorizonMs)) {
          warningReasons.push('projected_critical');
        }
      }
    }
  }

  return {
    severity: warningReasons.length > 0 ? 'warning' : 'healthy',
    reasons: warningReasons,
    ...base,
    ...(trend ? { trend } : {}),
  };
}
