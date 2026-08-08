import { createHash } from 'node:crypto';

export const RUN_EVENT_GENESIS_DIGEST =
  'sha256:11bec68d1239d9bbeece99e4486ef88691f1517e8467acff0b27a51dbfc0de79';

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  return `{${Object.entries(value)
    .filter(([, member]) => member !== undefined)
    .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
    .map(([key, member]) => `${JSON.stringify(key)}:${canonicalJson(member)}`)
    .join(',')}}`;
}

export function advanceRunEventDigest(previousDigest, event) {
  if (!/^sha256:[0-9a-f]{64}$/.test(previousDigest)) {
    throw new TypeError('run event prefix digest is malformed');
  }
  return `sha256:${createHash('sha256')
    .update(canonicalJson({ event, previousDigest }))
    .digest('hex')}`;
}

export function digestRunEventPrefix(events, throughSequence = events.length) {
  if (!Number.isSafeInteger(throughSequence) || throughSequence < 0 || throughSequence > events.length) {
    throw new RangeError('run event prefix sequence is invalid');
  }
  let digest = RUN_EVENT_GENESIS_DIGEST;
  for (let index = 0; index < throughSequence; index += 1) {
    digest = advanceRunEventDigest(digest, events[index]);
  }
  return digest;
}
