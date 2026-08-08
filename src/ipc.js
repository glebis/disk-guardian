import { randomBytes, timingSafeEqual } from 'node:crypto';
import { constants } from 'node:fs';
import { chmod, lstat, mkdir, open, readFile, unlink, writeFile } from 'node:fs/promises';
import { createConnection, createServer } from 'node:net';
import { dirname } from 'node:path';

import { getGuardianSecurityStatus } from './security-status.js';

const REQUEST_TYPES = new Set([
  'get_status',
  'get_diagnostics',
  'get_runs',
  'get_security_status',
  'get_monitoring_policy',
  'update_monitoring_policy',
  'get_run_events',
  'import_authorization',
  'import_profile_lifecycle',
  'start_scan',
  'cancel_run',
  'create_cleanup_preview',
  'get_cleanup_preview',
]);
const BASE_REQUEST_FIELDS = ['version', 'type', 'requestId', 'token'];
const REQUEST_FIELDS = {
  get_status: new Set(BASE_REQUEST_FIELDS),
  get_diagnostics: new Set(BASE_REQUEST_FIELDS),
  get_runs: new Set(BASE_REQUEST_FIELDS),
  get_security_status: new Set(BASE_REQUEST_FIELDS),
  get_monitoring_policy: new Set(BASE_REQUEST_FIELDS),
  update_monitoring_policy: new Set([...BASE_REQUEST_FIELDS, 'expectedRevision', 'policy']),
  get_run_events: new Set([...BASE_REQUEST_FIELDS, 'afterSequence', 'afterDigest', 'limit', 'challenge']),
  import_authorization: new Set([...BASE_REQUEST_FIELDS, 'receipt']),
  import_profile_lifecycle: new Set([...BASE_REQUEST_FIELDS, 'manifest']),
  start_scan: new Set([...BASE_REQUEST_FIELDS, 'authorizationId']),
  cancel_run: new Set([...BASE_REQUEST_FIELDS, 'authorizationId']),
  create_cleanup_preview: new Set([...BASE_REQUEST_FIELDS, 'entries']),
  get_cleanup_preview: new Set([...BASE_REQUEST_FIELDS, 'previewRef']),
};
// Destructive-readiness spec §12: cleanup rejections keep their typed reason
// instead of collapsing into the generic operation_rejected code.
const CLEANUP_ERROR_CODES = new Set([
  'cleanup_disabled', 'cleanup_unavailable', 'cleanup_run_active',
  'trash_addon_unavailable', 'preview_unavailable', 'preview_invalid_selection',
  'preview_invalid', 'preview_digest_mismatch', 'preview_store_invalid',
  'preview_executor_mismatch', 'preview_exceeds_bounds', 'preview_scope_not_allowed',
]);
const METHODS_BY_PRINCIPAL = {
  'personal-contracts': new Set(['import_profile_lifecycle', 'import_authorization', 'get_run_events']),
  cenno: new Set([
    'get_status',
    'get_diagnostics',
    'get_runs',
    'get_security_status',
    'get_monitoring_policy',
    'update_monitoring_policy',
    'start_scan',
    'cancel_run',
    'create_cleanup_preview',
    'get_cleanup_preview',
  ]),
  'guardian-app': new Set([
    'get_status',
    'get_diagnostics',
    'get_runs',
    'get_security_status',
    'get_monitoring_policy',
    'update_monitoring_policy',
    'start_scan',
    'cancel_run',
    'create_cleanup_preview',
    'get_cleanup_preview',
  ]),
};
const REQUEST_ID = /^[A-Za-z0-9._-]{1,128}$/;

function safeRequestId(value) {
  return typeof value === 'string' && REQUEST_ID.test(value) ? value : null;
}

function authenticate(actual, expected) {
  if (typeof actual !== 'string' || typeof expected !== 'string') return false;
  const left = Buffer.from(actual);
  const right = Buffer.from(expected);
  return left.length === right.length && timingSafeEqual(left, right);
}

async function readJson(path) {
  return JSON.parse(await readFile(path, 'utf8'));
}

function publicDiagnostics(status) {
  const report = status?.report;
  if (!report || report.schemaVersion !== 1) throw new Error('diagnostic status is malformed');
  return {
    schemaVersion: 1,
    generatedAt: status.generatedAt,
    report: {
      schemaVersion: 1,
      observedAt: report.observedAt,
      scopes: report.scopes.map(({ root: _root, ...scope }) => scope),
      totals: report.totals,
      topCandidates: report.topCandidates.slice(0, 20),
      partial: report.partial,
      limitsHit: report.limitsHit,
      errorCount: report.errors.length,
    },
    growth: status.growth,
    preview: status.preview,
  };
}

function validateExecutionHealth(value) {
  if (value === undefined) return undefined;
  const available = value?.schemaVersion === 1
    && value.status === 'available'
    && Object.keys(value).sort().join(',') === 'schemaVersion,status';
  const degraded = value?.schemaVersion === 1
    && value.status === 'degraded'
    && value.reason?.code === 'execution_store_lock_held'
    && Object.keys(value).sort().join(',') === 'reason,schemaVersion,status'
    && Object.keys(value.reason).join(',') === 'code';
  if (!available && !degraded) throw new TypeError('execution health is malformed');
  return structuredClone(value);
}

export async function ensureIpcToken(path) {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  let handle;
  try {
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
    const metadata = await handle.stat();
    if (!metadata.isFile() || (metadata.mode & 0o777) !== 0o600) {
      throw new Error('IPC token must be a regular owner-only 0600 file');
    }
    if (typeof process.getuid === 'function' && metadata.uid !== process.getuid()) {
      throw new Error('IPC token owner does not match the Guardian user');
    }
    const token = (await handle.readFile('utf8')).trim();
    if (!/^[a-f0-9]{64}$/.test(token)) throw new Error('IPC token contents are invalid');
    return token;
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error;
  } finally {
    await handle?.close();
  }
  const token = randomBytes(32).toString('hex');
  await writeFile(path, `${token}\n`, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
  await chmod(path, 0o600);
  return token;
}

export async function ensureGuardianIpcCredentials({
  personalContractsTokenPath,
  cennoTokenPath,
  guardianAppTokenPath,
}) {
  const personalContracts = await ensureIpcToken(personalContractsTokenPath);
  const cenno = await ensureIpcToken(cennoTokenPath);
  const guardianApp = await ensureIpcToken(guardianAppTokenPath);
  const credentials = [personalContracts, cenno, guardianApp];
  if (credentials.some((left, index) => credentials.slice(index + 1).some((right) => authenticate(left, right)))) {
    throw new Error('Guardian IPC client credentials must be distinct');
  }
  return { personalContracts, cenno, guardianApp };
}

export class GuardianStatusServer {
  constructor({
    socketPath,
    personalContractsTokenPath,
    cennoTokenPath,
    guardianAppTokenPath,
    statusPath,
    diagnosticStatusPath,
    dataDirectory,
    authorityTrustPath,
    profileLifecyclePath,
    executorIdentityPath,
    maxRequestBytes = 16_384,
    idleTimeoutMs = 2_000,
    executionController,
    executionHealth,
    monitoringPolicyStore,
    securityStatusReader = getGuardianSecurityStatus,
  }) {
    if (![socketPath, personalContractsTokenPath, cennoTokenPath, guardianAppTokenPath, statusPath, diagnosticStatusPath, dataDirectory]
      .every((value) => typeof value === 'string' && value.length > 0)) {
      throw new TypeError('complete Guardian IPC paths are required');
    }
    if (!Number.isSafeInteger(maxRequestBytes) || maxRequestBytes < 256 || maxRequestBytes > 1_048_576) {
      throw new RangeError('maxRequestBytes must be between 256 and 1048576');
    }
    if (!Number.isSafeInteger(idleTimeoutMs) || idleTimeoutMs < 100 || idleTimeoutMs > 60_000) {
      throw new RangeError('idleTimeoutMs must be between 100 and 60000');
    }
    Object.assign(this, {
      socketPath,
      personalContractsTokenPath,
      cennoTokenPath,
      guardianAppTokenPath,
      statusPath,
      diagnosticStatusPath,
      dataDirectory,
      authorityTrustPath,
      profileLifecyclePath,
      executorIdentityPath,
      maxRequestBytes,
      idleTimeoutMs,
      executionController,
      executionHealth: validateExecutionHealth(executionHealth),
      monitoringPolicyStore,
      securityStatusReader,
    });
    this.server = null;
    this.tokens = null;
  }

  async start() {
    if (this.server) throw new Error('Guardian status IPC is already started');
    await mkdir(this.dataDirectory, { recursive: true, mode: 0o700 });
    await chmod(this.dataDirectory, 0o700);
    const credentials = await ensureGuardianIpcCredentials(this);
    this.tokens = {
      'personal-contracts': credentials.personalContracts,
      cenno: credentials.cenno,
      'guardian-app': credentials.guardianApp,
    };
    const listen = async () => {
      this.server = createServer((socket) => this.#handleConnection(socket));
      await new Promise((resolve, reject) => {
      const failed = (error) => {
        this.server = null;
        reject(error);
      };
      this.server.once('error', failed);
      this.server.listen(this.socketPath, () => {
        this.server.off('error', failed);
        resolve();
      });
      });
    };
    try {
      await listen();
    } catch (error) {
      if (error?.code !== 'EADDRINUSE') throw error;
      const active = await probeGuardianSocket({
        socketPath: this.socketPath,
        timeoutMs: 500,
      });
      if (active) throw new Error('Guardian status IPC is already running');
      const metadata = await lstat(this.socketPath);
      if (!metadata.isSocket()) throw new Error('Guardian IPC path exists and is not a socket');
      await unlink(this.socketPath);
      await listen();
    }
    await chmod(this.socketPath, 0o600);
    return this;
  }

  #handleConnection(socket) {
    socket.setEncoding('utf8');
    socket.setTimeout(this.idleTimeoutMs);
    let raw = '';
    let handled = false;
    const respond = (response) => {
      if (handled) return;
      handled = true;
      socket.end(`${JSON.stringify(response)}\n`);
    };
    const reject = (code, message, requestId = null) => respond({
      version: 1,
      requestId,
      ok: false,
      error: { code, message },
    });
    socket.on('timeout', () => reject('request_timeout', 'request timed out'));
    socket.on('error', () => {});
    socket.on('data', async (chunk) => {
      if (handled) return;
      raw += chunk;
      if (Buffer.byteLength(raw) > this.maxRequestBytes) {
        reject('request_too_large', 'request is too large');
        return;
      }
      const newline = raw.indexOf('\n');
      if (newline === -1) return;
      if (raw.slice(newline + 1).trim() !== '') {
        reject('invalid_request', 'exactly one request is allowed');
        return;
      }
      let request;
      try {
        request = JSON.parse(raw.slice(0, newline));
      } catch {
        reject('invalid_json', 'request must be valid JSON');
        return;
      }
      const requestId = safeRequestId(request?.requestId);
      if (!request || Array.isArray(request) || typeof request !== 'object') {
        reject('invalid_request', 'request must be an object', requestId);
        return;
      }
      if (request.version !== 1 || requestId === null) {
        reject('invalid_request', 'version 1 and a valid requestId are required', requestId);
        return;
      }
      const matched = Object.entries(this.tokens)
        .filter(([, token]) => authenticate(request.token, token))
        .map(([name]) => name);
      const principal = matched.length === 1 ? matched[0] : null;
      if (principal === null) {
        reject('authentication_failed', 'authentication failed', requestId);
        return;
      }
      if (!REQUEST_TYPES.has(request.type)) {
        reject('unsupported_type', 'unsupported request type', requestId);
        return;
      }
      if (!METHODS_BY_PRINCIPAL[principal].has(request.type)) {
        reject('authorization_failed', 'client is not authorized for this request type', requestId);
        return;
      }
      if (Object.keys(request).some((field) => !REQUEST_FIELDS[request.type].has(field))) {
        reject('unsupported_field', 'unsupported request field', requestId);
        return;
      }
      try {
        let data;
        if (request.type === 'get_status') {
          data = await readJson(this.statusPath);
          if (this.executionHealth) data = { ...data, execution: this.executionHealth };
        } else if (request.type === 'get_diagnostics') {
          data = publicDiagnostics(await readJson(this.diagnosticStatusPath));
        } else if (request.type === 'get_monitoring_policy') {
          if (!this.monitoringPolicyStore) {
            reject('policy_unavailable', 'monitoring policy is not available', requestId);
            return;
          }
          data = await this.monitoringPolicyStore.load();
        } else if (request.type === 'get_security_status') {
          data = await this.securityStatusReader({
            paths: this,
            executionHealth: this.executionHealth,
          });
        } else if (request.type === 'update_monitoring_policy') {
          if (!this.monitoringPolicyStore) {
            reject('policy_unavailable', 'monitoring policy is not available', requestId);
            return;
          }
          if (!Number.isSafeInteger(request.expectedRevision) || request.expectedRevision < 0) {
            throw new Error('expectedRevision must be a non-negative safe integer');
          }
          data = await this.monitoringPolicyStore.update({
            expectedRevision: request.expectedRevision,
            policy: request.policy,
          });
        } else {
          if (this.executionHealth?.status === 'degraded') {
            reject('execution_degraded', 'execution is unavailable while its store lock is held', requestId);
            return;
          }
          if (!this.executionController) {
            reject('execution_unavailable', 'execution controller is not available', requestId);
            return;
          }
          if (request.type === 'get_runs') {
            data = await this.executionController.getRuns();
          } else if (request.type === 'get_run_events') {
            if (!Number.isSafeInteger(request.afterSequence) || request.afterSequence < 0) {
              throw new Error('afterSequence must be a non-negative safe integer');
            }
            if (!/^sha256:[0-9a-f]{64}$/.test(request.afterDigest ?? '')) {
              throw new Error('afterDigest must be a sha256 digest');
            }
            if (!Number.isSafeInteger(request.limit) || request.limit < 1 || request.limit > 100) {
              throw new Error('limit must be an integer from 1 through 100');
            }
            if (!/^[0-9a-f]{64}$/.test(request.challenge ?? '')) {
              throw new Error('challenge must be 32 lowercase hexadecimal bytes');
            }
            data = await this.executionController.getRunEvents({
              afterSequence: request.afterSequence,
              afterDigest: request.afterDigest,
              limit: request.limit,
              challenge: request.challenge,
            });
          } else if (request.type === 'import_profile_lifecycle') {
            data = await this.executionController.importProfileLifecycle(request.manifest);
          } else if (request.type === 'import_authorization') {
            data = await this.executionController.importReceipt(request.receipt);
          } else if (request.type === 'create_cleanup_preview') {
            if (!Array.isArray(request.entries) || request.entries.length === 0) {
              throw Object.assign(new Error('entries must be a non-empty array'), {
                code: 'preview_invalid_selection',
              });
            }
            data = await this.executionController.createCleanupPreview(request.entries);
          } else if (request.type === 'get_cleanup_preview') {
            if (!/^preview-[0-9a-f]{16}$/.test(request.previewRef ?? '')) {
              throw Object.assign(new Error('previewRef is invalid'), {
                code: 'preview_unavailable',
              });
            }
            data = await this.executionController.getCleanupPreview(request.previewRef);
          } else if (request.type === 'start_scan') {
            data = await this.executionController.startScan(request.authorizationId);
          } else {
            data = await this.executionController.cancelRun(request.authorizationId);
          }
        }
        respond({ version: 1, requestId, ok: true, data });
      } catch (error) {
        const isStatusRequest = ['get_status', 'get_diagnostics'].includes(request.type);
        const isSecurityStatusRequest = request.type === 'get_security_status';
        reject(
          isSecurityStatusRequest
            ? 'security_status_unavailable'
            : isStatusRequest
            ? (error?.code === 'ENOENT' ? 'status_unavailable' : 'status_read_failed')
            : error?.code === 'revision_conflict'
            ? 'revision_conflict'
            : CLEANUP_ERROR_CODES.has(error?.code)
            ? error.code
            : 'operation_rejected',
          isSecurityStatusRequest
            ? 'security status is unavailable'
            : isStatusRequest
            ? (error?.code === 'ENOENT' ? 'status is not available yet' : 'status could not be read')
            : (error instanceof Error ? error.message : 'operation was rejected'),
          requestId,
        );
      }
    });
  }

  async stop() {
    const server = this.server;
    this.server = null;
    if (server) {
      await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
    }
    await unlink(this.socketPath).catch((error) => {
      if (error?.code !== 'ENOENT') throw error;
    });
  }
}

export function probeGuardianSocket({ socketPath, timeoutMs = 500 }) {
  if (typeof socketPath !== 'string' || socketPath.length === 0) {
    return Promise.reject(new TypeError('socketPath is required'));
  }
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 50 || timeoutMs > 5_000) {
    return Promise.reject(new RangeError('timeoutMs must be between 50 and 5000'));
  }
  return new Promise((resolve, reject) => {
    const socket = createConnection(socketPath);
    let settled = false;
    const finish = (callback, value) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      callback(value);
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(resolve, true));
    socket.once('timeout', () => finish(reject, new Error('Guardian IPC liveness probe timed out')));
    socket.once('error', (error) => {
      if (['ECONNREFUSED', 'ENOENT'].includes(error?.code)) finish(resolve, false);
      else finish(reject, error);
    });
  });
}

export function requestGuardianStatus({ socketPath, timeoutMs = 2_000, ...request }) {
  if (typeof socketPath !== 'string' || socketPath.length === 0) {
    return Promise.reject(new TypeError('socketPath is required'));
  }
  return new Promise((resolve, reject) => {
    const socket = createConnection(socketPath);
    let raw = '';
    let settled = false;
    const finish = (callback, value) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      callback(value);
    };
    socket.setEncoding('utf8');
    socket.setTimeout(timeoutMs);
    socket.on('connect', () => socket.write(`${JSON.stringify({ version: 1, ...request })}\n`));
    socket.on('timeout', () => finish(reject, new Error('Guardian IPC request timed out')));
    socket.on('error', (error) => finish(reject, error));
    socket.on('data', (chunk) => {
      raw += chunk;
      const newline = raw.indexOf('\n');
      if (newline === -1) return;
      try {
        const response = JSON.parse(raw.slice(0, newline));
        if (!response.ok) {
          const error = new Error(response.error?.message ?? 'Guardian IPC request failed');
          if (typeof response.error?.code === 'string') error.code = response.error.code;
          finish(reject, error);
        } else {
          finish(resolve, response);
        }
      } catch (error) {
        finish(reject, error);
      }
    });
  });
}
