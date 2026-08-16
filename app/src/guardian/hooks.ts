// Data-loading hooks. Every hook surfaces errors instead of substituting
// placeholder data, so a degraded service can never look like evidence.

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useGuardianClient } from "./context";
import { GuardianClientError, type GuardianClient, type RunRecord, type RunsSnapshot } from "./types";

export const RUN_POLL_INTERVAL_MS = 1500;
/** Slower cadence while a delivered authorization waits for the service to start it. */
export const PENDING_RUN_POLL_INTERVAL_MS = 15_000;

export const TERMINAL_RUN_STATUSES = ["succeeded", "failed", "cancelled", "expired"] as const;

export function isTerminalRun(run: RunRecord): boolean {
  return (TERMINAL_RUN_STATUSES as readonly string[]).includes(run.status);
}

export function asGuardianError(error: unknown): GuardianClientError {
  if (error instanceof GuardianClientError) return error;
  if (error instanceof Error) return new GuardianClientError("client_error", error.message);
  return new GuardianClientError("client_error", "The Guardian service could not be reached.");
}

export interface Resource<T> {
  data: T | null;
  error: GuardianClientError | null;
  loading: boolean;
  reload: () => void;
}

/**
 * Loads one Guardian snapshot. `key` identifies the request; the loader itself
 * may be an inline closure without causing refetch loops.
 */
export function useGuardianResource<T>(
  key: string,
  load: (client: GuardianClient) => Promise<T>,
): Resource<T> {
  const client = useGuardianClient();
  const loadRef = useRef(load);
  loadRef.current = load;

  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<GuardianClientError | null>(null);
  const [loading, setLoading] = useState(true);
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    let active = true;
    setLoading(true);
    loadRef
      .current(client)
      .then((value) => {
        if (!active) return;
        setData(value);
        setError(null);
      })
      .catch((cause: unknown) => {
        if (!active) return;
        setError(asGuardianError(cause));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [client, key, nonce]);

  const reload = useCallback(() => setNonce((value) => value + 1), []);
  return { data, error, loading, reload };
}

export interface JournalRun extends RunRecord {
  /** Highest progress observed for this authorization; never regresses. */
  displayProgress: number;
  actionPending: boolean;
}

export interface RunsJournal {
  runs: JournalRun[];
  snapshot: RunsSnapshot | null;
  error: GuardianClientError | null;
  actionError: GuardianClientError | null;
  loading: boolean;
  polling: boolean;
  reload: () => void;
  startScan: (authorizationId: string) => void;
  cancelRun: (authorizationId: string) => void;
}

/**
 * Run journal state: a snapshot, bounded polling while anything is running, and
 * duplicate-click suppression per authorization.
 */
export function useRunsJournal(now: () => number = Date.now): RunsJournal {
  const client = useGuardianClient();
  const [snapshot, setSnapshot] = useState<RunsSnapshot | null>(null);
  const [error, setError] = useState<GuardianClientError | null>(null);
  const [actionError, setActionError] = useState<GuardianClientError | null>(null);
  const [loading, setLoading] = useState(true);
  const [pending, setPending] = useState<string[]>([]);
  const [progressFloor, setProgressFloor] = useState<Record<string, number>>({});
  const pendingRef = useRef(new Set<string>());
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const applySnapshot = useCallback((next: RunsSnapshot) => {
    setSnapshot(next);
    setError(null);
    setProgressFloor((previous) => {
      let changed = false;
      const merged = { ...previous };
      for (const run of Object.values(next.runs)) {
        const seen = merged[run.authorizationId] ?? 0;
        if (run.progress > seen) {
          merged[run.authorizationId] = run.progress;
          changed = true;
        }
      }
      return changed ? merged : previous;
    });
  }, []);

  const refresh = useCallback(async () => {
    try {
      const next = await client.getRuns();
      if (!mounted.current) return;
      applySnapshot(next);
    } catch (cause) {
      if (!mounted.current) return;
      setError(asGuardianError(cause));
    } finally {
      if (mounted.current) setLoading(false);
    }
  }, [client, applySnapshot]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const hasActive = useMemo(
    () =>
      Object.values(snapshot?.runs ?? {}).some(
        (run) => run.status === "running" || run.status === "claimed",
      ),
    [snapshot],
  );

  // A cleanup run is started by the Guardian service, not by this app: keep
  // watching a delivered authorization on a slow cadence so its start appears
  // without a manual Refresh. Once it lapses unstarted, nothing is left to
  // watch for.
  const hasStartable = useMemo(
    () => Object.values(snapshot?.runs ?? {}).some((run) => isStartable(run, Date.now())),
    [snapshot],
  );

  useEffect(() => {
    if (!hasActive) return;
    const timer = setInterval(() => {
      void refresh();
    }, RUN_POLL_INTERVAL_MS);
    return () => clearInterval(timer);
  }, [hasActive, refresh]);

  useEffect(() => {
    if (hasActive || !hasStartable) return;
    const timer = setInterval(() => {
      void refresh();
    }, PENDING_RUN_POLL_INTERVAL_MS);
    return () => clearInterval(timer);
  }, [hasActive, hasStartable, refresh]);

  const runAction = useCallback(
    (authorizationId: string, action: (client: GuardianClient) => Promise<unknown>) => {
      // A second click while the first is in flight is dropped, not queued.
      if (pendingRef.current.has(authorizationId)) return;
      pendingRef.current.add(authorizationId);
      setPending((previous) => [...previous, authorizationId]);
      setActionError(null);
      void action(client)
        .catch((cause: unknown) => {
          if (mounted.current) setActionError(asGuardianError(cause));
        })
        .then(() => refresh())
        .finally(() => {
          pendingRef.current.delete(authorizationId);
          if (mounted.current) {
            setPending((previous) => previous.filter((id) => id !== authorizationId));
          }
        });
    },
    [client, refresh],
  );

  const startScan = useCallback(
    (authorizationId: string) => runAction(authorizationId, (c) => c.startScan(authorizationId)),
    [runAction],
  );

  const cancelRun = useCallback(
    (authorizationId: string) => runAction(authorizationId, (c) => c.cancelRun(authorizationId)),
    [runAction],
  );

  const runs = useMemo<JournalRun[]>(() => {
    const at = now();
    return Object.values(snapshot?.runs ?? {})
      .map((run) => ({
        ...run,
        displayProgress: Math.max(run.progress, progressFloor[run.authorizationId] ?? 0),
        actionPending: pending.includes(run.authorizationId),
      }))
      .sort((a, b) => rankRun(b, at) - rankRun(a, at));
  }, [snapshot, progressFloor, pending, now]);

  return {
    runs,
    snapshot,
    error,
    actionError,
    loading,
    polling: hasActive || hasStartable,
    reload: () => void refresh(),
    startScan,
    cancelRun,
  };
}

/** Active runs first, then the most recent timestamps. */
function rankRun(run: RunRecord, fallback: number): number {
  if (run.status === "running" || run.status === "claimed") return Number.MAX_SAFE_INTEGER;
  const stamp = run.finishedAt ?? run.startedAt ?? run.claimedAt ?? run.expiresAt;
  const parsed = new Date(stamp).getTime();
  return Number.isNaN(parsed) ? fallback : parsed;
}

export function isStartable(run: RunRecord, now: number): boolean {
  if (run.status !== "imported") return false;
  const expiry = new Date(run.expiresAt).getTime();
  return !Number.isNaN(expiry) && expiry > now;
}
