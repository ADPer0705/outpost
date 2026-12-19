import { createContext, createElement, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import { fetchApprovals, fetchOverview, streamAudit } from '../lib/api';
import type { AuditEvent, OverviewResult, PendingApprovalView } from '../lib/types';

interface TelemetryContextValue {
  overview: OverviewResult | null;
  overviewLoading: boolean;
  overviewError: string | null;
  daemonOnline: boolean;
  streamMode: 'live' | 'offline' | 'connecting';
  approvals: PendingApprovalView[];
  liveEvents: AuditEvent[];
  bufferedEvents: AuditEvent[];
  paused: boolean;
  setPaused: (paused: boolean) => void;
  refreshNow: () => Promise<void>;
  refreshApprovals: () => Promise<void>;
}

const MAX_EVENTS = 300;

const TelemetryContext = createContext<TelemetryContextValue | null>(null);

export function TelemetryProvider({
  authenticated,
  children,
}: {
  authenticated: boolean;
  children: ReactNode;
}) {
  const [overview, setOverview] = useState<OverviewResult | null>(null);
  const [overviewLoading, setOverviewLoading] = useState(true);
  const [overviewError, setOverviewError] = useState<string | null>(null);
  const [daemonOnline, setDaemonOnline] = useState(false);
  const [streamMode, setStreamMode] = useState<'live' | 'offline' | 'connecting'>('connecting');
  const [approvals, setApprovals] = useState<PendingApprovalView[]>([]);
  const [liveEvents, setLiveEvents] = useState<AuditEvent[]>([]);
  const [bufferedEvents, setBufferedEvents] = useState<AuditEvent[]>([]);
  const [paused, setPausedState] = useState(false);
  const pausedRef = useRef(false);

  const refreshApprovals = useCallback(async () => {
    if (!authenticated) return;
    try {
      const res = await fetchApprovals();
      setApprovals(res.approvals || []);
      setDaemonOnline(res.daemon_online);
    } catch {
      // Keep prior state on transient error.
    }
  }, [authenticated]);

  const refreshNow = useCallback(async () => {
    if (!authenticated) return;
    setOverviewError(null);
    try {
      const res = await fetchOverview();
      setOverview(res);
      setDaemonOnline(res.daemon_online);
      setApprovals(res.approvals || []);
      if (!res.daemon_online && res.audit_stats?.recent_events?.length) {
        setLiveEvents((prev) => (prev.length > 0 ? prev : res.audit_stats.recent_events));
      }
    } catch (err) {
      setOverviewError(err instanceof Error ? err.message : 'Failed to load overview');
    } finally {
      setOverviewLoading(false);
    }
  }, [authenticated]);

  const setPaused = useCallback((next: boolean) => {
    pausedRef.current = next;
    setPausedState(next);
    if (!next) {
      setBufferedEvents((buf) => {
        if (buf.length > 0) {
          setLiveEvents((prev) => [...prev, ...buf].slice(-MAX_EVENTS));
        }
        return [];
      });
    }
  }, []);

  useEffect(() => {
    if (!authenticated) {
      setOverviewLoading(false);
      return;
    }

    let cancelled = false;
    void refreshNow();

    const overviewTimer = window.setInterval(() => {
      if (!cancelled) {
        void refreshNow();
      }
    }, 10000);

    return () => {
      cancelled = true;
      window.clearInterval(overviewTimer);
    };
  }, [authenticated, refreshNow]);

  useEffect(() => {
    if (!authenticated) return;

    let stopped = false;
    let activeController: AbortController | null = null;
    let reconnectTimer: number | null = null;

    const connect = () => {
      if (stopped) return;
      activeController = new AbortController();
      setStreamMode('connecting');

      void streamAudit(
        { lines: 100, follow: true, signal: activeController.signal },
        {
          onMode: (mode) => {
            setStreamMode(mode);
            setDaemonOnline(mode === 'live');
          },
          onEvent: (ev) => {
            if (pausedRef.current) {
              setBufferedEvents((prev) => [...prev, ev].slice(-MAX_EVENTS));
            } else {
              setLiveEvents((prev) => {
                // Deduplicate replay lines by seq+timestamp+trace_id when reconnecting
                const exists = prev.some(
                  (p) =>
                    p.trace_id === ev.trace_id &&
                    p.timestamp === ev.timestamp &&
                    p.method === ev.method &&
                    (p.seq ?? 0) === (ev.seq ?? 0),
                );
                if (exists) return prev;
                return [...prev, ev].slice(-MAX_EVENTS);
              });
            }

            if (ev.verdict === 'SUSPEND' || ev.method.startsWith('control/hitl/')) {
              void refreshApprovals();
            }
          },
          onEnd: () => {
            if (!stopped) {
              reconnectTimer = window.setTimeout(connect, 5000);
            }
          },
          onError: () => {
            if (!stopped) {
              setStreamMode('offline');
              reconnectTimer = window.setTimeout(connect, 5000);
            }
          },
        },
      );
    };

    connect();

    return () => {
      stopped = true;
      activeController?.abort();
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
      }
    };
  }, [authenticated, refreshApprovals]);

  return createElement(
    TelemetryContext.Provider,
    {
      value: {
        overview,
        overviewLoading,
        overviewError,
        daemonOnline,
        streamMode,
        approvals,
        liveEvents,
        bufferedEvents,
        paused,
        setPaused,
        refreshNow,
        refreshApprovals,
      },
    },
    children,
  );
}

export function useLiveTelemetry(): TelemetryContextValue {
  const ctx = useContext(TelemetryContext);
  if (!ctx) {
    throw new Error('useLiveTelemetry must be used within TelemetryProvider');
  }
  return ctx;
}
