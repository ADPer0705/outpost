import { AlertTriangle, Play, RefreshCw, RotateCcw, ShieldAlert, Square } from 'lucide-react';
import { useState } from 'react';
import { DataState } from '../components/DataState';
import { MutationChips } from '../components/MutationChips';
import { StatusBadge } from '../components/StatusBadge';
import { TierBadge } from '../components/TierBadge';
import { useLiveTelemetry } from '../hooks/useLiveTelemetry';
import { reloadDaemon, resetSession, runUpstreamAction } from '../lib/api';
import { useRouter } from '../lib/router';
import { FirstRunInitView } from './FirstRunInitView';

function formatUptime(sec?: number): string {
  if (!sec || sec <= 0) return '0s';
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

function formatTime(iso?: string): string {
  if (!iso) return 'Never';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function OverviewPage() {
  const { overview, overviewLoading, overviewError, refreshNow } = useLiveTelemetry();
  const { navigate } = useRouter();
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  if (!overviewLoading && overview && !overview.initialized) {
    return <FirstRunInitView configPath={overview.config_path} onInitialized={refreshNow} />;
  }

  const handleSessionReset = async (sessionKeyOrId: string) => {
    setBusyKey(`sess:${sessionKeyOrId}`);
    setActionError(null);
    try {
      await resetSession(sessionKeyOrId);
      await refreshNow();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to reset session');
    } finally {
      setBusyKey(null);
    }
  };

  const handleUpstreamAction = async (name: string, action: 'start' | 'stop' | 'restart') => {
    setBusyKey(`up:${name}:${action}`);
    setActionError(null);
    try {
      await runUpstreamAction(name, action);
      await refreshNow();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : `Upstream ${action} failed`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleReload = async () => {
    setBusyKey('reload');
    setActionError(null);
    try {
      await reloadDaemon();
      await refreshNow();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Daemon reload failed');
    } finally {
      setBusyKey(null);
    }
  };

  const stats = overview?.audit_stats;
  const blockedOrRedacted = (stats?.deny_count ?? 0) + (stats?.mutated_count ?? 0);

  return (
    <div className="stack-md">
      <div className="page-header">
        <div className="page-header-copy">
          <h1>Security posture overview</h1>
          <p className="page-subtitle">
            Live proxy telemetry, session taint risk posture, and upstream supervision across{' '}
            <code className="mono-val">{overview?.config_path || 'outpost.yaml'}</code>.
          </p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn btn-sm" onClick={() => void refreshNow()}>
            <RefreshCw size={14} aria-hidden="true" />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={handleReload}
            disabled={!overview?.daemon_online || busyKey === 'reload'}
          >
            <RotateCcw size={14} aria-hidden="true" />
            <span>{busyKey === 'reload' ? 'Reloading…' : 'Reload daemon'}</span>
          </button>
        </div>
      </div>

      {overview?.config_error && (
        <div className="callout callout--danger" role="alert">
          <div className="callout-body">
            <AlertTriangle size={18} aria-hidden="true" />
            <div className="stack-sm">
              <strong>Configuration error detected</strong>
              <span>{overview.config_error}</span>
            </div>
          </div>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => navigate('/system?tab=yaml')}
          >
            Repair in Raw YAML
          </button>
        </div>
      )}

      {overview?.tofu_tampered && (
        <div className="callout callout--danger" role="alert">
          <div className="callout-body">
            <ShieldAlert size={18} aria-hidden="true" />
            <span>
              TOFU pin store integrity warning: disk tampering detected on pinned tool definitions.
            </span>
          </div>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => navigate('/upstreams?tab=tofu')}
          >
            Inspect TOFU pins
          </button>
        </div>
      )}

      {actionError && (
        <div className="callout callout--danger" role="alert">
          <span>{actionError}</span>
          <button type="button" className="btn btn-quiet btn-sm" onClick={() => setActionError(null)}>
            Dismiss
          </button>
        </div>
      )}

      <DataState
        loading={overviewLoading && !overview}
        error={overview ? null : overviewError}
        onRetry={refreshNow}
      >
        {overview && (
          <div className="stack-md">
            <section className="metric-tally" aria-label="Runtime summary metrics">
              <div className="metric-cell">
                <span className="metric-name">Upstreams healthy</span>
                <span className="metric-value">
                  {overview.upstreams_healthy} / {overview.upstreams_total}
                </span>
                <span className="metric-note">
                  {overview.daemon_online ? 'Supervised via admin.sock' : 'Daemon offline'}
                </span>
              </div>
              <div className="metric-cell">
                <span className="metric-name">Tool calls in buffer</span>
                <span className="metric-value">{stats?.total_events ?? 0}</span>
                <span className="metric-note">
                  {stats?.allow_count ?? 0} allow, {stats?.suspend_count ?? 0} suspend
                </span>
              </div>
              <div className="metric-cell">
                <span className="metric-name">Blocked or redacted</span>
                <span className="metric-value">{blockedOrRedacted}</span>
                <span className="metric-note">
                  {stats?.deny_count ?? 0} denied, {stats?.mutated_count ?? 0} mutated
                </span>
              </div>
              <div className="metric-cell">
                <span className="metric-name">Median latency</span>
                <span className="metric-value">{stats?.median_latency_ms ?? 0} ms</span>
                <span className="metric-note">
                  {overview.strict_audit_boot ? 'Strict audit boot active' : 'Strict boot off'}
                </span>
              </div>
            </section>

            <div className="section-grid-2">
              <section className="panel" aria-labelledby="sessions-heading">
                <div className="panel-header">
                  <h2 id="sessions-heading">Active sessions and risk state</h2>
                  <span className="muted-text num-val">{overview.sessions.length} active</span>
                </div>
                <DataState
                  empty={overview.sessions.length === 0}
                  emptyTitle="No active client sessions"
                  emptyDescription={
                    overview.daemon_online
                      ? 'Sessions appear here once an MCP client invokes tools through the proxy.'
                      : 'Start the Outpost daemon to monitor live session risk and IFC taint state.'
                  }
                >
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Client</th>
                          <th>State</th>
                          <th>Risk score</th>
                          <th>Sensitivity</th>
                          <th>Sinks</th>
                          <th>Last seen</th>
                          <th />
                        </tr>
                      </thead>
                      <tbody>
                        {overview.sessions.map((s) => {
                          const target = s.session_key || s.session_id;
                          return (
                            <tr key={target}>
                              <td>
                                <div className="cell-primary">{s.client_id}</div>
                                <div className="mono-val muted-text">{s.session_id || 'default'}</div>
                              </td>
                              <td>
                                <StatusBadge value={s.state} />
                              </td>
                              <td>
                                <div className="stack-sm">
                                  <span className="num-val">{s.risk_score.toFixed(0)} / 100</span>
                                  <meter
                                    className="bar-meter"
                                    min={0}
                                    max={100}
                                    low={35}
                                    high={70}
                                    optimum={0}
                                    value={Math.min(100, Math.max(0, s.risk_score))}
                                  />
                                </div>
                              </td>
                              <td>
                                <span>{s.max_sensitivity_read || 'PUBLIC'}</span>
                                {s.untrusted_input_ingested && (
                                  <div className="muted-text">Untrusted input</div>
                                )}
                              </td>
                              <td className="num-val">{s.post_untrusted_sink_calls}</td>
                              <td className="num-val">{formatTime(s.last_activity)}</td>
                              <td>
                                <div className="cell-actions">
                                  <button
                                    type="button"
                                    className="btn btn-sm"
                                    disabled={!overview.daemon_online || busyKey === `sess:${target}`}
                                    onClick={() => void handleSessionReset(target)}
                                  >
                                    Reset
                                  </button>
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </DataState>
              </section>

              <section className="panel" aria-labelledby="daemon-meta-heading">
                <div className="panel-header">
                  <h2 id="daemon-meta-heading">Daemon runtime</h2>
                  <StatusBadge value={overview.daemon_online ? 'HEALTHY' : 'offline'} />
                </div>
                <div className="panel-body">
                  <div className="kv-list">
                    <div className="kv-row">
                      <span className="kv-key">Version</span>
                      <span className="kv-val mono-val">{overview.version || 'Not running'}</span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-key">PID</span>
                      <span className="kv-val num-val">{overview.pid || 'Unavailable'}</span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-key">Uptime</span>
                      <span className="kv-val num-val">
                        {overview.daemon_online ? formatUptime(overview.uptime_sec) : 'Stopped'}
                      </span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-key">Ingress listen</span>
                      <code className="kv-val mono-val">{overview.listen_addr || 'Configured in YAML'}</code>
                    </div>
                    <div className="kv-row">
                      <span className="kv-key">Admin socket</span>
                      <code className="kv-val mono-val">{overview.socket_path || 'Default socket'}</code>
                    </div>
                  </div>
                </div>
              </section>
            </div>

            <section className="panel" aria-labelledby="upstreams-overview-heading">
              <div className="panel-header">
                <h2 id="upstreams-overview-heading">Upstream servers</h2>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => navigate('/upstreams')}
                >
                  Manage upstreams
                </button>
              </div>
              <DataState
                empty={overview.upstreams.length === 0}
                emptyTitle="No upstreams configured"
                emptyDescription="Add an MCP server to begin proxying and sandboxing tools."
                emptyAction={
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => navigate('/upstreams?new=1')}
                  >
                    Add upstream
                  </button>
                }
              >
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Name</th>
                        <th>Transport</th>
                        <th>State</th>
                        <th>PID</th>
                        <th>Tools</th>
                        <th>Restarts</th>
                        <th />
                      </tr>
                    </thead>
                    <tbody>
                      {overview.upstreams.map((u) => (
                        <tr key={u.name}>
                          <td className="cell-primary">{u.name}</td>
                          <td className="mono-val">{u.status.transport || u.config?.transport}</td>
                          <td>
                            <StatusBadge value={u.status.state} />
                          </td>
                          <td className="num-val">{u.status.pid || '0'}</td>
                          <td className="num-val">{u.status.tool_count}</td>
                          <td className="num-val">{u.status.restart_count}</td>
                          <td>
                            <div className="cell-actions">
                              <button
                                type="button"
                                className="btn btn-sm"
                                title="Start upstream"
                                disabled={!overview.daemon_online || busyKey !== null}
                                onClick={() => void handleUpstreamAction(u.name, 'start')}
                              >
                                <Play size={13} aria-hidden="true" />
                                <span>Start</span>
                              </button>
                              <button
                                type="button"
                                className="btn btn-sm"
                                title="Restart upstream"
                                disabled={!overview.daemon_online || busyKey !== null}
                                onClick={() => void handleUpstreamAction(u.name, 'restart')}
                              >
                                <RotateCcw size={13} aria-hidden="true" />
                                <span>Restart</span>
                              </button>
                              <button
                                type="button"
                                className="btn btn-sm"
                                title="Stop upstream"
                                disabled={!overview.daemon_online || busyKey !== null}
                                onClick={() => void handleUpstreamAction(u.name, 'stop')}
                              >
                                <Square size={13} aria-hidden="true" />
                                <span>Stop</span>
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </DataState>
            </section>

            <section className="panel" aria-labelledby="recent-audit-heading">
              <div className="panel-header">
                <h2 id="recent-audit-heading">Recent audit activity</h2>
                <button type="button" className="btn btn-sm" onClick={() => navigate('/audit')}>
                  Open audit stream
                </button>
              </div>
              <DataState
                empty={!stats || stats.recent_events.length === 0}
                emptyTitle="No audit events recorded"
                emptyDescription="Tool calls and policy decisions will stream here as clients interact with Outpost."
              >
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Time</th>
                        <th>Verdict</th>
                        <th>Client</th>
                        <th>Target</th>
                        <th>Tier</th>
                        <th>Mutations</th>
                        <th>Latency</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(stats?.recent_events || [])
                        .slice(-8)
                        .reverse()
                        .map((ev, idx) => (
                          <tr key={`${ev.trace_id}-${ev.timestamp}-${idx}`}>
                            <td className="num-val">{formatTime(ev.timestamp)}</td>
                            <td>
                              <StatusBadge value={ev.verdict} />
                            </td>
                            <td>{ev.client_id}</td>
                            <td className="mono-val">
                              {ev.upstream ? `${ev.upstream}__${ev.tool}` : ev.method}
                            </td>
                            <td>{ev.tier ? <TierBadge tier={ev.tier} /> : 'None'}</td>
                            <td>
                              <MutationChips mutations={ev.mutations} />
                            </td>
                            <td className="num-val">{ev.duration_ms} ms</td>
                          </tr>
                        ))}
                    </tbody>
                  </table>
                </div>
              </DataState>
            </section>
          </div>
        )}
      </DataState>
    </div>
  );
}
