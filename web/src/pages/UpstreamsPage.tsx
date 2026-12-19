import { Pencil, Play, Plus, RotateCcw, ShieldAlert, Square, Trash2 } from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { DataState } from '../components/DataState';
import { SafePayloadBox } from '../components/SafePayloadBox';
import { StatusBadge } from '../components/StatusBadge';
import { TierBadge } from '../components/TierBadge';
import { UpstreamEditorDrawer } from '../components/UpstreamEditorDrawer';
import { useLiveTelemetry } from '../hooks/useLiveTelemetry';
import {
  deleteUpstream,
  fetchTOFU,
  fetchTools,
  fetchUpstreams,
  runTOFUAction,
  runUpstreamAction,
} from '../lib/api';
import { useRouter } from '../lib/router';
import type { TOFUListResult, ToolManifest, UpstreamConfig, UpstreamView } from '../lib/types';

function shortHash(h?: string): string {
  if (!h) return 'None';
  return h.length > 14 ? `${h.slice(0, 12)}…` : h;
}

export function UpstreamsPage() {
  const { getQueryParam, setQueryParam } = useRouter();
  const activeTab = getQueryParam('tab', 'servers') === 'tofu' ? 'tofu' : 'servers';
  const queryUpstream = getQueryParam('upstream', '');
  const queryNew = getQueryParam('new', '') === '1';

  const { refreshNow } = useLiveTelemetry();
  const [upstreams, setUpstreams] = useState<UpstreamView[]>([]);
  const [daemonOnline, setDaemonOnline] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [deleteWarnings, setDeleteWarnings] = useState<string[]>([]);

  // Editor drawer
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [editingName, setEditingName] = useState<string | null>(null);
  const [editingConfig, setEditingConfig] = useState<UpstreamConfig | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);

  // TOFU & Tools state
  const [tofuData, setTofuData] = useState<TOFUListResult | null>(null);
  const [tools, setTools] = useState<ToolManifest[]>([]);
  const [tofuLoading, setTofuLoading] = useState(false);
  const [tofuError, setTofuError] = useState<string | null>(null);
  const [tofuUpstreamFilter, setTofuUpstreamFilter] = useState('');
  const [confirmResetAll, setConfirmResetAll] = useState(false);
  const [tofuBusy, setTofuBusy] = useState(false);

  const loadServers = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchUpstreams();
      setUpstreams(res.upstreams || []);
      setDaemonOnline(res.daemon_online);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load upstreams');
    } finally {
      setLoading(false);
    }
  }, []);

  const loadTOFU = useCallback(async () => {
    setTofuLoading(true);
    setTofuError(null);
    try {
      const [tofuRes, toolsRes] = await Promise.all([
        fetchTOFU(),
        fetchTools().catch(() => ({ tools: [] as ToolManifest[], daemon_online: false })),
      ]);
      setTofuData(tofuRes);
      setTools(toolsRes.tools || []);
    } catch (err) {
      setTofuError(err instanceof Error ? err.message : 'Failed to load TOFU pins');
    } finally {
      setTofuLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadServers();
    if (activeTab === 'tofu') {
      void loadTOFU();
    }
  }, [activeTab, loadServers, loadTOFU]);

  useEffect(() => {
    if (queryNew) {
      setEditingName(null);
      setEditingConfig(null);
      setDrawerOpen(true);
      setQueryParam('new', null);
    } else if (queryUpstream && upstreams.length > 0) {
      const match = upstreams.find((u) => u.name === queryUpstream);
      if (match?.config) {
        setEditingName(match.name);
        setEditingConfig(match.config);
        setDrawerOpen(true);
        setQueryParam('upstream', null);
      }
    }
  }, [queryNew, queryUpstream, upstreams, setQueryParam]);

  const handleLifecycle = async (name: string, action: 'start' | 'stop' | 'restart') => {
    setActionError(null);
    try {
      await runUpstreamAction(name, action);
      await loadServers();
      await refreshNow();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : `Failed to ${action} ${name}`);
    }
  };

  const handleDeleteUpstream = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    setActionError(null);
    try {
      const res = await deleteUpstream(deleteTarget);
      setDeleteWarnings(res.warnings || []);
      setDeleteTarget(null);
      await loadServers();
      await refreshNow();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Delete failed');
    } finally {
      setDeleting(false);
    }
  };

  const handleTOFUAction = async (
    action: 'approve' | 'revoke' | 'reset',
    payload: { tool?: string; upstream?: string },
  ) => {
    setTofuBusy(true);
    setTofuError(null);
    try {
      await runTOFUAction(action, payload);
      setConfirmResetAll(false);
      await loadTOFU();
      await refreshNow();
    } catch (err) {
      setTofuError(err instanceof Error ? err.message : `TOFU ${action} failed`);
    } finally {
      setTofuBusy(false);
    }
  };

  const toolByKey = useMemo(() => {
    const m = new Map<string, ToolManifest>();
    for (const t of tools) {
      m.set(`${t.upstream}__${t.tool}`, t);
    }
    return m;
  }, [tools]);

  const mergedTOFU = useMemo(() => {
    const pins = tofuData?.pins || [];
    const seen = new Set(pins.map((p) => `${p.upstream}__${p.tool}`));
    const extraTools = tools.filter((t) => !seen.has(`${t.upstream}__${t.tool}`));

    const rows = [
      ...pins.map((p) => {
        const tm = toolByKey.get(`${p.upstream}__${p.tool}`);
        return {
          key: `${p.upstream}__${p.tool}`,
          upstream: p.upstream,
          tool: p.tool,
          pinned: true,
          status: p.status,
          tier: p.tier || tm?.tier,
          exfil_sink: p.exfil_sink ?? tm?.exfil_sink,
          lying_hint: p.lying_hint ?? tm?.lying_hint,
          reasons: p.compiler_reasons || tm?.reasons || [],
          canonical_hash: p.canonical_hash,
          pending_hash: p.pending_hash,
          quarantine_reason: p.quarantine_reason,
        };
      }),
      ...extraTools.map((t) => ({
        key: `${t.upstream}__${t.tool}`,
        upstream: t.upstream,
        tool: t.tool,
        pinned: false,
        status: 'unpinned',
        tier: t.tier,
        exfil_sink: t.exfil_sink,
        lying_hint: t.lying_hint,
        reasons: t.reasons || [],
        canonical_hash: '',
        pending_hash: '',
        quarantine_reason: '',
      })),
    ];

    if (!tofuUpstreamFilter) return rows;
    return rows.filter((r) => r.upstream === tofuUpstreamFilter);
  }, [tofuData, tools, toolByKey, tofuUpstreamFilter]);

  const tofuUpstreamNames = useMemo(() => {
    const set = new Set<string>();
    for (const p of tofuData?.pins || []) set.add(p.upstream);
    for (const t of tools) set.add(t.upstream);
    return [...set].sort();
  }, [tofuData, tools]);

  return (
    <div className="stack-md">
      <div className="page-header">
        <div className="page-header-copy">
          <h1>Upstreams and tool trust</h1>
          <p className="page-subtitle">
            Supervise MCP upstream transports, Bubblewrap sandboxes, mTLS/OAuth settings, and TOFU
            schema pins.
          </p>
        </div>
        <div className="page-actions">
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={() => {
              setEditingName(null);
              setEditingConfig(null);
              setDrawerOpen(true);
            }}
          >
            <Plus size={14} aria-hidden="true" />
            <span>Add upstream</span>
          </button>
        </div>
      </div>

      <div className="tab-bar" role="tablist" aria-label="Upstreams sections">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'servers'}
          className="tab-btn"
          onClick={() => setQueryParam('tab', 'servers')}
        >
          Servers
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'tofu'}
          className="tab-btn"
          onClick={() => setQueryParam('tab', 'tofu')}
        >
          TOFU &amp; Tools
        </button>
      </div>

      {actionError && (
        <div className="callout callout--danger" role="alert">
          <span>{actionError}</span>
          <button type="button" className="btn btn-quiet btn-sm" onClick={() => setActionError(null)}>
            Dismiss
          </button>
        </div>
      )}

      {deleteWarnings.length > 0 && (
        <div className="callout callout--warn" role="status">
          <div className="stack-sm">
            <strong>Policy reference warnings</strong>
            {deleteWarnings.map((w, i) => (
              <span key={i}>{w}</span>
            ))}
          </div>
          <button
            type="button"
            className="btn btn-quiet btn-sm"
            onClick={() => setDeleteWarnings([])}
          >
            Dismiss
          </button>
        </div>
      )}

      {activeTab === 'servers' ? (
        <section className="panel" aria-label="Configured upstreams">
          <DataState
            loading={loading}
            error={error}
            empty={upstreams.length === 0}
            emptyTitle="No upstreams configured"
            emptyDescription="Add a local sandboxed stdio MCP server or a remote streamable_http server."
            emptyAction={
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => {
                  setEditingName(null);
                  setEditingConfig(null);
                  setDrawerOpen(true);
                }}
              >
                <Plus size={14} aria-hidden="true" />
                <span>Add upstream</span>
              </button>
            }
            onRetry={loadServers}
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
                    <th>Trust</th>
                    <th>Sandbox</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {upstreams.map((u) => (
                    <tr key={u.name}>
                      <td>
                        <div className="cell-primary">{u.name}</div>
                        {u.status.last_error && (
                          <div className="table-payload-cell">
                            <SafePayloadBox
                              title="Last error"
                              content={u.status.last_error}
                              maxPreviewChars={120}
                            />
                          </div>
                        )}
                      </td>
                      <td className="mono-val">{u.status.transport || u.config?.transport}</td>
                      <td>
                        <StatusBadge value={u.status.state} />
                      </td>
                      <td className="num-val">{u.status.pid || '0'}</td>
                      <td className="num-val">{u.status.tool_count}</td>
                      <td className="num-val">{u.status.restart_count}</td>
                      <td>
                        <span>{u.config?.trust || 'trusted'}</span>
                        <div className="muted-text">{u.config?.sensitivity || 'internal'}</div>
                      </td>
                      <td>
                        {u.config?.transport === 'stdio' ? (
                          <span
                            className={
                              u.config.sandbox?.enabled
                                ? 'status-chip status-chip--ok'
                                : 'status-chip status-chip--danger'
                            }
                          >
                            {u.config.sandbox?.enabled ? 'Bwrap on' : 'Unsandboxed'}
                          </span>
                        ) : (
                          <span className="muted-text">HTTP</span>
                        )}
                      </td>
                      <td>
                        <div className="cell-actions">
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={!daemonOnline}
                            onClick={() => void handleLifecycle(u.name, 'start')}
                            title="Start"
                          >
                            <Play size={13} aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={!daemonOnline}
                            onClick={() => void handleLifecycle(u.name, 'restart')}
                            title="Restart"
                          >
                            <RotateCcw size={13} aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={!daemonOnline}
                            onClick={() => void handleLifecycle(u.name, 'stop')}
                            title="Stop"
                          >
                            <Square size={13} aria-hidden="true" />
                          </button>
                          {u.config && (
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => {
                                setEditingName(u.name);
                                setEditingConfig(u.config || null);
                                setDrawerOpen(true);
                              }}
                              title="Edit upstream"
                            >
                              <Pencil size={13} aria-hidden="true" />
                              <span>Edit</span>
                            </button>
                          )}
                          {u.config && (
                            <button
                              type="button"
                              className="btn btn-danger btn-sm"
                              onClick={() => setDeleteTarget(u.name)}
                              title="Delete upstream"
                            >
                              <Trash2 size={13} aria-hidden="true" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </DataState>
        </section>
      ) : (
        <div className="stack-md">
          {tofuData?.tampered && (
            <div className="callout callout--danger" role="alert">
              <div className="callout-body">
                <ShieldAlert size={18} aria-hidden="true" />
                <span>
                  TOFU pin file failed HMAC verification against the vault master key. Review
                  quarantined entries before trusting.
                </span>
              </div>
            </div>
          )}

          <div className="toolbar">
            <div className="row-inline">
              <label htmlFor="tofu-up-filter" className="field-label">
                Upstream filter
              </label>
              <select
                id="tofu-up-filter"
                className="select-control"
                value={tofuUpstreamFilter}
                onChange={(e) => setTofuUpstreamFilter(e.target.value)}
              >
                <option value="">All upstreams</option>
                {tofuUpstreamNames.map((n) => (
                  <option key={n} value={n}>
                    {n}
                  </option>
                ))}
              </select>
              {tofuUpstreamFilter && (
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={tofuBusy}
                  onClick={() => void handleTOFUAction('reset', { upstream: tofuUpstreamFilter })}
                >
                  Reset {tofuUpstreamFilter}
                </button>
              )}
            </div>

            <button
              type="button"
              className="btn btn-danger btn-sm"
              disabled={tofuBusy || (tofuData?.pins.length ?? 0) === 0}
              onClick={() => setConfirmResetAll(true)}
            >
              Reset all TOFU pins
            </button>
          </div>

          <section className="panel" aria-label="TOFU pins and compiled tools">
            <DataState
              loading={tofuLoading}
              error={tofuError}
              empty={mergedTOFU.length === 0}
              emptyTitle="No TOFU pins or discovered tools"
              emptyDescription="Tools appear here after upstream discovery runs."
              onRetry={loadTOFU}
            >
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Tool</th>
                      <th>TOFU status</th>
                      <th>Compiled posture</th>
                      <th>Hash</th>
                      <th>Compiler reasons</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {mergedTOFU.map((item) => (
                      <tr key={item.key}>
                        <td>
                          <div className="mono-val cell-primary">{item.key}</div>
                          {item.quarantine_reason && (
                            <div className="table-payload-cell">
                              <SafePayloadBox
                                title="Quarantine reason"
                                content={item.quarantine_reason}
                                maxPreviewChars={120}
                              />
                            </div>
                          )}
                        </td>
                        <td>
                          <StatusBadge value={item.status} />
                        </td>
                        <td>
                          <TierBadge
                            tier={item.tier}
                            exfilSink={item.exfil_sink}
                            lyingHint={item.lying_hint}
                          />
                        </td>
                        <td className="mono-val">
                          <div>{shortHash(item.canonical_hash)}</div>
                          {item.pending_hash && (
                            <div className="muted-text">Pending: {shortHash(item.pending_hash)}</div>
                          )}
                        </td>
                        <td>
                          {item.reasons.length > 0 ? item.reasons.join(', ') : 'None'}
                        </td>
                        <td>
                          {item.pinned && (
                            <div className="cell-actions">
                              {item.status !== 'trusted' ? (
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  disabled={tofuBusy}
                                  onClick={() =>
                                    void handleTOFUAction('approve', { tool: item.key })
                                  }
                                >
                                  Trust
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  className="btn btn-danger btn-sm"
                                  disabled={tofuBusy}
                                  onClick={() =>
                                    void handleTOFUAction('revoke', { tool: item.key })
                                  }
                                >
                                  Quarantine
                                </button>
                              )}
                            </div>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </DataState>
          </section>
        </div>
      )}

      <UpstreamEditorDrawer
        open={drawerOpen}
        editingName={editingName}
        initialConfig={editingConfig}
        onClose={() => setDrawerOpen(false)}
        onSaved={async () => {
          await loadServers();
          await refreshNow();
        }}
      />

      <ConfirmDialog
        open={deleteTarget !== null}
        title={`Delete upstream ${deleteTarget || ''}`}
        description="Removing this upstream stops proxying its tools. Any policy rules referencing it will emit a warning."
        confirmLabel="Delete upstream"
        danger
        busy={deleting}
        onConfirm={() => void handleDeleteUpstream()}
        onCancel={() => setDeleteTarget(null)}
      />

      <ConfirmDialog
        open={confirmResetAll}
        title="Reset all TOFU pins"
        description="Clearing every Trust On First Use pin forces re-pinning on next tool discovery across all upstreams."
        confirmLabel="Reset all pins"
        danger
        requireTypedText="RESET ALL"
        busy={tofuBusy}
        onConfirm={() => void handleTOFUAction('reset', {})}
        onCancel={() => setConfirmResetAll(false)}
      />
    </div>
  );
}
