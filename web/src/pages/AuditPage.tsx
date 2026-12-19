import { CheckCircle2, Pause, Play, Search, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useMemo, useRef, useState } from 'react';
import { DataState } from '../components/DataState';
import { MutationChips } from '../components/MutationChips';
import { SafePayloadBox } from '../components/SafePayloadBox';
import { SlideOverDrawer } from '../components/SlideOverDrawer';
import { StatusBadge } from '../components/StatusBadge';
import { TierBadge } from '../components/TierBadge';
import { useKeyboardNav } from '../hooks/useKeyboardNav';
import { useLiveTelemetry } from '../hooks/useLiveTelemetry';
import { verifyAuditChain } from '../lib/api';
import { useRouter } from '../lib/router';
import type { AuditEvent, AuditVerifyResult } from '../lib/types';

type VerdictFilter = 'all' | 'allow' | 'deny' | 'suspend' | 'error' | 'mutated';

const FILTER_OPTIONS: Array<{ id: VerdictFilter; label: string }> = [
  { id: 'all', label: 'All' },
  { id: 'allow', label: 'Allow' },
  { id: 'deny', label: 'Deny' },
  { id: 'suspend', label: 'Suspend' },
  { id: 'error', label: 'Error' },
  { id: 'mutated', label: 'Redacted or sanitized' },
];

function formatTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function AuditPage() {
  const { getQueryParam, setQueryParam } = useRouter();
  const activeTab = getQueryParam('tab', 'stream') === 'verify' ? 'verify' : 'stream';
  const verdictFilter = (getQueryParam('verdict', 'all') as VerdictFilter) || 'all';
  const searchQuery = getQueryParam('q', '');

  const { liveEvents, bufferedEvents, paused, setPaused, streamMode } = useLiveTelemetry();
  const searchRef = useRef<HTMLInputElement>(null);
  const [selectedEvent, setSelectedEvent] = useState<AuditEvent | null>(null);

  // Verify Chain state
  const [verifyFile, setVerifyFile] = useState('');
  const [verifyPub, setVerifyPub] = useState('');
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<AuditVerifyResult | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);

  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const list = [...liveEvents].reverse();
    return list.filter((ev) => {
      if (verdictFilter === 'allow' && ev.verdict !== 'ALLOW') return false;
      if (verdictFilter === 'deny' && ev.verdict !== 'DENY') return false;
      if (verdictFilter === 'suspend' && ev.verdict !== 'SUSPEND') return false;
      if (verdictFilter === 'error' && ev.verdict !== 'ERROR') return false;
      if (verdictFilter === 'mutated' && (!ev.mutations || ev.mutations.length === 0)) return false;

      if (!q) return true;
      const hay = [
        ev.trace_id,
        ev.client_id,
        ev.upstream,
        ev.tool,
        ev.method,
        ev.reason || '',
        ev.verdict,
      ]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [liveEvents, searchQuery, verdictFilter]);

  useKeyboardNav({
    onSearchFocus: () => {
      if (activeTab === 'stream') searchRef.current?.focus();
    },
    onEscape: () => setSelectedEvent(null),
    onNext: () => {
      if (activeTab !== 'stream' || filteredEvents.length === 0) return;
      if (!selectedEvent) {
        setSelectedEvent(filteredEvents[0]);
        return;
      }
      const idx = filteredEvents.indexOf(selectedEvent);
      const next = filteredEvents[Math.min(idx + 1, filteredEvents.length - 1)];
      if (next) setSelectedEvent(next);
    },
    onPrev: () => {
      if (activeTab !== 'stream' || filteredEvents.length === 0) return;
      if (!selectedEvent) {
        setSelectedEvent(filteredEvents[0]);
        return;
      }
      const idx = filteredEvents.indexOf(selectedEvent);
      const prev = filteredEvents[Math.max(idx - 1, 0)];
      if (prev) setSelectedEvent(prev);
    },
  });

  const handleVerify = async () => {
    setVerifying(true);
    setVerifyError(null);
    try {
      const res = await verifyAuditChain({ file: verifyFile.trim(), pub: verifyPub.trim() });
      setVerifyResult(res);
    } catch (err) {
      setVerifyError(err instanceof Error ? err.message : 'Verification failed');
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="stack-md">
      <div className="page-header">
        <div className="page-header-copy">
          <h1>Audit stream and trace verification</h1>
          <p className="page-subtitle">
            Inspect signed MCP security verdicts, DLP and sanitizer mutations, and verify the
            Ed25519 hash chain.
          </p>
        </div>
        <div className="page-actions">
          <span
            role="status"
            className={streamMode === 'live' ? 'status-chip status-chip--ok' : 'status-chip'}
          >
            {streamMode === 'live'
              ? 'Live NDJSON stream'
              : streamMode === 'offline'
                ? 'Offline disk tail'
                : 'Connecting…'}
          </span>
          {activeTab === 'stream' && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setPaused(!paused)}
            >
              {paused ? <Play size={14} aria-hidden="true" /> : <Pause size={14} aria-hidden="true" />}
              <span>
                {paused
                  ? `Resume (${bufferedEvents.length} buffered)`
                  : 'Pause stream'}
              </span>
            </button>
          )}
        </div>
      </div>

      <div className="tab-bar" role="tablist" aria-label="Audit sections">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'stream'}
          className="tab-btn"
          onClick={() => setQueryParam('tab', 'stream')}
        >
          Live Stream
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'verify'}
          className="tab-btn"
          onClick={() => setQueryParam('tab', 'verify')}
        >
          Verify Chain
        </button>
      </div>

      {activeTab === 'stream' ? (
        <div className="stack-md">
          <div className="toolbar">
            <div className="pill-group" role="group" aria-label="Verdict filter">
              {FILTER_OPTIONS.map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  className="filter-pill"
                  aria-pressed={verdictFilter === opt.id}
                  onClick={() => setQueryParam('verdict', opt.id)}
                >
                  {opt.label}
                </button>
              ))}
            </div>

            <div className="row-inline">
              <Search size={15} aria-hidden="true" />
              <input
                ref={searchRef}
                type="search"
                className="input-control"
                aria-label="Filter audit events"
                placeholder="Search trace, client, tool, reason (press /)"
                value={searchQuery}
                onChange={(e) => setQueryParam('q', e.target.value)}
              />
            </div>
          </div>

          <section className="panel" aria-label="Audit events table">
            <DataState
              empty={filteredEvents.length === 0}
              emptyTitle="No matching audit events"
              emptyDescription="No audit records match the selected filter or search query."
            >
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Seq</th>
                      <th>Verdict</th>
                      <th>Client</th>
                      <th>Target</th>
                      <th>Tier</th>
                      <th>Mutations</th>
                      <th>Latency</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredEvents.map((ev, idx) => {
                      const isSelected = selectedEvent === ev;
                      return (
                        <tr
                          key={`${ev.trace_id}-${ev.seq ?? idx}-${ev.timestamp}`}
                          className={isSelected ? 'is-interactive is-selected' : 'is-interactive'}
                          onClick={() => setSelectedEvent(ev)}
                        >
                          <td className="num-val">{formatTime(ev.timestamp)}</td>
                          <td className="num-val">{ev.seq ?? '0'}</td>
                          <td>
                            <StatusBadge value={ev.verdict} />
                          </td>
                          <td>{ev.client_id || 'anonymous'}</td>
                          <td className="mono-val cell-primary">
                            {ev.upstream ? `${ev.upstream}__${ev.tool}` : ev.method}
                          </td>
                          <td>{ev.tier ? <TierBadge tier={ev.tier} /> : 'None'}</td>
                          <td>
                            <MutationChips mutations={ev.mutations} />
                          </td>
                          <td className="num-val">{ev.duration_ms} ms</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </DataState>
          </section>
        </div>
      ) : (
        <section className="panel" aria-labelledby="verify-heading">
          <div className="panel-header">
            <h2 id="verify-heading">Cryptographic hash-chain verification</h2>
          </div>
          <div className="panel-body">
            <p className="page-subtitle">
              Verify every sequence number, SHA-256 chain link, and Ed25519 signature across the
              JSONL audit log. Leave paths blank to use the active configuration defaults.
            </p>

            <div className="field-grid">
              <div className="field-group">
                <label htmlFor="verify-log-file" className="field-label">
                  Audit log path override (optional)
                </label>
                <input
                  id="verify-log-file"
                  type="text"
                  className="input-control mono-val"
                  placeholder="Configured observability.audit_log"
                  value={verifyFile}
                  onChange={(e) => setVerifyFile(e.target.value)}
                />
              </div>
              <div className="field-group">
                <label htmlFor="verify-pub-file" className="field-label">
                  Ed25519 public key path override (optional)
                </label>
                <input
                  id="verify-pub-file"
                  type="text"
                  className="input-control mono-val"
                  placeholder="Configured security.audit_sign.public_key_path"
                  value={verifyPub}
                  onChange={(e) => setVerifyPub(e.target.value)}
                />
              </div>
            </div>

            <div className="row-inline">
              <button
                type="button"
                className="btn btn-primary"
                disabled={verifying}
                onClick={() => void handleVerify()}
              >
                <ShieldCheck size={15} aria-hidden="true" />
                <span>{verifying ? 'Verifying chain…' : 'Verify audit chain'}</span>
              </button>
            </div>

            {verifyError && (
              <div className="callout callout--danger" role="alert">
                <span>{verifyError}</span>
              </div>
            )}

            {verifyResult && (
              <div
                className={verifyResult.valid ? 'callout callout--ok' : 'callout callout--danger'}
                role="status"
              >
                <div className="stack-md">
                  <div className="row-inline">
                    {verifyResult.valid ? (
                      <CheckCircle2 size={18} aria-hidden="true" />
                    ) : (
                      <ShieldAlert size={18} aria-hidden="true" />
                    )}
                    <strong>
                      {verifyResult.valid
                        ? verifyResult.empty
                          ? 'Audit log is empty (no events to verify).'
                          : `Chain valid: ${verifyResult.verified_events} events verified.`
                        : 'Chain verification failed'}
                    </strong>
                  </div>

                  <div className="kv-list">
                    <div className="kv-row">
                      <span className="kv-key">Audit log file</span>
                      <code className="kv-val mono-val">{verifyResult.file}</code>
                    </div>
                    {verifyResult.public_key_path && (
                      <div className="kv-row">
                        <span className="kv-key">Public key</span>
                        <code className="kv-val mono-val">{verifyResult.public_key_path}</code>
                      </div>
                    )}
                    <div className="kv-row">
                      <span className="kv-key">Verified events</span>
                      <span className="kv-val num-val">{verifyResult.verified_events}</span>
                    </div>
                    {verifyResult.error && (
                      <div className="kv-row">
                        <span className="kv-key">Failure detail</span>
                        <span className="kv-val">{verifyResult.error}</span>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}
          </div>
        </section>
      )}

      <SlideOverDrawer
        open={selectedEvent !== null}
        title={
          selectedEvent
            ? selectedEvent.upstream
              ? `${selectedEvent.upstream}__${selectedEvent.tool}`
              : selectedEvent.method
            : 'Trace detail'
        }
        subtitle={selectedEvent ? `Trace ${selectedEvent.trace_id}` : undefined}
        onClose={() => setSelectedEvent(null)}
      >
        {selectedEvent && (
          <div className="stack-md">
            <div className="row-inline">
              <StatusBadge value={selectedEvent.verdict} />
              {selectedEvent.tier && <TierBadge tier={selectedEvent.tier} />}
              <MutationChips mutations={selectedEvent.mutations} />
            </div>

            <div className="kv-list">
              <div className="kv-row">
                <span className="kv-key">Timestamp</span>
                <span className="kv-val num-val">{selectedEvent.timestamp}</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Trace ID</span>
                <code className="kv-val mono-val">{selectedEvent.trace_id}</code>
              </div>
              <div className="kv-row">
                <span className="kv-key">Span ID</span>
                <code className="kv-val mono-val">{selectedEvent.span_id || 'None'}</code>
              </div>
              <div className="kv-row">
                <span className="kv-key">Client / Session</span>
                <span className="kv-val">
                  {selectedEvent.client_id} (session{' '}
                  <code className="mono-val">{selectedEvent.session_id || 'default'}</code>)
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Method</span>
                <code className="kv-val mono-val">{selectedEvent.method}</code>
              </div>
              <div className="kv-row">
                <span className="kv-key">Risk score</span>
                <span className="kv-val num-val">{selectedEvent.risk_score ?? 0}</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Duration</span>
                <span className="kv-val num-val">{selectedEvent.duration_ms} ms</span>
              </div>
            </div>

            {selectedEvent.reason && (
              <SafePayloadBox title="Decision reason" content={selectedEvent.reason} />
            )}

            <div className="stack-sm">
              <h3>Ed25519 chain proof</h3>
              <div className="kv-list">
                <div className="kv-row">
                  <span className="kv-key">Sequence</span>
                  <span className="kv-val num-val">{selectedEvent.seq ?? 'Unsigned'}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-key">Previous hash</span>
                  <code className="kv-val mono-val">{selectedEvent.prev_hash || 'None'}</code>
                </div>
                <div className="kv-row">
                  <span className="kv-key">Entry hash</span>
                  <code className="kv-val mono-val">{selectedEvent.hash || 'None'}</code>
                </div>
                <div className="kv-row">
                  <span className="kv-key">Signature</span>
                  <code className="kv-val mono-val">{selectedEvent.sig || 'None'}</code>
                </div>
              </div>
            </div>
          </div>
        )}
      </SlideOverDrawer>
    </div>
  );
}
