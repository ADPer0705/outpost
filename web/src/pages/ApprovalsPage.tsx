import { Check, Copy, KeyRound, ShieldAlert, ShieldCheck, X } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { DataState } from '../components/DataState';
import { QRCodeSVG } from '../components/QRCodeSVG';
import { SafePayloadBox } from '../components/SafePayloadBox';
import { TierBadge } from '../components/TierBadge';
import { useKeyboardNav } from '../hooks/useKeyboardNav';
import { useLiveTelemetry } from '../hooks/useLiveTelemetry';
import { decideApproval, fetchTools, fetchTOTPStatus, initTOTP } from '../lib/api';
import { useRouter } from '../lib/router';
import type { ToolManifest, TOTPProvisionResult } from '../lib/types';

export function ApprovalsPage() {
  const { getQueryParam, setQueryParam } = useRouter();
  const activeTab = getQueryParam('tab', 'inbox') === 'totp' ? 'totp' : 'inbox';

  const { approvals, daemonOnline, refreshApprovals } = useLiveTelemetry();
  const [toolsMap, setToolsMap] = useState<Map<string, ToolManifest>>(new Map());
  const [selectedId, setSelectedId] = useState<string>('');
  const [nowMs, setNowMs] = useState(() => Date.now());

  const [otp, setOtp] = useState('');
  const [denyReason, setDenyReason] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const submittingRef = useRef(false);
  const [decisionError, setDecisionError] = useState<string | null>(null);

  // TOTP Setup state
  const [totpConfigured, setTotpConfigured] = useState<boolean | null>(null);
  const [totpLoading, setTotpLoading] = useState(false);
  const [totpError, setTotpError] = useState<string | null>(null);
  const [accountLabel, setAccountLabel] = useState('admin');
  const [provisioned, setProvisioned] = useState<TOTPProvisionResult | null>(null);
  const [confirmOverwrite, setConfirmOverwrite] = useState(false);
  const [copiedField, setCopiedField] = useState<string | null>(null);

  const sortedApprovals = useMemo(
    () =>
      [...approvals].sort(
        (a, b) => new Date(a.created_at).getTime() - new Date(b.created_at).getTime(),
      ),
    [approvals],
  );

  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);

  useEffect(() => {
    if (sortedApprovals.length === 0) {
      setSelectedId('');
      return;
    }
    if (!sortedApprovals.some((a) => a.id === selectedId)) {
      setSelectedId(sortedApprovals[0].id);
    }
  }, [sortedApprovals, selectedId]);

  useEffect(() => {
    if (!daemonOnline) return;
    let cancelled = false;
    void fetchTools()
      .then((res) => {
        if (cancelled) return;
        const map = new Map<string, ToolManifest>();
        for (const t of res.tools || []) {
          map.set(`${t.upstream}__${t.tool}`, t);
        }
        setToolsMap(map);
      })
      .catch(() => {
        // Optional enrichment.
      });
    return () => {
      cancelled = true;
    };
  }, [daemonOnline]);

  const loadTOTPStatus = useCallback(async () => {
    setTotpLoading(true);
    setTotpError(null);
    try {
      const res = await fetchTOTPStatus();
      setTotpConfigured(res.configured);
    } catch (err) {
      setTotpError(err instanceof Error ? err.message : 'Failed to read TOTP status');
    } finally {
      setTotpLoading(false);
    }
  }, []);

  useEffect(() => {
    if (activeTab === 'totp') {
      void loadTOTPStatus();
    }
  }, [activeTab, loadTOTPStatus]);

  const selected = sortedApprovals.find((a) => a.id === selectedId) || sortedApprovals[0] || null;
  const selectedToolMeta = selected
    ? toolsMap.get(`${selected.upstream}__${selected.tool}`)
    : undefined;

  const handleDecision = useCallback(
    async (approve: boolean) => {
      if (!selected || submittingRef.current) return;
      if (approve && selected.requires_otp && !/^\d{6}$/.test(otp.trim())) {
        setDecisionError('Enter a 6-digit TOTP code before approving this TIER_3_DESTRUCTIVE call.');
        return;
      }
      submittingRef.current = true;
      setSubmitting(true);
      setDecisionError(null);
      try {
        await decideApproval(selected.id, {
          approve,
          otp: approve ? otp.trim() : '',
          reason: approve ? '' : denyReason.trim(),
        });
        setOtp('');
        setDenyReason('');
        await refreshApprovals();
      } catch (err) {
        setDecisionError(err instanceof Error ? err.message : 'Failed to submit decision');
      } finally {
        submittingRef.current = false;
        setSubmitting(false);
      }
    },
    [denyReason, otp, refreshApprovals, selected],
  );

  useKeyboardNav({
    onNext: () => {
      if (activeTab !== 'inbox' || sortedApprovals.length === 0) return;
      const idx = sortedApprovals.findIndex((a) => a.id === selected?.id);
      const next = sortedApprovals[Math.min(idx + 1, sortedApprovals.length - 1)];
      if (next) setSelectedId(next.id);
    },
    onPrev: () => {
      if (activeTab !== 'inbox' || sortedApprovals.length === 0) return;
      const idx = sortedApprovals.findIndex((a) => a.id === selected?.id);
      const prev = sortedApprovals[Math.max(idx - 1, 0)];
      if (prev) setSelectedId(prev.id);
    },
    onApprove: () => {
      if (activeTab !== 'inbox' || !selected || submitting || submittingRef.current) return;
      if (!selected.requires_otp || /^\d{6}$/.test(otp.trim())) {
        void handleDecision(true);
      }
    },
    onDeny: () => {
      if (activeTab !== 'inbox' || !selected || submitting || submittingRef.current) return;
      void handleDecision(false);
    },
  });

  const handleInitTOTP = async (force: boolean) => {
    setTotpLoading(true);
    setTotpError(null);
    try {
      const res = await initTOTP(accountLabel.trim(), force);
      setProvisioned(res);
      setTotpConfigured(true);
      setConfirmOverwrite(false);
    } catch (err) {
      setTotpError(err instanceof Error ? err.message : 'Failed to initialize TOTP');
    } finally {
      setTotpLoading(false);
    }
  };

  const copyValue = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(key);
      window.setTimeout(() => setCopiedField(null), 1500);
    } catch {
      // Clipboard unavailable.
    }
  };

  const renderTTL = (createdAt: string, expiresAt: string) => {
    const start = new Date(createdAt).getTime();
    const end = new Date(expiresAt).getTime();
    const total = Math.max(1000, end - start);
    const remaining = Math.max(0, end - nowMs);
    const pct = Math.min(100, Math.max(0, Math.round((remaining / total) * 100)));
    const sec = Math.ceil(remaining / 1000);
    const barClass =
      pct <= 20
        ? 'bar-progress bar-progress--danger'
        : pct <= 45
          ? 'bar-progress bar-progress--warn'
          : 'bar-progress';
    return { sec, pct, barClass };
  };

  return (
    <div className="stack-md">
      <div className="page-header">
        <div className="page-header-copy">
          <h1>Human-in-the-loop approvals</h1>
          <p className="page-subtitle">
            Inspect suspended tool calls, verify compiled blast radius, and enforce second-factor
            TOTP for destructive operations.
          </p>
        </div>
        <div className="page-actions">
          <span className="muted-text">
            Shortcuts: <kbd className="kbd-hint">j</kbd> / <kbd className="kbd-hint">k</kbd> select,{' '}
            <kbd className="kbd-hint">a</kbd> approve, <kbd className="kbd-hint">d</kbd> deny
          </span>
        </div>
      </div>

      <div className="tab-bar" role="tablist" aria-label="Approvals sections">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'inbox'}
          className="tab-btn"
          onClick={() => setQueryParam('tab', 'inbox')}
        >
          <span>Inbox</span>
          {sortedApprovals.length > 0 && (
            <span className="nav-count">{sortedApprovals.length}</span>
          )}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'totp'}
          className="tab-btn"
          onClick={() => setQueryParam('tab', 'totp')}
        >
          <span>TOTP Setup</span>
        </button>
      </div>

      {activeTab === 'inbox' ? (
        <DataState
          empty={sortedApprovals.length === 0}
          emptyTitle="No pending approvals"
          emptyDescription={
            daemonOnline
              ? 'Tool calls matching ask policies, semantic taint thresholds, or destructive TOTP gates will pause here for review.'
              : 'Daemon is offline. Start outpost serve to triage live HITL approval requests.'
          }
        >
          <div className="inbox-split">
            <div className="inbox-queue" role="listbox" aria-label="Pending approval queue">
              {sortedApprovals.map((item) => {
                const ttl = renderTTL(item.created_at, item.expires_at);
                const isSelected = selected?.id === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    className="inbox-queue-item"
                    onClick={() => {
                      setSelectedId(item.id);
                      setDecisionError(null);
                    }}
                  >
                    <div className="row-between">
                      <code className="mono-val cell-primary">
                        {item.upstream}__{item.tool}
                      </code>
                      <span className="muted-text num-val">{ttl.sec}s</span>
                    </div>
                    <div className="row-between">
                      <span className="muted-text">{item.client_id}</span>
                      <span className="row-inline">
                        <TierBadge tier={item.tier} />
                        {item.requires_otp && (
                          <span className="status-chip status-chip--danger">OTP</span>
                        )}
                      </span>
                    </div>
                    <progress className={ttl.barClass} value={ttl.pct} max={100} />
                  </button>
                );
              })}
            </div>

            {selected && (
              <div className="inbox-detail">
                <div className="row-between">
                  <div className="stack-sm">
                    <h2 className="mono-val">
                      {selected.upstream}__{selected.tool}
                    </h2>
                    <span className="muted-text mono-val">
                      Approval {selected.id} · Trace {selected.trace_id}
                    </span>
                  </div>
                  <div className="stack-sm">
                    {(() => {
                      const ttl = renderTTL(selected.created_at, selected.expires_at);
                      return (
                        <>
                          <span className="muted-text num-val">Expires in {ttl.sec}s</span>
                          <progress className={ttl.barClass} value={ttl.pct} max={100} />
                        </>
                      );
                    })()}
                  </div>
                </div>

                {/* 3-Line Risk Summary */}
                <div className="risk-summary-list" aria-label="3-line risk summary">
                  <div className="risk-summary-row">
                    <span className="risk-summary-key">1. Action and target</span>
                    <div className="risk-summary-val">
                      <code className="mono-val">
                        {selected.upstream}__{selected.tool}
                      </code>{' '}
                      invoked by <strong>{selected.client_id}</strong> (session{' '}
                      <code className="mono-val">{selected.session_id || 'default'}</code>)
                    </div>
                  </div>
                  <div className="risk-summary-row">
                    <span className="risk-summary-key">2. Compiled blast radius</span>
                    <div className="risk-summary-val stack-sm">
                      <TierBadge
                        tier={selected.tier}
                        exfilSink={selectedToolMeta?.exfil_sink}
                        lyingHint={selectedToolMeta?.lying_hint}
                      />
                      {selectedToolMeta?.lying_hint && (
                        <span className="muted-text">
                          Server annotations understated capability risk during schema compilation.
                        </span>
                      )}
                      {selectedToolMeta?.reasons && selectedToolMeta.reasons.length > 0 && (
                        <span className="muted-text">
                          Compiler signals: {selectedToolMeta.reasons.join('; ')}
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="risk-summary-row">
                    <span className="risk-summary-key">3. Why it paused</span>
                    <div className="risk-summary-val">{selected.reason}</div>
                  </div>
                </div>

                <SafePayloadBox
                  title="Redacted tool arguments"
                  content={selected.redacted_args}
                  emptyText="No tool arguments supplied."
                />

                {decisionError && (
                  <div className="callout callout--danger" role="alert">
                    <span>{decisionError}</span>
                  </div>
                )}

                <div className="field-grid">
                  {selected.requires_otp && (
                    <div className="field-group">
                      <label htmlFor="hitl-otp" className="field-label">
                        6-digit TOTP verification code
                      </label>
                      <input
                        id="hitl-otp"
                        type="text"
                        inputMode="numeric"
                        maxLength={6}
                        className="input-control otp-input"
                        placeholder="000000"
                        value={otp}
                        onChange={(e) => setOtp(e.target.value.replace(/\D+/g, '').slice(0, 6))}
                        disabled={submitting}
                      />
                      <span className="field-hint">
                        Required to approve destructive operations.
                      </span>
                    </div>
                  )}

                  <div className="field-group">
                    <label htmlFor="hitl-reason" className="field-label">
                      Denial reason (optional)
                    </label>
                    <input
                      id="hitl-reason"
                      type="text"
                      className="input-control"
                      placeholder="Explain why this call was rejected"
                      value={denyReason}
                      onChange={(e) => setDenyReason(e.target.value)}
                      disabled={submitting}
                    />
                    <span className="field-hint">Recorded in the signed audit event.</span>
                  </div>
                </div>

                <div className="row-inline">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={
                      submitting ||
                      (selected.requires_otp && !/^\d{6}$/.test(otp.trim()))
                    }
                    onClick={() => void handleDecision(true)}
                  >
                    <Check size={15} aria-hidden="true" />
                    <span>{submitting ? 'Submitting…' : 'Approve call'}</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-danger"
                    disabled={submitting}
                    onClick={() => void handleDecision(false)}
                  >
                    <X size={15} aria-hidden="true" />
                    <span>Deny call</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        </DataState>
      ) : (
        <section className="panel" aria-labelledby="totp-heading">
          <div className="panel-header">
            <h2 id="totp-heading">TOTP second-factor provisioning</h2>
            {totpConfigured !== null && (
              <span
                className={
                  totpConfigured ? 'status-chip status-chip--ok' : 'status-chip status-chip--warn'
                }
              >
                {totpConfigured ? 'Configured in vault' : 'Not configured'}
              </span>
            )}
          </div>
          <div className="panel-body">
            <DataState loading={totpLoading && totpConfigured === null} error={totpError} onRetry={loadTOTPStatus}>
              <div className="stack-md">
                <p className="page-subtitle">
                  Outpost stores an RFC 6238 TOTP secret inside the encrypted vault under{' '}
                  <code className="mono-val">__outpost_totp_secret</code> to gate destructive tool
                  calls when <code className="mono-val">require_totp_for_destructive</code> is
                  enabled.
                </p>

                <div className="field-grid">
                  <div className="field-group">
                    <label htmlFor="totp-account" className="field-label">
                      Account label
                    </label>
                    <input
                      id="totp-account"
                      type="text"
                      className="input-control"
                      value={accountLabel}
                      onChange={(e) => setAccountLabel(e.target.value)}
                      placeholder="admin"
                      disabled={totpLoading}
                    />
                    <span className="field-hint">
                      Displayed inside your authenticator app (for example, admin).
                    </span>
                  </div>
                </div>

                <div className="row-inline">
                  {totpConfigured ? (
                    <button
                      type="button"
                      className="btn btn-danger"
                      disabled={totpLoading || accountLabel.trim() === ''}
                      onClick={() => setConfirmOverwrite(true)}
                    >
                      <KeyRound size={15} aria-hidden="true" />
                      <span>Rotate TOTP secret</span>
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={totpLoading || accountLabel.trim() === ''}
                      onClick={() => void handleInitTOTP(false)}
                    >
                      <ShieldCheck size={15} aria-hidden="true" />
                      <span>Initialize TOTP secret</span>
                    </button>
                  )}
                </div>

                {provisioned && (
                  <div className="callout callout--ok">
                    <div className="stack-md">
                      <div className="row-inline">
                        <ShieldAlert size={16} aria-hidden="true" />
                        <strong>
                          Scan this QR code once. The Base32 secret will not be displayed again.
                        </strong>
                      </div>
                      <QRCodeSVG uri={provisioned.otpauth_uri} />
                      <div className="kv-list">
                        <div className="kv-row">
                          <span className="kv-key">Account</span>
                          <span className="kv-val">{provisioned.account}</span>
                        </div>
                        <div className="kv-row">
                          <span className="kv-key">Base32 secret</span>
                          <div className="row-inline">
                            <code className="mono-val">{provisioned.secret}</code>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => void copyValue('secret', provisioned.secret)}
                            >
                              <Copy size={13} aria-hidden="true" />
                              <span>{copiedField === 'secret' ? 'Copied' : 'Copy'}</span>
                            </button>
                          </div>
                        </div>
                        <div className="kv-row">
                          <span className="kv-key">Provisioning URI</span>
                          <div className="row-inline">
                            <code className="mono-val">{provisioned.otpauth_uri}</code>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => void copyValue('uri', provisioned.otpauth_uri)}
                            >
                              <Copy size={13} aria-hidden="true" />
                              <span>{copiedField === 'uri' ? 'Copied' : 'Copy'}</span>
                            </button>
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </DataState>
          </div>
        </section>
      )}

      <ConfirmDialog
        open={confirmOverwrite}
        title="Rotate TOTP secret"
        description="Rotating the TOTP secret overwrites __outpost_totp_secret in the vault. Existing authenticator entries will stop working immediately."
        confirmLabel="Overwrite secret"
        danger
        requireTypedText="OVERWRITE"
        busy={totpLoading}
        onConfirm={() => void handleInitTOTP(true)}
        onCancel={() => setConfirmOverwrite(false)}
      />
    </div>
  );
}
