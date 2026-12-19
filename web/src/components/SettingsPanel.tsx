import { Download, Save } from 'lucide-react';
import { useEffect, useState } from 'react';
import { StatusBadge } from './StatusBadge';
import {
  fetchModelStatus,
  streamModelPull,
  updateConfigSettings,
} from '../lib/api';
import type { ModelPullChunk, ModelStatus, OutpostConfig, SettingsPatch } from '../lib/types';

interface SettingsPanelProps {
  config: OutpostConfig;
  onSaved: () => Promise<void>;
}

function linesToList(raw: string): string[] {
  return raw
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean);
}

export function SettingsPanel({ config, onSaved }: SettingsPanelProps) {
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [savedNote, setSavedNote] = useState<string | null>(null);

  // Server
  const [listen, setListen] = useState(config.server.listen || '');
  const [adminSocket, setAdminSocket] = useState(config.server.admin_socket || '');
  const [uiListen, setUiListen] = useState(config.server.ui_listen || '');
  const [allowedHosts, setAllowedHosts] = useState((config.server.allowed_hosts || []).join('\n'));
  const [allowedOrigins, setAllowedOrigins] = useState(
    (config.server.allowed_origins || []).join('\n'),
  );
  const [maxBodyBytes, setMaxBodyBytes] = useState(
    config.server.max_body_bytes ? String(config.server.max_body_bytes) : '4194304',
  );
  const [requireSessionID, setRequireSessionID] = useState(Boolean(config.server.require_session_id));

  // Observability & Secrets
  const [auditLog, setAuditLog] = useState(config.observability.audit_log || '');
  const [masterKeyPath, setMasterKeyPath] = useState(config.secrets.master_key_path || '');
  const [vaultPath, setVaultPath] = useState(config.secrets.vault_path || '');

  // Security
  const sec = config.security || {};
  const [strictAuditBoot, setStrictAuditBoot] = useState(Boolean(sec.strict_audit_boot));
  const [tofuEnabled, setTofuEnabled] = useState(sec.tofu?.enabled !== false);
  const [tofuStorePath, setTofuStorePath] = useState(sec.tofu?.store_path || '');
  const [tofuPinQuarantined, setTofuPinQuarantined] = useState(
    Boolean(sec.tofu?.pin_new_as_quarantined),
  );

  const [dlpEnabled, setDlpEnabled] = useState(sec.dlp?.enabled !== false);
  const [dlpMaxBytes, setDlpMaxBytes] = useState(
    sec.dlp?.max_response_bytes ? String(sec.dlp.max_response_bytes) : '524288',
  );
  const [dlpEntropy, setDlpEntropy] = useState(
    sec.dlp?.entropy_threshold ? String(sec.dlp.entropy_threshold) : '4.5',
  );

  const [taintEnabled, setTaintEnabled] = useState(sec.taint?.enabled !== false);
  const [taintSuspend, setTaintSuspend] = useState(
    sec.taint?.semantic_suspend_threshold ? String(sec.taint.semantic_suspend_threshold) : '0.80',
  );
  const [taintBlock, setTaintBlock] = useState(
    sec.taint?.semantic_block_threshold ? String(sec.taint.semantic_block_threshold) : '0.88',
  );
  const [taintBudget, setTaintBudget] = useState(
    sec.taint?.post_untrusted_sink_call_budget
      ? String(sec.taint.post_untrusted_sink_call_budget)
      : '5',
  );

  const [detectorEnabled, setDetectorEnabled] = useState(Boolean(sec.detector?.enabled));
  const [detectorDir, setDetectorDir] = useState(sec.detector?.model_dir || '');
  const [detectorFailMode, setDetectorFailMode] = useState<'escalate' | 'closed' | 'open'>(
    (sec.detector?.fail_mode as 'escalate' | 'closed' | 'open') || 'escalate',
  );

  const [hitlTimeout, setHitlTimeout] = useState(sec.hitl?.timeout || '120s');
  const [hitlDesktop, setHitlDesktop] = useState(Boolean(sec.hitl?.notify_desktop));
  const [hitlTOTP, setHitlTOTP] = useState(Boolean(sec.hitl?.require_totp_for_destructive));

  const [rlEnabled, setRlEnabled] = useState(sec.rate_limit?.enabled !== false);
  const [rlRPS, setRlRPS] = useState(
    sec.rate_limit?.requests_per_sec ? String(sec.rate_limit.requests_per_sec) : '20',
  );
  const [rlBurst, setRlBurst] = useState(
    sec.rate_limit?.burst ? String(sec.rate_limit.burst) : '40',
  );
  const [rlLoopThresh, setRlLoopThresh] = useState(
    sec.rate_limit?.loop_threshold ? String(sec.rate_limit.loop_threshold) : '3',
  );
  const [rlLoopWindow, setRlLoopWindow] = useState(sec.rate_limit?.loop_window || '10s');
  const [rlIdemTTL, setRlIdemTTL] = useState(sec.rate_limit?.idempotency_ttl || '60s');

  const [auditSignEnabled, setAuditSignEnabled] = useState(sec.audit_sign?.enabled !== false);
  const [auditPrivKey, setAuditPrivKey] = useState(sec.audit_sign?.private_key_path || '');
  const [auditPubKey, setAuditPubKey] = useState(sec.audit_sign?.public_key_path || '');

  // Model Manager
  const [modelStatus, setModelStatus] = useState<ModelStatus | null>(null);
  const [pulling, setPulling] = useState(false);
  const [pullProgress, setPullProgress] = useState<{
    file: string;
    written: number;
    total: number;
  } | null>(null);
  const [pullError, setPullError] = useState<string | null>(null);

  useEffect(() => {
    void fetchModelStatus()
      .then(setModelStatus)
      .catch(() => setModelStatus(null));
  }, []);

  const handleSave = async () => {
    setSaving(true);
    setError(null);
    setSavedNote(null);

    const patch: SettingsPatch = {
      server: {
        listen: listen.trim(),
        admin_socket: adminSocket.trim(),
        ...(uiListen.trim() ? { ui_listen: uiListen.trim() } : {}),
        allowed_hosts: linesToList(allowedHosts),
        allowed_origins: linesToList(allowedOrigins),
        max_body_bytes: Number(maxBodyBytes) || 0,
        require_session_id: requireSessionID,
      },
      secrets: {
        master_key_path: masterKeyPath.trim(),
        vault_path: vaultPath.trim(),
      },
      observability: {
        audit_log: auditLog.trim(),
      },
      security: {
        strict_audit_boot: strictAuditBoot,
        tofu: {
          enabled: tofuEnabled,
          ...(tofuStorePath.trim() ? { store_path: tofuStorePath.trim() } : {}),
          pin_new_as_quarantined: tofuPinQuarantined,
        },
        dlp: {
          enabled: dlpEnabled,
          max_response_bytes: Number(dlpMaxBytes) || 0,
          entropy_threshold: Number(dlpEntropy) || 0,
        },
        taint: {
          enabled: taintEnabled,
          semantic_suspend_threshold: Number(taintSuspend) || 0,
          semantic_block_threshold: Number(taintBlock) || 0,
          post_untrusted_sink_call_budget: Number(taintBudget) || 0,
        },
        detector: {
          enabled: detectorEnabled,
          ...(detectorDir.trim() ? { model_dir: detectorDir.trim() } : {}),
          fail_mode: detectorFailMode,
        },
        hitl: {
          ...(hitlTimeout.trim() ? { timeout: hitlTimeout.trim() } : {}),
          notify_desktop: hitlDesktop,
          require_totp_for_destructive: hitlTOTP,
        },
        rate_limit: {
          enabled: rlEnabled,
          requests_per_sec: Number(rlRPS) || 0,
          burst: Number(rlBurst) || 0,
          loop_threshold: Number(rlLoopThresh) || 0,
          ...(rlLoopWindow.trim() ? { loop_window: rlLoopWindow.trim() } : {}),
          ...(rlIdemTTL.trim() ? { idempotency_ttl: rlIdemTTL.trim() } : {}),
        },
        audit_sign: {
          enabled: auditSignEnabled,
          ...(auditPrivKey.trim() ? { private_key_path: auditPrivKey.trim() } : {}),
          ...(auditPubKey.trim() ? { public_key_path: auditPubKey.trim() } : {}),
        },
      },
    };

    try {
      const res = await updateConfigSettings(patch);
      setSavedNote(res.reloaded ? 'Settings saved and daemon reloaded.' : 'Settings saved.');
      await onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update settings');
    } finally {
      setSaving(false);
    }
  };

  const handlePullModel = () => {
    setPulling(true);
    setPullError(null);
    setPullProgress(null);

    void streamModelPull(
      {},
      {
        onChunk: (chunk: ModelPullChunk) => {
          if (chunk.type === 'progress') {
            setPullProgress({
              file: chunk.file,
              written: chunk.written,
              total: chunk.total,
            });
          } else if (chunk.type === 'error') {
            setPullError(chunk.error);
          } else if (chunk.type === 'done') {
            void fetchModelStatus().then(setModelStatus);
          }
        },
        onError: (err) => {
          setPullError(err.message);
          setPulling(false);
        },
        onEnd: () => {
          setPulling(false);
          void fetchModelStatus().then(setModelStatus);
        },
      },
    );
  };

  return (
    <div className="stack-md">
      {error && (
        <div className="callout callout--danger" role="alert">
          <span>{error}</span>
        </div>
      )}
      {savedNote && (
        <div className="callout callout--ok" role="status">
          <span>{savedNote}</span>
        </div>
      )}

      {/* Server & Paths */}
      <section className="panel" aria-labelledby="settings-server-heading">
        <div className="panel-header">
          <h2 id="settings-server-heading">Server, secrets, and audit paths</h2>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={saving}
            onClick={() => void handleSave()}
          >
            <Save size={14} aria-hidden="true" />
            <span>{saving ? 'Saving…' : 'Save all settings'}</span>
          </button>
        </div>
        <div className="panel-body">
          <div className="field-grid">
            <div className="field-group">
              <label htmlFor="cfg-listen" className="field-label">
                MCP HTTP listen address
              </label>
              <input
                id="cfg-listen"
                type="text"
                className="input-control mono-val"
                value={listen}
                onChange={(e) => setListen(e.target.value)}
              />
            </div>
            <div className="field-group">
              <label htmlFor="cfg-ui-listen" className="field-label">
                Embedded UI listen address (loopback only)
              </label>
              <input
                id="cfg-ui-listen"
                type="text"
                className="input-control mono-val"
                value={uiListen}
                onChange={(e) => setUiListen(e.target.value)}
                placeholder="127.0.0.1:30001"
              />
            </div>
            <div className="field-group">
              <label htmlFor="cfg-admin-sock" className="field-label">
                Admin Unix socket path
              </label>
              <input
                id="cfg-admin-sock"
                type="text"
                className="input-control mono-val"
                value={adminSocket}
                onChange={(e) => setAdminSocket(e.target.value)}
              />
            </div>
            <div className="field-group">
              <label htmlFor="cfg-max-body" className="field-label">
                Max HTTP request bytes
              </label>
              <input
                id="cfg-max-body"
                type="number"
                min={0}
                className="input-control num-val"
                value={maxBodyBytes}
                onChange={(e) => setMaxBodyBytes(e.target.value)}
              />
            </div>
            <div className="field-group">
              <label htmlFor="cfg-hosts" className="field-label">
                Allowed Host headers (one per line)
              </label>
              <textarea
                id="cfg-hosts"
                className="textarea-control mono-val"
                value={allowedHosts}
                onChange={(e) => setAllowedHosts(e.target.value)}
              />
            </div>
            <div className="field-group">
              <label htmlFor="cfg-origins" className="field-label">
                Allowed Origin headers (one per line)
              </label>
              <textarea
                id="cfg-origins"
                className="textarea-control mono-val"
                value={allowedOrigins}
                onChange={(e) => setAllowedOrigins(e.target.value)}
              />
            </div>
            <div className="field-group">
              <label htmlFor="cfg-master-key" className="field-label">
                Master key path
              </label>
              <input
                id="cfg-master-key"
                type="text"
                className="input-control mono-val"
                value={masterKeyPath}
                onChange={(e) => setMasterKeyPath(e.target.value)}
              />
            </div>
            <div className="field-group">
              <label htmlFor="cfg-vault-path" className="field-label">
                Encrypted vault path
              </label>
              <input
                id="cfg-vault-path"
                type="text"
                className="input-control mono-val"
                value={vaultPath}
                onChange={(e) => setVaultPath(e.target.value)}
              />
            </div>
            <div className="field-group">
              <label htmlFor="cfg-audit-log" className="field-label">
                Audit JSONL log path
              </label>
              <input
                id="cfg-audit-log"
                type="text"
                className="input-control mono-val"
                value={auditLog}
                onChange={(e) => setAuditLog(e.target.value)}
              />
            </div>
            <label className="checkbox-row">
              <input
                type="checkbox"
                className="checkbox-input"
                checked={requireSessionID}
                onChange={(e) => setRequireSessionID(e.target.checked)}
              />
              <span>Require MCP Session ID header on ingress</span>
            </label>
          </div>
        </div>
      </section>

      {/* Security Pipeline Controls */}
      <section className="panel" aria-labelledby="settings-security-heading">
        <div className="panel-header">
          <h2 id="settings-security-heading">Security pipeline controls</h2>
        </div>
        <div className="panel-body">
          <div className="field-grid">
            <label className="checkbox-row field-group--full">
              <input
                type="checkbox"
                className="checkbox-input"
                checked={strictAuditBoot}
                onChange={(e) => setStrictAuditBoot(e.target.checked)}
              />
              <span>
                Strict audit boot (abort startup and refuse config mutations that introduce new
                CRITICAL findings)
              </span>
            </label>

            {/* TOFU */}
            <label className="checkbox-row">
              <input
                type="checkbox"
                className="checkbox-input"
                checked={tofuEnabled}
                onChange={(e) => setTofuEnabled(e.target.checked)}
              />
              <span>Enable TOFU tool pinning</span>
            </label>
            <label className="checkbox-row">
              <input
                type="checkbox"
                className="checkbox-input"
                checked={tofuPinQuarantined}
                onChange={(e) => setTofuPinQuarantined(e.target.checked)}
              />
              <span>Pin newly discovered tools as quarantined</span>
            </label>
            <div className="field-group field-group--full">
              <label htmlFor="sec-tofu-path" className="field-label">
                TOFU store path
              </label>
              <input
                id="sec-tofu-path"
                type="text"
                className="input-control mono-val"
                value={tofuStorePath}
                onChange={(e) => setTofuStorePath(e.target.value)}
                placeholder="Default: audit_log directory/tofu.json"
              />
            </div>

            {/* DLP */}
            <label className="checkbox-row field-group--full">
              <input
                type="checkbox"
                className="checkbox-input"
                checked={dlpEnabled}
                onChange={(e) => setDlpEnabled(e.target.checked)}
              />
              <span>Enable outbound DLP secret and entropy redaction</span>
            </label>
            <div className="field-group">
              <label htmlFor="sec-dlp-max" className="field-label">
                DLP max response bytes
              </label>
              <input
                id="sec-dlp-max"
                type="number"
                min={0}
                className="input-control num-val"
                value={dlpMaxBytes}
                onChange={(e) => setDlpMaxBytes(e.target.value)}
              />
            </div>
            <div className="field-group">
              <label htmlFor="sec-dlp-ent" className="field-label">
                DLP entropy threshold (bits/char)
              </label>
              <input
                id="sec-dlp-ent"
                type="number"
                step="0.1"
                min={0}
                className="input-control num-val"
                value={dlpEntropy}
                onChange={(e) => setDlpEntropy(e.target.value)}
              />
            </div>

            {/* Taint */}
            <label className="checkbox-row field-group--full">
              <input
                type="checkbox"
                className="checkbox-input"
                checked={taintEnabled}
                onChange={(e) => setTaintEnabled(e.target.checked)}
              />
              <span>Enable IFC taint tracking and semantic MaxSim gating</span>
            </label>
            <div className="field-group">
              <label htmlFor="sec-taint-susp" className="field-label">
                Semantic suspend threshold (0 to 1)
              </label>
              <input
                id="sec-taint-susp"
                type="number"
                step="0.01"
                min={0}
                max={1}
                className="input-control num-val"
                value={taintSuspend}
                onChange={(e) => setTaintSuspend(e.target.value)}
              />
            </div>
            <div className="field-group">
              <label htmlFor="sec-taint-blk" className="field-label">
                Semantic block threshold (0 to 1)
              </label>
              <input
                id="sec-taint-blk"
                type="number"
                step="0.01"
                min={0}
                max={1}
                className="input-control num-val"
                value={taintBlock}
                onChange={(e) => setTaintBlock(e.target.value)}
              />
            </div>
            <div className="field-group">
              <label htmlFor="sec-taint-budget" className="field-label">
                Post-untrusted sink call budget
              </label>
              <input
                id="sec-taint-budget"
                type="number"
                min={0}
                className="input-control num-val"
                value={taintBudget}
                onChange={(e) => setTaintBudget(e.target.value)}
              />
            </div>

            {/* HITL */}
            <div className="field-group">
              <label htmlFor="sec-hitl-timeout" className="field-label">
                HITL approval timeout
              </label>
              <input
                id="sec-hitl-timeout"
                type="text"
                className="input-control mono-val"
                value={hitlTimeout}
                onChange={(e) => setHitlTimeout(e.target.value)}
              />
            </div>
            <label className="checkbox-row">
              <input
                type="checkbox"
                className="checkbox-input"
                checked={hitlDesktop}
                onChange={(e) => setHitlDesktop(e.target.checked)}
              />
              <span>Send desktop notify-send alerts on HITL suspend</span>
            </label>
            <label className="checkbox-row">
              <input
                type="checkbox"
                className="checkbox-input"
                checked={hitlTOTP}
                onChange={(e) => setHitlTOTP(e.target.checked)}
              />
              <span>Require 6-digit TOTP for TIER_3_DESTRUCTIVE approvals</span>
            </label>

            {/* Rate limit */}
            <label className="checkbox-row field-group--full">
              <input
                type="checkbox"
                className="checkbox-input"
                checked={rlEnabled}
                onChange={(e) => setRlEnabled(e.target.checked)}
              />
              <span>Enable per-client rate limiting and loop breaking</span>
            </label>
            <div className="field-group">
              <label htmlFor="sec-rl-rps" className="field-label">
                Requests per second
              </label>
              <input
                id="sec-rl-rps"
                type="number"
                step="1"
                min={0}
                className="input-control num-val"
                value={rlRPS}
                onChange={(e) => setRlRPS(e.target.value)}
              />
            </div>
            <div className="field-group">
              <label htmlFor="sec-rl-burst" className="field-label">
                Burst limit
              </label>
              <input
                id="sec-rl-burst"
                type="number"
                min={0}
                className="input-control num-val"
                value={rlBurst}
                onChange={(e) => setRlBurst(e.target.value)}
              />
            </div>
            <div className="field-group">
              <label htmlFor="sec-rl-loop" className="field-label">
                Loop threshold
              </label>
              <input
                id="sec-rl-loop"
                type="number"
                min={0}
                className="input-control num-val"
                value={rlLoopThresh}
                onChange={(e) => setRlLoopThresh(e.target.value)}
              />
            </div>
            <div className="field-group">
              <label htmlFor="sec-rl-win" className="field-label">
                Loop window
              </label>
              <input
                id="sec-rl-win"
                type="text"
                className="input-control mono-val"
                value={rlLoopWindow}
                onChange={(e) => setRlLoopWindow(e.target.value)}
              />
            </div>
            <div className="field-group">
              <label htmlFor="sec-rl-idem" className="field-label">
                Write idempotency TTL
              </label>
              <input
                id="sec-rl-idem"
                type="text"
                className="input-control mono-val"
                value={rlIdemTTL}
                onChange={(e) => setRlIdemTTL(e.target.value)}
              />
            </div>

            {/* Audit signing */}
            <label className="checkbox-row field-group--full">
              <input
                type="checkbox"
                className="checkbox-input"
                checked={auditSignEnabled}
                onChange={(e) => setAuditSignEnabled(e.target.checked)}
              />
              <span>Enable Ed25519 audit hash-chain signing</span>
            </label>
            <div className="field-group">
              <label htmlFor="sec-audit-priv" className="field-label">
                Audit private key path
              </label>
              <input
                id="sec-audit-priv"
                type="text"
                className="input-control mono-val"
                value={auditPrivKey}
                onChange={(e) => setAuditPrivKey(e.target.value)}
              />
            </div>
            <div className="field-group">
              <label htmlFor="sec-audit-pub" className="field-label">
                Audit public key path
              </label>
              <input
                id="sec-audit-pub"
                type="text"
                className="input-control mono-val"
                value={auditPubKey}
                onChange={(e) => setAuditPubKey(e.target.value)}
              />
            </div>
          </div>
        </div>
      </section>

      {/* Detector & Embedded Model Manager */}
      <section className="panel" aria-labelledby="model-mgr-heading">
        <div className="panel-header">
          <h2 id="model-mgr-heading">Prompt-injection detector and model manager</h2>
          {modelStatus && (
            <StatusBadge value={modelStatus.installed ? 'HEALTHY' : 'STOPPED'} />
          )}
        </div>
        <div className="panel-body">
          <div className="field-grid">
            <label className="checkbox-row">
              <input
                type="checkbox"
                className="checkbox-input"
                checked={detectorEnabled}
                onChange={(e) => setDetectorEnabled(e.target.checked)}
              />
              <span>Enable local Model2Vec prompt-injection detector</span>
            </label>
            <div className="field-group">
              <label htmlFor="sec-det-fail" className="field-label">
                Detector fail mode
              </label>
              <select
                id="sec-det-fail"
                className="select-control"
                value={detectorFailMode}
                onChange={(e) =>
                  setDetectorFailMode(e.target.value as 'escalate' | 'closed' | 'open')
                }
              >
                <option value="escalate">escalate (require HITL approval)</option>
                <option value="closed">closed (deny on error)</option>
                <option value="open">open (allow on error)</option>
              </select>
            </div>
            <div className="field-group field-group--full">
              <label htmlFor="sec-det-dir" className="field-label">
                Custom model directory (optional)
              </label>
              <input
                id="sec-det-dir"
                type="text"
                className="input-control mono-val"
                value={detectorDir}
                onChange={(e) => setDetectorDir(e.target.value)}
                placeholder="Defaults to user cache directory"
              />
            </div>
          </div>

          {modelStatus && (
            <div className="kv-list">
              <div className="kv-row">
                <span className="kv-key">Pinned model</span>
                <span className="kv-val mono-val">
                  {modelStatus.id} ({modelStatus.repo})
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Revision</span>
                <code className="kv-val mono-val">{modelStatus.revision}</code>
              </div>
              <div className="kv-row">
                <span className="kv-key">Installed directory</span>
                <code className="kv-val mono-val">{modelStatus.dir || 'Not downloaded'}</code>
              </div>
            </div>
          )}

          {pullProgress && (
            <div className="stack-sm">
              <div className="row-between">
                <span className="mono-val">Downloading {pullProgress.file}</span>
                <span className="num-val muted-text">
                  {(pullProgress.written / (1024 * 1024)).toFixed(2)} /{' '}
                  {(pullProgress.total / (1024 * 1024)).toFixed(2)} MiB
                </span>
              </div>
              <progress
                className="bar-progress"
                value={pullProgress.written}
                max={Math.max(1, pullProgress.total)}
              />
            </div>
          )}

          {pullError && (
            <div className="callout callout--danger" role="alert">
              <span>Model download failed: {pullError}</span>
            </div>
          )}

          <div className="row-inline">
            <button
              type="button"
              className="btn btn-sm"
              disabled={pulling}
              onClick={handlePullModel}
            >
              <Download size={14} aria-hidden="true" />
              <span>
                {pulling
                  ? 'Downloading & verifying SHA-256…'
                  : modelStatus?.installed
                    ? 'Verify / re-pull model weights'
                    : 'Download potion-base-8M (~30 MiB)'}
              </span>
            </button>
          </div>
        </div>
      </section>
    </div>
  );
}
