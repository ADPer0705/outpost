import { CheckCircle2, KeyRound, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import { ApiError, initOutpost } from '../lib/api';
import type { InitResult } from '../lib/types';

interface FirstRunInitViewProps {
  configPath: string;
  onInitialized: () => Promise<void>;
}

export function FirstRunInitView({ configPath, onInitialized }: FirstRunInitViewProps) {
  const [busy, setBusy] = useState(false);
  const [force, setForce] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<InitResult | null>(null);

  const handleInit = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await initOutpost(force);
      setResult(res);
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setError('Configuration or key files already exist. Enable force overwrite to reinitialize.');
      } else {
        setError(err instanceof Error ? err.message : 'Initialization failed');
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="panel" aria-labelledby="init-heading">
      <div className="panel-header">
        <div className="row-inline">
          <ShieldCheck size={18} aria-hidden="true" />
          <h1 id="init-heading">Initialize Outpost workspace</h1>
        </div>
        <span className="status-chip status-chip--warn">Not initialized</span>
      </div>

      <div className="panel-body">
        <p className="page-subtitle">
          No configuration file exists at <code className="mono-val">{configPath}</code>. Initialize
          the workspace to provision an AES-256-GCM vault master key, encrypted secrets store,
          Ed25519 audit signing keypair, and baseline configuration with 0600 and 0700 permissions.
        </p>

        {result ? (
          <div className="stack-md">
            <div className="callout callout--ok" role="status">
              <div className="callout-body">
                <CheckCircle2 size={18} aria-hidden="true" />
                <span>Outpost configuration and cryptographic keys provisioned.</span>
              </div>
            </div>

            <div className="kv-list">
              <div className="kv-row">
                <span className="kv-key">Config file</span>
                <code className="kv-val mono-val">{result.config}</code>
              </div>
              <div className="kv-row">
                <span className="kv-key">Master key</span>
                <code className="kv-val mono-val">{result.master_key}</code>
              </div>
              <div className="kv-row">
                <span className="kv-key">Encrypted vault</span>
                <code className="kv-val mono-val">{result.vault}</code>
              </div>
              <div className="kv-row">
                <span className="kv-key">Audit private key</span>
                <code className="kv-val mono-val">{result.audit_priv}</code>
              </div>
              <div className="kv-row">
                <span className="kv-key">Audit public key</span>
                <code className="kv-val mono-val">{result.audit_pub}</code>
              </div>
            </div>

            {result.warnings && result.warnings.length > 0 && (
              <div className="callout callout--warn">
                <div className="stack-sm">
                  {result.warnings.map((w, i) => (
                    <span key={i}>{w}</span>
                  ))}
                </div>
              </div>
            )}

            <div className="row-inline">
              <button type="button" className="btn btn-primary" onClick={() => void onInitialized()}>
                Continue to console
              </button>
            </div>
          </div>
        ) : (
          <div className="stack-md">
            <label className="checkbox-row">
              <input
                type="checkbox"
                className="checkbox-input"
                checked={force}
                onChange={(e) => setForce(e.target.checked)}
                disabled={busy}
              />
              <span>Force overwrite existing keys and configuration if present</span>
            </label>

            {force && (
              <div className="callout callout--warn">
                <span>
                  Reinitializing with force replaces master.key, secrets.enc, and Ed25519 audit
                  signing keys. Previously encrypted secrets and audit continuity will break.
                </span>
              </div>
            )}

            {error && (
              <div className="callout callout--danger" role="alert">
                <span>{error}</span>
              </div>
            )}

            <div className="row-inline">
              <button type="button" className="btn btn-primary" onClick={handleInit} disabled={busy}>
                <KeyRound size={15} aria-hidden="true" />
                <span>{busy ? 'Initializing…' : 'Initialize Outpost'}</span>
              </button>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
