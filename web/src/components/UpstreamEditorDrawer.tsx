import { Plus, Shield, Trash2 } from 'lucide-react';
import { useEffect, useId, useState } from 'react';
import { SlideOverDrawer } from './SlideOverDrawer';
import { addUpstream, fetchSecrets, updateUpstream } from '../lib/api';
import type { SecretEntry, UpstreamConfig } from '../lib/types';

const DEFAULT_RO_BINDS = [
  '/usr',
  '/lib',
  '/lib64',
  '/bin',
  '/etc/ssl',
  '/etc/pki',
  '/etc/resolv.conf',
  '/etc/nsswitch.conf',
  '/etc/hosts',
];

interface KVRow {
  key: string;
  value: string;
}

interface UpstreamEditorDrawerProps {
  open: boolean;
  editingName: string | null;
  initialConfig: UpstreamConfig | null;
  onClose: () => void;
  onSaved: () => Promise<void>;
}

function mapToRows(m?: Record<string, string>): KVRow[] {
  if (!m) return [];
  return Object.entries(m).map(([key, value]) => ({ key, value }));
}

function rowsToMap(rows: KVRow[]): Record<string, string> | undefined {
  const out: Record<string, string> = {};
  for (const r of rows) {
    const k = r.key.trim();
    if (k !== '') out[k] = r.value;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function linesToList(raw: string): string[] {
  return raw
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean);
}

export function UpstreamEditorDrawer({
  open,
  editingName,
  initialConfig,
  onClose,
  onSaved,
}: UpstreamEditorDrawerProps) {
  const isNew = editingName === null;
  const datalistId = useId();
  const [secrets, setSecrets] = useState<SecretEntry[]>([]);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Core
  const [name, setName] = useState('');
  const [transport, setTransport] = useState<'stdio' | 'streamable_http'>('stdio');
  const [command, setCommand] = useState('');
  const [argsText, setArgsText] = useState('');
  const [url, setUrl] = useState('');
  const [allowLoopback, setAllowLoopback] = useState(false);
  const [trust, setTrust] = useState<'trusted' | 'semi_trusted' | 'untrusted'>('trusted');
  const [sensitivity, setSensitivity] = useState<'public' | 'internal' | 'confidential' | 'secret'>(
    'internal',
  );
  const [envRows, setEnvRows] = useState<KVRow[]>([]);
  const [headerRows, setHeaderRows] = useState<KVRow[]>([]);

  // Sandbox
  const [sbEnabled, setSbEnabled] = useState(true);
  const [sbRoBinds, setSbRoBinds] = useState(DEFAULT_RO_BINDS.join('\n'));
  const [sbRwBinds, setSbRwBinds] = useState('');
  const [sbNetwork, setSbNetwork] = useState(false);
  const [sbDomains, setSbDomains] = useState('');
  const [sbSeccomp, setSbSeccomp] = useState(true);
  const [sbLandlock, setSbLandlock] = useState(true);
  const [sbMemMB, setSbMemMB] = useState('');
  const [sbOpenFiles, setSbOpenFiles] = useState('');

  // Lifecycle
  const [lcMode, setLcMode] = useState<'on_demand' | 'eager'>('on_demand');
  const [lcIdle, setLcIdle] = useState('10m');
  const [lcMaxRestarts, setLcMaxRestarts] = useState('5');
  const [lcRestartWindow, setLcRestartWindow] = useState('1m');

  // TLS
  const [tlsCaFile, setTlsCaFile] = useState('');
  const [tlsCert, setTlsCert] = useState('');
  const [tlsKey, setTlsKey] = useState('');

  // OAuth
  const [oauthEnabled, setOauthEnabled] = useState(false);
  const [oauthGrant, setOauthGrant] = useState<'client_credentials' | 'token_exchange'>(
    'client_credentials',
  );
  const [oauthTokenURL, setOauthTokenURL] = useState('');
  const [oauthClientID, setOauthClientID] = useState('');
  const [oauthClientSecret, setOauthClientSecret] = useState('');
  const [oauthResource, setOauthResource] = useState('');
  const [oauthScopes, setOauthScopes] = useState('');
  const [oauthSubjectToken, setOauthSubjectToken] = useState('');

  useEffect(() => {
    if (!open) return;
    setError(null);
    void fetchSecrets()
      .then((res) => setSecrets(res.secrets || []))
      .catch(() => setSecrets([]));

    if (initialConfig && editingName) {
      setName(editingName);
      setTransport(initialConfig.transport || 'stdio');
      setCommand(initialConfig.command || '');
      setArgsText((initialConfig.args || []).join('\n'));
      setUrl(initialConfig.url || '');
      setAllowLoopback(Boolean(initialConfig.allow_loopback));
      setTrust((initialConfig.trust as 'trusted' | 'semi_trusted' | 'untrusted') || 'trusted');
      setSensitivity(
        (initialConfig.sensitivity as 'public' | 'internal' | 'confidential' | 'secret') ||
          'internal',
      );
      setEnvRows(mapToRows(initialConfig.env));
      setHeaderRows(mapToRows(initialConfig.headers));

      const sb = initialConfig.sandbox;
      setSbEnabled(Boolean(sb?.enabled));
      setSbRoBinds((sb?.ro_binds || []).join('\n'));
      setSbRwBinds((sb?.rw_binds || []).join('\n'));
      setSbNetwork(Boolean(sb?.network));
      setSbDomains((sb?.allowed_domains || []).join('\n'));
      setSbSeccomp(sb?.seccomp !== false);
      setSbLandlock(sb?.landlock !== false);
      setSbMemMB(sb?.memory_max_mb ? String(sb.memory_max_mb) : '');
      setSbOpenFiles(sb?.max_open_files ? String(sb.max_open_files) : '');

      const lc = initialConfig.lifecycle;
      setLcMode((lc?.mode as 'on_demand' | 'eager') || 'on_demand');
      setLcIdle(lc?.idle_timeout || '');
      setLcMaxRestarts(lc?.max_restarts ? String(lc.max_restarts) : '');
      setLcRestartWindow(lc?.restart_window || '');

      setTlsCaFile(initialConfig.tls?.ca_file || '');
      setTlsCert(initialConfig.tls?.client_cert || '');
      setTlsKey(initialConfig.tls?.client_key || '');

      const oa = initialConfig.oauth;
      setOauthEnabled(Boolean(oa));
      setOauthGrant((oa?.grant_type as 'client_credentials' | 'token_exchange') || 'client_credentials');
      setOauthTokenURL(oa?.token_url || '');
      setOauthClientID(oa?.client_id || '');
      setOauthClientSecret(oa?.client_secret || '');
      setOauthResource(oa?.resource || '');
      setOauthScopes((oa?.scopes || []).join('\n'));
      setOauthSubjectToken(oa?.subject_token || '');
    } else {
      setName('');
      setTransport('stdio');
      setCommand('');
      setArgsText('');
      setUrl('');
      setAllowLoopback(false);
      setTrust('trusted');
      setSensitivity('internal');
      setEnvRows([]);
      setHeaderRows([]);

      setSbEnabled(true);
      setSbRoBinds(DEFAULT_RO_BINDS.join('\n'));
      setSbRwBinds('');
      setSbNetwork(false);
      setSbDomains('');
      setSbSeccomp(true);
      setSbLandlock(true);
      setSbMemMB('');
      setSbOpenFiles('');

      setLcMode('on_demand');
      setLcIdle('10m');
      setLcMaxRestarts('5');
      setLcRestartWindow('1m');

      setTlsCaFile('');
      setTlsCert('');
      setTlsKey('');

      setOauthEnabled(false);
      setOauthGrant('client_credentials');
      setOauthTokenURL('');
      setOauthClientID('');
      setOauthClientSecret('');
      setOauthResource('');
      setOauthScopes('');
      setOauthSubjectToken('');
    }
  }, [open, editingName, initialConfig]);

  const handleSave = async () => {
    const trimmedName = name.trim();
    if (!trimmedName || trimmedName.includes('__')) {
      setError('Upstream name must be non-empty and must not contain "__".');
      return;
    }

    const cfg: UpstreamConfig = {
      transport,
      trust,
      sensitivity,
      sandbox:
        transport === 'stdio'
          ? {
              enabled: sbEnabled,
              ro_binds: linesToList(sbRoBinds),
              rw_binds: linesToList(sbRwBinds),
              network: sbNetwork,
              allowed_domains: linesToList(sbDomains),
              seccomp: sbSeccomp,
              landlock: sbLandlock,
              ...(sbMemMB.trim() ? { memory_max_mb: Number(sbMemMB) } : {}),
              ...(sbOpenFiles.trim() ? { max_open_files: Number(sbOpenFiles) } : {}),
            }
          : { enabled: false, network: false },
      lifecycle: {
        mode: lcMode,
        ...(lcIdle.trim() ? { idle_timeout: lcIdle.trim() } : {}),
        ...(lcMaxRestarts.trim() ? { max_restarts: Number(lcMaxRestarts) } : {}),
        ...(lcRestartWindow.trim() ? { restart_window: lcRestartWindow.trim() } : {}),
      },
    };

    if (transport === 'stdio') {
      cfg.command = command.trim();
      const args = linesToList(argsText);
      if (args.length > 0) cfg.args = args;
      const env = rowsToMap(envRows);
      if (env) cfg.env = env;
    } else {
      cfg.url = url.trim();
      if (allowLoopback) cfg.allow_loopback = true;
      const headers = rowsToMap(headerRows);
      if (headers) cfg.headers = headers;
      if (tlsCaFile.trim() || tlsCert.trim() || tlsKey.trim()) {
        cfg.tls = {
          ...(tlsCaFile.trim() ? { ca_file: tlsCaFile.trim() } : {}),
          ...(tlsCert.trim() ? { client_cert: tlsCert.trim() } : {}),
          ...(tlsKey.trim() ? { client_key: tlsKey.trim() } : {}),
        };
      }
      if (oauthEnabled) {
        cfg.oauth = {
          grant_type: oauthGrant,
          token_url: oauthTokenURL.trim(),
          client_id: oauthClientID.trim(),
          ...(oauthClientSecret.trim() ? { client_secret: oauthClientSecret.trim() } : {}),
          ...(oauthResource.trim() ? { resource: oauthResource.trim() } : {}),
          ...(linesToList(oauthScopes).length > 0 ? { scopes: linesToList(oauthScopes) } : {}),
          ...(oauthGrant === 'token_exchange' && oauthSubjectToken.trim()
            ? { subject_token: oauthSubjectToken.trim() }
            : {}),
        };
      }
    }

    setSaving(true);
    setError(null);
    try {
      if (isNew) {
        await addUpstream(trimmedName, cfg);
      } else {
        await updateUpstream(trimmedName, cfg);
      }
      await onSaved();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save upstream');
    } finally {
      setSaving(false);
    }
  };

  return (
    <SlideOverDrawer
      open={open}
      title={isNew ? 'Add upstream server' : `Edit upstream: ${editingName}`}
      subtitle="Configure transport, IFC lattice labels, Bubblewrap sandbox, lifecycle, TLS, and OAuth."
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose} disabled={saving}>
            Cancel
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => void handleSave()}
            disabled={saving}
          >
            {saving ? 'Saving…' : isNew ? 'Add upstream' : 'Save changes'}
          </button>
        </>
      }
    >
      <datalist id={datalistId}>
        {secrets.map((s) => (
          <option key={s.name} value={s.ref}>
            {s.name}
          </option>
        ))}
      </datalist>

      {error && (
        <div className="callout callout--danger" role="alert">
          <span>{error}</span>
        </div>
      )}

      <div className="field-grid">
        <div className="field-group">
          <label htmlFor="up-name" className="field-label">
            Upstream name
          </label>
          <input
            id="up-name"
            type="text"
            className="input-control mono-val"
            value={name}
            disabled={!isNew || saving}
            onChange={(e) => setName(e.target.value)}
            placeholder="github"
          />
          <span className="field-hint">Must not contain double underscores (__).</span>
        </div>

        <div className="field-group">
          <label htmlFor="up-transport" className="field-label">
            Transport
          </label>
          <select
            id="up-transport"
            className="select-control"
            value={transport}
            onChange={(e) => setTransport(e.target.value as 'stdio' | 'streamable_http')}
            disabled={saving}
          >
            <option value="stdio">stdio (local sandboxed process)</option>
            <option value="streamable_http">streamable_http (remote HTTP/mTLS)</option>
          </select>
        </div>

        <div className="field-group">
          <label htmlFor="up-trust" className="field-label">
            IFC trust level
          </label>
          <select
            id="up-trust"
            className="select-control"
            value={trust}
            onChange={(e) => setTrust(e.target.value as 'trusted' | 'semi_trusted' | 'untrusted')}
          >
            <option value="trusted">trusted</option>
            <option value="semi_trusted">semi_trusted</option>
            <option value="untrusted">untrusted</option>
          </select>
        </div>

        <div className="field-group">
          <label htmlFor="up-sens" className="field-label">
            IFC sensitivity
          </label>
          <select
            id="up-sens"
            className="select-control"
            value={sensitivity}
            onChange={(e) =>
              setSensitivity(e.target.value as 'public' | 'internal' | 'confidential' | 'secret')
            }
          >
            <option value="public">public</option>
            <option value="internal">internal</option>
            <option value="confidential">confidential</option>
            <option value="secret">secret</option>
          </select>
        </div>
      </div>

      {transport === 'stdio' ? (
        <div className="stack-md">
          <div className="field-grid">
            <div className="field-group field-group--full">
              <label htmlFor="up-command" className="field-label">
                Command binary
              </label>
              <input
                id="up-command"
                type="text"
                className="input-control mono-val"
                value={command}
                onChange={(e) => setCommand(e.target.value)}
                placeholder="npx"
              />
            </div>

            <div className="field-group field-group--full">
              <label htmlFor="up-args" className="field-label">
                Arguments (one per line)
              </label>
              <textarea
                id="up-args"
                className="textarea-control mono-val"
                value={argsText}
                onChange={(e) => setArgsText(e.target.value)}
                placeholder={'-y\n@modelcontextprotocol/server-github'}
              />
            </div>
          </div>

          <div className="stack-sm">
            <div className="row-between">
              <h3>Environment variables</h3>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setEnvRows((r) => [...r, { key: '', value: '' }])}
              >
                <Plus size={13} aria-hidden="true" />
                <span>Add variable</span>
              </button>
            </div>
            {envRows.map((row, idx) => (
              <div key={idx} className="row-inline">
                <input
                  type="text"
                  className="input-control mono-val"
                  placeholder="KEY"
                  aria-label="Environment key"
                  value={row.key}
                  onChange={(e) =>
                    setEnvRows((prev) =>
                      prev.map((item, i) => (i === idx ? { ...item, key: e.target.value } : item)),
                    )
                  }
                />
                <input
                  type="text"
                  list={datalistId}
                  className="input-control mono-val"
                  placeholder="secret://vault_key"
                  aria-label="Environment value"
                  value={row.value}
                  onChange={(e) =>
                    setEnvRows((prev) =>
                      prev.map((item, i) => (i === idx ? { ...item, value: e.target.value } : item)),
                    )
                  }
                />
                <button
                  type="button"
                  className="btn btn-icon btn-sm"
                  aria-label="Remove environment variable"
                  onClick={() => setEnvRows((prev) => prev.filter((_, i) => i !== idx))}
                >
                  <Trash2 size={13} aria-hidden="true" />
                </button>
              </div>
            ))}
          </div>

          <div className="stack-sm">
            <div className="row-between">
              <div className="row-inline">
                <Shield size={16} aria-hidden="true" />
                <h3>Bubblewrap sandbox</h3>
              </div>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setSbRoBinds(DEFAULT_RO_BINDS.join('\n'))}
              >
                Apply default RO binds
              </button>
            </div>

            <div className="field-grid">
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  className="checkbox-input"
                  checked={sbEnabled}
                  onChange={(e) => setSbEnabled(e.target.checked)}
                />
                <span>Enable bwrap isolation</span>
              </label>

              <label className="checkbox-row">
                <input
                  type="checkbox"
                  className="checkbox-input"
                  checked={sbNetwork}
                  onChange={(e) => setSbNetwork(e.target.checked)}
                />
                <span>Allow outbound network</span>
              </label>

              <label className="checkbox-row">
                <input
                  type="checkbox"
                  className="checkbox-input"
                  checked={sbSeccomp}
                  onChange={(e) => setSbSeccomp(e.target.checked)}
                />
                <span>Seccomp BPF filter</span>
              </label>

              <label className="checkbox-row">
                <input
                  type="checkbox"
                  className="checkbox-input"
                  checked={sbLandlock}
                  onChange={(e) => setSbLandlock(e.target.checked)}
                />
                <span>Landlock VFS enforcement</span>
              </label>

              <div className="field-group">
                <label htmlFor="sb-ro" className="field-label">
                  Read-only binds (one path per line)
                </label>
                <textarea
                  id="sb-ro"
                  className="textarea-control mono-val"
                  value={sbRoBinds}
                  onChange={(e) => setSbRoBinds(e.target.value)}
                />
              </div>

              <div className="field-group">
                <label htmlFor="sb-rw" className="field-label">
                  Read-write binds (one path per line)
                </label>
                <textarea
                  id="sb-rw"
                  className="textarea-control mono-val"
                  value={sbRwBinds}
                  onChange={(e) => setSbRwBinds(e.target.value)}
                  placeholder="/workspace/project"
                />
              </div>

              <div className="field-group field-group--full">
                <label htmlFor="sb-domains" className="field-label">
                  Allowed egress domains (one per line when network is enabled)
                </label>
                <textarea
                  id="sb-domains"
                  className="textarea-control mono-val"
                  value={sbDomains}
                  onChange={(e) => setSbDomains(e.target.value)}
                  placeholder="api.github.com"
                />
              </div>

              <div className="field-group">
                <label htmlFor="sb-mem" className="field-label">
                  Memory limit (MB, optional)
                </label>
                <input
                  id="sb-mem"
                  type="number"
                  min={0}
                  className="input-control"
                  value={sbMemMB}
                  onChange={(e) => setSbMemMB(e.target.value)}
                />
              </div>

              <div className="field-group">
                <label htmlFor="sb-files" className="field-label">
                  Max open files (optional)
                </label>
                <input
                  id="sb-files"
                  type="number"
                  min={0}
                  className="input-control"
                  value={sbOpenFiles}
                  onChange={(e) => setSbOpenFiles(e.target.value)}
                />
              </div>
            </div>
          </div>
        </div>
      ) : (
        <div className="stack-md">
          <div className="field-grid">
            <div className="field-group field-group--full">
              <label htmlFor="up-url" className="field-label">
                Streamable HTTP endpoint URL
              </label>
              <input
                id="up-url"
                type="url"
                className="input-control mono-val"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://mcp.example.com/mcp"
              />
            </div>

            <label className="checkbox-row field-group--full">
              <input
                type="checkbox"
                className="checkbox-input"
                checked={allowLoopback}
                onChange={(e) => setAllowLoopback(e.target.checked)}
              />
              <span>Allow loopback addresses (bypass SafeDialer SSRF restriction for local dev)</span>
            </label>
          </div>

          <div className="stack-sm">
            <div className="row-between">
              <h3>HTTP headers</h3>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setHeaderRows((r) => [...r, { key: '', value: '' }])}
              >
                <Plus size={13} aria-hidden="true" />
                <span>Add header</span>
              </button>
            </div>
            {headerRows.map((row, idx) => (
              <div key={idx} className="row-inline">
                <input
                  type="text"
                  className="input-control mono-val"
                  placeholder="Authorization"
                  aria-label="Header name"
                  value={row.key}
                  onChange={(e) =>
                    setHeaderRows((prev) =>
                      prev.map((item, i) => (i === idx ? { ...item, key: e.target.value } : item)),
                    )
                  }
                />
                <input
                  type="text"
                  list={datalistId}
                  className="input-control mono-val"
                  placeholder="Bearer secret://remote_token"
                  aria-label="Header value"
                  value={row.value}
                  onChange={(e) =>
                    setHeaderRows((prev) =>
                      prev.map((item, i) => (i === idx ? { ...item, value: e.target.value } : item)),
                    )
                  }
                />
                <button
                  type="button"
                  className="btn btn-icon btn-sm"
                  aria-label="Remove header"
                  onClick={() => setHeaderRows((prev) => prev.filter((_, i) => i !== idx))}
                >
                  <Trash2 size={13} aria-hidden="true" />
                </button>
              </div>
            ))}
          </div>

          <div className="stack-sm">
            <h3>TLS and mTLS</h3>
            <div className="field-grid">
              <div className="field-group field-group--full">
                <label htmlFor="tls-ca" className="field-label">
                  Custom CA file (optional)
                </label>
                <input
                  id="tls-ca"
                  type="text"
                  className="input-control mono-val"
                  value={tlsCaFile}
                  onChange={(e) => setTlsCaFile(e.target.value)}
                />
              </div>
              <div className="field-group">
                <label htmlFor="tls-cert" className="field-label">
                  Client certificate (optional)
                </label>
                <input
                  id="tls-cert"
                  type="text"
                  className="input-control mono-val"
                  value={tlsCert}
                  onChange={(e) => setTlsCert(e.target.value)}
                />
              </div>
              <div className="field-group">
                <label htmlFor="tls-key" className="field-label">
                  Client private key (optional)
                </label>
                <input
                  id="tls-key"
                  type="text"
                  className="input-control mono-val"
                  value={tlsKey}
                  onChange={(e) => setTlsKey(e.target.value)}
                />
              </div>
            </div>
          </div>

          <div className="stack-sm">
            <label className="checkbox-row">
              <input
                type="checkbox"
                className="checkbox-input"
                checked={oauthEnabled}
                onChange={(e) => setOauthEnabled(e.target.checked)}
              />
              <span>Configure OAuth 2.1 token broker</span>
            </label>

            {oauthEnabled && (
              <div className="field-grid">
                <div className="field-group">
                  <label htmlFor="oa-grant" className="field-label">
                    Grant type
                  </label>
                  <select
                    id="oa-grant"
                    className="select-control"
                    value={oauthGrant}
                    onChange={(e) =>
                      setOauthGrant(e.target.value as 'client_credentials' | 'token_exchange')
                    }
                  >
                    <option value="client_credentials">client_credentials</option>
                    <option value="token_exchange">token_exchange (RFC 8693)</option>
                  </select>
                </div>

                <div className="field-group">
                  <label htmlFor="oa-token-url" className="field-label">
                    Token URL
                  </label>
                  <input
                    id="oa-token-url"
                    type="url"
                    className="input-control mono-val"
                    value={oauthTokenURL}
                    onChange={(e) => setOauthTokenURL(e.target.value)}
                    placeholder="https://auth.example.com/oauth/token"
                  />
                </div>

                <div className="field-group">
                  <label htmlFor="oa-client-id" className="field-label">
                    Client ID
                  </label>
                  <input
                    id="oa-client-id"
                    type="text"
                    className="input-control mono-val"
                    value={oauthClientID}
                    onChange={(e) => setOauthClientID(e.target.value)}
                  />
                </div>

                <div className="field-group">
                  <label htmlFor="oa-client-secret" className="field-label">
                    Client secret (use secret://)
                  </label>
                  <input
                    id="oa-client-secret"
                    type="text"
                    list={datalistId}
                    className="input-control mono-val"
                    value={oauthClientSecret}
                    onChange={(e) => setOauthClientSecret(e.target.value)}
                    placeholder="secret://oauth_client_secret"
                  />
                </div>

                <div className="field-group">
                  <label htmlFor="oa-resource" className="field-label">
                    RFC 8707 resource (optional)
                  </label>
                  <input
                    id="oa-resource"
                    type="text"
                    className="input-control mono-val"
                    value={oauthResource}
                    onChange={(e) => setOauthResource(e.target.value)}
                  />
                </div>

                <div className="field-group">
                  <label htmlFor="oa-scopes" className="field-label">
                    Scopes (one per line)
                  </label>
                  <textarea
                    id="oa-scopes"
                    className="textarea-control mono-val"
                    value={oauthScopes}
                    onChange={(e) => setOauthScopes(e.target.value)}
                  />
                </div>

                {oauthGrant === 'token_exchange' && (
                  <div className="field-group field-group--full">
                    <label htmlFor="oa-subject" className="field-label">
                      Subject token (use secret://)
                    </label>
                    <input
                      id="oa-subject"
                      type="text"
                      list={datalistId}
                      className="input-control mono-val"
                      value={oauthSubjectToken}
                      onChange={(e) => setOauthSubjectToken(e.target.value)}
                      placeholder="secret://oauth_subject_token"
                    />
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      <div className="stack-sm">
        <h3>Process lifecycle</h3>
        <div className="field-grid">
          <div className="field-group">
            <label htmlFor="lc-mode" className="field-label">
              Startup mode
            </label>
            <select
              id="lc-mode"
              className="select-control"
              value={lcMode}
              onChange={(e) => setLcMode(e.target.value as 'on_demand' | 'eager')}
            >
              <option value="on_demand">on_demand</option>
              <option value="eager">eager</option>
            </select>
          </div>
          <div className="field-group">
            <label htmlFor="lc-idle" className="field-label">
              Idle timeout
            </label>
            <input
              id="lc-idle"
              type="text"
              className="input-control mono-val"
              value={lcIdle}
              onChange={(e) => setLcIdle(e.target.value)}
              placeholder="10m"
            />
          </div>
          <div className="field-group">
            <label htmlFor="lc-restarts" className="field-label">
              Max restarts
            </label>
            <input
              id="lc-restarts"
              type="number"
              min={0}
              className="input-control"
              value={lcMaxRestarts}
              onChange={(e) => setLcMaxRestarts(e.target.value)}
            />
          </div>
          <div className="field-group">
            <label htmlFor="lc-window" className="field-label">
              Restart window
            </label>
            <input
              id="lc-window"
              type="text"
              className="input-control mono-val"
              value={lcRestartWindow}
              onChange={(e) => setLcRestartWindow(e.target.value)}
              placeholder="1m"
            />
          </div>
        </div>
      </div>
    </SlideOverDrawer>
  );
}
