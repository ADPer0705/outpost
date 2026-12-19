import { CheckCircle2, FileSearch, RefreshCw, Save, ShieldAlert, Trash2, Upload } from 'lucide-react';
import { useCallback, useEffect, useState, type ChangeEvent } from 'react';
import { DataState } from '../components/DataState';
import { SettingsPanel } from '../components/SettingsPanel';
import { StatusBadge } from '../components/StatusBadge';
import { useLiveTelemetry } from '../hooks/useLiveTelemetry';
import {
  addWaiver,
  ApiError,
  deleteWaiver,
  fetchConfig,
  fetchDoctor,
  saveRawYAML,
  scanMCPJSON,
  validateRawYAML,
} from '../lib/api';
import { useRouter } from '../lib/router';
import type { ConfigSnapshot, DoctorResult, Finding, RawYAMLPreview } from '../lib/types';

const NON_WAIVABLE_CODES = new Set([
  'INVALID_UPSTREAM_NAME',
  'RESERVED_SECRET_REF',
  'PLAINTEXT_SECRET',
]);

export function SystemPage() {
  const { getQueryParam, setQueryParam } = useRouter();
  const rawTab = getQueryParam('tab', 'doctor');
  const activeTab = rawTab === 'settings' || rawTab === 'yaml' ? rawTab : 'doctor';
  const { refreshNow } = useLiveTelemetry();

  // Doctor state
  const [catHost, setCatHost] = useState(true);
  const [catConfig, setCatConfig] = useState(true);
  const [catDetector, setCatDetector] = useState(true);
  const [catSecurity, setCatSecurity] = useState(true);
  const [strictMode, setStrictMode] = useState(false);
  const [doctor, setDoctor] = useState<DoctorResult | null>(null);
  const [doctorLoading, setDoctorLoading] = useState(false);
  const [doctorError, setDoctorError] = useState<string | null>(null);

  // Waivers
  const [waiveTarget, setWaiveTarget] = useState<{ code: string; target: string } | null>(null);
  const [waiveReason, setWaiveReason] = useState('');
  const [waiveBusy, setWaiveBusy] = useState(false);

  // External mcp.json scanner
  const [mcpPath, setMcpPath] = useState('');
  const [mcpContent, setMcpContent] = useState('');
  const [mcpFindings, setMcpFindings] = useState<Finding[] | null>(null);
  const [mcpError, setMcpError] = useState<string | null>(null);
  const [mcpBusy, setMcpBusy] = useState(false);

  // Config Snapshot (Settings & Raw YAML)
  const [snapshot, setSnapshot] = useState<ConfigSnapshot | null>(null);
  const [configLoading, setConfigLoading] = useState(false);
  const [configError, setConfigError] = useState<string | null>(null);

  // Raw YAML
  const [rawYAML, setRawYAML] = useState('');
  const [yamlPreview, setYamlPreview] = useState<RawYAMLPreview | null>(null);
  const [yamlBusy, setYamlBusy] = useState(false);
  const [yamlMessage, setYamlMessage] = useState<string | null>(null);
  const [yamlError, setYamlError] = useState<string | null>(null);
  const [yamlConflict, setYamlConflict] = useState(false);

  const runDoctor = useCallback(async () => {
    setDoctorLoading(true);
    setDoctorError(null);
    const only: string[] = [];
    if (catHost) only.push('host');
    if (catConfig) only.push('config');
    if (catDetector) only.push('detector');
    if (catSecurity) only.push('security');
    try {
      const res = await fetchDoctor({ strict: strictMode, only });
      setDoctor(res);
    } catch (err) {
      setDoctorError(err instanceof Error ? err.message : 'Doctor run failed');
    } finally {
      setDoctorLoading(false);
    }
  }, [catConfig, catDetector, catHost, catSecurity, strictMode]);

  const loadConfigSnapshot = useCallback(async () => {
    setConfigLoading(true);
    setConfigError(null);
    try {
      const res = await fetchConfig();
      setSnapshot(res);
      setRawYAML(res.raw_yaml || '');
      setYamlPreview(null);
      setYamlConflict(false);
    } catch (err) {
      setConfigError(err instanceof Error ? err.message : 'Failed to load configuration');
    } finally {
      setConfigLoading(false);
    }
  }, []);

  useEffect(() => {
    if (activeTab === 'doctor') {
      void runDoctor();
    } else {
      void loadConfigSnapshot();
    }
  }, [activeTab, loadConfigSnapshot, runDoctor]);

  const handleAddWaiver = async () => {
    if (!waiveTarget || !waiveReason.trim()) return;
    setWaiveBusy(true);
    setDoctorError(null);
    try {
      await addWaiver({
        code: waiveTarget.code,
        target: waiveTarget.target,
        reason: waiveReason.trim(),
      });
      setWaiveTarget(null);
      setWaiveReason('');
      await runDoctor();
      await refreshNow();
    } catch (err) {
      setDoctorError(err instanceof Error ? err.message : 'Failed to add waiver');
    } finally {
      setWaiveBusy(false);
    }
  };

  const handleRemoveWaiver = async (code: string, target: string) => {
    setWaiveBusy(true);
    setDoctorError(null);
    try {
      await deleteWaiver(code, target);
      await runDoctor();
      await refreshNow();
    } catch (err) {
      setDoctorError(err instanceof Error ? err.message : 'Failed to remove waiver');
    } finally {
      setWaiveBusy(false);
    }
  };

  const handleMcpFileUpload = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setMcpContent(reader.result);
        setMcpPath('');
      }
    };
    reader.readAsText(file);
  };

  const handleScanMCP = async () => {
    setMcpBusy(true);
    setMcpError(null);
    try {
      const res = await scanMCPJSON({
        path: mcpPath.trim(),
        content: mcpContent.trim(),
      });
      setMcpFindings(res.findings || []);
    } catch (err) {
      setMcpError(err instanceof Error ? err.message : 'Failed to scan mcp.json');
    } finally {
      setMcpBusy(false);
    }
  };

  const handleValidateRaw = async () => {
    setYamlBusy(true);
    setYamlError(null);
    setYamlMessage(null);
    try {
      const preview = await validateRawYAML(rawYAML);
      setYamlPreview(preview);
    } catch (err) {
      setYamlError(err instanceof Error ? err.message : 'Validation request failed');
    } finally {
      setYamlBusy(false);
    }
  };

  const handleSaveRaw = async () => {
    setYamlBusy(true);
    setYamlError(null);
    setYamlMessage(null);
    setYamlConflict(false);
    try {
      const res = await saveRawYAML(rawYAML, snapshot?.hash || '');
      setYamlMessage(
        res.reloaded ? 'Configuration saved and daemon reloaded.' : 'Configuration saved to disk.',
      );
      await loadConfigSnapshot();
      await refreshNow();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setYamlConflict(true);
        setYamlError(
          'outpost.yaml was modified on disk since you loaded it. Reload latest before saving.',
        );
      } else {
        setYamlError(err instanceof Error ? err.message : 'Failed to save configuration');
      }
    } finally {
      setYamlBusy(false);
    }
  };

  return (
    <div className="stack-md">
      <div className="page-header">
        <div className="page-header-copy">
          <h1>System diagnostics and configuration</h1>
          <p className="page-subtitle">
            Run host and preflight security checks, manage scoped risk waivers, configure runtime
            settings, or edit validated raw YAML.
          </p>
        </div>
      </div>

      <div className="tab-bar" role="tablist" aria-label="System sections">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'doctor'}
          className="tab-btn"
          onClick={() => setQueryParam('tab', 'doctor')}
        >
          Doctor
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'settings'}
          className="tab-btn"
          onClick={() => setQueryParam('tab', 'settings')}
        >
          Settings
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'yaml'}
          className="tab-btn"
          onClick={() => setQueryParam('tab', 'yaml')}
        >
          Raw YAML
        </button>
      </div>

      {activeTab === 'doctor' && (
        <div className="stack-md">
          <section className="panel" aria-labelledby="doctor-controls-heading">
            <div className="panel-header">
              <h2 id="doctor-controls-heading">Security Doctor</h2>
              {doctor && (
                <StatusBadge value={doctor.healthy ? 'HEALTHY' : 'FAILED'} />
              )}
            </div>
            <div className="panel-body">
              <div className="toolbar">
                <div className="row-inline">
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      className="checkbox-input"
                      checked={catHost}
                      onChange={(e) => setCatHost(e.target.checked)}
                    />
                    <span>Host</span>
                  </label>
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      className="checkbox-input"
                      checked={catConfig}
                      onChange={(e) => setCatConfig(e.target.checked)}
                    />
                    <span>Config</span>
                  </label>
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      className="checkbox-input"
                      checked={catDetector}
                      onChange={(e) => setCatDetector(e.target.checked)}
                    />
                    <span>Detector</span>
                  </label>
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      className="checkbox-input"
                      checked={catSecurity}
                      onChange={(e) => setCatSecurity(e.target.checked)}
                    />
                    <span>Security</span>
                  </label>
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      className="checkbox-input"
                      checked={strictMode}
                      onChange={(e) => setStrictMode(e.target.checked)}
                    />
                    <span>Strict mode (fail on HIGH)</span>
                  </label>
                </div>

                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={doctorLoading}
                  onClick={() => void runDoctor()}
                >
                  <RefreshCw size={14} aria-hidden="true" />
                  <span>{doctorLoading ? 'Running checks…' : 'Run checks'}</span>
                </button>
              </div>

              <DataState loading={doctorLoading && !doctor} error={doctorError} onRetry={runDoctor}>
                {doctor && (
                  <div className="stack-md">
                    <div className="row-inline">
                      <span className="status-chip status-chip--danger">
                        Critical: {doctor.summary.critical}
                      </span>
                      <span className="status-chip status-chip--warn">
                        High: {doctor.summary.high}
                      </span>
                      <span className="status-chip">Warn: {doctor.summary.warn}</span>
                      <span className="status-chip status-chip--ok">
                        Accepted: {doctor.summary.accepted ?? 0}
                      </span>
                    </div>

                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Check</th>
                            <th>Status</th>
                            <th>Detail</th>
                          </tr>
                        </thead>
                        <tbody>
                          {doctor.checks.map((c) => (
                            <tr key={c.name}>
                              <td className="mono-val cell-primary">{c.name}</td>
                              <td>
                                <StatusBadge value={c.ok ? 'HEALTHY' : 'FAILED'} />
                              </td>
                              <td>{c.detail}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>

                    <h3>Static preflight findings</h3>
                    {doctor.findings.length === 0 ? (
                      <div className="callout callout--ok">
                        <div className="callout-body">
                          <CheckCircle2 size={16} aria-hidden="true" />
                          <span>Zero static preflight findings detected.</span>
                        </div>
                      </div>
                    ) : (
                      <div className="table-wrap">
                        <table className="data-table">
                          <thead>
                            <tr>
                              <th>Severity</th>
                              <th>Code</th>
                              <th>Target</th>
                              <th>Finding</th>
                              <th />
                            </tr>
                          </thead>
                          <tbody>
                            {doctor.findings.map((f, idx) => {
                              const waivable = !NON_WAIVABLE_CODES.has(f.code);
                              return (
                                <tr key={`${f.code}-${f.target}-${idx}`}>
                                  <td>
                                    <StatusBadge value={f.accepted ? 'ACCEPTED' : f.severity} />
                                  </td>
                                  <td className="mono-val">{f.code}</td>
                                  <td className="mono-val">{f.target}</td>
                                  <td>
                                    <div>{f.message}</div>
                                    {f.accepted && f.accept_reason && (
                                      <div className="muted-text">Waiver: {f.accept_reason}</div>
                                    )}
                                  </td>
                                  <td>
                                    <div className="cell-actions">
                                      {f.accepted ? (
                                        <button
                                          type="button"
                                          className="btn btn-sm"
                                          disabled={waiveBusy}
                                          onClick={() => void handleRemoveWaiver(f.code, f.target)}
                                        >
                                          <Trash2 size={13} aria-hidden="true" />
                                          <span>Remove waiver</span>
                                        </button>
                                      ) : waivable ? (
                                        <button
                                          type="button"
                                          className="btn btn-sm"
                                          disabled={waiveBusy}
                                          onClick={() => {
                                            setWaiveTarget({ code: f.code, target: f.target });
                                            setWaiveReason('');
                                          }}
                                        >
                                          Waive risk
                                        </button>
                                      ) : (
                                        <span className="muted-text">Non-waivable</span>
                                      )}
                                    </div>
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    )}

                    {waiveTarget && (
                      <div className="callout">
                        <div className="stack-sm">
                          <strong>
                            Add scoped waiver for <code className="mono-val">{waiveTarget.code}</code>{' '}
                            on <code className="mono-val">{waiveTarget.target}</code>
                          </strong>
                          <input
                            type="text"
                            className="input-control"
                            placeholder="Document the security justification for accepting this risk"
                            value={waiveReason}
                            onChange={(e) => setWaiveReason(e.target.value)}
                          />
                          <div className="row-inline">
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              disabled={waiveBusy || waiveReason.trim() === ''}
                              onClick={() => void handleAddWaiver()}
                            >
                              Save waiver
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => setWaiveTarget(null)}
                            >
                              Cancel
                            </button>
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </DataState>
            </div>
          </section>

          {/* External mcp.json scanner */}
          <section className="panel" aria-labelledby="mcp-scan-heading">
            <div className="panel-header">
              <h2 id="mcp-scan-heading">External mcp.json scanner</h2>
            </div>
            <div className="panel-body">
              <p className="page-subtitle">
                Audit Claude, Cursor, or OpenCode <code className="mono-val">mcp.json</code> files
                for plaintext credentials and unproxied direct stdio MCP servers.
              </p>

              <div className="field-grid">
                <div className="field-group">
                  <label htmlFor="mcp-path" className="field-label">
                    Local file path on host
                  </label>
                  <input
                    id="mcp-path"
                    type="text"
                    className="input-control mono-val"
                    placeholder="~/.config/opencode/mcp.json"
                    value={mcpPath}
                    onChange={(e) => setMcpPath(e.target.value)}
                  />
                </div>
                <div className="field-group">
                  <label htmlFor="mcp-upload" className="field-label">
                    Or upload mcp.json
                  </label>
                  <label className="btn btn-sm" htmlFor="mcp-upload">
                    <Upload size={14} aria-hidden="true" />
                    <span>Choose file</span>
                    <input
                      id="mcp-upload"
                      type="file"
                      accept=".json,application/json"
                      className="sr-only"
                      onChange={handleMcpFileUpload}
                    />
                  </label>
                </div>
                <div className="field-group field-group--full">
                  <label htmlFor="mcp-json-body" className="field-label">
                    Or paste JSON payload
                  </label>
                  <textarea
                    id="mcp-json-body"
                    className="textarea-control mono-val"
                    value={mcpContent}
                    onChange={(e) => setMcpContent(e.target.value)}
                    placeholder='{ "mcpServers": { ... } }'
                  />
                </div>
              </div>

              <div className="row-inline">
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={mcpBusy || (!mcpPath.trim() && !mcpContent.trim())}
                  onClick={() => void handleScanMCP()}
                >
                  <FileSearch size={14} aria-hidden="true" />
                  <span>{mcpBusy ? 'Scanning…' : 'Scan mcp.json'}</span>
                </button>
              </div>

              {mcpError && (
                <div className="callout callout--danger" role="alert">
                  <span>{mcpError}</span>
                </div>
              )}

              {mcpFindings && (
                <div className="stack-sm">
                  {mcpFindings.length === 0 ? (
                    <div className="callout callout--ok">
                      <span>No security findings in scanned mcp.json.</span>
                    </div>
                  ) : (
                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Severity</th>
                            <th>Code</th>
                            <th>Target</th>
                            <th>Message</th>
                          </tr>
                        </thead>
                        <tbody>
                          {mcpFindings.map((f, idx) => (
                            <tr key={`${f.code}-${idx}`}>
                              <td>
                                <StatusBadge value={f.severity} />
                              </td>
                              <td className="mono-val">{f.code}</td>
                              <td className="mono-val">{f.target}</td>
                              <td>{f.message}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}
            </div>
          </section>
        </div>
      )}

      {activeTab === 'settings' && (
        <DataState
          loading={configLoading}
          error={configError}
          empty={!snapshot?.config}
          emptyTitle="Structured settings unavailable"
          emptyDescription={
            snapshot?.validation_error
              ? `Fix the configuration syntax error in Raw YAML first: ${snapshot.validation_error}`
              : 'Initialize Outpost before editing settings.'
          }
          emptyAction={
            snapshot?.validation_error ? (
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => setQueryParam('tab', 'yaml')}
              >
                Open Raw YAML editor
              </button>
            ) : undefined
          }
          onRetry={loadConfigSnapshot}
        >
          {snapshot?.config && (
            <SettingsPanel
              config={snapshot.config}
              onSaved={async () => {
                await loadConfigSnapshot();
                await refreshNow();
              }}
            />
          )}
        </DataState>
      )}

      {activeTab === 'yaml' && (
        <DataState loading={configLoading && !snapshot} error={configError} onRetry={loadConfigSnapshot}>
          <section className="panel" aria-labelledby="raw-yaml-heading">
            <div className="panel-header">
              <div className="stack-sm">
                <h2 id="raw-yaml-heading">Raw YAML configuration</h2>
                <span className="muted-text mono-val">
                  {snapshot?.config_path} (SHA-256: {snapshot?.hash?.slice(0, 12) || 'none'})
                </span>
              </div>
              <div className="row-inline">
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={yamlBusy}
                  onClick={() => void loadConfigSnapshot()}
                >
                  <RefreshCw size={14} aria-hidden="true" />
                  <span>Reload from disk</span>
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={yamlBusy}
                  onClick={() => void handleValidateRaw()}
                >
                  <span>Validate &amp; preview</span>
                </button>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={yamlBusy}
                  onClick={() => void handleSaveRaw()}
                >
                  <Save size={14} aria-hidden="true" />
                  <span>{yamlBusy ? 'Saving…' : 'Save Raw YAML'}</span>
                </button>
              </div>
            </div>

            <div className="panel-body">
              {snapshot?.validation_error && (
                <div className="callout callout--danger" role="alert">
                  <div className="callout-body">
                    <ShieldAlert size={16} aria-hidden="true" />
                    <span>Disk file currently fails validation: {snapshot.validation_error}</span>
                  </div>
                </div>
              )}

              {yamlError && (
                <div className="callout callout--danger" role="alert">
                  <span>{yamlError}</span>
                  {yamlConflict && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => void loadConfigSnapshot()}
                    >
                      Load latest disk version
                    </button>
                  )}
                </div>
              )}

              {yamlMessage && (
                <div className="callout callout--ok" role="status">
                  <span>{yamlMessage}</span>
                </div>
              )}

              {yamlPreview && (
                <div
                  className={
                    yamlPreview.valid && !yamlPreview.blocked
                      ? 'callout callout--ok'
                      : 'callout callout--danger'
                  }
                >
                  <div className="stack-sm">
                    <strong>
                      {yamlPreview.valid && !yamlPreview.blocked
                        ? 'Schema valid and passes strict_audit_boot checks.'
                        : yamlPreview.blocked
                          ? 'Blocked by strict_audit_boot (new CRITICAL findings introduced).'
                          : 'YAML schema validation failed.'}
                    </strong>
                    {yamlPreview.validation_error && <span>{yamlPreview.validation_error}</span>}
                    {yamlPreview.new_critical && yamlPreview.new_critical.length > 0 && (
                      <ul className="diff-list">
                        {yamlPreview.new_critical.map((f, i) => (
                          <li key={i}>
                            <code className="mono-val">{f.code}</code> ({f.target}): {f.message}
                          </li>
                        ))}
                      </ul>
                    )}
                    {yamlPreview.all_findings && yamlPreview.all_findings.length > 0 && (
                      <span className="muted-text">
                        Total preflight findings in preview: {yamlPreview.all_findings.length}
                      </span>
                    )}
                  </div>
                </div>
              )}

              <div className="field-group">
                <label htmlFor="raw-yaml-textarea" className="field-label">
                  outpost.yaml
                </label>
                <textarea
                  id="raw-yaml-textarea"
                  className="textarea-control yaml-editor"
                  spellCheck={false}
                  value={rawYAML}
                  onChange={(e) => setRawYAML(e.target.value)}
                />
              </div>
            </div>
          </section>
        </DataState>
      )}
    </div>
  );
}
