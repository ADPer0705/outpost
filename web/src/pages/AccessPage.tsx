import {
  ArrowDown,
  ArrowUp,
  Check,
  Copy,
  KeyRound,
  Lock,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Trash2,
} from 'lucide-react';
import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { DataState } from '../components/DataState';
import { StatusBadge } from '../components/StatusBadge';
import { useLiveTelemetry } from '../hooks/useLiveTelemetry';
import {
  addClient,
  addPolicy,
  addPolicyRule,
  checkPolicy,
  deleteClient,
  deletePolicy,
  deletePolicyRule,
  deleteSecret,
  fetchClients,
  fetchPolicies,
  fetchSecrets,
  reorderPolicyRules,
  rotateClientToken,
  setSecret,
  updateClientPolicy,
  updatePolicy,
  updatePolicyRule,
} from '../lib/api';
import { useRouter } from '../lib/router';
import type {
  BlastRadius,
  ClientConfig,
  ClientCredentialResult,
  PolicyAction,
  PolicyCheckResult,
  PolicyDetail,
  PolicyRule,
  SecretEntry,
} from '../lib/types';

export function AccessPage() {
  const { getQueryParam, setQueryParam } = useRouter();
  const rawTab = getQueryParam('tab', 'policies');
  const activeTab = rawTab === 'clients' || rawTab === 'vault' ? rawTab : 'policies';
  const { overview, refreshNow } = useLiveTelemetry();

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const [policies, setPolicies] = useState<PolicyDetail[]>([]);
  const [clients, setClients] = useState<ClientConfig[]>([]);
  const [secrets, setSecrets] = useState<SecretEntry[]>([]);

  // Policy selection & profile creation
  const [selectedPolicyName, setSelectedPolicyName] = useState('');
  const [newProfileName, setNewProfileName] = useState('');
  const [newProfileDefault, setNewProfileDefault] = useState<PolicyAction>('deny');
  const [deleteProfileTarget, setDeleteProfileTarget] = useState<string | null>(null);

  // Rule add/edit
  const [editingRuleIdx, setEditingRuleIdx] = useState<number | null>(null);
  const [ruleUpstream, setRuleUpstream] = useState('*');
  const [ruleToolsText, setRuleToolsText] = useState('*');
  const [ruleAction, setRuleAction] = useState<PolicyAction>('allow');
  const [ruleMaxTier, setRuleMaxTier] = useState<BlastRadius | ''>('');
  const [showRuleForm, setShowRuleForm] = useState(false);

  // Policy simulator
  const [simClient, setSimClient] = useState('');
  const [simUpstream, setSimUpstream] = useState('');
  const [simTool, setSimTool] = useState('');
  const [simResult, setSimResult] = useState<PolicyCheckResult | null>(null);
  const [simBusy, setSimBusy] = useState(false);

  // Clients
  const [newClientId, setNewClientId] = useState('');
  const [newClientPolicy, setNewClientPolicy] = useState('');
  const [mintedCred, setMintedCred] = useState<ClientCredentialResult | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<string | null>(null);
  const [copiedCred, setCopiedCred] = useState<string | null>(null);
  const credDialogRef = useRef<HTMLDialogElement>(null);
  const credTitleId = useId();

  // Vault
  const [secretName, setSecretName] = useState('');
  const [secretValue, setSecretValue] = useState('');
  const [deleteSecretTarget, setDeleteSecretTarget] = useState<SecretEntry | null>(null);
  const [busy, setBusy] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [pRes, cRes, sRes] = await Promise.all([
        fetchPolicies(),
        fetchClients(),
        fetchSecrets(),
      ]);
      const pList = pRes.policies || [];
      const cList = cRes.clients || [];
      setPolicies(pList);
      setClients(cList);
      setSecrets(sRes.secrets || []);

      if (pList.length > 0) {
        setSelectedPolicyName((prev) =>
          pList.some((p) => p.name === prev) ? prev : pList[0].name,
        );
        setNewClientPolicy((prev) => (pList.some((p) => p.name === prev) ? prev : pList[0].name));
      } else {
        setSelectedPolicyName('');
      }
      if (cList.length > 0) {
        setSimClient((prev) => (cList.some((c) => c.id === prev) ? prev : cList[0].id));
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load access controls');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  useEffect(() => {
    const dlg = credDialogRef.current;
    if (!dlg) return;
    if (mintedCred) {
      if (!dlg.open) dlg.showModal();
    } else if (dlg.open) {
      dlg.close();
    }
  }, [mintedCred]);

  const activePolicy = policies.find((p) => p.name === selectedPolicyName) || null;

  const handleCreateProfile = async () => {
    const name = newProfileName.trim();
    if (!name) return;
    setBusy(true);
    setActionError(null);
    try {
      await addPolicy(name, newProfileDefault);
      setNewProfileName('');
      await loadAll();
      setSelectedPolicyName(name);
      await refreshNow();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to add policy profile');
    } finally {
      setBusy(false);
    }
  };

  const handleDefaultChange = async (nextDefault: PolicyAction) => {
    if (!activePolicy) return;
    setBusy(true);
    setActionError(null);
    try {
      await updatePolicy(activePolicy.name, nextDefault);
      await loadAll();
      await refreshNow();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to update default action');
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteProfile = async () => {
    if (!deleteProfileTarget) return;
    setBusy(true);
    setActionError(null);
    try {
      await deletePolicy(deleteProfileTarget);
      setDeleteProfileTarget(null);
      await loadAll();
      await refreshNow();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to delete policy profile');
    } finally {
      setBusy(false);
    }
  };

  const openRuleEditor = (idx: number | null, rule?: PolicyRule) => {
    setEditingRuleIdx(idx);
    if (rule) {
      setRuleUpstream(rule.upstream);
      setRuleToolsText((rule.tools || []).join(', '));
      setRuleAction(rule.action);
      setRuleMaxTier((rule.max_tier as BlastRadius | '') || '');
    } else {
      setRuleUpstream('*');
      setRuleToolsText('*');
      setRuleAction('allow');
      setRuleMaxTier('');
    }
    setShowRuleForm(true);
  };

  const handleSaveRule = async () => {
    if (!activePolicy) return;
    const tools = ruleToolsText
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);
    if (!ruleUpstream.trim() || tools.length === 0) {
      setActionError('Rule upstream and at least one tool glob are required.');
      return;
    }

    const rule: PolicyRule = {
      upstream: ruleUpstream.trim(),
      tools,
      action: ruleAction,
      ...(ruleMaxTier ? { max_tier: ruleMaxTier } : {}),
    };

    setBusy(true);
    setActionError(null);
    try {
      if (editingRuleIdx === null) {
        await addPolicyRule(activePolicy.name, rule);
      } else {
        await updatePolicyRule(activePolicy.name, editingRuleIdx, rule);
      }
      setShowRuleForm(false);
      await loadAll();
      await refreshNow();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to save rule');
    } finally {
      setBusy(false);
    }
  };

  const handleMoveRule = async (idx: number, delta: -1 | 1) => {
    if (!activePolicy) return;
    const count = activePolicy.rules.length;
    const target = idx + delta;
    if (target < 0 || target >= count) return;
    const order = Array.from({ length: count }, (_, i) => i);
    const tmp = order[idx];
    order[idx] = order[target];
    order[target] = tmp;

    setBusy(true);
    setActionError(null);
    try {
      await reorderPolicyRules(activePolicy.name, order);
      await loadAll();
      await refreshNow();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to reorder rules');
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteRule = async (idx: number) => {
    if (!activePolicy) return;
    setBusy(true);
    setActionError(null);
    try {
      await deletePolicyRule(activePolicy.name, idx);
      await loadAll();
      await refreshNow();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to delete rule');
    } finally {
      setBusy(false);
    }
  };

  const handleSimulate = async () => {
    if (!simClient.trim() || !simUpstream.trim() || !simTool.trim()) {
      setActionError('Select client, upstream, and tool name to run the simulator.');
      return;
    }
    setSimBusy(true);
    setActionError(null);
    try {
      const res = await checkPolicy(simClient.trim(), simUpstream.trim(), simTool.trim());
      setSimResult(res);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Policy evaluation failed');
    } finally {
      setSimBusy(false);
    }
  };

  const handleAddClient = async () => {
    if (!newClientId.trim() || !newClientPolicy.trim()) return;
    setBusy(true);
    setActionError(null);
    try {
      const res = await addClient(newClientId.trim(), newClientPolicy.trim());
      setNewClientId('');
      setMintedCred(res);
      await loadAll();
      await refreshNow();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to register client');
    } finally {
      setBusy(false);
    }
  };

  const handleClientPolicyChange = async (id: string, policy: string) => {
    setBusy(true);
    setActionError(null);
    try {
      await updateClientPolicy(id, policy);
      await loadAll();
      await refreshNow();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to update client policy');
    } finally {
      setBusy(false);
    }
  };

  const handleRotateClient = async (id: string) => {
    setBusy(true);
    setActionError(null);
    try {
      const res = await rotateClientToken(id);
      setMintedCred(res);
      await loadAll();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to rotate client token');
    } finally {
      setBusy(false);
    }
  };

  const handleRevokeClient = async () => {
    if (!revokeTarget) return;
    setBusy(true);
    setActionError(null);
    try {
      await deleteClient(revokeTarget);
      setRevokeTarget(null);
      await loadAll();
      await refreshNow();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to revoke client');
    } finally {
      setBusy(false);
    }
  };

  const handleSaveSecret = async () => {
    const name = secretName.trim();
    if (!name) return;
    if (name.startsWith('__outpost_')) {
      setActionError('Secret names starting with __outpost_ are reserved for internal use.');
      return;
    }
    if (!secretValue) {
      setActionError('Secret value must not be empty.');
      return;
    }
    setBusy(true);
    setActionError(null);
    try {
      await setSecret(name, secretValue);
      setSecretName('');
      setSecretValue('');
      await loadAll();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to store secret');
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteSecret = async () => {
    if (!deleteSecretTarget) return;
    setBusy(true);
    setActionError(null);
    try {
      await deleteSecret(deleteSecretTarget.name);
      setDeleteSecretTarget(null);
      await loadAll();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to delete secret');
    } finally {
      setBusy(false);
    }
  };

  const copyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedCred(key);
      window.setTimeout(() => setCopiedCred(null), 1500);
    } catch {
      // Clipboard unavailable.
    }
  };

  const mcpSnippet = mintedCred
    ? JSON.stringify(
        {
          mcpServers: {
            outpost: {
              url: `http://${overview?.listen_addr || '127.0.0.1:30000'}/mcp`,
              headers: {
                Authorization: `Bearer ${mintedCred.token}`,
              },
            },
          },
        },
        null,
        2,
      )
    : '';

  return (
    <div className="stack-md">
      <div className="page-header">
        <div className="page-header-copy">
          <h1>Access control, clients, and vault</h1>
          <p className="page-subtitle">
            Manage first-match-wins tool authorization profiles, MCP bearer credentials, and the
            write-only encrypted secrets vault.
          </p>
        </div>
      </div>

      <div className="tab-bar" role="tablist" aria-label="Access sections">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'policies'}
          className="tab-btn"
          onClick={() => setQueryParam('tab', 'policies')}
        >
          Policies
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'clients'}
          className="tab-btn"
          onClick={() => setQueryParam('tab', 'clients')}
        >
          Clients
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'vault'}
          className="tab-btn"
          onClick={() => setQueryParam('tab', 'vault')}
        >
          Vault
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

      <DataState loading={loading} error={error} onRetry={loadAll}>
        {activeTab === 'policies' && (
          <div className="stack-md">
            <section className="panel" aria-labelledby="policy-profiles-heading">
              <div className="panel-header">
                <h2 id="policy-profiles-heading">Policy profiles</h2>
                <div className="row-inline">
                  <input
                    type="text"
                    className="input-control mono-val"
                    placeholder="New profile name"
                    aria-label="New policy profile name"
                    value={newProfileName}
                    onChange={(e) => setNewProfileName(e.target.value)}
                  />
                  <select
                    className="select-control"
                    aria-label="New profile default action"
                    value={newProfileDefault}
                    onChange={(e) => setNewProfileDefault(e.target.value as PolicyAction)}
                  >
                    <option value="deny">Default: deny</option>
                    <option value="ask">Default: ask</option>
                    <option value="allow">Default: allow</option>
                  </select>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={busy || newProfileName.trim() === ''}
                    onClick={() => void handleCreateProfile()}
                  >
                    <Plus size={14} aria-hidden="true" />
                    <span>Add profile</span>
                  </button>
                </div>
              </div>

              <div className="panel-body">
                {policies.length === 0 ? (
                  <p className="muted-text">No policy profiles configured yet.</p>
                ) : (
                  <div className="stack-md">
                    <div className="toolbar">
                      <div className="row-inline">
                        <label htmlFor="active-policy-select" className="field-label">
                          Active profile
                        </label>
                        <select
                          id="active-policy-select"
                          className="select-control"
                          value={selectedPolicyName}
                          onChange={(e) => setSelectedPolicyName(e.target.value)}
                        >
                          {policies.map((p) => (
                            <option key={p.name} value={p.name}>
                              {p.name} ({p.rules.length} rules, {p.clients.length} clients)
                            </option>
                          ))}
                        </select>

                        {activePolicy && (
                          <>
                            <label htmlFor="policy-default-select" className="field-label">
                              Fallback default
                            </label>
                            <select
                              id="policy-default-select"
                              className="select-control"
                              value={activePolicy.default}
                              disabled={busy}
                              onChange={(e) =>
                                void handleDefaultChange(e.target.value as PolicyAction)
                              }
                            >
                              <option value="deny">deny</option>
                              <option value="ask">ask</option>
                              <option value="allow">allow</option>
                            </select>
                          </>
                        )}
                      </div>

                      {activePolicy && (
                        <div className="row-inline">
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => openRuleEditor(null)}
                          >
                            <Plus size={14} aria-hidden="true" />
                            <span>Add rule</span>
                          </button>
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            disabled={busy || activePolicy.clients.length > 0}
                            title={
                              activePolicy.clients.length > 0
                                ? 'Rebind or remove referencing clients first'
                                : 'Delete policy profile'
                            }
                            onClick={() => setDeleteProfileTarget(activePolicy.name)}
                          >
                            <Trash2 size={14} aria-hidden="true" />
                            <span>Delete profile</span>
                          </button>
                        </div>
                      )}
                    </div>

                    {showRuleForm && activePolicy && (
                      <div className="callout">
                        <div className="stack-sm">
                          <strong>
                            {editingRuleIdx === null
                              ? `Add rule to ${activePolicy.name}`
                              : `Edit rule #${editingRuleIdx}`}
                          </strong>
                          <div className="field-grid">
                            <div className="field-group">
                              <label htmlFor="rule-upstream" className="field-label">
                                Upstream glob
                              </label>
                              <input
                                id="rule-upstream"
                                type="text"
                                className="input-control mono-val"
                                value={ruleUpstream}
                                onChange={(e) => setRuleUpstream(e.target.value)}
                              />
                            </div>
                            <div className="field-group">
                              <label htmlFor="rule-tools" className="field-label">
                                Tool globs (comma-separated)
                              </label>
                              <input
                                id="rule-tools"
                                type="text"
                                className="input-control mono-val"
                                value={ruleToolsText}
                                onChange={(e) => setRuleToolsText(e.target.value)}
                                placeholder="search_*, get_*"
                              />
                            </div>
                            <div className="field-group">
                              <label htmlFor="rule-action" className="field-label">
                                Action
                              </label>
                              <select
                                id="rule-action"
                                className="select-control"
                                value={ruleAction}
                                onChange={(e) => setRuleAction(e.target.value as PolicyAction)}
                              >
                                <option value="allow">allow</option>
                                <option value="ask">ask</option>
                                <option value="deny">deny</option>
                              </select>
                            </div>
                            <div className="field-group">
                              <label htmlFor="rule-tier" className="field-label">
                                Max blast-radius tier (optional)
                              </label>
                              <select
                                id="rule-tier"
                                className="select-control"
                                value={ruleMaxTier}
                                onChange={(e) =>
                                  setRuleMaxTier(e.target.value as BlastRadius | '')
                                }
                              >
                                <option value="">No tier cap</option>
                                <option value="TIER_0_READ">TIER_0_READ</option>
                                <option value="TIER_1_WRITE">TIER_1_WRITE</option>
                                <option value="TIER_2_EXEC">TIER_2_EXEC</option>
                                <option value="TIER_3_DESTRUCTIVE">TIER_3_DESTRUCTIVE</option>
                              </select>
                            </div>
                          </div>
                          <div className="row-inline">
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              disabled={busy}
                              onClick={() => void handleSaveRule()}
                            >
                              Save rule
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => setShowRuleForm(false)}
                            >
                              Cancel
                            </button>
                          </div>
                        </div>
                      </div>
                    )}

                    {activePolicy && (
                      <div className="table-wrap">
                        <table className="data-table">
                          <thead>
                            <tr>
                              <th>Order</th>
                              <th>Upstream</th>
                              <th>Tools</th>
                              <th>Action</th>
                              <th>Max tier</th>
                              <th />
                            </tr>
                          </thead>
                          <tbody>
                            {activePolicy.rules.length === 0 ? (
                              <tr>
                                <td colSpan={6} className="muted-text">
                                  No rules in this profile; all calls fall back to default (
                                  {activePolicy.default}).
                                </td>
                              </tr>
                            ) : (
                              activePolicy.rules.map((r, idx) => (
                                <tr key={`${r.upstream}-${idx}`}>
                                  <td className="num-val">#{idx}</td>
                                  <td className="mono-val cell-primary">{r.upstream}</td>
                                  <td className="mono-val">{r.tools.join(', ')}</td>
                                  <td>
                                    <StatusBadge value={r.action} />
                                  </td>
                                  <td className="mono-val">{r.max_tier || 'Any'}</td>
                                  <td>
                                    <div className="cell-actions">
                                      <button
                                        type="button"
                                        className="btn btn-sm"
                                        disabled={busy || idx === 0}
                                        aria-label="Move rule up"
                                        onClick={() => void handleMoveRule(idx, -1)}
                                      >
                                        <ArrowUp size={13} aria-hidden="true" />
                                      </button>
                                      <button
                                        type="button"
                                        className="btn btn-sm"
                                        disabled={busy || idx === activePolicy.rules.length - 1}
                                        aria-label="Move rule down"
                                        onClick={() => void handleMoveRule(idx, 1)}
                                      >
                                        <ArrowDown size={13} aria-hidden="true" />
                                      </button>
                                      <button
                                        type="button"
                                        className="btn btn-sm"
                                        aria-label="Edit rule"
                                        onClick={() => openRuleEditor(idx, r)}
                                      >
                                        <Pencil size={13} aria-hidden="true" />
                                      </button>
                                      <button
                                        type="button"
                                        className="btn btn-danger btn-sm"
                                        disabled={busy}
                                        aria-label="Delete rule"
                                        onClick={() => void handleDeleteRule(idx)}
                                      >
                                        <Trash2 size={13} aria-hidden="true" />
                                      </button>
                                    </div>
                                  </td>
                                </tr>
                              ))
                            )}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                )}
              </div>
            </section>

            {/* Policy Dry-Run Simulator */}
            <section className="panel" aria-labelledby="policy-sim-heading">
              <div className="panel-header">
                <h2 id="policy-sim-heading">Policy dry-run simulator</h2>
              </div>
              <div className="panel-body">
                <div className="field-grid">
                  <div className="field-group">
                    <label htmlFor="sim-client" className="field-label">
                      Client ID
                    </label>
                    <input
                      id="sim-client"
                      type="text"
                      className="input-control mono-val"
                      value={simClient}
                      onChange={(e) => setSimClient(e.target.value)}
                      placeholder="opencode-local"
                    />
                  </div>
                  <div className="field-group">
                    <label htmlFor="sim-upstream" className="field-label">
                      Upstream
                    </label>
                    <input
                      id="sim-upstream"
                      type="text"
                      className="input-control mono-val"
                      value={simUpstream}
                      onChange={(e) => setSimUpstream(e.target.value)}
                      placeholder="github"
                    />
                  </div>
                  <div className="field-group field-group--full">
                    <label htmlFor="sim-tool" className="field-label">
                      Tool name
                    </label>
                    <input
                      id="sim-tool"
                      type="text"
                      className="input-control mono-val"
                      value={simTool}
                      onChange={(e) => setSimTool(e.target.value)}
                      placeholder="delete_repository"
                    />
                  </div>
                </div>
                <div className="row-inline">
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={simBusy}
                    onClick={() => void handleSimulate()}
                  >
                    <Play size={14} aria-hidden="true" />
                    <span>{simBusy ? 'Evaluating…' : 'Evaluate policy'}</span>
                  </button>
                </div>

                {simResult && (
                  <div className="callout">
                    <div className="stack-sm">
                      <div className="row-inline">
                        <StatusBadge
                          value={simResult.action || (simResult.allowed ? 'allow' : 'deny')}
                        />
                        <span>Profile: {simResult.profile}</span>
                        <span>Rule: {simResult.matched_rule}</span>
                      </div>
                      <span>{simResult.reason}</span>
                      {simResult.matched_rule_max_tier && (
                        <span className="muted-text">
                          Matched rule enforces max_tier {simResult.matched_rule_max_tier} at
                          runtime.
                        </span>
                      )}
                      {simResult.unknown_upstream && (
                        <span className="muted-text">
                          Note: upstream is not currently configured in outpost.yaml.
                        </span>
                      )}
                    </div>
                  </div>
                )}
              </div>
            </section>
          </div>
        )}

        {activeTab === 'clients' && (
          <div className="stack-md">
            <section className="panel" aria-labelledby="clients-add-heading">
              <div className="panel-header">
                <h2 id="clients-add-heading">Register MCP client</h2>
              </div>
              <div className="panel-body">
                <div className="field-grid">
                  <div className="field-group">
                    <label htmlFor="client-id" className="field-label">
                      Client identifier
                    </label>
                    <input
                      id="client-id"
                      type="text"
                      className="input-control mono-val"
                      value={newClientId}
                      onChange={(e) => setNewClientId(e.target.value)}
                      placeholder="opencode-local"
                    />
                  </div>
                  <div className="field-group">
                    <label htmlFor="client-policy" className="field-label">
                      Policy profile
                    </label>
                    <select
                      id="client-policy"
                      className="select-control"
                      value={newClientPolicy}
                      onChange={(e) => setNewClientPolicy(e.target.value)}
                    >
                      {policies.map((p) => (
                        <option key={p.name} value={p.name}>
                          {p.name}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
                <div className="row-inline">
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={busy || !newClientId.trim() || !newClientPolicy}
                    onClick={() => void handleAddClient()}
                  >
                    <KeyRound size={14} aria-hidden="true" />
                    <span>Register client</span>
                  </button>
                </div>
              </div>
            </section>

            <section className="panel" aria-label="Registered clients">
              <DataState
                empty={clients.length === 0}
                emptyTitle="No clients registered"
                emptyDescription="Register a client above to mint an op_live_ bearer token."
              >
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Client ID</th>
                        <th>Policy profile</th>
                        <th />
                      </tr>
                    </thead>
                    <tbody>
                      {clients.map((c) => (
                        <tr key={c.id}>
                          <td className="mono-val cell-primary">{c.id}</td>
                          <td>
                            <select
                              className="select-control"
                              aria-label={`Policy profile for ${c.id}`}
                              value={c.policy_profile}
                              disabled={busy}
                              onChange={(e) => void handleClientPolicyChange(c.id, e.target.value)}
                            >
                              {policies.map((p) => (
                                <option key={p.name} value={p.name}>
                                  {p.name}
                                </option>
                              ))}
                            </select>
                          </td>
                          <td>
                            <div className="cell-actions">
                              <button
                                type="button"
                                className="btn btn-sm"
                                disabled={busy}
                                onClick={() => void handleRotateClient(c.id)}
                              >
                                <RefreshCw size={13} aria-hidden="true" />
                                <span>Rotate token</span>
                              </button>
                              <button
                                type="button"
                                className="btn btn-danger btn-sm"
                                disabled={busy}
                                onClick={() => setRevokeTarget(c.id)}
                              >
                                <Trash2 size={13} aria-hidden="true" />
                                <span>Revoke</span>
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
          </div>
        )}

        {activeTab === 'vault' && (
          <div className="stack-md">
            <section className="panel" aria-labelledby="vault-add-heading">
              <div className="panel-header">
                <h2 id="vault-add-heading">Write-only encrypted secrets vault</h2>
                <span className="status-chip status-chip--ok">AES-256-GCM write-only</span>
              </div>
              <div className="panel-body">
                <p className="page-subtitle">
                  Stored values are never readable from the API or browser. Reference secrets inside
                  upstream env, headers, or OAuth fields using{' '}
                  <code className="mono-val">secret://&lt;name&gt;</code>.
                </p>
                <div className="field-grid">
                  <div className="field-group">
                    <label htmlFor="secret-name" className="field-label">
                      Secret name
                    </label>
                    <input
                      id="secret-name"
                      type="text"
                      className="input-control mono-val"
                      value={secretName}
                      onChange={(e) => setSecretName(e.target.value)}
                      placeholder="github_pat"
                    />
                  </div>
                  <div className="field-group">
                    <label htmlFor="secret-val" className="field-label">
                      Secret value (write-only)
                    </label>
                    <input
                      id="secret-val"
                      type="password"
                      className="input-control mono-val"
                      value={secretValue}
                      onChange={(e) => setSecretValue(e.target.value)}
                      placeholder="Enter secret value"
                      autoComplete="new-password"
                    />
                  </div>
                </div>
                <div className="row-inline">
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={busy || !secretName.trim() || !secretValue}
                    onClick={() => void handleSaveSecret()}
                  >
                    <Lock size={14} aria-hidden="true" />
                    <span>Store secret</span>
                  </button>
                </div>
              </div>
            </section>

            <section className="panel" aria-label="Vault entries">
              <DataState
                empty={secrets.length === 0}
                emptyTitle="Vault has no user secrets"
                emptyDescription="Store upstream API tokens here instead of putting plaintext credentials in outpost.yaml."
              >
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Name</th>
                        <th>Config reference</th>
                        <th>Referenced by</th>
                        <th />
                      </tr>
                    </thead>
                    <tbody>
                      {secrets.map((s) => (
                        <tr key={s.name}>
                          <td className="mono-val cell-primary">{s.name}</td>
                          <td className="mono-val">{s.ref}</td>
                          <td>
                            {s.referenced_by && s.referenced_by.length > 0 ? (
                              <span className="mono-val">{s.referenced_by.join(', ')}</span>
                            ) : (
                              <span className="muted-text">Unreferenced</span>
                            )}
                          </td>
                          <td>
                            <div className="cell-actions">
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => setSecretName(s.name)}
                              >
                                Update
                              </button>
                              <button
                                type="button"
                                className="btn btn-danger btn-sm"
                                onClick={() => setDeleteSecretTarget(s)}
                              >
                                <Trash2 size={13} aria-hidden="true" />
                                <span>Delete</span>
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
          </div>
        )}
      </DataState>

      <dialog
        ref={credDialogRef}
        className="native-dialog"
        aria-labelledby={credTitleId}
        onCancel={(e) => {
          e.preventDefault();
          setMintedCred(null);
        }}
      >
        {mintedCred && (
          <div className="dialog-inner">
            <div className="dialog-header">
              <h2 id={credTitleId}>Client bearer credential (shown once)</h2>
            </div>
            <div className="dialog-body">
              <p>
                Copy this bearer token now. Outpost stores only its SHA-256 digest and cannot
                recover the plaintext token later.
              </p>
              <div className="field-group">
                <span className="field-label">Bearer token</span>
                <div className="row-inline">
                  <code className="mono-val">{mintedCred.token}</code>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => void copyText('token', mintedCred.token)}
                  >
                    {copiedCred === 'token' ? (
                      <Check size={13} aria-hidden="true" />
                    ) : (
                      <Copy size={13} aria-hidden="true" />
                    )}
                    <span>{copiedCred === 'token' ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
              </div>

              <div className="field-group">
                <div className="row-between">
                  <span className="field-label">MCP client config snippet</span>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => void copyText('snippet', mcpSnippet)}
                  >
                    {copiedCred === 'snippet' ? (
                      <Check size={13} aria-hidden="true" />
                    ) : (
                      <Copy size={13} aria-hidden="true" />
                    )}
                    <span>{copiedCred === 'snippet' ? 'Copied' : 'Copy JSON'}</span>
                  </button>
                </div>
                <pre className="payload-pre">{mcpSnippet}</pre>
              </div>
            </div>
            <div className="dialog-footer">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => setMintedCred(null)}
              >
                Done
              </button>
            </div>
          </div>
        )}
      </dialog>

      <ConfirmDialog
        open={deleteProfileTarget !== null}
        title={`Delete policy profile ${deleteProfileTarget || ''}`}
        description="Removing this policy profile deletes all of its rules."
        confirmLabel="Delete profile"
        danger
        busy={busy}
        onConfirm={() => void handleDeleteProfile()}
        onCancel={() => setDeleteProfileTarget(null)}
      />

      <ConfirmDialog
        open={revokeTarget !== null}
        title={`Revoke client ${revokeTarget || ''}`}
        description="Revoking this client removes its token hash and immediately blocks proxy ingress."
        confirmLabel="Revoke client"
        danger
        requireTypedText={revokeTarget || undefined}
        busy={busy}
        onConfirm={() => void handleRevokeClient()}
        onCancel={() => setRevokeTarget(null)}
      />

      <ConfirmDialog
        open={deleteSecretTarget !== null}
        title={`Delete secret ${deleteSecretTarget?.name || ''}`}
        description={
          deleteSecretTarget?.referenced_by?.length
            ? `Warning: this secret is referenced by ${deleteSecretTarget.referenced_by.join(', ')}. Deleting it will break secret resolution for those upstreams.`
            : 'Deleting this encrypted secret from the vault cannot be undone.'
        }
        confirmLabel="Delete secret"
        danger
        requireTypedText={deleteSecretTarget?.name || undefined}
        busy={busy}
        onConfirm={() => void handleDeleteSecret()}
        onCancel={() => setDeleteSecretTarget(null)}
      />
    </div>
  );
}
