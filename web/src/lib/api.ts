import type {
  AcceptedRiskConfig,
  ApplyResult,
  AuditEvent,
  AuditVerifyResult,
  AuthSessionResponse,
  ClientConfig,
  ClientCredentialResult,
  ConfigSnapshot,
  DeleteUpstreamResult,
  DoctorResult,
  Finding,
  ModelPullChunk,
  ModelStatus,
  OverviewResult,
  PendingApprovalView,
  PolicyCheckResult,
  PolicyDetail,
  PolicyRule,
  RawYAMLPreview,
  SecretEntry,
  SessionView,
  SettingsPatch,
  TOFUListResult,
  TOTPProvisionResult,
  ToolManifest,
  UpstreamConfig,
  UpstreamView,
  InitResult,
} from './types';

export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

let csrfToken = '';
let authLostHandler: (() => void) | null = null;

export function setAuthLostHandler(fn: (() => void) | null): void {
  authLostHandler = fn;
}

export function getCSRFToken(): string {
  return csrfToken;
}

async function parseErrorMessage(res: Response): Promise<string> {
  try {
    const body = (await res.json()) as { error?: string };
    if (body && typeof body.error === 'string' && body.error.trim() !== '') {
      return body.error;
    }
  } catch {
    // Fallback to HTTP status text when response is not JSON.
  }
  return res.statusText || `HTTP ${res.status}`;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method || 'GET').toUpperCase();
  const headers = new Headers(init.headers || {});
  if (method !== 'GET' && method !== 'HEAD') {
    if (!headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    if (csrfToken && !headers.has('X-Outpost-CSRF')) {
      headers.set('X-Outpost-CSRF', csrfToken);
    }
  }

  const res = await fetch(path, {
    ...init,
    method,
    headers,
    credentials: 'same-origin',
  });

  if (res.status === 401) {
    csrfToken = '';
    if (path !== '/api/auth/exchange' && path !== '/api/auth/session') {
      authLostHandler?.();
    }
    throw new ApiError(401, await parseErrorMessage(res));
  }

  if (!res.ok) {
    throw new ApiError(res.status, await parseErrorMessage(res));
  }

  return (await res.json()) as T;
}

export async function bootstrapSession(): Promise<{ authenticated: boolean; error?: string }> {
  const rawHash = window.location.hash;
  if (rawHash && rawHash.length > 1) {
    const params = new URLSearchParams(rawHash.slice(1));
    const token = params.get('bootstrap');
    if (token) {
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
      try {
        const res = await request<AuthSessionResponse>('/api/auth/exchange', {
          method: 'POST',
          body: JSON.stringify({ token }),
        });
        csrfToken = res.csrf_token || '';
        return { authenticated: Boolean(res.authenticated) };
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Bootstrap exchange failed';
        return { authenticated: false, error: msg };
      }
    }
  }

  try {
    const res = await request<AuthSessionResponse>('/api/auth/session');
    csrfToken = res.csrf_token || '';
    return { authenticated: Boolean(res.authenticated) };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Session check failed';
    return { authenticated: false, error: msg };
  }
}

export async function logoutSession(): Promise<void> {
  await request<{ status: string }>('/api/auth/logout', {
    method: 'POST',
    body: JSON.stringify({}),
  });
  csrfToken = '';
}

// Overview & Daemon
export function fetchOverview(): Promise<OverviewResult> {
  return request<OverviewResult>('/api/overview');
}

export function reloadDaemon(): Promise<{ status: string }> {
  return request<{ status: string }>('/api/reload', {
    method: 'POST',
    body: JSON.stringify({}),
  });
}

export function initOutpost(force: boolean): Promise<InitResult> {
  return request<InitResult>('/api/init', {
    method: 'POST',
    body: JSON.stringify({ force }),
  });
}

// Approvals & TOTP
export function fetchApprovals(): Promise<{ approvals: PendingApprovalView[]; daemon_online: boolean }> {
  return request<{ approvals: PendingApprovalView[]; daemon_online: boolean }>('/api/approvals');
}

export function decideApproval(
  id: string,
  payload: { approve: boolean; otp?: string; reason?: string },
): Promise<{ status: string; id: string; approve: boolean }> {
  return request<{ status: string; id: string; approve: boolean }>(
    `/api/approvals/${encodeURIComponent(id)}/decide`,
    {
      method: 'POST',
      body: JSON.stringify({
        approve: payload.approve,
        otp: payload.otp || '',
        reason: payload.reason || '',
      }),
    },
  );
}

export function fetchTOTPStatus(): Promise<{ configured: boolean }> {
  return request<{ configured: boolean }>('/api/totp/status');
}

export function initTOTP(account: string, force: boolean): Promise<TOTPProvisionResult> {
  return request<TOTPProvisionResult>('/api/totp/init', {
    method: 'POST',
    body: JSON.stringify({ account, force }),
  });
}

// Audit & Sessions
export interface AuditStreamCallbacks {
  onMode?: (mode: 'live' | 'offline') => void;
  onEvent: (event: AuditEvent) => void;
  onError?: (err: Error) => void;
  onEnd?: () => void;
}

export function streamAudit(
  options: { lines?: number; follow?: boolean; signal?: AbortSignal },
  callbacks: AuditStreamCallbacks,
): Promise<void> {
  const lines = options.lines ?? 100;
  const follow = options.follow ?? true;
  const url = `/api/audit/stream?lines=${encodeURIComponent(String(lines))}&follow=${encodeURIComponent(String(follow))}`;

  return readNDJSONStream<AuditEvent>(
    url,
    { method: 'GET', signal: options.signal },
    (res) => {
      const mode = res.headers.get('X-Outpost-Stream-Mode');
      if (mode === 'live' || mode === 'offline') {
        callbacks.onMode?.(mode);
      }
    },
    callbacks.onEvent,
    callbacks.onError,
    callbacks.onEnd,
  );
}

export function verifyAuditChain(payload: { file?: string; pub?: string }): Promise<AuditVerifyResult> {
  return request<AuditVerifyResult>('/api/audit/verify', {
    method: 'POST',
    body: JSON.stringify({
      file: payload.file || '',
      pub: payload.pub || '',
    }),
  });
}

export function fetchSessions(): Promise<{ sessions: SessionView[]; daemon_online: boolean }> {
  return request<{ sessions: SessionView[]; daemon_online: boolean }>('/api/sessions');
}

export function resetSession(id: string): Promise<{ status: string; session_id: string }> {
  return request<{ status: string; session_id: string }>(`/api/sessions/${encodeURIComponent(id)}/reset`, {
    method: 'POST',
    body: JSON.stringify({}),
  });
}

// Upstreams, TOFU & Tools
export function fetchUpstreams(): Promise<{ upstreams: UpstreamView[]; daemon_online: boolean }> {
  return request<{ upstreams: UpstreamView[]; daemon_online: boolean }>('/api/upstreams');
}

export function addUpstream(name: string, config: UpstreamConfig, noReload = false): Promise<{ status: string; name: string; reloaded: boolean }> {
  return request<{ status: string; name: string; reloaded: boolean }>('/api/upstreams', {
    method: 'POST',
    body: JSON.stringify({ name, config, no_reload: noReload }),
  });
}

export function updateUpstream(name: string, config: UpstreamConfig, noReload = false): Promise<{ status: string; name: string; reloaded: boolean }> {
  return request<{ status: string; name: string; reloaded: boolean }>(
    `/api/upstreams/${encodeURIComponent(name)}`,
    {
      method: 'PUT',
      body: JSON.stringify({ config, no_reload: noReload }),
    },
  );
}

export function deleteUpstream(name: string, noReload = false): Promise<DeleteUpstreamResult> {
  return request<DeleteUpstreamResult>(`/api/upstreams/${encodeURIComponent(name)}`, {
    method: 'DELETE',
    body: JSON.stringify({ no_reload: noReload }),
  });
}

export function runUpstreamAction(
  name: string,
  action: 'start' | 'stop' | 'restart',
): Promise<{ status: string; upstream: string; action: string }> {
  return request<{ status: string; upstream: string; action: string }>(
    `/api/upstreams/${encodeURIComponent(name)}/${action}`,
    {
      method: 'POST',
      body: JSON.stringify({}),
    },
  );
}

export function fetchTOFU(): Promise<TOFUListResult> {
  return request<TOFUListResult>('/api/tofu');
}

export function fetchTools(): Promise<{ tools: ToolManifest[]; daemon_online: boolean }> {
  return request<{ tools: ToolManifest[]; daemon_online: boolean }>('/api/tools');
}

export function runTOFUAction(
  action: 'approve' | 'revoke' | 'reset',
  payload: { tool?: string; upstream?: string },
): Promise<{ status: string; action: string }> {
  return request<{ status: string; action: string }>(`/api/tofu/${action}`, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

// Policies
export function fetchPolicies(): Promise<{ policies: PolicyDetail[] }> {
  return request<{ policies: PolicyDetail[] }>('/api/policies');
}

export function addPolicy(name: string, def: string, noReload = false): Promise<{ status: string; name: string; default: string; reloaded: boolean }> {
  return request<{ status: string; name: string; default: string; reloaded: boolean }>('/api/policies', {
    method: 'POST',
    body: JSON.stringify({ name, default: def, no_reload: noReload }),
  });
}

export function updatePolicy(name: string, def: string, noReload = false): Promise<{ status: string; name: string; default: string; reloaded: boolean }> {
  return request<{ status: string; name: string; default: string; reloaded: boolean }>(
    `/api/policies/${encodeURIComponent(name)}`,
    {
      method: 'PUT',
      body: JSON.stringify({ default: def, no_reload: noReload }),
    },
  );
}

export function deletePolicy(name: string): Promise<{ status: string; name: string; reloaded: boolean }> {
  return request<{ status: string; name: string; reloaded: boolean }>(
    `/api/policies/${encodeURIComponent(name)}`,
    {
      method: 'DELETE',
      body: JSON.stringify({}),
    },
  );
}

export function addPolicyRule(
  policyName: string,
  rule: PolicyRule,
  at?: number,
  noReload = false,
): Promise<{ status: string; policy: string; index: number; rule: PolicyRule; reloaded: boolean }> {
  return request<{ status: string; policy: string; index: number; rule: PolicyRule; reloaded: boolean }>(
    `/api/policies/${encodeURIComponent(policyName)}/rules`,
    {
      method: 'POST',
      body: JSON.stringify({ rule, ...(at !== undefined ? { at } : {}), no_reload: noReload }),
    },
  );
}

export function updatePolicyRule(
  policyName: string,
  index: number,
  rule: PolicyRule,
  noReload = false,
): Promise<{ status: string; policy: string; index: number; reloaded: boolean }> {
  return request<{ status: string; policy: string; index: number; reloaded: boolean }>(
    `/api/policies/${encodeURIComponent(policyName)}/rules/${index}`,
    {
      method: 'PUT',
      body: JSON.stringify({ rule, no_reload: noReload }),
    },
  );
}

export function reorderPolicyRules(
  policyName: string,
  order: number[],
  noReload = false,
): Promise<{ status: string; policy: string; reloaded: boolean }> {
  return request<{ status: string; policy: string; reloaded: boolean }>(
    `/api/policies/${encodeURIComponent(policyName)}/rules/reorder`,
    {
      method: 'PUT',
      body: JSON.stringify({ order, no_reload: noReload }),
    },
  );
}

export function deletePolicyRule(
  policyName: string,
  index: number,
): Promise<{ status: string; policy: string; index: number; reloaded: boolean }> {
  return request<{ status: string; policy: string; index: number; reloaded: boolean }>(
    `/api/policies/${encodeURIComponent(policyName)}/rules/${index}`,
    {
      method: 'DELETE',
      body: JSON.stringify({}),
    },
  );
}

export function checkPolicy(clientId: string, upstream: string, tool: string): Promise<PolicyCheckResult> {
  return request<PolicyCheckResult>('/api/policies/check', {
    method: 'POST',
    body: JSON.stringify({ client_id: clientId, upstream, tool }),
  });
}

// Clients
export function fetchClients(): Promise<{ clients: ClientConfig[] }> {
  return request<{ clients: ClientConfig[] }>('/api/clients');
}

export function addClient(id: string, policy: string, noReload = false): Promise<ClientCredentialResult> {
  return request<ClientCredentialResult>('/api/clients', {
    method: 'POST',
    body: JSON.stringify({ id, policy, no_reload: noReload }),
  });
}

export function updateClientPolicy(
  id: string,
  policy: string,
  noReload = false,
): Promise<{ status: string; id: string; policy: string; reloaded: boolean }> {
  return request<{ status: string; id: string; policy: string; reloaded: boolean }>(
    `/api/clients/${encodeURIComponent(id)}`,
    {
      method: 'PUT',
      body: JSON.stringify({ policy, no_reload: noReload }),
    },
  );
}

export function rotateClientToken(id: string, noReload = false): Promise<ClientCredentialResult> {
  return request<ClientCredentialResult>(`/api/clients/${encodeURIComponent(id)}/rotate`, {
    method: 'POST',
    body: JSON.stringify({ no_reload: noReload }),
  });
}

export function deleteClient(id: string): Promise<{ status: string; id: string; reloaded: boolean }> {
  return request<{ status: string; id: string; reloaded: boolean }>(
    `/api/clients/${encodeURIComponent(id)}`,
    {
      method: 'DELETE',
      body: JSON.stringify({}),
    },
  );
}

// Write-Only Vault
export function fetchSecrets(): Promise<{ secrets: SecretEntry[] }> {
  return request<{ secrets: SecretEntry[] }>('/api/secrets');
}

export function setSecret(
  name: string,
  value: string,
  noReload = false,
): Promise<{ status: string; name: string; ref: string; reloaded: boolean }> {
  return request<{ status: string; name: string; ref: string; reloaded: boolean }>(
    `/api/secrets/${encodeURIComponent(name)}`,
    {
      method: 'PUT',
      body: JSON.stringify({ value, no_reload: noReload }),
    },
  );
}

export function deleteSecret(name: string): Promise<{ status: string; name: string }> {
  return request<{ status: string; name: string }>(`/api/secrets/${encodeURIComponent(name)}`, {
    method: 'DELETE',
    body: JSON.stringify({}),
  });
}

// Doctor, Model & Config
export function fetchDoctor(params: {
  strict?: boolean;
  only?: string[];
  mcpJson?: string;
}): Promise<DoctorResult> {
  const qs = new URLSearchParams();
  if (params.strict) qs.set('strict', 'true');
  if (params.only && params.only.length > 0) qs.set('only', params.only.join(','));
  if (params.mcpJson) qs.set('mcp_json', params.mcpJson);
  const query = qs.toString();
  return request<DoctorResult>(query ? `/api/doctor?${query}` : '/api/doctor');
}

export function scanMCPJSON(payload: { path?: string; content?: string }): Promise<{ findings: Finding[] }> {
  return request<{ findings: Finding[] }>('/api/doctor/scan-mcp', {
    method: 'POST',
    body: JSON.stringify({
      path: payload.path || '',
      content: payload.content || '',
    }),
  });
}

export function addWaiver(
  waiver: AcceptedRiskConfig,
  noReload = false,
): Promise<{ status: string; reloaded: boolean }> {
  return request<{ status: string; reloaded: boolean }>('/api/doctor/waivers', {
    method: 'POST',
    body: JSON.stringify({ ...waiver, no_reload: noReload }),
  });
}

export function deleteWaiver(
  code: string,
  target: string,
  noReload = false,
): Promise<{ status: string; reloaded: boolean }> {
  return request<{ status: string; reloaded: boolean }>('/api/doctor/waivers', {
    method: 'DELETE',
    body: JSON.stringify({ code, target, no_reload: noReload }),
  });
}

export function fetchModelStatus(): Promise<ModelStatus> {
  return request<ModelStatus>('/api/model');
}

export function streamModelPull(
  options: { signal?: AbortSignal },
  callbacks: {
    onChunk: (chunk: ModelPullChunk) => void;
    onError?: (err: Error) => void;
    onEnd?: () => void;
  },
): Promise<void> {
  return readNDJSONStream<ModelPullChunk>(
    '/api/model/pull',
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(csrfToken ? { 'X-Outpost-CSRF': csrfToken } : {}),
      },
      body: JSON.stringify({}),
      signal: options.signal,
    },
    undefined,
    callbacks.onChunk,
    callbacks.onError,
    callbacks.onEnd,
  );
}

export function fetchConfig(): Promise<ConfigSnapshot> {
  return request<ConfigSnapshot>('/api/config');
}

export function validateRawYAML(rawYAML: string): Promise<RawYAMLPreview> {
  return request<RawYAMLPreview>('/api/config/validate-raw', {
    method: 'POST',
    body: JSON.stringify({ raw_yaml: rawYAML }),
  });
}

export function updateConfigSettings(patch: SettingsPatch, noReload = false): Promise<ApplyResult> {
  return request<ApplyResult>('/api/config/settings', {
    method: 'PUT',
    body: JSON.stringify({ patch, no_reload: noReload }),
  });
}

export function saveRawYAML(
  rawYAML: string,
  expectedHash: string,
  noReload = false,
): Promise<ApplyResult> {
  return request<ApplyResult>('/api/config/raw', {
    method: 'PUT',
    body: JSON.stringify({ raw_yaml: rawYAML, expected_hash: expectedHash, no_reload: noReload }),
  });
}

async function readNDJSONStream<T>(
  url: string,
  init: RequestInit,
  onHeaders: ((res: Response) => void) | undefined,
  onItem: (item: T) => void,
  onError?: (err: Error) => void,
  onEnd?: () => void,
): Promise<void> {
  try {
    const res = await fetch(url, {
      ...init,
      credentials: 'same-origin',
    });

    if (res.status === 401) {
      csrfToken = '';
      authLostHandler?.();
      throw new ApiError(401, await parseErrorMessage(res));
    }

    if (!res.ok) {
      throw new ApiError(res.status, await parseErrorMessage(res));
    }

    onHeaders?.(res);

    if (!res.body) {
      onEnd?.();
      return;
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        break;
      }
      buffer += decoder.decode(value, { stream: true });

      let newlineIdx = buffer.indexOf('\n');
      while (newlineIdx !== -1) {
        const line = buffer.slice(0, newlineIdx).trim();
        buffer = buffer.slice(newlineIdx + 1);
        if (line !== '') {
          try {
            const parsed = JSON.parse(line) as T;
            onItem(parsed);
          } catch {
            // Skip malformed partial frame defensively.
          }
        }
        newlineIdx = buffer.indexOf('\n');
      }
    }

    const tail = buffer.trim();
    if (tail !== '') {
      try {
        onItem(JSON.parse(tail) as T);
      } catch {
        // Ignore incomplete trailing fragment.
      }
    }

    onEnd?.();
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      return;
    }
    const error = err instanceof Error ? err : new Error(String(err));
    onError?.(error);
  }
}
