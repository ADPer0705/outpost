// TypeScript contracts strictly aligned with Outpost Go backend structs
// (internal/config, internal/control, internal/audit, internal/preflight,
//  internal/compiler, internal/detector, and internal/admin).

export type UpstreamState = 'STOPPED' | 'CONNECTING' | 'HEALTHY' | 'DEGRADED' | 'FAILED' | 'offline';
export type BlastRadius = 'TIER_0_READ' | 'TIER_1_WRITE' | 'TIER_2_EXEC' | 'TIER_3_DESTRUCTIVE';
export type AuditVerdict = 'ALLOW' | 'DENY' | 'ERROR' | 'SUSPEND';
export type SessionRiskState = 'CLEAN' | 'ELEVATED' | 'QUARANTINE';
export type PolicyAction = 'allow' | 'deny' | 'ask';
export type FindingSeverity = 'CRITICAL' | 'HIGH' | 'WARN';

export interface AuthSessionResponse {
  authenticated: boolean;
  csrf_token?: string;
}

export interface ApplyResult {
  reloaded: boolean;
}

export interface ServerConfig {
  listen: string;
  admin_socket: string;
  ui_listen?: string;
  allowed_hosts?: string[];
  allowed_origins?: string[];
  max_body_bytes?: number;
  require_session_id?: boolean;
}

export interface SecretsConfig {
  master_key_path: string;
  vault_path: string;
}

export interface ClientConfig {
  id: string;
  policy_profile: string;
}

export interface ObservabilityConfig {
  audit_log: string;
}

export interface TLSConfig {
  client_cert?: string;
  client_key?: string;
  ca_file?: string;
}

export interface OAuthConfig {
  token_url: string;
  client_id: string;
  client_secret?: string;
  resource?: string;
  scopes?: string[];
  grant_type?: 'client_credentials' | 'token_exchange' | '';
  subject_token?: string;
}

export interface SandboxConfig {
  enabled: boolean;
  ro_binds?: string[];
  rw_binds?: string[];
  network: boolean;
  allowed_domains?: string[];
  memory_max_mb?: number;
  max_open_files?: number;
  seccomp?: boolean;
  landlock?: boolean;
}

export interface LifecycleConfig {
  mode?: 'eager' | 'on_demand' | '';
  idle_timeout?: string;
  max_restarts?: number;
  restart_window?: string;
}

export interface UpstreamConfig {
  transport: 'stdio' | 'streamable_http';
  command?: string;
  args?: string[];
  url?: string;
  headers?: Record<string, string>;
  env?: Record<string, string>;
  sandbox: SandboxConfig;
  lifecycle: LifecycleConfig;
  trust?: 'trusted' | 'semi_trusted' | 'untrusted' | '';
  sensitivity?: 'public' | 'internal' | 'confidential' | 'secret' | '';
  allow_loopback?: boolean;
  tls?: TLSConfig;
  oauth?: OAuthConfig;
}

export interface PolicyRule {
  upstream: string;
  tools: string[];
  action: PolicyAction;
  max_tier?: BlastRadius | '';
}

export interface PolicyProfile {
  default: PolicyAction;
  rules: PolicyRule[];
}

export interface AcceptedRiskConfig {
  code: string;
  target: string;
  reason: string;
}

export interface TOFUConfig {
  enabled?: boolean;
  store_path?: string;
  pin_new_as_quarantined?: boolean;
}

export interface DLPConfig {
  enabled?: boolean;
  max_response_bytes?: number;
  entropy_threshold?: number;
}

export interface TaintConfig {
  enabled?: boolean;
  semantic_suspend_threshold?: number;
  semantic_block_threshold?: number;
  post_untrusted_sink_call_budget?: number;
}

export interface DetectorConfig {
  enabled?: boolean;
  model_dir?: string;
  fail_mode?: 'escalate' | 'closed' | 'open' | '';
}

export interface HITLConfig {
  timeout?: string;
  notify_desktop?: boolean;
  require_totp_for_destructive?: boolean;
}

export interface RateLimitConfig {
  enabled?: boolean;
  requests_per_sec?: number;
  burst?: number;
  loop_threshold?: number;
  loop_window?: string;
  idempotency_ttl?: string;
}

export interface AuditSignConfig {
  enabled?: boolean;
  private_key_path?: string;
  public_key_path?: string;
}

export interface SecurityConfig {
  strict_audit_boot?: boolean;
  accepted_risks?: AcceptedRiskConfig[];
  tofu?: TOFUConfig;
  dlp?: DLPConfig;
  taint?: TaintConfig;
  detector?: DetectorConfig;
  hitl?: HITLConfig;
  rate_limit?: RateLimitConfig;
  audit_sign?: AuditSignConfig;
}

export interface OutpostConfig {
  server: ServerConfig;
  secrets: SecretsConfig;
  auth: {
    clients: ClientConfig[];
  };
  upstreams: Record<string, UpstreamConfig>;
  policies: Record<string, PolicyProfile>;
  observability: ObservabilityConfig;
  security?: SecurityConfig;
}

export interface UpstreamStatus {
  name: string;
  transport: string;
  state: UpstreamState;
  pid?: number;
  tool_count: number;
  restart_count: number;
  last_error?: string;
  last_healthy_at?: string;
}

export interface UpstreamView {
  name: string;
  config?: UpstreamConfig;
  status: UpstreamStatus;
}

export interface DeleteUpstreamResult {
  name: string;
  reloaded: boolean;
  warnings: string[];
}

export interface PendingApprovalView {
  id: string;
  trace_id: string;
  client_id: string;
  session_id: string;
  upstream: string;
  tool: string;
  redacted_args?: string;
  tier: BlastRadius | string;
  reason: string;
  requires_otp: boolean;
  created_at: string;
  expires_at: string;
}

export interface SessionView {
  session_key: string;
  client_id: string;
  session_id: string;
  risk_score: number;
  state: SessionRiskState | string;
  untrusted_input_ingested: boolean;
  max_sensitivity_read: string;
  post_untrusted_sink_calls: number;
  last_activity: string;
}

export interface AuditEvent {
  seq?: number;
  timestamp: string;
  trace_id: string;
  span_id?: string;
  client_id: string;
  session_id?: string;
  method: string;
  upstream: string;
  tool: string;
  tier?: string;
  risk_score?: number;
  mutations?: string[];
  verdict: AuditVerdict | string;
  reason?: string;
  duration_ms: number;
  prev_hash?: string;
  hash?: string;
  sig?: string;
}

export interface AuditStats {
  total_events: number;
  allow_count: number;
  deny_count: number;
  suspend_count: number;
  error_count: number;
  mutated_count: number;
  median_latency_ms: number;
  recent_events: AuditEvent[];
}

export interface OverviewResult {
  initialized: boolean;
  config_path: string;
  config_error?: string;
  daemon_online: boolean;
  version?: string;
  pid?: number;
  uptime_sec?: number;
  listen_addr?: string;
  socket_path?: string;
  pending_approvals: number;
  approvals: PendingApprovalView[];
  upstreams_healthy: number;
  upstreams_total: number;
  upstreams: UpstreamView[];
  sessions: SessionView[];
  audit_stats: AuditStats;
  tofu_tampered: boolean;
  strict_audit_boot: boolean;
}

export interface InitResult {
  status: string;
  config: string;
  master_key: string;
  vault: string;
  audit_priv: string;
  audit_pub: string;
  warnings?: string[];
}

export interface TOTPProvisionResult {
  status: string;
  account: string;
  secret: string;
  otpauth_uri: string;
  reloaded: boolean;
}

export interface TOFUPin {
  upstream: string;
  tool: string;
  status: 'trusted' | 'quarantined' | string;
  canonical_hash: string;
  tier?: string;
  exfil_sink?: boolean;
  lying_hint?: boolean;
  quarantine_reason?: string;
  pending_hash?: string;
  first_seen?: string;
  updated_at?: string;
  compiler_reasons?: string[];
  declared_read_only?: boolean;
  declared_destructive?: boolean;
}

export interface TOFUListResult {
  pins: TOFUPin[];
  tampered: boolean;
  live: boolean;
}

export interface ToolManifest {
  upstream: string;
  tool: string;
  tier: BlastRadius | string;
  exfil_sink: boolean;
  lying_hint: boolean;
  declared_read_only?: boolean;
  declared_destructive?: boolean;
  reasons?: string[];
}

export interface AuditVerifyResult {
  valid: boolean;
  empty: boolean;
  verified_events: number;
  file: string;
  public_key_path?: string;
  error?: string;
}

export interface PolicyDetail {
  name: string;
  default: PolicyAction;
  clients: string[];
  rules: PolicyRule[];
}

export interface PolicyCheckResult {
  allowed: boolean;
  action?: string;
  profile: string;
  matched_rule: string;
  reason: string;
  unknown_upstream?: boolean;
  matched_rule_max_tier?: string;
}

export interface ClientCredentialResult {
  id: string;
  policy: string;
  token: string;
  reloaded: boolean;
}

export interface SecretEntry {
  name: string;
  ref: string;
  referenced_by: string[];
}

export interface Finding {
  severity: FindingSeverity;
  code: string;
  target: string;
  message: string;
  accepted?: boolean;
  accept_reason?: string;
}

export interface CheckResult {
  name: string;
  ok: boolean;
  detail: string;
}

export interface DoctorSummary {
  critical: number;
  high: number;
  warn: number;
  accepted?: number;
}

export interface DoctorResult {
  healthy: boolean;
  checks: CheckResult[];
  findings: Finding[];
  summary: DoctorSummary;
}

export interface DetectorFile {
  repo_path: string;
  local_name: string;
  sha256: string;
  size: number;
}

export interface ModelStatus {
  id: string;
  repo: string;
  revision: string;
  embedding_dim: number;
  installed: boolean;
  dir?: string;
  files: DetectorFile[];
  detector_enabled: boolean;
  fail_mode?: string;
  configured_dir?: string;
}

export type ModelPullChunk =
  | { type: 'progress'; file: string; written: number; total: number }
  | { type: 'done'; status: string; model: string; dir: string }
  | { type: 'error'; error: string };

export interface ConfigSnapshot {
  initialized: boolean;
  config_path: string;
  config?: OutpostConfig;
  raw_yaml?: string;
  hash?: string;
  validation_error?: string;
}

export interface RawYAMLPreview {
  valid: boolean;
  validation_error?: string;
  new_critical?: Finding[];
  all_findings?: Finding[];
  strict_audit_boot: boolean;
  blocked: boolean;
}

export interface SecuritySettingsPatch {
  strict_audit_boot?: boolean;
  tofu?: TOFUConfig;
  dlp?: DLPConfig;
  taint?: TaintConfig;
  detector?: DetectorConfig;
  hitl?: HITLConfig;
  rate_limit?: RateLimitConfig;
  audit_sign?: AuditSignConfig;
}

export interface SettingsPatch {
  server?: ServerConfig;
  secrets?: SecretsConfig;
  observability?: ObservabilityConfig;
  security?: SecuritySettingsPatch;
}
