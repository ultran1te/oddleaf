export type ThemeMode = 'light' | 'dark';
export type ConsoleRole = 'viewer' | 'responder' | 'admin';
export type DateRangeKey = '15m' | '1h' | '6h' | '24h' | '7d';

export interface PermissionsMap {
  read: boolean;
  feedback: boolean;
  triggers: boolean;
  connectors: boolean;
  policy_write: boolean;
}

export interface MeResponse {
  operator: string;
  role: ConsoleRole;
  auth_mode: string;
  permissions: PermissionsMap;
}

export interface AnalyticsServiceRow {
  service: string;
  events: number;
  alerts: number;
  routes_learned: number;
  routes_baselined?: number;
  routes_learning?: number;
  actors: number;
  last_event_ts_ms?: number | null;
  unattributed_requests?: number;
}

export interface AnalyticsRouteRow {
  service: string;
  route_template: string;
  samples: number;
  p50_bytes: number;
  p90_bytes: number;
  p90_page?: number | null;
  baselined: boolean;
}

export interface AnalyticsTimeBucket {
  ts_ms: number;
  label: string;
  requests: number;
  alerts: number;
  errors?: number;
  errors_4xx?: number;
  errors_5xx?: number;
  resp_kb?: number;
  avg_latency_ms?: number;
  has_gap?: boolean;
}

export type OverviewState = 'first_run' | 'traffic_gap' | 'active_incident' | 'quiet';

export interface AnalyticsResponse {
  range?: DateRangeKey;
  overview_state?: OverviewState;
  last_event_ts_ms?: number | null;
  seconds_since_last_event?: number | null;
  unreviewed_alerts_count?: number;
  total_events_ingested: number;
  total_alerts: number;
  avg_process_ms: number;
  active_services: AnalyticsServiceRow[];
  identities: {
    total: number;
    veteran: number;
    established: number;
    probation: number;
    anonymous: number;
    flagged: number;
  };
  identity_coverage?: {
    authenticated_requests: number;
    unattributed_requests?: number;
    total_requests: number;
    pct: number;
    with_tenant_org: number;
  };
  routes_summary?: {
    total: number;
    baselined: number;
    learning: number;
  };
  routes_list?: AnalyticsRouteRow[];
  destinations_summary?: {
    total: number;
    enabled: number;
    last_accepted_ms: number | null;
    failing_count: number;
  };
  sliding_windows: {
    total_window_events: number;
    active_actors_in_window: number;
    window_sec: number;
    routes_learned: number;
  };
  time_series: AnalyticsTimeBucket[];
  calibration_health: {
    status: string;
    canaries_passing: number;
    canaries_total: number;
    services_calibrated: number;
  };
  setup_checklist: {
    has_traffic: boolean;
    has_connectors: boolean;
    has_triggers: boolean;
    has_policy_rules: boolean;
  };
}

export interface AlertDeliverySummary {
  status: 'accepted' | 'failed' | 'unmatched' | string;
  http_status?: number | null;
  connector_name?: string | null;
  ts_ms?: number | null;
  count?: number;
}

export interface AlertEvent {
  schema_version?: string;
  alert_id: string;
  timestamp_ms: number;
  service: string;
  actor_id: string;
  peer_cluster?: string | null;
  severity: 'low' | 'medium' | 'high' | 'critical';
  risk_score: number;
  confidence: number;
  categories: string[];
  summary: string;
  signals: Record<string, unknown>;
  sample_routes?: string[];
  recommended_hook_action: string;
  verdict?: string;
  jwt_role?: string | null;
  jwt_org_hash?: string | null;
  delivery_summary?: AlertDeliverySummary;
}

export interface EventsResponse {
  events: AlertEvent[];
  count: number;
  total_emitted: number;
}

export interface RoutingMismatch {
  field: string;
  label: string;
  required: string;
  actual: string;
}

export interface RoutingPreviewRule {
  trigger_id: string;
  trigger_name: string;
  enabled: boolean;
  matched: boolean;
  conditions_matched: boolean;
  has_destinations: boolean;
  target_mode?: 'internal_review' | 'resource_owner' | string;
  actor_tenant?: string | null;
  resource_owner_tenant?: string | null;
  selected_recipient_tenant?: string | null;
  source_id?: string | null;
  held_back_reason?: string | null;
  delivery_default?: string;
  connector_ids: string[];
  connector_names: string[];
  blocked_connectors?: Array<{
    connector_id: string;
    connector_name: string;
    reason: string;
    recipient_tenant?: string;
  }>;
  mismatches: RoutingMismatch[];
  result_label: string;
}

export interface RelatedRequestRow {
  resource_owner_tenant?: string | null;
  event_id: string;
  timestamp_ms: number;
  method: string;
  route_template: string;
  status_code: number;
  resp_bytes: number;
  latency_ms?: number;
  client_ip?: string;
  user_agent?: string;
  relation: 'this_alert' | 'earlier_alert' | 'later_alert' | 'after_alert' | 'before_alert' | string;
  linked_alert_id?: string | null;
  linked_alert_severity?: string | null;
}

export interface ComparableAlertItem {
  alert_id: string;
  timestamp_ms: number;
  severity: string;
  risk_score?: number;
  evidence_bits?: number;
  verdict?: string | null;
  cited_route_template?: string | null;
  cited_status_code?: number | null;
  cited_resp_bytes?: number | null;
  shared_categories: string[];
  added_categories: string[];
  removed_categories: string[];
  shared_context_flags?: string[];
  added_context_flags?: string[];
}

export interface AlertBurstSummary {
  total_requests: number;
  denied_count: number;
  errors_4xx: number;
  errors_5xx: number;
  total_resp_bytes: number;
  unique_routes: number;
  span_ms: number;
  before_count: number;
  after_count: number;
  dominant_route?: string | null;
}

export interface AlertContextResponse {
  owner_activity?: { owners: number; span_ms: number; previous: number[] } | null;
  alert: AlertEvent;
  snapshot_id?: string | null;
  cited_event_id?: string | null;
  exact_association?: boolean;
  trace_scope?: {
    service: string;
    tenant?: string | null;
    actor_id: string;
    route_template?: string | null;
  } | null;
  actor_context?: {
    tenant_org_hash?: string | null;
    actor_tenant?: string | null;
    resource_owner_tenant?: string | null;
    verified_role?: string | null;
    principal_id?: string | null;
    identity_decision?: IdentityDecisionSnapshot | null;
    trust_tier?: string | null;
  } | null;
  deliveries: DeliveryRecord[];
  routing_preview: {
    preview_only: boolean;
    nothing_sent: boolean;
    rules: RoutingPreviewRule[];
  };
  related_requests: {
    items: RelatedRequestRow[];
    total_related_count: number;
    reliable_association: boolean;
    burst_summary?: AlertBurstSummary | null;
  };
  comparable_alerts: ComparableAlertItem[];
}

export interface ActorSummary {
  service: string;
  actor_id: string;
  actor_type: string;
  peer_cluster?: string | null;
  total_events: number;
  baseline_events: number;
  window_events: number;
  risk_score: number;
  evidence_bits?: number;
  suspicion?: number;
  alert_count: number;
  seen_ips_count?: number;
  seen_ips?: string[];
  seen_uas_count?: number;
  seen_uas?: string[];
  linked_tokens_count?: number;
  regimes_count?: number;
  is_veteran?: boolean;
  freshly_provisioned?: boolean;
  probation_weight?: number;
  verified_principal_id?: string | null;
  principal_kind?: 'human' | 'workload' | 'unknown' | string | null;
  credential_ids?: string[];
  session_ids?: string[];
  heuristic_linked_tokens?: string[];
  last_verified_identity?: Record<string, unknown> | null;
  verified_role?: string | null;
  tenant_org_hash?: string | null;
  trust_tier?: string;
  verdict?: string | null;
  last_seen_ms?: number;
  top_routes?: string[];
}

export interface ActorsListResponse {
  actors: ActorSummary[];
  count: number;
}

export interface ProfileDetail {
  service: string;
  actor_id: string;
  actor_type: string;
  actor_type_label?: string;
  status?: string;
  trust_tier?: string;
  is_veteran?: boolean;
  is_low_trust?: boolean;
  verified_principal_id?: string | null;
  principal_kind?: 'human' | 'workload' | 'unknown' | string | null;
  credential_ids?: string[];
  session_ids?: string[];
  heuristic_linked_tokens?: string[];
  last_verified_identity?: Record<string, unknown> | null;
  verified_role?: string | null;
  tenant_org_hash?: string | null;
  verdict?: Record<string, unknown> | null;
  linked_tokens?: Array<Record<string, unknown> | string>;
  linked_tokens_count?: number;
  regimes?: Array<{ index?: number; label?: string; description?: string; count?: number; sample_count?: number; top_routes?: string[]; last_seen_ms?: number }>;
  regimes_count?: number;
  peer_cluster?: string | null;
  cluster_archetype?: string | null;
  first_seen_ms?: number;
  last_seen_ms?: number;
  total_events: number;
  baseline_events: number;
  window_events: number;
  alert_count: number;
  risk_score: number;
  seen_uas?: string[];
  normal_summary?: string | Record<string, unknown>;
  correlation_summary?: string | Record<string, unknown>;
  identity_context?: {
    baseline_ips?: Array<{ value?: string; ip?: string; count?: number } | string>;
    untrusted_ips?: Array<{ value?: string; ip?: string; count?: number } | string>;
    all_ips?: Array<{ value?: string; ip?: string; count?: number } | string>;
    baseline_subnets?: Array<{ value?: string; count?: number } | string>;
    baseline_ua_families?: Array<{ value?: string; count?: number } | string>;
    baseline_uas?: Array<{ value?: string; count?: number } | string>;
    untrusted_uas?: Array<{ value?: string; count?: number } | string>;
  };
  cadence_and_mix?: {
    baseline_median_iat_s?: number | null;
    baseline_mean_resp_bytes?: number;
    write_ratio?: number;
    error_4xx_rate?: number;
  };
  top_routes?: Array<{ route?: string; count?: number } | string>;
  idor_victims?: Array<{ owner_actor_id: string; foreign_ids_count: number; sample_routes?: string[] }>;
  idor_intruders?: Array<{ intruder_actor_id: string; foreign_ids_count: number; sample_routes?: string[] }>;
  recent_window?: Array<{
    timestamp_ms: number;
    method: string;
    route_template: string;
    status_code: number;
    resp_bytes: number;
    client_ip?: string;
    tags?: string[];
  }>;
  alerts?: AlertEvent[];
  recent_alerts?: AlertEvent[];
}

export interface CanaryResult {
  name?: string;
  bits?: number;
  evidence_bits?: number;
  passed?: boolean;
}

export interface RouteQuantileInfo {
  route?: string;
  route_template?: string;
  n?: number;
  bytes_n?: number;
  clean_n?: number;
  count?: number;
  p50_bytes?: number;
  bytes_p50?: number;
  p90_bytes?: number;
  bytes_p90?: number;
  p99_bytes?: number;
  bytes_p99?: number;
  mad?: number;
  log_mad?: number;
  bytes_mad_log?: number;
  p50_page?: number | null;
  page_p50?: number | null;
  p90_page?: number | null;
  page_p90?: number | null;
  baselined?: boolean;
}

export interface ServiceCalibration {
  status?: string;
  effective_emit_bits?: number;
  t_conformal?: number;
  t_conf?: number;
  base_emit_bits?: number;
  min_emit_bits?: number;
  max_emit_bits?: number;
  target_fpr_alpha?: number;
  canary_min_bits?: number;
  canary_pass_rate?: number;
  canaries?: CanaryResult[];
  clean_samples?: number;
  clean_n?: number;
  tracked_routes?: number;
  routes?: Record<string, RouteQuantileInfo> | RouteQuantileInfo[];
  top_routes?: RouteQuantileInfo[];
}

export type CalibrationMap = Record<string, ServiceCalibration>;

export interface TriggerWhen {
  service?: string;
  min_evidence_bits?: number;
  min_risk_score?: number;
  min_severity?: string;
  categories_any?: string[];
  has_tenant_org?: boolean;
  tenant_org_hash?: string;
  actor_tenant?: string;
  resource_owner_tenant?: string;
  target_mode?: 'internal_review' | 'resource_owner';
  verified_role?: string;
  route_prefix?: string;
}

export interface TriggerRecord {
  id: string;
  name: string;
  enabled: boolean;
  when: TriggerWhen;
  connector_ids: string[];
  action_hint?: string;
  description?: string;
  created_at_ms?: number;
  updated_at_ms?: number;
}

export interface TriggersListResponse {
  triggers: TriggerRecord[];
  count: number;
}

export interface TriggerDryRunResponse {
  matched_count: number;
  held_back_count?: number;
  total_evaluated: number;
  matched_alerts: Array<{
    alert_id: string;
    timestamp_ms?: number;
    service: string;
    actor_id?: string;
    severity: string;
    evidence_bits?: number;
    categories?: string[];
    summary?: string;
    target_mode?: string;
    selected_recipient_tenant?: string | null;
  }>;
}

export type ConnectorKind = 'webhook' | 'slack' | 'pagerduty' | 'ndjson';

export interface ConnectorRecord {
  id: string;
  name: string;
  kind: ConnectorKind;
  url: string;
  has_secret: boolean;
  secret_hint?: string;
  headers?: Record<string, string>;
  authorized_tenants?: string[];
  enabled: boolean;
  timeout_ms: number;
  delivery_ok?: number;
  delivery_err?: number;
  last_status_code?: number | null;
  created_at_ms?: number;
  updated_at_ms?: number;
}

export interface ConnectorsListResponse {
  connectors: ConnectorRecord[];
  count: number;
}

export interface ConnectorTestResponse {
  ok: boolean;
  status_code?: number | null;
  latency_ms?: number;
  signature_header?: string;
  delivery_id?: string;
  error?: string | null;
}

export interface DeliveryRecord {
  id: string;
  ts_ms: number;
  trigger_id?: string | null;
  trigger_name?: string | null;
  connector_id: string;
  connector_name: string;
  alert_id?: string | null;
  tenant_org_hash?: string | null;
  status: 'accepted' | 'failed' | 'test_accepted' | 'test_failed' | string;
  http_status?: number | null;
  latency_ms?: number | null;
  delivery_id?: string | null;
  error?: string | null;
  is_test?: boolean;
}

export interface DeliveriesResponse {
  deliveries: DeliveryRecord[];
  count: number;
  accepted_count: number;
  failed_count: number;
}

export interface AbacRule {
  id: string;
  name?: string;
  role?: string;
  require_trusted_cidr?: boolean;
  require_known_nat?: boolean;
  route_prefix?: string;
  max_cadence_rpm?: number;
  effect: string | Record<string, unknown>;
  effect_summary?: string;
  prior_bits?: number;
  prior_adjustment_bits?: number | null;
  enabled: boolean;
  description?: string;
  match?: Record<string, unknown>;
}

export type AllowedStaffContext = 'office_only' | 'familiar_client' | 'any_authenticated';

export interface IdentityStaffRule {
  id: string;
  name: string;
  source_id: string;
  service: string;
  namespace: string;
  role: string;
  allowed_context: AllowedStaffContext;
  require_auth_confirmed: boolean;
  enabled: boolean;
}

export interface PolicyRbacState {
  mode?: 'observe' | 'active' | 'enforce';
  trusted_cidrs: string[];
  known_nat_ips: string[];
  staff_roles: string[];
  identity_staff_rules?: IdentityStaffRule[];
  sensitive_routes: string[];
  connector_allowed_cidrs: string[];
  abac_rules: AbacRule[];
  console_roles: Record<string, unknown>;
  calibration?: Record<string, unknown>;
}

export interface PolicyEvaluateResponse {
  matched: boolean;
  matched_rule_id?: string | null;
  matched_rule_name?: string | null;
  ip_in_trusted_cidrs: boolean;
  is_staff_role: boolean;
  is_known_nat_ip: boolean;
  effect: string | Record<string, unknown>;
  effect_summary?: string;
  reason?: string;
}

export interface TelemetryLogItem {
  event_id: string;
  timestamp_ms: number;
  service: string;
  actor_id: string;
  actor_type?: string;
  client_ip?: string;
  method: string;
  route_template: string;
  status_code: number;
  resp_bytes: number;
  latency_ms: number;
  requested_page_size?: number | null;
  user_agent?: string;
  jwt_role?: string | null;
  jwt_org_hash?: string | null;
  verified_tenant?: string | null;
  resource_owner_tenant?: string | null;
  verified_role?: string | null;
  principal_id?: string | null;
  authentication_confirmed?: boolean;
  identity_source_id?: string | null;
  identity_reason_codes?: string[];
  evidence_bits?: number;
  adr003_frozen?: boolean;
  alert_id?: string | null;
}

export interface LogsListResponse {
  logs: TelemetryLogItem[];
  count: number;
  buffer_size: number;
}

export interface AuditEntry {
  seq: number;
  ts_ms: number;
  operator: string;
  operator_role: string;
  action: string;
  resource: string;
  diff?: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditListResponse {
  entries: AuditEntry[];
  count: number;
  head_hash: string | null;
}

export interface AuditVerifyResponse {
  valid: boolean;
  count: number;
  broken_seq: number | null;
  head_hash: string | null;
}

export interface FeedbackResponse {
  id: string;
  alert_id?: string | null;
  service: string;
  actor_id: string;
  verdict: string;
  note?: string;
  undone?: boolean;
  created_at_ms?: number;
  audit_seq?: number;
}

/* ==========================================================================
   TRACE ACTIVITY, REQUEST INSPECTOR, COVERAGE CAPTURED FIELDS & READ-ONLY MCP
   ========================================================================== */

export interface TraceCoverageGap {
  from: string;
  until: string;
  source_id?: string | null;
  service?: string | null;
  reason: string;
}

export interface TraceDailyBucket {
  date?: string;
  day?: string;
  total?: number;
  total_requests?: number;
  matching?: number;
  matching_requests?: number;
  clients?: number;
  alerts?: number;
  has_gap?: boolean;
  gap_reason?: string | null;
}

export interface TraceKeyMoment {
  id?: string;
  date?: string;
  day?: string;
  time: string;
  timestamp_ms?: number;
  kind:
    | 'new_client'
    | 'first_denied'
    | 'coverage_gap'
    | 'gap'
    | 'unalerted_2xx_on_alerted_route'
    | 'success_before_alert'
    | 'success_after_alert'
    | 'status_2xx'
    | 'alert'
    | 'alert_burst'
    | string;
  title: string;
  detail?: string;
  subtitle?: string;
  event_id?: string | null;
  alert_id?: string | null;
  client_ref?: string | null;
  severity?: string | null;
}

export interface TraceClientSummary {
  client_ref: string | null;
  network_ref?: string | null;
  label?: string;
  total_requests?: number;
  request_count?: number;
  first_seen: string;
  last_seen: string;
  export_attempts?: number;
  status_2xx?: number;
  status_2xx_count?: number;
  status_4xx?: number;
  status_4xx_count?: number;
}

export interface TraceRelatedToken {
  actor_id: string;
  client_ref?: string | null;
  request_count: number;
  overlap_window?: { from: string; until: string } | string | null;
  reason: string;
  counterevidence?: string;
  is_explicit_alias: false;
}

export interface TraceEventRow {
  resource_owner_tenant?: string | null;
  principal_id?: string | null;
  event_id: string;
  time: string;
  timestamp_ms?: number;
  actor_id: string;
  service: string;
  tenant?: string | null;
  client_ref?: string | null;
  network_ref?: string | null;
  method: string;
  route_template: string;
  status_code: number;
  origin_status?: number | null;
  resp_bytes: number;
  duration_ms?: number | null;
  alert_id?: string | null;
}

export interface TraceQueryRequest {
  service?: string;
  tenant?: string | null;
  actor_id?: string;
  alert_id?: string | null;
  from: string;
  until: string;
  route_template?: string | null;
  status_class?: string | null;
  client_ref?: string | null;
  after_event_id?: string | null;
  min_resp_bytes?: number | null;
  q?: string | null;
  include?: string[];
  limit?: number;
  cursor?: string | null;
  snapshot_id?: string | null;
}

export interface TraceQueryResponse {
  schema_version?: string;
  snapshot_id: string;
  as_of?: string;
  storage_mode: 'recent_only' | 'local_archive' | 'external_readonly' | string;
  available_from?: string | null;
  available_until?: string | null;
  context_total?: number;
  total_in_window?: number;
  matching_count: number;
  coverage: {
    state: 'complete' | 'partial' | 'recent_only' | string;
    available_from?: string | null;
    available_until?: string | null;
    gaps: TraceCoverageGap[];
  };
  daily?: TraceDailyBucket[];
  moments?: TraceKeyMoment[];
  clients?: TraceClientSummary[];
  related_tokens?: TraceRelatedToken[];
  items: TraceEventRow[];
  truncated?: boolean;
  next_cursor?: string | null;
  limits?: string[];
}

export interface TraceFieldSource {
  field: string;
  label: string;
  value: string | number | null;
  source_adapter?: string | null;
  source_field?: string | null;
  mapping_version?: string | null;
  trust?: string | null;
  transform?: string | null;
  availability: string;
}

export interface TraceRequestDetail {
  event_id: string;
  time: string;
  actor_id: string;
  service: string;
  tenant?: string | null;
  client_ref?: string | null;
  method: string;
  route_template: string;
  status_code: number;
  resp_bytes: number;
  alert_id?: string | null;
  schema_version?: string;
  snapshot_id?: string | null;
  source?: {
    adapter?: string | null;
    source_id?: string | null;
    mapping_version?: string | null;
    time_basis?: string | null;
    observed_at?: string | null;
  };
  transport?: {
    protocol?: string | null;
    tls_version?: string | null;
    network_ref?: string | null;
    client_basis?: string | null;
    trust?: string | null;
    ip_trust_basis?: string | null;
  };
  request?: {
    header_bytes?: number | null;
    body_bytes?: number | null;
    total_bytes?: number | null;
  };
  response?: {
    header_bytes?: number | null;
    body_bytes?: number | null;
    total_bytes?: number | null;
    bytes_basis?: string | null;
    origin_status?: number | null;
    response_flags?: string | null;
    retry_count?: number | null;
  };
  timing_ms?: {
    total?: number | null;
    first_downstream_byte?: number | null;
    upstream_connect?: number | null;
  };
  detection?: {
    association?: string | null;
    baseline_at_event?: {
      p50_bytes?: number;
      p90_bytes?: number;
      samples?: number;
    } | null;
  };
  identity?: {
    principal_id?: string | null;
    credential_id?: string | null;
    active_tenant?: string | null;
    resource_owner_tenant?: string | null;
    source_id?: string | null;
    source_kind?: IdentitySourceKind | string | null;
    decision?: IdentityDecisionSnapshot | null;
  };
  availability?: Record<string, string>;
  limits?: string[];
  field_sources?: TraceFieldSource[];
  context?: {
    previous_event?: TraceEventRow | null;
    next_event?: TraceEventRow | null;
    linked_alerts?: Array<{ alert_id: string; severity: string; time: string }>;
    baseline_at_event?: { p50_bytes?: number; p90_bytes?: number; samples?: number } | null;
    baseline_note?: string | null;
  };
}

export interface CoverageCapturedField {
  field: string;
  label: string;
  available_count: number;
  total_count: number;
  availability_pct: number;
  last_valid_value?: string | number | null;
  excluded_count?: number;
  parse_failure_count?: number;
  guidance?: string | null;
}

export interface CoverageSourceSummary {
  source_id: string;
  adapter?: string | null;
  services?: string[];
  storage_mode: string;
  available_from?: string | null;
  available_until?: string | null;
  disk_bytes?: number;
  max_bytes?: number;
  retention_days?: number;
  queue_dropped?: number;
  last_ingest_at?: string | null;
  gaps?: TraceCoverageGap[];
  captured_fields?: CoverageCapturedField[];
}

export interface CoverageSourcesResponse {
  storage_mode: string;
  disk_bytes?: number;
  max_bytes?: number;
  retention_days?: number;
  queue_dropped?: number;
  available_from?: string | null;
  available_until?: string | null;
  sources: CoverageSourceSummary[];
}

/* ==========================================================================
   ODDLEAF IDENTITY v1 — SOURCES, ROLLOUT, COVERAGE, EXPLAIN & DIAGNOSTICS
   ========================================================================== */

export type IdentitySourceKind =
  | 'oidc_jwt'
  | 'gateway_context'
  | 'app_middleware'
  | 'idp_directory'
  | 'traffic_only';

export type IdentitySourceMode = 'observe' | 'active' | 'disabled';

export type IdentityRangeKey = '1h' | '24h' | '7d' | '30d';

export interface IdentityRoleMappingConfig {
  namespace: string;
  pointer: string;
  scope_kind?: 'client' | 'realm' | string;
  allow?: Record<string, string>;
}

export interface IdentitySourceConfig {
  input?: string;
  verifier?: {
    type?: string;
    profile?: string;
    issuer?: string;
    audiences?: string[];
    calling_client?: string;
    algorithms?: string[];
    jwks_pin_origins?: string[];
    private_ca_ref?: string;
    egress_profile?: string;
    peerRef?: string;
    peer_ref?: string;
    adapter?: 'envoy' | 'nginx' | 'traefik' | 'caddy' | 'app_middleware' | string;
    binding?: 'same_record' | 'side_channel' | string;
    maxAge?: string;
  };
  mapping?: {
    subject?: string;
    namespace?: string;
    roles?: IdentityRoleMappingConfig[];
    activeTenant?: string;
    resourceTenant?: string;
  };
  key_trust_deadline_ms?: number | null;
  disable_reason?: string;
  file_path_hint?: string;
  support_cohort_routes?: string[];
  [key: string]: unknown;
}

export type IdentityCollectorReachability =
  | 'no_collector_bound'
  | 'collector_unchecked'
  | 'stale_revision'
  | 'keys_unreachable'
  | 'keys_reachable';

export interface IdentitySourceTestCheck {
  check: string;
  passed: boolean;
  detail: string;
}

export interface IdentitySourceTestResult {
  source_id: string;
  fixture: string;
  synthetic_watermark: boolean;
  network_io_performed: boolean;
  passed: boolean;
  tested_at_ms: number;
  checks: IdentitySourceTestCheck[];
  config_valid?: boolean;
  keys_checked_by_collector?: boolean;
  collector_bound_count?: number;
  collector_reachability?: IdentityCollectorReachability | string;
  status_message?: string;
  revision?: number;
}

export interface IdentityCollectorRolloutItem {
  collector_id: string;
  enabled: boolean;
  connected: boolean;
  last_seen_at: string | null;
  reported_revision: number | null;
  matches_active_revision: boolean;
}

export interface IdentityCollectorDriftItem {
  collector_id: string;
  reported_revision: number;
  expected_revision: number;
}

export interface IdentityRolloutDetail {
  active_revision: number;
  collectors_total: number;
  collectors_up_to_date: number;
  collectors_disconnected: number;
  rollout_drift: IdentityCollectorDriftItem[];
  collectors: IdentityCollectorRolloutItem[];
}

export interface IdentitySourceRecord {
  id: string;
  name: string;
  source_kind: IdentitySourceKind;
  services: string[];
  trust_domain: string;
  mode: IdentitySourceMode;
  enabled: boolean;
  managed_by: string;
  active_revision: number;
  config: IdentitySourceConfig;
  last_test?: IdentitySourceTestResult | null;
  disabled_at_ms?: number | null;
  created_at_ms: number;
  updated_at_ms: number;
  events_observed?: number;
  last_seen_bucket_at?: string | null;
  rollout_summary?: {
    active_revision: number;
    collectors_total: number;
    collectors_up_to_date: number;
    collectors_disconnected: number;
    drift_count: number;
  };
  status?: IdentitySourceStatusResponse;
}

export interface IdentitySourcesListResponse {
  service_filter?: string | null;
  sources: IdentitySourceRecord[];
  count: number;
}

export interface IdentitySourceStatusResponse {
  source_id: string;
  name: string;
  source_kind: IdentitySourceKind;
  services: string[];
  mode: IdentitySourceMode;
  enabled: boolean;
  active_revision: number;
  health_state:
    | 'healthy'
    | 'observing'
    | 'degraded'
    | 'mapping_drift'
    | 'trust_cutoff_exceeded'
    | 'no_traffic'
    | 'disabled'
    | string;
  disabled_at: string | null;
  key_trust_deadline: string | null;
  last_event_bucket_at: string | null;
  events_observed: number;
  statuses: Record<string, number>;
  failure_reasons_ranked: Array<{ reason_code: string; affected_requests: number }>;
  rollout: IdentityRolloutDetail;
  last_test?: IdentitySourceTestResult | null;
  keys_checked_by_collector?: boolean;
  collector_reachability?: IdentityCollectorReachability | string;
  verified_request_observed?: boolean;
}

export type IdentitySourceStatus = IdentitySourceStatusResponse;

export interface IdentitySourceRevision {
  source_id: string;
  revision: number;
  action: string;
  actor: string;
  mode: IdentitySourceMode | string;
  enabled: boolean;
  config: IdentitySourceConfig;
  diff: Record<string, unknown>;
  created_at_ms: number;
}

export interface IdentitySourceRevisionsResponse {
  source_id: string;
  revisions: IdentitySourceRevision[];
  count: number;
}

export interface IdentitySourcePreviewResponse {
  preview_only: boolean;
  source_id: string;
  current_revision: number;
  proposed_next_revision: number;
  diff: {
    mode: { before: string; after: string };
    services: { before: string[]; after: string[] };
    config_before: IdentitySourceConfig;
    config_after: IdentitySourceConfig;
  };
  collectors_affected: string[];
  downstream_staff_rules: IdentityStaffRule[];
  downstream_triggers_count: number;
  last_test?: IdentitySourceTestResult | null;
}

export interface IdentityCoverageBucket {
  bucket_ts_ms: number;
  service: string;
  source_id: string | null;
  status: string;
  reason_code: string;
  event_count: number;
}

export interface IdentityCoverageBySource {
  source_id: string | null;
  events: number;
  statuses: Record<string, number>;
  reason_codes: Record<string, number>;
  last_seen_bucket_ms: number;
}

export interface IdentityCoverageResponse {
  schema_version?: string;
  service_filter: string | null;
  source_id_filter: string | null;
  deduplicated_by_event: boolean;
  interval: {
    from_ms: number | null;
    until_ms: number | null;
    last_update_ms: number | null;
  };
  authentication_evidence: {
    numerator: number;
    denominator: number;
    pct: number | null;
    public_traffic_events: number;
    denied_attempts: number;
    total_events: number;
  };
  valid_access_tokens: {
    numerator: number;
    denominator: number;
    pct: number | null;
    expired: number;
    wrong_audience: number;
    unsupported_profile: number;
    unavailable_verification: number;
  };
  support_role_coverage: {
    status: 'Unknown' | 'measured' | string;
    display: string;
    numerator: number;
    denominator: number | null;
    pct: number | null;
    overall_role_presence: {
      numerator: number;
      denominator: number;
      pct: number | null;
    };
  };
  tenant_routing_readiness: {
    numerator: number;
    denominator: number;
    pct: number | null;
    held_back_count: number;
    held_back_reasons: Record<string, number>;
  };
  reason_counts: Record<string, number>;
  by_source: IdentityCoverageBySource[];
  buckets: IdentityCoverageBucket[];
  source_health: IdentitySourceStatusResponse[];
}

export interface IdentityRoleSourceEvidence {
  namespace?: string;
  pointer?: string;
  source_field?: string;
  scope_kind?: string;
  roles?: string[];
  status?: string;
  freshness_ms?: number | null;
  max_age_ms?: number | null;
  unmapped_count?: number;
}

export interface IdentityDecisionSnapshot {
  schema_version?: string;
  event_id?: string;
  service?: string;
  event_timestamp_ms?: number;
  resolved_at_ms?: number;
  origin: {
    collector_id: string;
    collector_authenticated: boolean;
    source_id: string | null;
    source_kind: IdentitySourceKind | string;
    trust_domain: string;
    mapping_revision: number | null;
    policy_revision: number | null;
    capture_time_ms?: number | null;
    verification_time_ms?: number | null;
  };
  principal: {
    principal_id: string | null;
    principal_kind: 'human' | 'workload' | 'unknown' | string;
    issuer_or_namespace: string | null;
    delegated_actor_id?: string | null;
    client_id?: string | null;
  };
  credential: {
    credential_id: string | null;
    session_id?: string | null;
    presented_kind?: string | null;
    rotated?: boolean;
  };
  role_evidence: {
    roles: string[];
    sources: IdentityRoleSourceEvidence[];
    status: string;
  };
  tenant_evidence: {
    issuer_directory?: string | null;
    memberships?: string[];
    active_tenant: string | null;
    active_tenant_source?: string | null;
    resource_owner_tenant: string | null;
    resource_owner_source?: string | null;
    status: string;
  };
  decision: {
    token_valid: boolean | null;
    authentication_confirmed: boolean;
    policy_eligible: boolean;
    staff_eligible: boolean;
    staff_rule_matched_id?: string | null;
    staff_rule_matched_name?: string | null;
    authority_used?: string | null;
    reason_codes: string[];
    earliest_expiry_ms?: number | null;
    policy_effect: string;
    is_historical_archive?: boolean;
  };
}

export interface IdentityEventExplainResponse {
  schema_version: string;
  event_id: string;
  service: string;
  time: string;
  timestamp_ms: number;
  route_template: string | null;
  method: string | null;
  status_code: number | null;
  origin: IdentityDecisionSnapshot['origin'];
  principal: IdentityDecisionSnapshot['principal'];
  credential: IdentityDecisionSnapshot['credential'];
  role_evidence: IdentityDecisionSnapshot['role_evidence'];
  tenant_evidence: IdentityDecisionSnapshot['tenant_evidence'];
  policy_decision: IdentityDecisionSnapshot['decision'];
  reason_codes: string[];
  linked_alert_id: string | null;
  delivery_decision: {
    default_mode: string;
    rules_evaluated: RoutingPreviewRule[];
    recorded_deliveries: DeliveryRecord[];
  };
}

export interface IdentityDiagnosticsBundle {
  schema_version: string;
  redacted: boolean;
  contains_secrets: boolean;
  contains_raw_events: boolean;
  generated_at: string;
  versions: Record<string, unknown>;
  checkpoint: Record<string, unknown>;
  policy_summary: Record<string, unknown>;
  coverage_summary: Record<string, unknown>;
  sources: Array<Record<string, unknown>>;
  collectors: Array<Record<string, unknown>>;
}

export interface IdentityCollectorRecord {
  collector_id: string;
  name: string;
  token_hint: string;
  peer_identity: string;
  allowed_source_ids: string[];
  allowed_services: string[];
  allowed_trust_domains: string[];
  reported_revisions: Record<string, number>;
  last_seen_ms: number | null;
  enabled: boolean;
}
