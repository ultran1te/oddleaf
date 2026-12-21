import yaml from 'js-yaml';
import type {
  IdentityCollectorReachability,
  IdentityDecisionSnapshot,
  IdentityRangeKey,
  IdentitySourceConfig,
  IdentitySourceKind,
  IdentitySourceMode,
  IdentitySourceRecord,
  IdentitySourceStatusResponse,
  IdentitySourceTestResult,
  TelemetryLogItem,
} from './types';
import type { IdentityPreviewSample } from '../components/IdentityRequestPreview';
import { formatUtcTime } from './format';

export const IDENTITY_RANGE_MS: Record<IdentityRangeKey, number> = {
  '1h': 60 * 60 * 1000,
  '24h': 24 * 60 * 60 * 1000,
  '7d': 7 * 24 * 60 * 60 * 1000,
  '30d': 30 * 24 * 60 * 60 * 1000,
};

export const IDENTITY_RANGE_LABELS: Record<IdentityRangeKey, string> = {
  '1h': 'Last 1 h',
  '24h': 'Last 24 h',
  '7d': 'Last 7 d',
  '30d': 'Last 30 d',
};

export function sourceKindEvidenceLabel(kind: IdentitySourceKind | string): string {
  switch (kind) {
    case 'gateway_context':
      return 'Gateway authenticated';
    case 'oidc_jwt':
      return 'Valid access token';
    case 'app_middleware':
      return 'Application authenticated';
    case 'idp_directory':
      return 'Directory metadata';
    case 'traffic_only':
      return 'Traffic observed only';
    default:
      return kind.replace(/_/g, ' ');
  }
}

export function sourceHealthBadge(
  src: IdentitySourceRecord,
  status?: IdentitySourceStatusResponse | null
): { label: string; color: string } {
  const hs = status?.health_state;
  const reasons = status?.failure_reasons_ranked ?? [];
  const hasRoleGap = reasons.some(
    (r) =>
      r.reason_code === 'missing_role_claim' ||
      r.reason_code === 'role_missing' ||
      r.reason_code === 'role_explicitly_empty'
  );
  if (!src.enabled || src.mode === 'disabled' || hs === 'disabled') {
    return { label: 'Disabled', color: 'var(--ink-muted)' };
  }
  if (hs === 'trust_cutoff_exceeded') {
    return { label: 'Keys expired', color: 'var(--coral)' };
  }
  if (hs === 'mapping_drift' || (src.rollout_summary?.drift_count ?? 0) > 0) {
    return { label: 'Mapping drift', color: 'var(--amber-ink)' };
  }
  if (hasRoleGap) {
    return { label: 'Role gap', color: 'var(--amber-ink)' };
  }
  if (hs === 'degraded') {
    return { label: 'Degraded', color: 'var(--coral)' };
  }
  if (hs === 'no_traffic' || (src.events_observed ?? 0) === 0) {
    return { label: src.mode === 'observe' ? 'Observing · no traffic' : 'No traffic', color: 'var(--ink-muted)' };
  }
  if (src.mode === 'observe' || hs === 'observing') {
    return { label: 'Observing', color: 'var(--plum)' };
  }
  return { label: 'Active', color: 'var(--green)' };
}

export function formatRelativeAge(isoOrMs: string | number | null | undefined): string {
  if (isoOrMs === null || isoOrMs === undefined || isoOrMs === '') return 'No traffic';
  const ms = typeof isoOrMs === 'number' ? isoOrMs : Date.parse(isoOrMs);
  if (Number.isNaN(ms) || ms <= 0) return 'No traffic';
  const diffS = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (diffS < 60) return `${Math.max(1, diffS)} s ago`;
  if (diffS < 3600) return `${Math.round(diffS / 60)} m ago`;
  if (diffS < 86400) return `${(diffS / 3600).toFixed(1)} h ago`;
  return `${Math.round(diffS / 86400)} d ago`;
}

export function serializeIdentitySourceYaml(src: {
  id?: string;
  name: string;
  source_kind: IdentitySourceKind;
  services: string[];
  mode: string;
  config: IdentitySourceConfig;
}): string {
  const cfg = src.config ?? {};
  const verifier = cfg.verifier ?? {};
  const mapping = cfg.mapping ?? {};
  const doc = {
    apiVersion: 'oddleaf.io/v1alpha1',
    kind: 'IdentitySource',
    metadata: {
      name: src.id || src.name || 'identity-source',
    },
    spec: {
      services: src.services.length > 0 ? src.services : ['orders-api'],
      input: cfg.input || (src.source_kind === 'oidc_jwt' ? 'in-memory-tap' : 'ingress-prod'),
      mode: src.mode || 'observe',
      verifier:
        src.source_kind === 'oidc_jwt'
          ? {
              type: 'oidc_jwt',
              profile: verifier.profile || 'keycloak_access_v1',
              issuer: verifier.issuer || 'https://login.example.com/realms/work',
              audiences: verifier.audiences?.length ? verifier.audiences : src.services,
              algorithms: verifier.algorithms?.length ? verifier.algorithms : ['RS256'],
              ...(verifier.jwks_pin_origins?.length ? { jwksPinOrigins: verifier.jwks_pin_origins } : {}),
              ...(verifier.private_ca_ref ? { privateCaRef: verifier.private_ca_ref } : {}),
            }
          : src.source_kind === 'traffic_only'
            ? { type: 'traffic_only' }
            : {
                type: src.source_kind,
                peerRef: verifier.peerRef || verifier.peer_ref || 'ingress-prod-mtls',
                binding: verifier.binding || 'same_record',
                maxAge: verifier.maxAge || '60s',
              },
      mapping: {
        subject: mapping.subject || (src.source_kind === 'oidc_jwt' ? '/sub' : '/principal/id'),
        ...(mapping.namespace ? { namespace: mapping.namespace } : {}),
        ...(mapping.roles?.length
          ? {
              roles: mapping.roles.map((r) => ({
                namespace: r.namespace,
                pointer: r.pointer,
                ...(r.scope_kind ? { scope: r.scope_kind } : {}),
                allow: r.allow ?? {},
              })),
            }
          : {}),
        ...(mapping.activeTenant ? { activeTenant: mapping.activeTenant } : {}),
        ...(mapping.resourceTenant ? { resourceTenant: mapping.resourceTenant } : {}),
      },
    },
  };
  return yaml.dump(doc, { lineWidth: 92, noRefs: true });
}

export interface RepairSpec {
  id: string;
  condition: string;
  copy: string;
  actionLabel: string;
  actionKind:
    | 'nginx_setup'
    | 'keycloak_settings'
    | 'client_scope'
    | 'test_collector'
    | 'inspect_rollout'
    | 'compare_evidence'
    | 'check_ingestion';
  guideTitle: string;
  guideSteps: string[];
  snippet?: string;
}

export function getRepairForReason(
  reasonCode: string,
  opts: {
    service?: string;
    rolePointer?: string;
    deadlineUtc?: string | null;
    upToDate?: number;
    totalCollectors?: number;
    driftedCollector?: string;
    driftedRev?: number;
    activeRev?: number;
  }
): RepairSpec {
  const svc = opts.service || 'orders-api';
  const rolePtr = opts.rolePointer || `/resource_access/${svc}/roles`;

  switch (reasonCode) {
    case 'traffic_only_no_identity':
    case 'legacy_unverified_projection':
      return {
        id: reasonCode,
        condition: 'Redacted logs only',
        copy: 'These logs show requests and status codes. Connect the app or gateway to identify accounts.',
        actionLabel: 'Show NGINX setup',
        actionKind: 'nginx_setup',
        guideTitle: 'NGINX auth_request_set + local collector bridge',
        guideSteps: [
          'Read only the upstream auth_request_set variables (never raw inbound $http_x_user headers).',
          'Clear auth variables on 401/403 or missing subrequest output.',
          'Emit only opaque principal ID, mapped roles, and tenant context over a permissioned local socket — never bearer tokens or cookies.',
        ],
        snippet: `location /api/ {\n  auth_request /_auth;\n  auth_request_set $oddleaf_principal $upstream_http_x_auth_principal;\n  auth_request_set $oddleaf_roles     $upstream_http_x_auth_roles;\n  auth_request_set $oddleaf_tenant    $upstream_http_x_auth_tenant;\n  # Forward sanitized metadata asynchronously to oddleaf-collector local socket\n  mirror /_oddleaf_emit;\n  proxy_pass http://${svc}_upstream;\n}`,
      };
    case 'audience_mismatch':
      return {
        id: reasonCode,
        condition: 'Wrong audience',
        copy: `This token doesn’t name ${svc} as a recipient. Check the audience mapper on the calling client.`,
        actionLabel: 'Check Keycloak settings',
        actionKind: 'keycloak_settings',
        guideTitle: `Add an Audience mapper for ${svc} in Keycloak`,
        guideSteps: [
          `In Keycloak Admin Console, open Clients → calling client (e.g. desk) → Client scopes → dedicated scope.`,
          `Add mapper → By configuration → Audience → Included Client Audience: ${svc}.`,
          'Enable "Add to access token" (keep ID token disabled). Never disable audience validation on Oddleaf.',
        ],
      };
    case 'missing_role_claim':
    case 'role_missing':
    case 'role_explicitly_empty':
      return {
        id: reasonCode,
        condition: 'Client roles missing',
        copy: `The token is valid. No roles arrived at ${rolePtr}. Staff rules stayed off.`,
        actionLabel: 'Check client scope',
        actionKind: 'client_scope',
        guideTitle: `Verify Keycloak client role scope at ${rolePtr}`,
        guideSteps: [
          `In Keycloak Admin Console, check Client scopes → roles → Mappers → client roles.`,
          `Confirm Token Claim Name maps into resource_access.${svc}.roles and "Add to access token" is ON.`,
          `Verify the user holds exact client role(s) under ${svc} (realm roles stay in a separate namespace).`,
        ],
      };
    case 'jwks_unavailable_within_grace':
    case 'jwks_trust_cutoff_exceeded':
      return {
        id: reasonCode,
        condition: 'Keys unreachable',
        copy: `Key refresh failed. Cached keys are usable until ${opts.deadlineUtc ? opts.deadlineUtc.slice(11, 16) + ' UTC' : 'the configured trust cutoff'}.`,
        actionLabel: 'Test from collector',
        actionKind: 'test_collector',
        guideTitle: 'Collector JWKS fetch & pinned egress check',
        guideSteps: [
          'Verify collector egress allows HTTPS to the pinned JWKS origin (no redirects or metadata IPs).',
          'If using an internal CA, mount the CA bundle via privateCaRef on the collector.',
          'At hard expiry, Oddleaf stops granting trust automatically while preserving safe base telemetry.',
        ],
      };
    case 'mapping_drift':
      return {
        id: reasonCode,
        condition: 'Mapping drift',
        copy: `${opts.upToDate ?? 0} of ${opts.totalCollectors ?? 0} collectors are using revision ${opts.activeRev ?? 1}.${opts.driftedCollector ? ` ${opts.driftedCollector} still uses ${opts.driftedRev}.` : ''}`,
        actionLabel: 'Inspect rollout',
        actionKind: 'inspect_rollout',
        guideTitle: 'Collector revision rollout drift',
        guideSteps: [
          'Confirm drifted collectors can pull revision updates and report acks via authenticated ingest.',
          'Mixed revisions fail safe — engine rejects unauthorized mapping scopes while preserving base telemetry.',
        ],
      };
    case 'tenant_conflict':
      return {
        id: reasonCode,
        condition: 'Tenant conflict',
        copy: 'Two sources disagree on the affected customer. The alert stayed internal.',
        actionLabel: 'Compare evidence',
        actionKind: 'compare_evidence',
        guideTitle: 'Conflicting resource owner tenant assertions',
        guideSteps: [
          'Oddleaf never picks the more privileged source or infers customer tenant from the actor’s home organization.',
          'Inspect affected requests to verify which authoritative backend emits resource_owner_tenant.',
        ],
      };
    case 'no_traffic':
      return {
        id: reasonCode,
        condition: 'No traffic',
        copy: 'No requests reached this collector in the last minute. Your mappings haven’t been tested.',
        actionLabel: 'Check ingestion',
        actionKind: 'check_ingestion',
        guideTitle: 'Verify collector ingestion & service binding',
        guideSteps: [
          `Confirm traffic for ${svc} is reaching POST /v1/ingest with the collector bearer token and X-Oddleaf-Collector-Id.`,
          'Use Step 3 ("Check a request") or run `oddleaf-collector identity watch` to verify the first event.',
        ],
      };
    default:
      return {
        id: reasonCode,
        condition: reasonCode.replace(/_/g, ' '),
        copy: `Requests reported "${reasonCode.replace(/_/g, ' ')}". Review source configuration and collector checks.`,
        actionLabel: 'Test from collector',
        actionKind: 'test_collector',
        guideTitle: `Diagnose ${reasonCode}`,
        guideSteps: [
          'Run the bounded collector self-test to verify issuer, audience, peerRef, and JSON Pointer syntax.',
          'Inspect affected requests in Coverage → Recent requests.',
        ],
      };
  }
}

export interface AdapterSnippet {
  id: 'envoy' | 'nginx' | 'traefik' | 'caddy' | 'app_middleware';
  label: string;
  whereItGoes: string;
  howToCheck: string;
  howToUndo: string;
  diffSnippet: string;
}

export function getAdapterSnippets(service: string, peerRef: string): AdapterSnippet[] {
  const svc = service || 'orders-api';
  const peer = peerRef || `${svc}-ingress-mtls`;
  return [
    {
      id: 'envoy',
      label: 'Envoy',
      whereItGoes: 'Envoy HTTP connection manager (existing jwt_authn filter + sanitized ALS / local bridge)',
      howToCheck: `oddleaf-collector identity watch --source ${svc}-edge --service ${svc} --duration 60s`,
      howToUndo: 'Remove the oddleaf_identity_bridge filter metadata export and reload Envoy; HTTP traffic is unaffected.',
      diffSnippet: `+ # Envoy dynamic_metadata export (secret-free: ZERO Authorization/Cookie headers!)\n+ typed_filter_metadata:\n+   io.oddleaf.identity.v1:\n+     peer_ref: ${peer}\n+     service: ${svc}\n+     subject_from_jwt_filter: envoy.filters.http.jwt_authn.verified_payload.sub\n+     roles_pointer: /resource_access/${svc}/roles`,
    },
    {
      id: 'nginx',
      label: 'NGINX',
      whereItGoes: `NGINX server block for ${svc} (requires ngx_http_auth_request_module)`,
      howToCheck: 'nginx -t && systemctl reload nginx && oddleaf-collector identity doctor --file identity.yaml',
      howToUndo: 'Remove the mirror /_oddleaf_emit directive and reload NGINX; upstream requests are unchanged.',
      diffSnippet: `+ location /api/ {\n+   auth_request /_auth;\n+   auth_request_set $oddleaf_principal $upstream_http_x_auth_principal;\n+   auth_request_set $oddleaf_roles     $upstream_http_x_auth_roles;\n+   auth_request_set $oddleaf_tenant    $upstream_http_x_auth_tenant;\n+   # Never read inbound $http_x_user! Emit over local socket only.\n+   mirror /_oddleaf_emit;\n+   proxy_pass http://${svc}_upstream;\n+ }`,
    },
    {
      id: 'traefik',
      label: 'Traefik',
      whereItGoes: `Traefik dynamic configuration for ${svc} (after existing ForwardAuth middleware)`,
      howToCheck: `oddleaf-collector identity doctor --file identity.yaml --json`,
      howToUndo: 'Detach the oddleaf-emit middleware from the router; ForwardAuth and backend routing remain unchanged.',
      diffSnippet: `+ http:\n+   middlewares:\n+     oddleaf-identity-context:\n+       forwardAuth:\n+         # Runs strictly after auth middleware; clears missing headers\n+         authResponseHeaders:\n+           - X-Auth-Principal\n+           - X-Auth-Roles\n+           - X-Auth-Active-Tenant`,
    },
    {
      id: 'caddy',
      label: 'Caddy',
      whereItGoes: `Caddyfile site block for ${svc} (inside existing forward_auth handler)`,
      howToCheck: 'caddy validate --config Caddyfile && oddleaf-collector identity watch --duration 60s',
      howToUndo: 'Remove the oddleaf_emit log/socket handler from Caddyfile and reload Caddy.',
      diffSnippet: `+ forward_auth auth-svc:9000 {\n+   uri /verify\n+   copy_headers X-Auth-Principal X-Auth-Roles X-Auth-Tenant\n+   # Missing auth headers are stripped before reaching the local emitter\n+ }`,
    },
    {
      id: 'app_middleware',
      label: 'App middleware (Go / TS)',
      whereItGoes: `Server-side auth middleware in ${svc} (after session/API-key auth; NEVER in browser code!)`,
      howToCheck: `oddleaf-collector identity test --file identity.yaml --fixture app_middleware`,
      howToUndo: 'Disable ODDLEAF_EMITTER_SOCKET env var or remove middleware hook; app auth decisions stay unchanged.',
      diffSnippet: `// TypeScript server middleware (async, bounded, failure-isolated — zero secrets emitted)\noddleafEmitter.emitContext({\n  service: '${svc}',\n  peerRef: '${peer}',\n  principal: { id: req.session.accountId, kind: 'human', namespace: '${svc}-app' },\n  roles: req.auth.clientRoles, // exact server-resolved roles\n  activeTenant: req.session.orgId,\n  resourceOwnerTenant: req.resource?.ownerOrgId,\n});`,
    },
  ];
}

export function buildPreviewFromLogRow(
  row: TelemetryLogItem,
  opts?: {
    sourceId?: string;
    sourceKind?: IdentitySourceKind;
    sourceMode?: 'observe' | 'active' | 'disabled';
    sampleNote?: string;
    proposedNote?: string;
  }
): IdentityPreviewSample {
  const authConfirmed = Boolean(row.authentication_confirmed);
  const srcKind = opts?.sourceKind ?? (authConfirmed ? 'gateway_context' : 'traffic_only');
  const hasVerifiedPrincipal = Boolean(row.principal_id);
  const sampleKind: 'verified' | 'observed' =
    authConfirmed || hasVerifiedPrincipal ? 'verified' : 'observed';

  const decision: IdentityDecisionSnapshot = {
    schema_version: 'oddleaf.identity.v1',
    event_id: row.event_id,
    service: row.service,
    event_timestamp_ms: row.timestamp_ms,
    origin: {
      collector_id: row.identity_source_id ? 'collector-live' : '',
      collector_authenticated: authConfirmed || Boolean(row.identity_source_id),
      source_id: row.identity_source_id ?? opts?.sourceId ?? null,
      source_kind: srcKind,
      trust_domain: 'default',
      mapping_revision: 1,
      policy_revision: null,
      verification_time_ms: row.timestamp_ms,
    },
    principal: {
      principal_id: row.principal_id ?? null,
      principal_kind: row.principal_id?.startsWith('wkl_')
        ? 'workload'
        : row.principal_id?.startsWith('usr_')
          ? 'human'
          : 'unknown',
      issuer_or_namespace: row.service,
    },
    credential: {
      credential_id: row.actor_id,
      presented_kind: row.actor_type ?? 'credential',
    },
    role_evidence: {
      roles: row.verified_role ? [row.verified_role] : [],
      sources: row.verified_role
        ? [{ namespace: row.service, scope_kind: 'client', roles: [row.verified_role], status: 'present' }]
        : [],
      status: row.verified_role ? 'present' : 'missing',
    },
    tenant_evidence: {
      active_tenant: row.verified_tenant ?? null,
      active_tenant_source: row.verified_tenant ? 'application_session' : null,
      resource_owner_tenant: row.resource_owner_tenant ?? null,
      resource_owner_source: row.resource_owner_tenant ? `${row.service}_backend` : null,
      status: row.verified_tenant || row.resource_owner_tenant ? 'present' : 'missing',
    },
    decision: {
      token_valid: srcKind === 'oidc_jwt' ? Boolean(row.principal_id) : null,
      authentication_confirmed: authConfirmed,
      policy_eligible: authConfirmed,
      staff_eligible: false,
      reason_codes:
        row.identity_reason_codes && row.identity_reason_codes.length > 0
          ? row.identity_reason_codes
          : authConfirmed
            ? ['verified_gateway_context']
            : ['traffic_only_no_identity'],
      policy_effect: opts?.sourceMode === 'observe' ? 'observe_only' : 'no_policy_grant',
    },
  };

  return {
    event_id: row.event_id,
    service: row.service,
    method: row.method,
    route_template: row.route_template,
    timestamp_ms: row.timestamp_ms,
    status_code: row.status_code,
    sample_kind: sampleKind,
    sample_note: opts?.sampleNote,
    source_mode: opts?.sourceMode,
    proposed_effect_note: opts?.proposedNote,
    decision,
  };
}

export function buildSyntheticPreviewSample(opts: {
  service: string;
  sourceId: string;
  sourceKind: IdentitySourceKind;
  route: string;
  roleNamespace: string;
  roleName: string;
  rolePointer: string;
  mode: 'observe' | 'active' | 'disabled';
  hasActiveTenant: boolean;
  hasResourceOwner: boolean;
  testPassed?: boolean | null;
}): IdentityPreviewSample {
  const svc = opts.service || 'orders-api';
  const now = Date.now();
  const isTokenOnly = opts.sourceKind === 'oidc_jwt';
  const isTrafficOnly = opts.sourceKind === 'traffic_only';
  const confirmed = !isTokenOnly && !isTrafficOnly;
  const decision: IdentityDecisionSnapshot = {
    schema_version: 'oddleaf.identity.v1',
    service: svc,
    event_timestamp_ms: now,
    origin: {
      collector_id: isTrafficOnly ? '' : 'collector-fixture',
      collector_authenticated: !isTrafficOnly,
      source_id: opts.sourceId || `${svc}-${opts.sourceKind}`,
      source_kind: opts.sourceKind,
      trust_domain: 'default',
      mapping_revision: 1,
      policy_revision: null,
      verification_time_ms: now,
    },
    principal: {
      principal_id: isTrafficOnly ? null : 'usr_70bf91e04c2a12c',
      principal_kind: isTrafficOnly ? 'unknown' : 'human',
      issuer_or_namespace: isTokenOnly ? 'keycloak_access_v1' : `${svc}-app`,
    },
    credential: {
      credential_id: isTrafficOnly ? 'anon_8f1c9a02' : 'tok_112b8e90f45a80',
      presented_kind: isTokenOnly ? 'bearer_access_token' : isTrafficOnly ? 'none' : 'session_credential',
      rotated: confirmed,
    },
    role_evidence: {
      roles: !isTrafficOnly && opts.roleName ? [opts.roleName] : [],
      sources:
        !isTrafficOnly && opts.roleName
          ? [
              {
                namespace: opts.roleNamespace || svc,
                pointer: opts.rolePointer || `/resource_access/${svc}/roles`,
                scope_kind: 'client',
                roles: [opts.roleName],
                status: 'present',
              },
            ]
          : [],
      status: !isTrafficOnly && opts.roleName ? 'present' : 'missing',
    },
    tenant_evidence: {
      active_tenant: !isTrafficOnly && opts.hasActiveTenant ? 'org_018e4d12a97c20' : null,
      active_tenant_source: !isTrafficOnly && opts.hasActiveTenant ? 'application_session' : null,
      resource_owner_tenant: !isTrafficOnly && opts.hasResourceOwner ? 'org_039f81c3e24121' : null,
      resource_owner_source: !isTrafficOnly && opts.hasResourceOwner ? `${svc}_backend` : null,
      status:
        !isTrafficOnly && (opts.hasActiveTenant || opts.hasResourceOwner) ? 'present' : 'missing',
    },
    decision: {
      token_valid: isTokenOnly ? true : null,
      authentication_confirmed: confirmed,
      policy_eligible: confirmed,
      staff_eligible: false,
      reason_codes: isTrafficOnly
        ? ['traffic_only_no_identity']
        : isTokenOnly
          ? ['verified_oidc_access_token', 'token_only_app_identity_unconfirmed']
          : ['verified_gateway_context'],
      policy_effect: opts.mode === 'observe' ? 'observe_only' : 'no_policy_grant',
    },
  };

  return {
    service: svc,
    method: 'GET',
    route_template: opts.route || '/customers/{id}/invoices',
    timestamp_ms: now,
    status_code: 200,
    sample_kind: isTrafficOnly ? 'observed' : 'synthetic',
    sample_note:
      opts.testPassed === true
        ? 'Synthetic config preview (no network I/O, no live request) · isolated from alerts, baselines & delivery'
        : opts.testPassed === false
          ? 'Synthetic config preview (checks need attention) · isolated from alerts, baselines & delivery'
          : isTrafficOnly
            ? 'Traffic metadata preview · connect gateway or app to verify accounts'
            : 'Proposed mapping preview · run configuration check or watch live traffic',
    source_mode: opts.mode,
    proposed_effect_note:
      opts.mode === 'observe'
        ? 'Start observing records verified provenance without changing alert suppression.'
        : 'Active mode makes verified roles eligible only for explicitly enabled Expected behavior rules.',
    decision,
  };
}

export type VerificationPillTone = 'green' | 'amber' | 'coral' | 'plum' | 'muted';

export interface DerivedVerificationPill {
  label: string;
  detail: string;
  tone: VerificationPillTone;
  actionHint?: string;
}

export interface IdentityVerificationStateInput {
  sourceId?: string | null;
  sourceKind: IdentitySourceKind | string;
  mode: IdentitySourceMode | string;
  enabled?: boolean;
  activeRevision?: number;
  testResult?: IdentitySourceTestResult | null;
  sourceStatus?: IdentitySourceStatusResponse | null;
  matchedCollectorsCount?: number;
  watchedEvent?: TelemetryLogItem | null;
}

export interface DerivedIdentityVerificationStates {
  testHeadline: string;
  testHeadlineTone: VerificationPillTone;
  keysVerifiedByCollector: boolean;
  configValid: boolean | null;
  collectorBoundCount: number | null;
  verifiedRequestObserved: boolean;
  keyDiscovery: DerivedVerificationPill;
  verifiedRequest: DerivedVerificationPill;
  policyUse: DerivedVerificationPill;
}

/**
 * Derive truthful verification states for both the Integration Wizard and the Status drill-down.
 *
 * CRITICAL INVARIANT: Never report "Signing keys reachable" unless BOTH network I/O occurred
 * (never from a synthetic engine-only check where `network_io_performed === false`) AND real
 * collector verification tied to THIS `sourceId` and `activeRevision` confirms
 * `keys_checked_by_collector === true && collector_reachability === 'keys_reachable'`.
 */
export function deriveIdentityVerificationStates(
  input: IdentityVerificationStateInput
): DerivedIdentityVerificationStates {
  const {
    sourceId,
    sourceKind,
    mode,
    enabled = true,
    activeRevision,
    testResult,
    sourceStatus,
    matchedCollectorsCount,
    watchedEvent,
  } = input;

  const effectiveTest =
    testResult && (!sourceId || testResult.source_id === sourceId) ? testResult : null;
  const statusMatchesSource = Boolean(
    sourceStatus && (!sourceId || sourceStatus.source_id === sourceId)
  );
  const rev =
    (activeRevision && activeRevision > 0 ? activeRevision : null) ??
    (statusMatchesSource ? sourceStatus?.active_revision : null) ??
    effectiveTest?.revision ??
    1;
  const statusMatchesRevision = Boolean(
    statusMatchesSource && sourceStatus && sourceStatus.active_revision === rev
  );
  const testMatchesRevision = Boolean(
    effectiveTest && (effectiveTest.revision == null || effectiveTest.revision === rev)
  );

  // Structural config validity (independent of whether a collector is bound yet)
  const structuralChecks = (effectiveTest?.checks ?? []).filter(
    (c) => c.check !== 'authenticated_collector_binding'
  );
  const configValid: boolean | null =
    effectiveTest == null
      ? null
      : typeof effectiveTest.config_valid === 'boolean'
        ? effectiveTest.config_valid
        : structuralChecks.length > 0
          ? structuralChecks.every((c) => c.passed)
          : effectiveTest.passed;

  // Collector binding count scoped to this source
  const collectorBindingCheck = (effectiveTest?.checks ?? []).find(
    (c) => c.check === 'authenticated_collector_binding'
  );
  const boundFromTest =
    effectiveTest == null
      ? null
      : typeof effectiveTest.collector_bound_count === 'number'
        ? effectiveTest.collector_bound_count
        : collectorBindingCheck
          ? collectorBindingCheck.passed
            ? 1
            : 0
          : null;
  const boundFromStatus = statusMatchesSource
    ? (sourceStatus?.rollout?.collectors_total ?? null)
    : null;
  const collectorBoundCount =
    boundFromStatus !== null
      ? boundFromStatus
      : boundFromTest !== null
        ? boundFromTest
        : typeof matchedCollectorsCount === 'number'
          ? matchedCollectorsCount
          : null;

  // Verified live request observation (NEVER satisfied by synthetic /test!)
  const statusBuckets = statusMatchesSource ? sourceStatus?.statuses ?? {} : {};
  const verifiedBucketCount =
    (statusBuckets.authenticated ?? 0) +
    (statusBuckets.verified ?? 0) +
    (statusBuckets.token_valid_unconfirmed ?? 0);
  const watchedEventVerified = Boolean(
    watchedEvent && (watchedEvent.authentication_confirmed || watchedEvent.principal_id)
  );
  const verifiedRequestObserved =
    watchedEventVerified ||
    Boolean(
      statusMatchesSource &&
        (typeof sourceStatus?.verified_request_observed === 'boolean'
          ? sourceStatus.verified_request_observed
          : verifiedBucketCount > 0)
    );

  // Live collector reachability & failure signals
  const hasJwksFailure = Boolean(
    statusMatchesSource &&
      (sourceStatus?.health_state === 'trust_cutoff_exceeded' ||
        (sourceStatus?.failure_reasons_ranked ?? []).some(
          (r) =>
            r.reason_code === 'jwks_unavailable_within_grace' ||
            r.reason_code === 'jwks_trust_cutoff_exceeded'
        ))
  );
  const hasStaleRollout = Boolean(
    statusMatchesSource &&
      ((sourceStatus?.rollout?.rollout_drift?.length ?? 0) > 0 &&
        (sourceStatus?.rollout?.collectors_up_to_date ?? 0) === 0)
  );

  // Strict real-collector key verification gate
  const testProvesKeys = Boolean(
    effectiveTest &&
      effectiveTest.network_io_performed !== false &&
      effectiveTest.keys_checked_by_collector === true &&
      effectiveTest.collector_reachability === 'keys_reachable' &&
      testMatchesRevision &&
      configValid !== false
  );
  const statusProvesKeys = Boolean(
    statusMatchesRevision &&
      sourceStatus?.keys_checked_by_collector === true &&
      sourceStatus?.collector_reachability === 'keys_reachable' &&
      (sourceStatus?.rollout?.collectors_up_to_date ?? 0) > 0 &&
      !hasJwksFailure &&
      configValid !== false
  );
  const keysVerifiedByCollector = testProvesKeys || statusProvesKeys;

  const statusReach: IdentityCollectorReachability | string | undefined = statusMatchesRevision
    ? sourceStatus?.collector_reachability
    : undefined;
  const testReach: IdentityCollectorReachability | string | undefined = testMatchesRevision
    ? effectiveTest?.collector_reachability
    : undefined;
  const effectiveReach = statusReach || testReach;

  // 1. Exact truthful /test verdict headline & screen-reader announcement
  let testHeadline = 'Not checked yet.';
  let testHeadlineTone: VerificationPillTone = 'muted';
  if (effectiveTest) {
    if (effectiveTest.network_io_performed === false) {
      if (configValid === false) {
        testHeadline = 'Configuration needs attention before a collector can check keys.';
        testHeadlineTone = 'coral';
      } else {
        testHeadline =
          effectiveTest.status_message &&
          !/signing keys reachable/i.test(effectiveTest.status_message)
            ? effectiveTest.status_message
            : 'Configuration valid. No collector has checked these keys yet.';
        testHeadlineTone = 'amber';
      }
    } else if (testProvesKeys) {
      testHeadline = verifiedRequestObserved
        ? 'Signing keys reachable.'
        : 'Signing keys reachable. Waiting for a request.';
      testHeadlineTone = 'green';
    } else if (effectiveTest.collector_reachability === 'keys_unreachable') {
      testHeadline = 'Collector could not reach signing keys.';
      testHeadlineTone = 'coral';
    } else if (configValid === false) {
      testHeadline = 'Configuration needs attention before a collector can check keys.';
      testHeadlineTone = 'coral';
    } else {
      testHeadline =
        effectiveTest.status_message &&
        !/signing keys reachable/i.test(effectiveTest.status_message)
          ? effectiveTest.status_message
          : 'Configuration valid. No collector has checked these keys yet.';
      testHeadlineTone = 'amber';
    }
  }

  // 2. Pill 1: Key discovery / Collector check
  let keyDiscovery: DerivedVerificationPill;
  if (sourceKind === 'traffic_only') {
    keyDiscovery = {
      label: 'Not applicable',
      detail: 'Redacted access logs record traffic only — no signing keys or auth assertions.',
      tone: 'muted',
    };
  } else if (configValid === false) {
    keyDiscovery = {
      label: 'Configuration invalid',
      detail: 'Configuration needs attention before a collector can check keys.',
      tone: 'coral',
    };
  } else if (effectiveReach === 'keys_unreachable' || hasJwksFailure) {
    keyDiscovery = {
      label: 'Keys unreachable',
      detail: 'Collector could not reach signing keys.',
      tone: 'coral',
      actionHint: 'Verify collector HTTPS egress / private CA and run oddleaf-collector identity doctor --file identity.yaml',
    };
  } else if (effectiveReach === 'no_collector_bound' || collectorBoundCount === 0) {
    keyDiscovery = {
      label: 'No collector bound',
      detail: 'No registered authenticated collector is bound to this source.',
      tone: 'amber',
      actionHint: 'Register an authenticated collector for this source and run oddleaf-collector identity doctor --file identity.yaml',
    };
  } else if (effectiveReach === 'stale_revision' || hasStaleRollout) {
    keyDiscovery = {
      label: 'Collector on older revision',
      detail: `Collector on older revision — apply/reload to check rev ${rev}.`,
      tone: 'amber',
    };
  } else if (keysVerifiedByCollector) {
    keyDiscovery = verifiedRequestObserved
      ? {
          label: 'Signing keys reachable',
          detail: `Verified by bound collector on rev ${rev}.`,
          tone: 'green',
        }
      : {
          label: 'Signing keys reachable · No traffic observed yet',
          detail: `Verified by bound collector on rev ${rev}. Waiting for live traffic.`,
          tone: 'green',
        };
  } else if (
    effectiveReach === 'collector_unchecked' ||
    effectiveTest?.network_io_performed === false
  ) {
    keyDiscovery = {
      label: 'Collector unchecked',
      detail: 'Configuration valid. No collector has checked these keys yet.',
      tone: 'amber',
      actionHint: 'Run oddleaf-collector identity doctor --file identity.yaml on a bound collector to verify key reachability.',
    };
  } else {
    keyDiscovery = {
      label: 'Not checked yet',
      detail: 'No collector has checked these keys yet.',
      tone: 'muted',
      actionHint: 'Run Check configuration here, then run oddleaf-collector identity doctor --file identity.yaml on a bound collector.',
    };
  }

  // 3. Pill 2: Verified request
  const verifiedRequest: DerivedVerificationPill = verifiedRequestObserved
    ? {
        label: 'Verified request observed',
        detail: watchedEventVerified && watchedEvent
          ? `${watchedEvent.method} ${watchedEvent.route_template} at ${formatUtcTime(watchedEvent.timestamp_ms)} UTC`
          : statusMatchesSource && sourceStatus?.last_event_bucket_at
            ? `Last observed ${formatRelativeAge(sourceStatus.last_event_bucket_at)} (${sourceStatus.events_observed.toLocaleString()} events)`
            : 'Live verified evidence received.',
        tone: 'green',
      }
    : {
        label: 'No verified request observed yet',
        detail: effectiveTest?.synthetic_watermark
          ? 'Engine configuration check is synthetic only — awaiting first live request.'
          : 'Waiting for live verified traffic from a bound collector.',
        tone: 'muted',
      };

  // 4. Pill 3: Policy use
  const policyUse: DerivedVerificationPill =
    !enabled || mode === 'disabled'
      ? {
          label: 'Disabled (policy off)',
          detail: 'Live eligibility revoked; historical provenance preserved.',
          tone: 'muted',
        }
      : mode === 'active'
        ? {
            label: 'Active (source-bound staff rules)',
            detail: 'Verified roles are eligible only for explicitly enabled Expected behavior rules.',
            tone: 'green',
          }
        : {
            label: 'Observing only (staff exceptions off)',
            detail: 'Records provenance without suppressing alerts or changing delivery.',
            tone: 'plum',
          };

  return {
    testHeadline,
    testHeadlineTone,
    keysVerifiedByCollector,
    configValid,
    collectorBoundCount,
    verifiedRequestObserved,
    keyDiscovery,
    verifiedRequest,
    policyUse,
  };
}
