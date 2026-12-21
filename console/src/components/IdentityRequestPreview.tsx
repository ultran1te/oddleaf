import { sampleName } from '../lib/display';
import React, { useCallback, useEffect, useState } from 'react';
import { apiGet } from '../lib/api';
import { formatUtcTime } from '../lib/format';
import type {
  IdentityDecisionSnapshot,
  IdentityEventExplainResponse,
  RoutingPreviewRule,
} from '../lib/types';
import { ArrowRightIcon, ChevronDownIcon, ChevronRightIcon } from './Icons';

export interface IdentityPreviewSample {
  event_id?: string | null;
  service: string;
  method: string;
  route_template: string;
  timestamp_ms: number;
  status_code: number;
  sample_kind?: 'verified' | 'observed' | 'synthetic';
  sample_note?: string;
  /** Optional observe-mode override when previewing a draft source */
  source_mode?: 'observe' | 'active' | 'disabled';
  /** Optional policy context note such as "New device and network" */
  policy_context_note?: string | null;
  /** Optional proposed configuration delta shown inside the Explain decision disclosure */
  proposed_effect_note?: string | null;
  decision: IdentityDecisionSnapshot;
  delivery_rules?: RoutingPreviewRule[];
}

interface IdentityRequestPreviewProps {
  /** Directly supplied decision or wizard sample */
  sample?: IdentityPreviewSample | null;
  /** Live `/v1/identity/events/{event_id}/explain` payload if already fetched */
  explain?: IdentityEventExplainResponse | null;
  /** Optional event ID to fetch `/v1/identity/events/{event_id}/explain` lazily on Explain click or autoFetch */
  eventId?: string | null;
  /** Automatically fetch `/v1/identity/events/{event_id}/explain` on mount when `explain` is absent */
  autoFetchExplain?: boolean;
  compact?: boolean;
  onViewTrace?: () => void;
  onViewSource?: (sourceId: string) => void;
}

function truncateId(val: string | null | undefined, head = 8, tail = 4): string {
  if (!val) return '—';
  const s = val.trim();
  if (s.length <= head + tail + 2) return s;
  return `${s.slice(0, head)}…${s.slice(-tail)}`;
}

function humanizeReasonCode(code: string): string {
  const map: Record<string, string> = {
    verified_gateway_context: 'Verified at authenticated gateway',
    verified_oidc_access_token: 'Verified OIDC access token',
    verified_app_middleware: 'Verified application middleware assertion',
    token_only_app_identity_unconfirmed: 'Valid token presented; application identity unconfirmed',
    traffic_only_no_identity: 'Traffic metadata only — no verified identity source',
    legacy_unverified_projection: 'Legacy unverified projection — ignored for policy and delivery',
    audience_mismatch: 'Token audience does not match this API service',
    issuer_mismatch: 'Token issuer does not match configured realm',
    unconfigured_issuer: 'Token issuer is not configured for this service',
    missing_role_claim: 'Configured role claim absent at event time',
    role_missing: 'Configured role claim absent at event time',
    role_explicitly_empty: 'Role set explicitly empty at event time',
    role_type_or_overflow_invalid: 'Role claim had invalid type or exceeded safety bounds',
    role_source_disabled: 'Identity source disabled on engine',
    role_stale_or_expired: 'Role freshness limit exceeded',
    role_conflict: 'Conflicting role assertions across sources',
    tenant_conflict: 'Two sources disagree on affected resource owner',
    resource_owner_missing: 'No authoritative resource owner tenant provided',
    unknown_kid_refresh_queued: 'Unknown signing key ID — bounded background refresh queued',
    jwks_unavailable_within_grace: 'Signing-key refresh failed; using cached keys within grace window',
    jwks_trust_cutoff_exceeded: 'Signing-key trust deadline expired; trust suspended',
    untrusted_collector: 'Collector transport not authenticated for this scope',
    collector_scope_mismatch: 'Collector is not authorized for this source or service',
    untrusted_client_header_ignored: 'Untrusted client-supplied identity header ignored',
    gateway_auth_failed_or_missing: 'Gateway authentication failed or absent',
    assertion_stale: 'Gateway/app assertion exceeded maximum age',
    assertion_replay_rejected: 'Duplicate or replayed assertion rejected',
    token_expired: 'Presented access token expired',
    token_not_yet_valid: 'Presented access token is not yet valid (nbf)',
    missing_subject: 'Subject claim missing from token',
    disallowed_algorithm: 'Signing algorithm not in configured asymmetric allowlist',
    invalid_signature: 'Access token signature invalid',
    invalid_token_class_id_token: 'ID token rejected; API access token required',
    invalid_token_class_refresh_token: 'Refresh token rejected; API access token required',
    unsupported_token_profile: 'Unsupported token profile',
    opaque_or_encrypted_token: 'Opaque or encrypted token requires gateway/app evidence',
    ambiguous_evidence_version: 'Unsupported or ambiguous evidence schema version',
    out_of_order_authority_not_resurrected: 'Out-of-order replay did not resurrect older authority',
    historical_archive_event_time_only: 'Historical archive import — event-time provenance only',
  };
  return map[code] ?? code.replace(/_/g, ' ');
}

function formatTenantSource(src?: string | null, fallback?: string): string {
  if (!src) return fallback ?? 'Not provided';
  const map: Record<string, string> = {
    application_session: 'From application session',
    app_session: 'From application session',
    gateway_context: 'From gateway context',
    oidc_claim: 'From token claim',
    backend_assertion: 'From backend service',
    orders_backend: 'From orders backend',
  };
  return map[src] ?? `From ${src.replace(/_/g, ' ')}`;
}

function formatRoleScope(scopeKind?: string, namespace?: string): string {
  const ns = namespace ? `${namespace} · ` : '';
  if (scopeKind === 'realm') return `${ns}realm role`;
  if (scopeKind === 'client') return `${ns}client role`;
  return namespace ? `${namespace} · mapped role` : 'Mapped role';
}

export const IdentityRequestPreview: React.FC<IdentityRequestPreviewProps> = ({
  sample,
  explain: initialExplain,
  eventId,
  autoFetchExplain = false,
  compact = false,
  onViewTrace,
  onViewSource,
}) => {
  const [explainOpen, setExplainOpen] = useState(false);
  const [fetchedExplain, setFetchedExplain] = useState<IdentityEventExplainResponse | null>(null);
  const [explainLoading, setExplainLoading] = useState(false);
  const [explainErr, setExplainErr] = useState<string | null>(null);

  const effectiveEventId = initialExplain?.event_id ?? sample?.event_id ?? eventId ?? null;
  const activeExplain = initialExplain ?? fetchedExplain;

  const loadExplain = useCallback(async () => {
    if (!effectiveEventId || initialExplain || fetchedExplain || explainLoading) return;
    setExplainLoading(true);
    setExplainErr(null);
    try {
      const res = await apiGet<IdentityEventExplainResponse>(
        `/v1/identity/events/${encodeURIComponent(effectiveEventId)}/explain`
      );
      setFetchedExplain(res);
    } catch (err) {
      setExplainErr(
        err instanceof Error
          ? err.message
          : 'Detailed server explanation requires responder access or an archived event.'
      );
    } finally {
      setExplainLoading(false);
    }
  }, [effectiveEventId, explainLoading, fetchedExplain, initialExplain]);

  useEffect(() => {
    setFetchedExplain(null);
    setExplainErr(null);
  }, [effectiveEventId]);

  useEffect(() => {
    if (autoFetchExplain && effectiveEventId && !initialExplain) {
      void loadExplain();
    }
  }, [autoFetchExplain, effectiveEventId, initialExplain, loadExplain]);

  const handleToggleExplain = () => {
    const next = !explainOpen;
    setExplainOpen(next);
    if (next && effectiveEventId && !activeExplain) {
      void loadExplain();
    }
  };

  // Resolve unified view fields from either live `/explain` or supplied `sample`
  const method = activeExplain?.method ?? sample?.method ?? 'GET';
  const route = activeExplain?.route_template ?? sample?.route_template ?? '—';
  const tsMs = activeExplain?.timestamp_ms ?? sample?.timestamp_ms ?? 0;
  const statusCode = activeExplain?.status_code ?? sample?.status_code ?? null;
  const service = activeExplain?.service ?? sample?.service ?? '';

  const origin = activeExplain?.origin ?? sample?.decision.origin;
  const principal = activeExplain?.principal ?? sample?.decision.principal;
  const credential = activeExplain?.credential ?? sample?.decision.credential;
  const roleEv = activeExplain?.role_evidence ?? sample?.decision.role_evidence;
  const tenantEv = activeExplain?.tenant_evidence ?? sample?.decision.tenant_evidence;
  const decision = activeExplain?.policy_decision ?? sample?.decision.decision;
  const deliveryRules = activeExplain?.delivery_decision?.rules_evaluated ?? sample?.delivery_rules ?? [];

  if (!origin || !principal || !credential || !roleEv || !tenantEv || !decision) {
    return null;
  }

  const reasons = decision.reason_codes ?? [];
  const isTokenOnly =
    decision.token_valid === true &&
    !decision.authentication_confirmed;
  const isGatewayOrAppAuth =
    origin.collector_authenticated && decision.authentication_confirmed;
  const isObserveMode =
    sample?.source_mode === 'observe' ||
    decision.policy_effect === 'observe_only' ||
    reasons.includes('source_observe_mode');

  // 1. Account row
  const accountIdDisplay = principal.principal_id
    ? sampleName(principal.principal_id) ?? truncateId(principal.principal_id, 8, 4)
    : isTokenOnly
      ? 'Valid token presented'
      : 'Unresolved';

  let accountNote = 'Application identity unconfirmed';
  if (isGatewayOrAppAuth) {
    accountNote = origin.source_id
      ? `Authenticated by ${origin.source_id}`
      : 'Authenticated at boundary';
  } else if (isTokenOnly) {
    accountNote = 'Valid token presented · Application identity unconfirmed';
  } else if (reasons.includes('legacy_unverified_projection')) {
    accountNote = 'Unverified projection only (not trusted)';
  } else if (reasons.includes('traffic_only_no_identity')) {
    accountNote = 'Traffic metadata only';
  } else if (reasons.includes('role_source_disabled')) {
    accountNote = 'Source disabled — identity not trusted';
  } else if (reasons.includes('audience_mismatch')) {
    accountNote = 'Token audience mismatch';
  } else if (reasons.includes('untrusted_collector')) {
    accountNote = 'Unauthenticated collector';
  }

  // 2. Credential row
  const credIdDisplay = credential.credential_id
    ? truncateId(credential.credential_id, 8, 4)
    : 'Not observed';
  let credNote = 'Presented credential';
  if (credential.rotated) {
    credNote = 'New credential · same account';
  } else if (credential.presented_kind) {
    credNote = credential.presented_kind.replace(/_/g, ' ');
  } else if (isTokenOnly) {
    credNote = 'Bearer token presented';
  } else if (credential.session_id) {
    credNote = `Session ${truncateId(credential.session_id, 8, 4)}`;
  }

  // 3. Role row (explicitly event-time, never claiming current membership!)
  const firstRoleSrc = roleEv.sources?.[0];
  let roleVal = 'None';
  let roleNote = 'No role evidence at event time';
  if (roleEv.status === 'present' && roleEv.roles.length > 0) {
    roleVal = roleEv.roles.join(', ');
    roleNote = `${formatRoleScope(firstRoleSrc?.scope_kind, firstRoleSrc?.namespace)} · at event time`;
  } else if (roleEv.status === 'explicitly_empty') {
    roleVal = 'Empty set';
    roleNote = 'Explicitly empty at event time · staff rules off';
  } else if (roleEv.status === 'conflict') {
    roleVal = 'Conflict';
    roleNote = 'Conflicting role assertions · staff rules off';
  } else if (roleEv.status === 'stale') {
    roleVal = 'Stale';
    roleNote = 'Role freshness expired · staff rules off';
  } else if (roleEv.status === 'invalid') {
    roleVal = 'Invalid';
    roleNote = 'Rejected role claim · staff rules off';
  } else if (isTokenOnly || isGatewayOrAppAuth) {
    roleVal = 'None';
    roleNote = 'No mapped roles arrived at event time · staff rules off';
  }

  // 4. Active tenant row
  const activeTenantConflict = tenantEv.status === 'conflict' || reasons.includes('tenant_conflict');
  const activeTenantVal = activeTenantConflict
    ? 'Conflict'
    : tenantEv.active_tenant
      ? sampleName(tenantEv.active_tenant) ?? truncateId(tenantEv.active_tenant, 8, 4)
      : 'None';
  const activeTenantNote = activeTenantConflict
    ? 'Disagreement across sources'
    : tenantEv.active_tenant
      ? formatTenantSource(tenantEv.active_tenant_source, 'From application session')
      : 'Not asserted by a verified source';

  // 5. Resource owner row
  const resOwnerVal = activeTenantConflict
    ? 'Conflict'
    : tenantEv.resource_owner_tenant
      ? sampleName(tenantEv.resource_owner_tenant) ?? truncateId(tenantEv.resource_owner_tenant, 8, 4)
      : 'None';
  const resOwnerNote = activeTenantConflict
    ? 'Two sources disagree on affected customer'
    : tenantEv.resource_owner_tenant
      ? formatTenantSource(
          tenantEv.resource_owner_source,
          service ? `From ${service} backend` : 'From authoritative backend'
        )
      : 'Not asserted by an authoritative source';

  // 6. Policy row
  let policyVal = 'No adjustment';
  let policyNote = sample?.policy_context_note || 'Standard behavioral monitoring';
  if (isObserveMode) {
    policyVal = 'No policy changes · observing';
    policyNote = 'Observation default — staff exceptions off';
  } else if (decision.is_historical_archive) {
    policyVal = 'Historical only';
    policyNote = 'Event-time provenance only · no live policy grant';
  } else if (decision.staff_eligible && decision.staff_rule_matched_name) {
    policyVal = 'Staff rule matched';
    policyNote = `${decision.staff_rule_matched_name} · bulk & misuse checks stay active`;
  } else if (decision.staff_eligible) {
    policyVal = 'Staff rule eligible';
    policyNote = 'Human-cadence triage · misuse checks stay active';
  } else if (isTokenOnly) {
    policyVal = 'No adjustment';
    policyNote = 'Application identity unconfirmed';
  } else if (reasons.includes('role_source_disabled')) {
    policyVal = 'No adjustment';
    policyNote = 'Source disabled on engine';
  } else if (sample?.policy_context_note) {
    policyVal = 'No adjustment';
    policyNote = sample.policy_context_note;
  } else if (decision.policy_effect && decision.policy_effect !== 'no_policy_grant') {
    policyVal = 'No adjustment';
    policyNote = decision.policy_effect.replace(/_/g, ' ');
  }

  // 7. Delivery row
  let deliveryVal = 'Internal review';
  let deliveryNote = 'Default internal review';
  const roRule = deliveryRules.find((r) => r.target_mode === 'resource_owner');
  const matchedRule = deliveryRules.find((r) => r.matched);
  if (activeTenantConflict) {
    deliveryVal = 'Internal review';
    deliveryNote = 'Conflicting tenant evidence — alert stayed internal';
  } else if (roRule && roRule.held_back_reason === 'destination_not_authorized_for_tenant') {
    deliveryVal = 'Internal review';
    deliveryNote = 'No destination for this resource owner';
  } else if (roRule && roRule.held_back_reason === 'resource_owner_missing') {
    deliveryVal = 'Internal review';
    deliveryNote = 'Verified resource owner missing';
  } else if (roRule && roRule.held_back_reason === 'role_source_disabled') {
    deliveryVal = 'Internal review';
    deliveryNote = 'Identity source disabled';
  } else if (roRule && roRule.matched && roRule.selected_recipient_tenant) {
    deliveryVal = `Resource owner ${truncateId(roRule.selected_recipient_tenant, 8, 4)}`;
    deliveryNote = `Authorized destination · ${roRule.connector_names.join(', ')} (payload filtered)`;
  } else if (matchedRule) {
    deliveryVal = 'Internal review';
    deliveryNote = `Routed to ${matchedRule.connector_names.join(', ')}`;
  } else if (tenantEv.resource_owner_tenant) {
    deliveryVal = 'Internal review';
    deliveryNote = 'No destination for this resource owner';
  }

  const sampleBadge =
    sample?.sample_kind === 'synthetic'
      ? { label: 'Synthetic fixture', cls: 'high' }
      : sample?.sample_kind === 'observed'
        ? { label: 'Observed only', cls: 'neutral' }
        : sample?.sample_kind === 'verified'
          ? { label: 'Verified evidence', cls: 'ok' }
          : null;

  return (
    <div className="id-preview-card" aria-label="Identity request preview">
      {/* Header: METHOD /route   HH:MM:SS UTC   STATUS */}
      <div className="id-preview-head" style={compact ? { paddingBottom: 10, marginBottom: 10 } : undefined}>
        <div style={{ minWidth: 0, flex: '1 1 200px' }}>
          <div className="mono" style={{ fontSize: 13.5, fontWeight: 600, color: 'var(--ink-primary)', wordBreak: 'break-all' }}>
            <span style={{ color: 'var(--plum)', marginRight: 7 }}>{method}</span>
            <span>{route}</span>
          </div>
          {sample?.sample_note ? (
            <div style={{ fontSize: 12, color: 'var(--ink-muted)', marginTop: 2 }}>{sample.sample_note}</div>
          ) : null}
        </div>
        <div style={{ display: 'inline-flex', alignItems: 'center', gap: 10, flexShrink: 0 }}>
          {sampleBadge ? <span className={`pill ${sampleBadge.cls}`}>{sampleBadge.label}</span> : null}
          {tsMs > 0 ? (
            <span className="mono" style={{ fontSize: 12.5, color: 'var(--ink-secondary)' }}>
              {formatUtcTime(tsMs)} UTC
            </span>
          ) : null}
          {statusCode !== null ? (
            <span
              className="mono"
              style={{
                fontSize: 13.5,
                fontWeight: 600,
                color: statusCode >= 400 ? 'var(--coral)' : 'var(--green)',
              }}
            >
              {statusCode}
            </span>
          ) : null}
        </div>
      </div>

      {/* Explicit token-only banner when valid token exists without gateway/app auth confirmation */}
      {isTokenOnly ? (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 8,
            flexWrap: 'wrap',
            padding: '7px 10px',
            marginBottom: 10,
            borderRadius: 'var(--rad-sm)',
            background: 'var(--amber-tint)',
            border: '1px solid var(--amber-border)',
            color: 'var(--amber-ink)',
            fontSize: 12.5,
          }}
        >
          <span>
            <strong>Valid token presented</strong> · Application identity unconfirmed
          </span>
        </div>
      ) : null}

      {/* Aligned Rows */}
      <div className="id-preview-grid">
        <div className="id-preview-row">
          <span className="id-preview-label">Account</span>
          <div className="id-preview-cell">
            <span className="mono id-preview-val" title={principal.principal_id ?? undefined}>
              {accountIdDisplay}
            </span>
            <span className="id-preview-note">{accountNote}</span>
          </div>
        </div>

        <div className="id-preview-row">
          <span className="id-preview-label">Credential</span>
          <div className="id-preview-cell">
            <span className="mono id-preview-val" title={credential.credential_id ?? undefined}>
              {credIdDisplay}
            </span>
            <span className="id-preview-note">{credNote}</span>
          </div>
        </div>

        <div className="id-preview-row">
          <span className="id-preview-label">Role</span>
          <div className="id-preview-cell">
            <span className="mono id-preview-val">{roleVal}</span>
            <span className="id-preview-note">{roleNote}</span>
          </div>
        </div>

        <div className="id-preview-row">
          <span className="id-preview-label">Active tenant</span>
          <div className="id-preview-cell">
            <span className="mono id-preview-val" title={tenantEv.active_tenant ?? undefined}>
              {activeTenantVal}
            </span>
            <span className="id-preview-note">{activeTenantNote}</span>
          </div>
        </div>

        <div className="id-preview-row">
          <span className="id-preview-label">Resource owner</span>
          <div className="id-preview-cell">
            <span className="mono id-preview-val" title={tenantEv.resource_owner_tenant ?? undefined}>
              {resOwnerVal}
            </span>
            <span className="id-preview-note">{resOwnerNote}</span>
          </div>
        </div>

        <div className="id-preview-row">
          <span className="id-preview-label">Policy</span>
          <div className="id-preview-cell">
            <span className="id-preview-val">{policyVal}</span>
            <span className="id-preview-note">{policyNote}</span>
          </div>
        </div>

        <div className="id-preview-row">
          <span className="id-preview-label">Delivery</span>
          <div className="id-preview-cell">
            <span className="id-preview-val">{deliveryVal}</span>
            <span className="id-preview-note">{deliveryNote}</span>
          </div>
        </div>
      </div>

      {/* Inline Actions: View trace · Explain decision · View source */}
      <div className="id-preview-actions">
        {onViewTrace ? (
          <button type="button" className="text-action" onClick={onViewTrace}>
            <span>View trace</span>
            <ArrowRightIcon size={12} />
          </button>
        ) : null}

        <button
          type="button"
          className="text-action"
          aria-expanded={explainOpen}
          onClick={handleToggleExplain}
        >
          {explainOpen ? <ChevronDownIcon size={12} /> : <ChevronRightIcon size={12} />}
          <span>Explain decision</span>
        </button>

        {onViewSource && origin.source_id ? (
          <button
            type="button"
            className="text-action"
            onClick={() => onViewSource(origin.source_id!)}
          >
            <span>View source</span>
            <ArrowRightIcon size={12} />
          </button>
        ) : null}
      </div>

      {/* Single Disclosure: Provenance, Revision, Freshness, Mapping Path, Reason Codes (ZERO JWT viewer!) */}
      {explainOpen ? (
        <div className="id-explain-box" role="region" aria-label="Identity decision provenance">
          {explainLoading ? (
            <div style={{ color: 'var(--ink-muted)' }}>Loading server provenance…</div>
          ) : null}
          {explainErr ? (
            <div style={{ color: 'var(--ink-muted)', marginBottom: 8 }}>
              Showing event-time snapshot ({explainErr}).
            </div>
          ) : null}

          <div className="id-preview-grid" style={{ gap: 6 }}>
            <div className="id-preview-row">
              <span className="id-preview-label">Provenance</span>
              <span className="mono" style={{ color: 'var(--ink-primary)' }}>
                {origin.source_id || 'none'} ({origin.source_kind}) · collector{' '}
                {origin.collector_id || 'unauthenticated'} (
                {origin.collector_authenticated ? 'authenticated' : 'unauthenticated'})
              </span>
            </div>

            <div className="id-preview-row">
              <span className="id-preview-label">Revision</span>
              <span className="mono" style={{ color: 'var(--ink-primary)' }}>
                mapping rev {origin.mapping_revision ?? '—'} · policy rev {origin.policy_revision ?? '—'} · trust domain{' '}
                {origin.trust_domain || 'default'}
              </span>
            </div>

            <div className="id-preview-row">
              <span className="id-preview-label">Principal kind</span>
              <span className="mono" style={{ color: 'var(--ink-primary)' }}>
                {principal.principal_kind || 'unknown'}
                {principal.issuer_or_namespace ? ` · ${principal.issuer_or_namespace}` : ''}
                {principal.client_id ? ` · client ${principal.client_id}` : ''}
                {principal.delegated_actor_id ? ` · delegated by ${truncateId(principal.delegated_actor_id)}` : ''}
              </span>
            </div>

            <div className="id-preview-row">
              <span className="id-preview-label">Freshness</span>
              <span className="mono" style={{ color: 'var(--ink-primary)' }}>
                {origin.verification_time_ms ? `verified ${formatUtcTime(origin.verification_time_ms)} UTC` : 'at event time'}
                {decision.earliest_expiry_ms
                  ? ` · expires ${formatUtcTime(decision.earliest_expiry_ms)} UTC`
                  : ''}
                {' · '}reflects event time only (does not prove current role membership)
              </span>
            </div>

            <div className="id-preview-row">
              <span className="id-preview-label">Mapping path</span>
              <span className="mono" style={{ color: 'var(--ink-primary)' }}>
                {roleEv.sources && roleEv.sources.length > 0
                  ? roleEv.sources
                      .map(
                        (s) =>
                          `${s.namespace ?? 'default'}:${s.pointer ?? s.source_field ?? '—'} (${s.status ?? 'unknown'})`
                      )
                      .join('; ')
                  : 'No role mapping path matched'}
              </span>
            </div>

            <div className="id-preview-row">
              <span className="id-preview-label">Reason codes</span>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                {reasons.length === 0 ? (
                  <span style={{ color: 'var(--ink-muted)' }}>None recorded</span>
                ) : (
                  reasons.map((rc) => (
                    <span key={rc} style={{ color: 'var(--ink-secondary)' }}>
                      <span className="mono" style={{ color: 'var(--ink-primary)' }}>{rc}</span> — {humanizeReasonCode(rc)}
                    </span>
                  ))
                )}
              </div>
            </div>

            {sample?.proposed_effect_note ? (
              <div className="id-preview-row">
                <span className="id-preview-label">Proposed change</span>
                <span style={{ color: 'var(--plum)', fontWeight: 500 }}>{sample.proposed_effect_note}</span>
              </div>
            ) : null}
          </div>
        </div>
      ) : null}
    </div>
  );
};
