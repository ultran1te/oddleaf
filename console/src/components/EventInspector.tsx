import React, { useEffect, useMemo, useState } from 'react';
import { apiGet } from '../lib/api';
import type {
  IdentityDecisionSnapshot,
  IdentityEventExplainResponse,
  TraceEventRow,
  TraceFieldSource,
  TraceRequestDetail,
} from '../lib/types';
import { splitPathLeaf } from '../lib/alertPresentation';
import {
  ArrowLeftIcon,
  ArrowRightIcon,
  CheckIcon,
  CloseIcon,
  CopyIcon,
  InfoCircleIcon,
  LinkIcon,
} from './Icons';
import { VernierTimingBar } from './VernierScale';
import { IdentityRequestPreview, type IdentityPreviewSample } from './IdentityRequestPreview';

type InspectorTab = 'overview' | 'sources' | 'context' | 'api';

interface EventInspectorProps {
  eventId: string;
  snapshotId?: string | null;
  fallbackRow?: TraceEventRow | null;
  originAlertId?: string | null;
  siblingEvents?: TraceEventRow[];
  onClose: () => void;
  onSelectEvent: (eventId: string) => void;
  onOpenAlert: (alertId: string) => void;
  onShowSurrounding: (eventId: string) => void;
  onOpenCoverageFields: () => void;
  onViewIdentitySource?: (sourceId: string) => void;
  onToast: (msg: string) => void;
}

function fmtDateAndTimeUtc(isoOrMs: string | number | undefined): { dateStr: string; timeStr: string } {
  if (!isoOrMs) return { dateStr: '—', timeStr: '--:--:--.--- UTC' };
  const d = new Date(isoOrMs);
  if (Number.isNaN(d.getTime())) return { dateStr: '—', timeStr: String(isoOrMs) };
  const dateStr = d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric', timeZone: 'UTC' });
  const timeStr = `${d.toISOString().slice(11, 23)} UTC`;
  return { dateStr, timeStr };
}

function fmtAvailabilityReason(code: string | undefined): string {
  switch (code) {
    case 'not_emitted':
      return 'Source did not emit this field';
    case 'excluded':
      return 'Excluded at collector privacy boundary';
    case 'not_recorded':
      return 'Not recorded at event time';
    case 'parse_failed':
      return 'Parse failed at adapter';
    case 'untrusted':
      return 'Untrusted forwarded value ignored';
    case 'not_applicable':
      return 'Not applicable';
    case 'available':
      return 'Observed at the proxy';
    default:
      return code ? code.replace(/_/g, ' ') : 'Observed at the proxy';
  }
}

function formatAdapterName(adapter?: string | null): string {
  if (!adapter) return 'Proxy collector';
  const map: Record<string, string> = {
    envoy_als: 'Envoy ALS',
    envoy_json: 'Envoy JSON',
    nginx_combined: 'NGINX combined',
    nginx_json: 'NGINX JSON',
    traefik_json: 'Traefik JSON',
    caddy_json: 'Caddy JSON',
    cloudflare: 'Cloudflare',
    alb: 'AWS ALB',
  };
  return map[adapter] ?? adapter;
}

function synthesizeFallbackDetail(row: TraceEventRow, snapshotId?: string | null): TraceRequestDetail {
  return {
    event_id: row.event_id,
    time: row.time,
    actor_id: row.actor_id,
    service: row.service,
    tenant: row.tenant ?? null,
    client_ref: row.client_ref ?? null,
    method: row.method,
    route_template: row.route_template,
    status_code: row.status_code,
    resp_bytes: row.resp_bytes,
    alert_id: row.alert_id ?? null,
    schema_version: 'trace.request.v1',
    snapshot_id: snapshotId ?? null,
    response: {
      total_bytes: row.resp_bytes,
      origin_status: row.origin_status ?? null,
      bytes_basis: 'unknown',
    },
    timing_ms: {
      total: typeof row.duration_ms === 'number' ? row.duration_ms : null,
      first_downstream_byte: null,
      upstream_connect: null,
    },
    availability: {
      origin_status: row.origin_status != null ? 'available' : 'not_emitted',
      request_body: 'excluded',
      response_body: 'excluded',
      credentials: 'excluded',
    },
    limits: [
      `HTTP ${row.status_code} confirms a response. Its contents and recipient are unknown.`,
    ],
  };
}

export const EventInspector: React.FC<EventInspectorProps> = ({
  eventId,
  snapshotId,
  fallbackRow,
  originAlertId,
  siblingEvents = [],
  onClose,
  onSelectEvent,
  onOpenAlert,
  onShowSurrounding,
  onOpenCoverageFields,
  onViewIdentitySource,
  onToast,
}) => {
  const [tab, setTab] = useState<InspectorTab>('overview');
  const [detail, setDetail] = useState<TraceRequestDetail | null>(
    fallbackRow ? synthesizeFallbackDetail(fallbackRow, snapshotId) : null
  );
  const [explainData, setExplainData] = useState<IdentityEventExplainResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [copiedLink, setCopiedLink] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setExplainData(null);
    const q = snapshotId ? `?snapshot_id=${encodeURIComponent(snapshotId)}` : '';
    void apiGet<TraceRequestDetail>(`/v1/requests/${encodeURIComponent(eventId)}${q}`)
      .then((res) => {
        if (!cancelled) setDetail(res);
      })
      .catch(() => {
        if (!cancelled && fallbackRow) {
          setDetail(synthesizeFallbackDetail(fallbackRow, snapshotId));
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    void apiGet<IdentityEventExplainResponse>(`/v1/identity/events/${encodeURIComponent(eventId)}/explain`)
      .then((res) => {
        if (!cancelled) setExplainData(res);
      })
      .catch(() => {
        // Viewer role or unarchived event gracefully falls back to embedded detail.identity.decision
      });
    return () => {
      cancelled = true;
    };
  }, [eventId, snapshotId]); // eslint-disable-line react-hooks/exhaustive-deps

  const fieldSources = useMemo<TraceFieldSource[]>(() => {
    if (Array.isArray(detail?.field_sources) && detail.field_sources.length > 0) {
      return detail.field_sources;
    }
    if (!detail) return [];
    const avail = detail.availability ?? {};
    const adapter = detail.source?.adapter ?? null;
    const mapping = detail.source?.mapping_version ?? 'v1';
    return [
      {
        field: 'status_code',
        label: 'Downstream status',
        value: detail.status_code,
        source_adapter: adapter,
        mapping_version: mapping,
        trust: 'observed_at_proxy',
        availability: 'available',
      },
      {
        field: 'origin_status',
        label: 'Origin status',
        value: detail.response?.origin_status ?? null,
        source_adapter: adapter,
        mapping_version: mapping,
        trust: detail.response?.origin_status != null ? 'observed_at_proxy' : null,
        availability: avail.origin_status ?? (detail.response?.origin_status != null ? 'available' : 'not_emitted'),
      },
      {
        field: 'duration_ms',
        label: 'Total duration (ms)',
        value: detail.timing_ms?.total ?? null,
        source_adapter: adapter,
        mapping_version: mapping,
        availability: avail.duration_ms ?? (detail.timing_ms?.total != null ? 'available' : 'not_emitted'),
      },
      {
        field: 'resp_bytes',
        label: 'Response size (bytes)',
        value: detail.resp_bytes,
        source_adapter: adapter,
        mapping_version: mapping,
        transform: detail.response?.bytes_basis ?? 'unknown',
        availability: 'available',
      },
      {
        field: 'request_body',
        label: 'Request body',
        value: null,
        source_adapter: adapter,
        availability: avail.request_body ?? 'excluded',
      },
      {
        field: 'response_body',
        label: 'Response body',
        value: null,
        source_adapter: adapter,
        availability: avail.response_body ?? 'excluded',
      },
      {
        field: 'credentials',
        label: 'Credentials & cookies',
        value: null,
        source_adapter: adapter,
        availability: avail.credentials ?? 'excluded',
      },
    ];
  }, [detail]);

  const sibling2xx = useMemo(() => {
    const matches = siblingEvents.filter((e) => e.event_id !== eventId && e.status_code >= 200 && e.status_code < 300);
    return matches[0] ?? null;
  }, [eventId, siblingEvents]);

  const identitySample = useMemo<IdentityPreviewSample | null>(() => {
    if (!detail) return null;
    const embedded = detail.identity?.decision;
    const fallbackDecision: IdentityDecisionSnapshot = embedded ?? {
      schema_version: 'oddleaf.identity.v1',
      event_id: detail.event_id,
      service: detail.service,
      origin: {
        collector_id: '',
        collector_authenticated: false,
        source_id: detail.identity?.source_id ?? detail.source?.source_id ?? null,
        source_kind: detail.identity?.source_kind ?? 'traffic_only',
        trust_domain: 'default',
        mapping_revision: null,
        policy_revision: null,
      },
      principal: {
        principal_id: detail.identity?.principal_id ?? null,
        principal_kind: 'unknown',
        issuer_or_namespace: null,
      },
      credential: {
        credential_id: detail.identity?.credential_id ?? detail.actor_id,
        presented_kind: 'credential',
      },
      role_evidence: { roles: [], sources: [], status: 'missing' },
      tenant_evidence: {
        active_tenant: detail.identity?.active_tenant ?? detail.tenant ?? null,
        resource_owner_tenant: detail.identity?.resource_owner_tenant ?? null,
        status: detail.identity?.active_tenant || detail.identity?.resource_owner_tenant ? 'present' : 'missing',
      },
      decision: {
        token_valid: null,
        authentication_confirmed: false,
        policy_eligible: false,
        staff_eligible: false,
        reason_codes: ['traffic_only_no_identity'],
        policy_effect: 'no_policy_grant',
      },
    };
    const parsedTs = Date.parse(detail.time);
    return {
      event_id: detail.event_id,
      service: detail.service,
      method: detail.method,
      route_template: detail.route_template,
      timestamp_ms: Number.isNaN(parsedTs) ? 0 : parsedTs,
      status_code: detail.status_code,
      decision: fallbackDecision,
    };
  }, [detail]);

  if (!detail && loading) {
    return (
      <div className="trace-inspector-pane" aria-label="Request inspector">
        <div className="skel" style={{ height: 18, width: '60%', marginBottom: 14 }} />
        <div className="skel" style={{ height: 26, width: '88%', marginBottom: 18 }} />
        <div className="skel" style={{ height: 110, width: '100%' }} />
      </div>
    );
  }

  if (!detail) {
    return (
      <div className="trace-inspector-pane" aria-label="Request inspector">
        <button type="button" className="quiet-action" onClick={onClose} style={{ marginBottom: 12 }}>
          <ArrowLeftIcon size={13} />
          <span>Back to trace</span>
        </button>
        <p style={{ color: 'var(--ink-muted)' }}>Request record unavailable in current scope.</p>
      </div>
    );
  }

  const { dateStr, timeStr } = fmtDateAndTimeUtc(detail.time);
  const pathSplit = splitPathLeaf(detail.route_template);
  const is2xx = detail.status_code >= 200 && detail.status_code < 300;
  const isErr = detail.status_code >= 400;
  const reqHeaders = detail.request?.header_bytes;
  const reqBody = detail.request?.body_bytes;
  const reqTotal =
    detail.request?.total_bytes ??
    (typeof reqHeaders === 'number' && typeof reqBody === 'number' ? reqHeaders + reqBody : null);
  const respHeaders = detail.response?.header_bytes;
  const respBody = detail.response?.body_bytes;
  const respTotal = detail.response?.total_bytes ?? detail.resp_bytes;
  const bytesBasis = detail.response?.bytes_basis;
  const originStatus = detail.response?.origin_status;
  const avail = detail.availability ?? {};

  const copyEventLink = () => {
    const url = new URL(window.location.href);
    url.searchParams.set('view', 'trace');
    url.searchParams.set('event', detail.event_id);
    if (originAlertId) url.searchParams.set('alert', originAlertId);
    navigator.clipboard?.writeText(url.toString()).catch(() => {});
    setCopiedLink(true);
    onToast('Request link copied.');
    window.setTimeout(() => setCopiedLink(false), 1500);
  };

  const apiEndpoint = `/v1/requests/${encodeURIComponent(detail.event_id)}${detail.snapshot_id ? `?snapshot_id=${encodeURIComponent(detail.snapshot_id)}` : ''}`;
  const mcpToolCall = JSON.stringify(
    {
      tool: 'oddleaf_get_request',
      arguments: {
        event_id: detail.event_id,
        ...(detail.snapshot_id ? { snapshot_id: detail.snapshot_id } : {}),
      },
    },
    null,
    2
  );

  return (
    <aside className="trace-inspector-pane" aria-label="Request inspector">
      {/* Narrow-screen Back to trace */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, marginBottom: 10 }}>
        <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12.5, color: 'var(--ink-muted)', flexWrap: 'wrap' }}>
          <button type="button" className="quiet-action" style={{ padding: '2px 4px', marginLeft: -4 }} onClick={onClose}>
            <ArrowLeftIcon size={13} />
            <span>Trace</span>
          </button>
          <span>›</span>
          <span className="mono" style={{ color: 'var(--ink-primary)', fontWeight: 500 }}>{detail.event_id}</span>
        </div>

        <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
          <button type="button" className="quiet-action" onClick={copyEventLink}>
            {copiedLink ? <CheckIcon size={12} /> : <LinkIcon size={12} />}
            <span>{copiedLink ? 'Copied' : 'Copy link'}</span>
          </button>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close inspector">
            <CloseIcon size={14} />
          </button>
        </div>
      </div>

      {/* Prominent Method + Path + Status (Matches Oddleaf-Event-light.png) */}
      <div style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: 12, marginBottom: 6 }}>
        <h2
          className="mono"
          style={{
            fontSize: 18.5,
            fontWeight: 500,
            lineHeight: '25px',
            letterSpacing: '-0.02em',
            wordBreak: 'break-all',
            color: 'var(--ink-primary)',
          }}
        >
          <span style={{ color: 'var(--plum)', fontWeight: 600, marginRight: 8 }}>{detail.method}</span>
          <span style={{ color: 'var(--ink-secondary)' }}>{pathSplit.prefix}</span>
          <span className="path-leaf">{pathSplit.leaf}</span>
        </h2>

        <span
          className="mono"
          style={{
            fontSize: 21,
            fontWeight: 600,
            flexShrink: 0,
            color: is2xx ? 'var(--green)' : isErr ? 'var(--coral)' : 'var(--ink-primary)',
          }}
        >
          {detail.status_code}
        </span>
      </div>

      {/* Timestamp / Adapter / Alert Association Line */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 10,
          flexWrap: 'wrap',
          fontSize: 12.5,
          color: 'var(--ink-secondary)',
          marginBottom: 16,
        }}
      >
        <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span>{dateStr}</span>
          <span style={{ color: 'var(--ink-muted)' }}>·</span>
          <span className="mono">{timeStr}</span>
          <span style={{ color: 'var(--ink-muted)' }}>/</span>
          <span>{formatAdapterName(detail.source?.adapter)}</span>
          {detail.source?.source_id ? (
            <>
              <span style={{ color: 'var(--ink-muted)' }}>·</span>
              <span className="mono">{detail.source.source_id}</span>
            </>
          ) : null}
        </div>

        {detail.alert_id ? (
          <button type="button" className="text-action" onClick={() => onOpenAlert(detail.alert_id!)}>
            <span>Alert {detail.alert_id.slice(0, 12)}</span>
            <ArrowRightIcon size={12} />
          </button>
        ) : (
          <span style={{ color: 'var(--ink-muted)' }}>No linked alert</span>
        )}
      </div>

      {/* 4 Hairline Sub-Tabs */}
      <div className="ed-tabs" style={{ marginBottom: 18 }} role="tablist" aria-label="Request inspector tabs">
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'overview'}
          className={`ed-tab ${tab === 'overview' ? 'active' : ''}`}
          onClick={() => setTab('overview')}
        >
          Overview
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'sources'}
          className={`ed-tab ${tab === 'sources' ? 'active' : ''}`}
          onClick={() => setTab('sources')}
        >
          Field sources
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'context'}
          className={`ed-tab ${tab === 'context' ? 'active' : ''}`}
          onClick={() => setTab('context')}
        >
          Context
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'api'}
          className={`ed-tab ${tab === 'api' ? 'active' : ''}`}
          onClick={() => setTab('api')}
        >
          API &amp; MCP
        </button>
      </div>

      {/* ==================== TAB 1: OVERVIEW ==================== */}
      {tab === 'overview' ? (
        <div>
          {/* Signature Identity Provenance Preview */}
          {explainData || identitySample ? (
            <div style={{ marginBottom: 18 }}>
              <IdentityRequestPreview
                explain={explainData}
                sample={identitySample}
                eventId={detail.event_id}
                compact
                onViewSource={onViewIdentitySource}
              />
            </div>
          ) : null}

          {/* Vernier Caliper Response Timing (only when comparable metrics exist!) */}
          <VernierTimingBar
            totalMs={detail.timing_ms?.total}
            firstByteMs={detail.timing_ms?.first_downstream_byte}
          />

          {/* Request and response aligned provenance table */}
          <div className="section-bar" style={{ marginBottom: 6 }}>
            <h3 className="section-h">Request and response</h3>
            <button type="button" className="text-action" onClick={onOpenCoverageFields}>
              <span>How fields were captured</span>
              <ArrowRightIcon size={12} />
            </button>
          </div>

          <div style={{ borderTop: '1px solid var(--border-rule)', marginBottom: 16 }}>
            {/* Client */}
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: '104px minmax(0, 1fr) auto',
                gap: 10,
                padding: '9px 0',
                borderBottom: '1px solid var(--border-subtle)',
                fontSize: 13,
                alignItems: 'baseline',
              }}
            >
              <span style={{ color: 'var(--ink-muted)' }}>Client</span>
              <span className="mono" style={{ color: 'var(--ink-primary)' }}>
                {detail.client_ref || 'Unavailable'}
                {detail.transport?.network_ref ? ` · ${detail.transport.network_ref}` : ''}
              </span>
              <span style={{ fontSize: 12, color: 'var(--ink-muted)', textAlign: 'right' }}>
                {detail.transport?.ip_trust_basis === 'untrusted_forwarded_ignored'
                  ? 'Untrusted XFF ignored'
                  : 'Derived from proxy metadata'}
              </span>
            </div>

            {/* Transport */}
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: '104px minmax(0, 1fr) auto',
                gap: 10,
                padding: '9px 0',
                borderBottom: '1px solid var(--border-subtle)',
                fontSize: 13,
                alignItems: 'baseline',
              }}
            >
              <span style={{ color: 'var(--ink-muted)' }}>Transport</span>
              <span className="mono" style={{ color: 'var(--ink-primary)' }}>
                {detail.transport?.protocol || detail.transport?.tls_version
                  ? [detail.transport?.protocol, detail.transport?.tls_version ? `TLS ${detail.transport.tls_version}` : null]
                      .filter(Boolean)
                      .join(' · ')
                  : 'Unavailable'}
              </span>
              <span style={{ fontSize: 12, color: 'var(--ink-muted)', textAlign: 'right' }}>
                {detail.transport?.protocol || detail.transport?.tls_version
                  ? 'Observed at the proxy'
                  : 'Source did not emit'}
              </span>
            </div>

            {/* Request bytes */}
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: '104px minmax(0, 1fr) auto',
                gap: 10,
                padding: '9px 0',
                borderBottom: '1px solid var(--border-subtle)',
                fontSize: 13,
                alignItems: 'baseline',
              }}
            >
              <span style={{ color: 'var(--ink-muted)' }}>Request</span>
              <span className="mono" style={{ color: 'var(--ink-primary)' }}>
                {typeof reqHeaders === 'number' && typeof reqBody === 'number'
                  ? `${reqHeaders.toLocaleString()} B headers + ${reqBody.toLocaleString()} B body`
                  : typeof reqTotal === 'number'
                    ? `${reqTotal.toLocaleString()} B`
                    : 'Unavailable'}
              </span>
              <span className="mono" style={{ fontSize: 12, color: 'var(--ink-muted)', textAlign: 'right' }}>
                {typeof reqTotal === 'number' ? `${reqTotal.toLocaleString()} B total` : '—'}
              </span>
            </div>

            {/* Response bytes */}
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: '104px minmax(0, 1fr) auto',
                gap: 10,
                padding: '9px 0',
                borderBottom: '1px solid var(--border-subtle)',
                fontSize: 13,
                alignItems: 'baseline',
              }}
            >
              <span style={{ color: 'var(--ink-muted)' }}>Response</span>
              <span className="mono" style={{ color: 'var(--ink-primary)' }}>
                {typeof respHeaders === 'number' && typeof respBody === 'number'
                  ? `${respHeaders.toLocaleString()} B headers + ${respBody.toLocaleString()} B body`
                  : `${respTotal.toLocaleString()} B${bytesBasis === 'body_only' ? ' (body only)' : ''}`}
              </span>
              <span className="mono" style={{ fontSize: 12, color: 'var(--ink-muted)', textAlign: 'right' }}>
                {respTotal.toLocaleString()} B {bytesBasis === 'body_only' ? 'body' : 'total'}
              </span>
            </div>

            {/* Origin status (strictly independent of downstream status) */}
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: '104px minmax(0, 1fr) auto',
                gap: 10,
                padding: '9px 0',
                borderBottom: '1px solid var(--border-subtle)',
                fontSize: 13,
                alignItems: 'baseline',
              }}
            >
              <span style={{ color: 'var(--ink-muted)' }}>Origin status</span>
              <span
                className="mono"
                style={{ color: originStatus != null ? 'var(--ink-primary)' : 'var(--ink-muted)' }}
              >
                {originStatus != null ? String(originStatus) : 'Unavailable'}
              </span>
              <span style={{ fontSize: 12, color: 'var(--ink-muted)', textAlign: 'right' }}>
                {originStatus != null
                  ? originStatus !== detail.status_code
                    ? `Differs from proxy ${detail.status_code}`
                    : 'Observed at proxy'
                  : fmtAvailabilityReason(avail.origin_status ?? 'not_emitted')}
              </span>
            </div>
          </div>

          {/* Factual Uncertainty Notice */}
          <div
            style={{
              display: 'flex',
              alignItems: 'flex-start',
              gap: 8,
              fontSize: 12.5,
              color: 'var(--ink-secondary)',
              marginBottom: 18,
            }}
          >
            <InfoCircleIcon size={14} />
            <span>
              HTTP {detail.status_code} confirms a response. Its contents and recipient are unknown.
            </span>
          </div>

          {/* Footer Navigation Actions */}
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="text-action"
              onClick={() => onShowSurrounding(detail.event_id)}
            >
              <span>Show surrounding requests</span>
              <ArrowRightIcon size={12} />
            </button>

            {sibling2xx ? (
              <button
                type="button"
                className="text-action"
                onClick={() => onSelectEvent(sibling2xx.event_id)}
              >
                <span>Inspect another 2xx ({sibling2xx.event_id.slice(0, 10)})</span>
                <ArrowRightIcon size={12} />
              </button>
            ) : null}
          </div>
        </div>
      ) : null}

      {/* ==================== TAB 2: FIELD SOURCES ==================== */}
      {tab === 'sources' ? (
        <div>
          <div className="section-bar" style={{ marginBottom: 8 }}>
            <h3 className="section-h">Field provenance</h3>
            <button type="button" className="text-action" onClick={onOpenCoverageFields}>
              <span>Captured fields</span>
              <ArrowRightIcon size={12} />
            </button>
          </div>
          <div className="ed-table-scroll">
            <table className="ed-table" style={{ tableLayout: 'fixed', width: '100%' }}>
              <thead>
                <tr>
                  <th style={{ width: '28%' }}>Field</th>
                  <th style={{ width: '26%' }}>Value</th>
                  <th style={{ width: '46%' }}>Source &amp; availability</th>
                </tr>
              </thead>
              <tbody>
                {fieldSources.map((fs) => (
                  <tr key={fs.field}>
                    <td style={{ fontWeight: 500, color: 'var(--ink-primary)', verticalAlign: 'top', paddingTop: 8, paddingBottom: 8 }}>
                      {fs.label || fs.field}
                    </td>
                    <td
                      className="mono"
                      style={{
                        color: fs.value === null ? 'var(--ink-muted)' : 'var(--ink-primary)',
                        overflowWrap: 'anywhere',
                        verticalAlign: 'top',
                        paddingTop: 8,
                        paddingBottom: 8,
                      }}
                    >
                      {fs.value === null ? '—' : String(fs.value)}
                    </td>
                    <td style={{ verticalAlign: 'top', paddingTop: 8, paddingBottom: 8, overflowWrap: 'anywhere' }}>
                      <div className="mono" style={{ fontSize: 12, color: 'var(--ink-secondary)', lineHeight: '17px' }}>
                        {fs.source_adapter ? `${fs.source_adapter}${fs.source_field ? ` · ${fs.source_field}` : ''}` : '—'}
                      </div>
                      <div
                        style={{
                          fontSize: 11.5,
                          marginTop: 2,
                          color:
                            fs.availability === 'available'
                              ? 'var(--green)'
                              : fs.availability === 'excluded'
                                ? 'var(--ink-muted)'
                                : 'var(--amber-ink)',
                        }}
                      >
                        {fs.availability}
                        {fs.trust ? ` · ${fs.trust.replace(/_/g, ' ')}` : ''}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}

      {/* ==================== TAB 3: CONTEXT ==================== */}
      {tab === 'context' ? (
        <div>
          <div style={{ marginBottom: 20 }}>
            <div className="section-bar">
              <h3 className="section-h">Baseline at event time</h3>
            </div>
            {detail.context?.baseline_at_event || detail.detection?.baseline_at_event ? (
              (() => {
                const b = detail.context?.baseline_at_event ?? detail.detection?.baseline_at_event!;
                return (
                  <div className="evidence-list" style={{ marginBottom: 0 }}>
                    <div className="evidence-row">
                      <span className="evidence-label">Route p50 / p90</span>
                      <span className="mono evidence-val">
                        {typeof b.p50_bytes === 'number' ? `${Math.round(b.p50_bytes).toLocaleString()} B` : '—'} /{' '}
                        {typeof b.p90_bytes === 'number' ? `${Math.round(b.p90_bytes).toLocaleString()} B` : '—'}
                      </span>
                    </div>
                    {typeof b.samples === 'number' ? (
                      <div className="evidence-row">
                        <span className="evidence-label">Clean samples</span>
                        <span className="mono evidence-val">{b.samples.toLocaleString()}</span>
                      </div>
                    ) : null}
                  </div>
                );
              })()
            ) : (
              <p style={{ fontSize: 13, color: 'var(--ink-muted)' }}>
                {detail.context?.baseline_note || 'Baseline unavailable at event time.'}
              </p>
            )}
          </div>

          <div style={{ marginBottom: 20 }}>
            <div className="section-bar">
              <h3 className="section-h">Adjacent requests</h3>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: 13 }}>
              {detail.context?.previous_event ? (
                <button
                  type="button"
                  className="text-action"
                  onClick={() => onSelectEvent(detail.context!.previous_event!.event_id)}
                >
                  <ArrowLeftIcon size={12} />
                  <span>
                    Previous: {detail.context.previous_event.method} {detail.context.previous_event.route_template} (
                    {detail.context.previous_event.status_code})
                  </span>
                </button>
              ) : (
                <span style={{ color: 'var(--ink-muted)' }}>No earlier request recorded in this snapshot.</span>
              )}

              {detail.context?.next_event ? (
                <button
                  type="button"
                  className="text-action"
                  onClick={() => onSelectEvent(detail.context!.next_event!.event_id)}
                >
                  <span>
                    Next: {detail.context.next_event.method} {detail.context.next_event.route_template} (
                    {detail.context.next_event.status_code})
                  </span>
                  <ArrowRightIcon size={12} />
                </button>
              ) : (
                <span style={{ color: 'var(--ink-muted)' }}>No later request recorded in this snapshot.</span>
              )}
            </div>
          </div>

          {(detail.context?.linked_alerts ?? []).length > 0 ? (
            <div>
              <div className="section-bar">
                <h3 className="section-h">Linked alerts</h3>
              </div>
              <table className="ed-table">
                <thead>
                  <tr>
                    <th>Alert</th>
                    <th>Severity</th>
                    <th className="right">Time (UTC)</th>
                  </tr>
                </thead>
                <tbody>
                  {(detail.context?.linked_alerts ?? []).map((al) => (
                    <tr key={al.alert_id} className="row-click" onClick={() => onOpenAlert(al.alert_id)}>
                      <td className="mono" style={{ color: 'var(--plum)' }}>{al.alert_id}</td>
                      <td>{al.severity}</td>
                      <td className="num-right-mono">{al.time.slice(11, 19)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </div>
      ) : null}

      {/* ==================== TAB 4: API & MCP ==================== */}
      {tab === 'api' ? (
        <div>
          <div style={{ marginBottom: 16 }}>
            <div className="section-bar" style={{ marginBottom: 6 }}>
              <h3 className="section-h">HTTP API (read-only)</h3>
              <button
                type="button"
                className="quiet-action"
                onClick={() => {
                  navigator.clipboard?.writeText(`GET ${apiEndpoint}`).catch(() => {});
                  onToast('API path copied.');
                }}
              >
                <CopyIcon size={12} />
                <span>Copy</span>
              </button>
            </div>
            <pre className="code-dark" style={{ borderRadius: 'var(--rad-sm)', background: 'var(--bg-code)' }}>
              {`GET ${apiEndpoint}\nGET /v1/identity/events/${encodeURIComponent(detail.event_id)}/explain`}
            </pre>
          </div>

          <div style={{ marginBottom: 16 }}>
            <div className="section-bar" style={{ marginBottom: 6 }}>
              <h3 className="section-h">MCP tool call (read-only)</h3>
              <button
                type="button"
                className="quiet-action"
                onClick={() => {
                  navigator.clipboard?.writeText(mcpToolCall).catch(() => {});
                  onToast('MCP call copied.');
                }}
              >
                <CopyIcon size={12} />
                <span>Copy</span>
              </button>
            </div>
            <pre className="code-dark" style={{ borderRadius: 'var(--rad-sm)', background: 'var(--bg-code)' }}>
              {mcpToolCall}
            </pre>
          </div>

          <details>
            <summary style={{ cursor: 'pointer', fontSize: 13, fontWeight: 500, color: 'var(--ink-secondary)' }}>
              Raw trace.request.v1 JSON
            </summary>
            <pre
              className="code-dark"
              style={{
                marginTop: 8,
                borderRadius: 'var(--rad-sm)',
                background: 'var(--bg-code)',
                maxHeight: 240,
              }}
            >
              {JSON.stringify(detail, null, 2)}
            </pre>
          </details>
        </div>
      ) : null}
    </aside>
  );
};
