import React, { useEffect, useMemo, useState } from 'react';
import { apiGet } from '../lib/api';
import type {
  AlertEvent,
  AnalyticsResponse,
  DateRangeKey,
  IdentityCoverageResponse,
  OverviewState,
  ThemeMode,
} from '../lib/types';
import { formatUtcTime } from '../lib/format';
import {
  deriveEventHeadline,
  deriveOverviewRequestLine,
  splitPathLeaf,
} from '../lib/alertPresentation';
import {
  ArrowRightIcon,
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  PriorityGlyph,
  RouteBranchIcon,
} from '../components/Icons';
import { VernierReadinessTicks } from '../components/VernierScale';
import { SkeletonOverview } from '../components/Skeletons';

interface OverviewViewProps {
  analytics: AnalyticsResponse | null;
  alerts: AlertEvent[];
  theme: ThemeMode;
  loading: boolean;
  streamPaused: boolean;
  onNavigate: (
    view: 'alerts' | 'identities' | 'coverage' | 'delivery' | 'settings',
    opts?: {
      alertId?: string;
      service?: string;
      coverageTab?: 'analytics' | 'routes' | 'requests' | 'fields';
      attribution?: 'all' | 'unattributed' | 'attributed';
      settingsTab?: 'expected' | 'identity';
      sourceId?: string | null;
    }
  ) => void;
}

const SEV_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };

const RANGE_LABELS: Record<DateRangeKey, string> = {
  '15m': 'Last 15 minutes',
  '1h': 'Last hour',
  '6h': 'Last 6 hours',
  '24h': 'Last 24 hours',
  '7d': 'Last 7 days',
};

function formatAge(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || Number.isNaN(seconds)) return 'No requests yet';
  if (seconds < 60) return `${Math.max(1, Math.round(seconds))}s ago`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} min ago`;
  return `${(seconds / 3600).toFixed(1)} hr ago`;
}

function renderDeliveryCell(alert: AlertEvent): React.ReactNode {
  const ds = alert.delivery_summary;
  if (ds?.status === 'accepted') {
    return (
      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: 'var(--green)', fontWeight: 500 }}>
        <CheckIcon size={13} />
        <span>Accepted</span>
        {ds.http_status ? (
          <span className="mono" style={{ color: 'var(--ink-muted)', fontWeight: 400, marginLeft: 2 }}>
            {ds.http_status}
          </span>
        ) : null}
      </span>
    );
  }
  if (ds?.status === 'failed') {
    return (
      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: 'var(--coral)', fontWeight: 500 }}>
        <RouteBranchIcon size={13} />
        <span>Delivery failed{ds.http_status ? ` · ${ds.http_status}` : ''}</span>
      </span>
    );
  }
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: 'var(--amber-ink)', fontWeight: 500 }}>
      <RouteBranchIcon size={13} />
      <span>No destination matched</span>
    </span>
  );
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  analytics,
  alerts,
  theme,
  loading,
  streamPaused,
  onNavigate,
}) => {
  const [alertFilter, setAlertFilter] = useState<'unreviewed' | 'all' | 'reviewed'>('unreviewed');
  const [trafficRange, setTrafficRange] = useState<DateRangeKey>('1h');
  const [rangeAnalytics, setRangeAnalytics] = useState<AnalyticsResponse | null>(null);
  const [identityCov, setIdentityCov] = useState<IdentityCoverageResponse | null>(null);

  useEffect(() => {
    let cancelled = false;
    void apiGet<AnalyticsResponse>(`/v1/analytics?range=${trafficRange}`)
      .then((res) => {
        if (!cancelled) setRangeAnalytics(res);
      })
      .catch(() => {});
    void apiGet<IdentityCoverageResponse>('/v1/identity/coverage')
      .then((res) => {
        if (!cancelled) setIdentityCov(res);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [trafficRange]);

  // Single quiet contextual impairment link ONLY when an identity source is impaired!
  const impairedSourceNotice = useMemo(() => {
    const healthList = identityCov?.source_health ?? [];
    for (const st of healthList) {
      const svc = st.services?.[0] || 'service';
      const roleGap = st.failure_reasons_ranked.find(
        (r) =>
          r.reason_code === 'missing_role_claim' ||
          r.reason_code === 'role_missing' ||
          r.reason_code === 'role_explicitly_empty'
      );
      if (roleGap && roleGap.affected_requests > 0) {
        return {
          sourceId: st.source_id,
          service: svc,
          text: `${roleGap.affected_requests.toLocaleString()} requests lost role context on ${svc}. Inspect mapping`,
        };
      }
      if (st.health_state === 'trust_cutoff_exceeded') {
        return {
          sourceId: st.source_id,
          service: svc,
          text: `Signing-key trust deadline expired on ${st.name} (${svc}). Inspect source`,
        };
      }
      if (st.health_state === 'mapping_drift' || (st.rollout?.rollout_drift?.length ?? 0) > 0) {
        return {
          sourceId: st.source_id,
          service: svc,
          text: `${st.rollout.collectors_up_to_date} of ${st.rollout.collectors_total} collectors on revision ${st.rollout.active_revision} for ${st.name}. Inspect rollout`,
        };
      }
      const audFail = st.failure_reasons_ranked.find((r) => r.reason_code === 'audience_mismatch');
      if (audFail && audFail.affected_requests > 0) {
        return {
          sourceId: st.source_id,
          service: svc,
          text: `${audFail.affected_requests.toLocaleString()} tokens failed audience check on ${svc}. Inspect mapping`,
        };
      }
      const tenConf = st.failure_reasons_ranked.find((r) => r.reason_code === 'tenant_conflict');
      if (tenConf && tenConf.affected_requests > 0) {
        return {
          sourceId: st.source_id,
          service: svc,
          text: `${tenConf.affected_requests.toLocaleString()} requests had conflicting tenant evidence on ${svc}. Compare evidence`,
        };
      }
      if (st.health_state === 'degraded' || st.health_state === 'disabled') {
        return {
          sourceId: st.source_id,
          service: svc,
          text: `Identity source ${st.name} is ${st.health_state} on ${svc}. Inspect source`,
        };
      }
    }
    return null;
  }, [identityCov]);

  const sortedAlerts = useMemo(() => {
    return [...alerts].sort(
      (a, b) => (SEV_RANK[b.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0) || b.timestamp_ms - a.timestamp_ms
    );
  }, [alerts]);

  const unreviewedAlerts = useMemo(
    () => sortedAlerts.filter((a) => !a.verdict || a.verdict === 'open'),
    [sortedAlerts]
  );

  const visibleAlerts = useMemo(() => {
    if (alertFilter === 'unreviewed') return unreviewedAlerts;
    if (alertFilter === 'reviewed') return sortedAlerts.filter((a) => a.verdict && a.verdict !== 'open');
    return sortedAlerts;
  }, [alertFilter, sortedAlerts, unreviewedAlerts]);

  if (loading && !analytics) {
    return <SkeletonOverview theme={theme} />;
  }

  const baseAnalytics = analytics ?? rangeAnalytics;
  const trafficAnalytics = rangeAnalytics ?? analytics;

  const totalEvents = baseAnalytics?.total_events_ingested ?? 0;
  const unreviewedCount = unreviewedAlerts.length;
  const secSinceLast = baseAnalytics?.seconds_since_last_event;

  const state: OverviewState =
    baseAnalytics?.overview_state ??
    (totalEvents === 0
      ? 'first_run'
      : typeof secSinceLast === 'number' && secSinceLast > 900
        ? 'traffic_gap'
        : unreviewedCount > 0
          ? 'active_incident'
          : 'quiet');

  const services = trafficAnalytics?.active_services ?? baseAnalytics?.active_services ?? [];
  const svcNames = services.map((s) => s.service).join(', ') || 'deployment';

  const routesSum = trafficAnalytics?.routes_summary ?? baseAnalytics?.routes_summary ?? {
    total: 0,
    baselined: 0,
    learning: 0,
  };
  const learningServices = services
    .filter((s) => (s.routes_learning ?? Math.max(0, s.routes_learned - (s.routes_baselined ?? s.routes_learned))) > 0)
    .map((s) => s.service);

  const idCov = trafficAnalytics?.identity_coverage ?? baseAnalytics?.identity_coverage;
  const unattributedCount =
    idCov?.unattributed_requests ??
    (idCov ? Math.max(0, idCov.total_requests - idCov.authenticated_requests) : 0);
  const totalRequestsInCoverage = idCov?.total_requests ?? totalEvents;

  const destSum = baseAnalytics?.destinations_summary ?? {
    total: 0,
    enabled: 0,
    last_accepted_ms: null,
    failing_count: 0,
  };

  // ==================== STATE 1: FIRST RUN ====================
  if (state === 'first_run') {
    return (
      <div className="view-enter">
        <div className="decision-head" style={{ marginBottom: 24 }}>
          <div>
            <h1 className="decision-title">Connect your first source</h1>
            <p className="decision-sub">
              Oddleaf is listening on <span className="mono">POST /v1/ingest</span>, and no API requests have arrived yet.
            </p>
          </div>
          <button type="button" className="text-action" onClick={() => onNavigate('coverage')}>
            <span>Open coverage</span>
            <ArrowRightIcon size={13} />
          </button>
        </div>

        <div style={{ borderTop: '1px solid var(--border-rule)' }}>
          <div className="step-row">
            <div>
              <div style={{ fontWeight: 600, fontSize: 14.5 }}>1. Mirror traffic from Envoy, NGINX, Traefik, or Caddy</div>
              <p style={{ fontSize: 13.5, color: 'var(--ink-secondary)', marginTop: 4 }}>
                Stream masked HTTP metadata asynchronously via the collector sidecar, or replay access logs locally.
              </p>
            </div>
            <button type="button" className="text-action" onClick={() => onNavigate('coverage', { coverageTab: 'analytics' })}>
              <span>Inspect sources</span>
              <ArrowRightIcon size={12} />
            </button>
          </div>

          <div className="step-row">
            <div>
              <div style={{ fontWeight: 600, fontSize: 14.5 }}>2. Verify the first masked request</div>
              <p style={{ fontSize: 13.5, color: 'var(--ink-secondary)', marginTop: 4 }}>
                Confirm service name, route template, hashed account, and captured fields arrive without credentials or raw PII.
              </p>
            </div>
            <button type="button" className="text-action" onClick={() => onNavigate('coverage', { coverageTab: 'requests' })}>
              <span>Recent requests</span>
              <ArrowRightIcon size={12} />
            </button>
          </div>

          <div className="step-row">
            <div>
              <div style={{ fontWeight: 600, fontSize: 14.5 }}>3. Add an internal webhook destination</div>
              <p style={{ fontSize: 13.5, color: 'var(--ink-secondary)', marginTop: 4 }}>
                Configure Slack, PagerDuty, or an HMAC-signed webhook and verify delivery with a labeled test.
              </p>
            </div>
            <button type="button" className="text-action" onClick={() => onNavigate('delivery')}>
              <span>Add destination</span>
              <ArrowRightIcon size={12} />
            </button>
          </div>
        </div>
      </div>
    );
  }

  const leadAlert = unreviewedAlerts[0] ?? sortedAlerts[0] ?? null;

  return (
    <div className="view-enter">
      {/* Traffic Gap Warning (zero alerts and zero visibility never look alike!) */}
      {state === 'traffic_gap' ? (
        <div
          className="mcp-notice"
          role="alert"
          style={{ marginTop: 0, marginBottom: 22, justifyContent: 'space-between' }}
        >
          <span>
            No requests observed for {Math.max(1, Math.round((secSinceLast ?? 60) / 60))} minutes (last request{' '}
            {baseAnalytics?.last_event_ts_ms ? `${formatUtcTime(baseAnalytics.last_event_ts_ms)} UTC` : 'unknown'} ·{' '}
            {svcNames}). Silence does not mean traffic is safe.
          </span>
          <button type="button" className="receipt-strip-btn" onClick={() => onNavigate('coverage')}>
            <span>Check source</span>
            <ArrowRightIcon size={13} />
          </button>
        </div>
      ) : null}

      {/* SECTION 1: ALERTS (Matches Oddleaf-Activity-{light,dark}.png) */}
      <section aria-label="Alerts" style={{ marginBottom: 38 }}>
        <div className="section-bar" style={{ marginBottom: 14 }}>
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
            <h1 className="decision-title">Alerts</h1>
            <span className="sep-pipe" aria-hidden="true" />
            <div className="quiet-select-wrap">
              <select
                className="quiet-select"
                aria-label="Filter alerts on Overview"
                value={alertFilter}
                onChange={(e) => setAlertFilter(e.target.value as 'unreviewed' | 'all' | 'reviewed')}
                style={{ color: 'var(--ink-secondary)' }}
              >
                <option value="unreviewed">{unreviewedCount} unreviewed</option>
                <option value="all">{sortedAlerts.length} total</option>
                <option value="reviewed">{sortedAlerts.length - unreviewedCount} reviewed</option>
              </select>
              <ChevronDownIcon size={12} />
            </div>
            {streamPaused ? <span className="inline-paused">Updates paused</span> : null}
          </div>

          {leadAlert ? (
            <button
              type="button"
              className="text-action"
              style={{ fontWeight: 500 }}
              onClick={() => onNavigate('alerts', { alertId: leadAlert.alert_id })}
            >
              <span>Review next</span>
              <ArrowRightIcon size={13} />
            </button>
          ) : (
            <span style={{ fontSize: 13, color: 'var(--ink-muted)' }}>
              Latest request {formatAge(secSinceLast)}
            </span>
          )}
        </div>

        {visibleAlerts.length === 0 ? (
          <div
            style={{
              padding: '18px 0',
              borderTop: '1px solid var(--border-rule)',
              borderBottom: '1px solid var(--border-subtle)',
              color: 'var(--ink-secondary)',
              fontSize: 13.5,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 12,
              flexWrap: 'wrap',
            }}
          >
            <span>
              {alertFilter === 'unreviewed'
                ? impairedSourceNotice
                  ? `No unreviewed alerts · latest request ${formatAge(secSinceLast)} across ${svcNames} (an identity dependency requires attention).`
                  : `No unreviewed alerts · latest request ${formatAge(secSinceLast)} across ${svcNames}.`
                : 'No alerts match this filter.'}
            </span>
            {alertFilter === 'unreviewed' && impairedSourceNotice ? (
              <button
                type="button"
                className="text-action"
                onClick={() =>
                  onNavigate('settings', {
                    settingsTab: 'identity',
                    sourceId: impairedSourceNotice.sourceId,
                    service: impairedSourceNotice.service,
                  })
                }
              >
                <span>{impairedSourceNotice.text}</span>
                <ArrowRightIcon size={12} />
              </button>
            ) : null}
          </div>
        ) : (
          <div className="ed-table-scroll">
            <table className="ed-table">
              <thead>
                <tr>
                  <th style={{ width: 112 }}>Priority</th>
                  <th>Activity</th>
                  <th>Service and account</th>
                  <th>Delivery</th>
                  <th className="right">Time (UTC)</th>
                </tr>
              </thead>
              <tbody>
                {visibleAlerts.slice(0, 8).map((a) => {
                  const idDec = a.signals?.identity_decision as
                    | { tenant_evidence?: { resource_owner_tenant?: string | null; active_tenant?: string | null; status?: string } }
                    | undefined;
                  const verifiedTen =
                    idDec?.tenant_evidence?.status === 'present'
                      ? idDec.tenant_evidence.resource_owner_tenant || idDec.tenant_evidence.active_tenant || null
                      : null;
                  const tenant =
                    verifiedTen ??
                    (typeof a.signals?.resource_owner_tenant === 'string' && a.signals.resource_owner_tenant
                      ? a.signals.resource_owner_tenant
                      : typeof a.signals?.actor_tenant === 'string' && a.signals.actor_tenant
                        ? a.signals.actor_tenant
                        : typeof a.signals?.tenant_org_hash === 'string' && a.signals.tenant_org_hash
                          ? a.signals.tenant_org_hash
                          : null);
                  const reqLine = deriveOverviewRequestLine(a);
                  const pathSplit = reqLine.path ? splitPathLeaf(reqLine.path) : null;

                  return (
                    <tr
                      key={a.alert_id}
                      className="row-click"
                      onClick={() => onNavigate('alerts', { alertId: a.alert_id })}
                    >
                      <td style={{ verticalAlign: 'top', paddingTop: 12, paddingBottom: 12 }}>
                        <PriorityGlyph severity={a.severity} showLabel />
                      </td>
                      <td style={{ verticalAlign: 'top', paddingTop: 12, paddingBottom: 12 }}>
                        <div style={{ fontWeight: 600, fontSize: 13.5, color: 'var(--ink-primary)', lineHeight: '19px' }}>
                          {deriveEventHeadline(a)}
                        </div>
                        {pathSplit ? (
                          <div className="mono" style={{ fontSize: 12.5, color: 'var(--ink-muted)', marginTop: 3 }}>
                            <span>{reqLine.method} </span>
                            <span>{pathSplit.prefix}</span>
                            <span className="path-leaf">{pathSplit.leaf}</span>
                            {reqLine.suffix ? (
                              <span style={{ marginLeft: 10, color: 'var(--ink-secondary)' }}>{reqLine.suffix}</span>
                            ) : null}
                          </div>
                        ) : null}
                      </td>
                      <td style={{ verticalAlign: 'top', paddingTop: 12, paddingBottom: 12 }}>
                        <div style={{ fontSize: 13.5, lineHeight: '19px' }}>
                          <strong style={{ fontWeight: 600, color: 'var(--ink-primary)' }}>{a.service}</strong>
                          {tenant ? (
                            <span className="mono" style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
                              {' '}· {tenant}
                            </span>
                          ) : null}
                        </div>
                        <div className="mono" style={{ fontSize: 12.5, color: 'var(--ink-secondary)', marginTop: 2 }}>
                          {a.actor_id}
                        </div>
                      </td>
                      <td style={{ verticalAlign: 'top', paddingTop: 12, paddingBottom: 12, whiteSpace: 'nowrap' }}>
                        {renderDeliveryCell(a)}
                      </td>
                      <td
                        className="num-right-mono"
                        style={{ verticalAlign: 'top', paddingTop: 12, paddingBottom: 12, color: 'var(--ink-secondary)' }}
                      >
                        {formatUtcTime(a.timestamp_ms)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* SECTION 2: TRAFFIC (Matches Oddleaf-Activity-{light,dark}.png with Vernier Tick Cells) */}
      <section aria-label="Traffic">
        <div className="section-bar" style={{ marginBottom: 14 }}>
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 12 }}>
            <h2 className="decision-title" style={{ fontSize: 21 }}>Traffic</h2>
            <span className="sep-pipe" aria-hidden="true" />
            <div className="quiet-select-wrap">
              <select
                className="quiet-select"
                aria-label="Observed traffic time range"
                value={trafficRange}
                onChange={(e) => setTrafficRange(e.target.value as DateRangeKey)}
                style={{ color: 'var(--ink-secondary)' }}
              >
                {(Object.keys(RANGE_LABELS) as DateRangeKey[]).map((k) => (
                  <option key={k} value={k}>
                    {RANGE_LABELS[k]}
                  </option>
                ))}
              </select>
              <ChevronDownIcon size={12} />
            </div>
          </div>

          <button type="button" className="text-action" style={{ fontWeight: 500 }} onClick={() => onNavigate('coverage')}>
            <span>Coverage</span>
            <ArrowRightIcon size={13} />
          </button>
        </div>

        <div className="ed-table-scroll">
          <table className="ed-table">
            <thead>
              <tr>
                <th>Service</th>
                <th className="right">Last request (UTC)</th>
                <th className="right">Requests</th>
                <th className="right">Identities</th>
                <th className="right">Routes ready</th>
                <th className="right">Alerts</th>
              </tr>
            </thead>
            <tbody>
              {services.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ color: 'var(--ink-muted)', padding: '14px 0' }}>
                    No requests observed in {RANGE_LABELS[trafficRange].toLowerCase()}.
                  </td>
                </tr>
              ) : (
                services.map((svc) => {
                  const baselined = svc.routes_baselined ?? svc.routes_learned;
                  const totalR = svc.routes_learned;

                  return (
                    <tr
                      key={svc.service}
                      className="row-click"
                      onClick={() => onNavigate('coverage', { service: svc.service })}
                    >
                      <td style={{ fontWeight: 600, color: 'var(--ink-primary)' }}>{svc.service}</td>
                      <td className="num-right-mono" style={{ color: 'var(--ink-secondary)' }}>
                        {svc.last_event_ts_ms ? formatUtcTime(svc.last_event_ts_ms) : '—'}
                      </td>
                      <td className="num-right-mono">{svc.events.toLocaleString()}</td>
                      <td className="num-right-mono">{svc.actors.toLocaleString()}</td>
                      <td className="right">
                        <VernierReadinessTicks ready={baselined} total={totalR} />
                      </td>
                      <td
                        className="num-right-mono"
                        style={{
                          color: svc.alerts > 0 ? 'var(--plum)' : 'var(--ink-secondary)',
                          fontWeight: svc.alerts > 0 ? 600 : 400,
                        }}
                      >
                        {svc.alerts.toLocaleString()}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Quiet Inline Bottom Exception Links (plus single contextual identity impairment link when impaired!) */}
        {impairedSourceNotice || unattributedCount > 0 || routesSum.learning > 0 || unreviewedCount === 0 ? (
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              flexWrap: 'wrap',
              gap: '8px 14px',
              marginTop: 14,
              fontSize: 13,
            }}
          >
            {impairedSourceNotice ? (
              <button
                type="button"
                className="text-action"
                style={{ color: 'var(--amber-ink)' }}
                onClick={() =>
                  onNavigate('settings', {
                    settingsTab: 'identity',
                    sourceId: impairedSourceNotice.sourceId,
                    service: impairedSourceNotice.service,
                  })
                }
              >
                <span>{impairedSourceNotice.text}</span>
                <ArrowRightIcon size={12} />
              </button>
            ) : null}

            {impairedSourceNotice && unattributedCount > 0 ? (
              <span className="sep-pipe" aria-hidden="true" />
            ) : null}

            {unattributedCount > 0 ? (
              <button
                type="button"
                className="text-action"
                onClick={() => onNavigate('coverage', { coverageTab: 'requests', attribution: 'unattributed' })}
              >
                <span>
                  {unattributedCount.toLocaleString()} of {totalRequestsInCoverage.toLocaleString()} requests unattributed
                </span>
                <ChevronRightIcon size={12} />
              </button>
            ) : null}

            {unattributedCount > 0 && routesSum.learning > 0 ? (
              <span className="sep-pipe" aria-hidden="true" />
            ) : null}

            {routesSum.learning > 0 ? (
              <button
                type="button"
                className="text-action"
                onClick={() => onNavigate('coverage', { coverageTab: 'routes' })}
              >
                <span>
                  {routesSum.learning} {routesSum.learning === 1 ? 'route' : 'routes'} learning
                  {learningServices.length === 1 ? ` on ${learningServices[0]}` : ''}
                </span>
                <ChevronRightIcon size={12} />
              </button>
            ) : null}

            {unreviewedCount === 0 ? (
              <>
                {unattributedCount > 0 || routesSum.learning > 0 ? (
                  <span className="sep-pipe" aria-hidden="true" />
                ) : null}
                <button type="button" className="text-action" onClick={() => onNavigate('delivery')}>
                  <span>
                    {destSum.total === 0
                      ? 'No external destination configured'
                      : destSum.failing_count > 0
                        ? `${destSum.failing_count} destination failing`
                        : `${destSum.enabled} active destination${destSum.enabled === 1 ? '' : 's'}`}
                  </span>
                  <ChevronRightIcon size={12} />
                </button>
              </>
            ) : null}
          </div>
        ) : null}
      </section>
    </div>
  );
};
