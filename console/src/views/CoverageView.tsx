import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { apiGet } from '../lib/api';
import type {
  AnalyticsResponse,
  CalibrationMap,
  CoverageSourceSummary,
  CoverageSourcesResponse,
  DateRangeKey,
  IdentityCoverageResponse,
  IdentityRangeKey,
  LogsListResponse,
  RouteQuantileInfo,
  ServiceCalibration,
  TelemetryLogItem,
  ThemeMode,
} from '../lib/types';
import { safeText, formatUtcTime } from '../lib/format';
import { splitPathLeaf } from '../lib/alertPresentation';
import {
  ArrowLeftIcon,
  ArrowRightIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  CloseIcon,
  RefreshIcon,
  SearchIcon,
} from '../components/Icons';
import { LineChart } from '../components/LineChart';
import { VernierReadinessTicks } from '../components/VernierScale';

export type CoverageTab = 'analytics' | 'routes' | 'fields' | 'requests';
export type AttributionFilter = 'all' | 'unattributed' | 'attributed';
const RANGES: Array<{ key: DateRangeKey; label: string }> = [
  { key: '15m', label: 'Last 15m' },
  { key: '1h', label: 'Last hour' },
  { key: '6h', label: 'Last 6h' },
  { key: '24h', label: 'Last 24h' },
  { key: '7d', label: 'Last 7d' },
];

interface CoverageViewProps {
  calibration: CalibrationMap;
  liveLogs: TelemetryLogItem[];
  streamState: 'connected' | 'reconnecting';
  theme: ThemeMode;
  onToast: (msg: string) => void;
  initialTab?: CoverageTab;
  initialService?: string;
  initialAttribution?: AttributionFilter;
  initialRequestFilter?: { service: string; actorId: string; alertId?: string; nonce: number } | null;
  onReturnToAlert?: (alertId: string) => void;
  onOpenTrace?: (opts: {
    service: string;
    actorId: string;
    tenant?: string | null;
    routeTemplate?: string | null;
    eventId?: string | null;
    anchorTsMs?: number;
  }) => void;
  onOpenIdentitySources?: (opts?: {
    sourceId?: string | null;
    service?: string | null;
    range?: IdentityRangeKey;
  }) => void;
}

interface RouteBaselineRow {
  service: string;
  route: string;
  samples: number;
  p50_bytes: number;
  p90_bytes: number;
  p90_page: number | null;
  baselined: boolean;
}

function fmtTimeMs(ms: number): string {
  try {
    return new Date(ms).toISOString().slice(11, 23);
  } catch {
    return '--:--:--.---';
  }
}

function extractFallbackRouteRows(calibration: CalibrationMap, svcFilter: string): RouteBaselineRow[] {
  const rows: RouteBaselineRow[] = [];
  for (const [svc, cal] of Object.entries(calibration)) {
    if (svcFilter !== 'all' && svc !== svcFilter) continue;
    const raw = (cal as ServiceCalibration).routes ?? (cal as ServiceCalibration).top_routes;
    if (!raw) continue;
    if (Array.isArray(raw)) {
      for (const r of raw) {
        const rec = r as Record<string, unknown>;
        const samples = Number(rec.bytes_n ?? rec.n ?? rec.clean_n ?? 0);
        rows.push({
          service: svc,
          route: safeText(rec.route_template ?? rec.route, 'unknown'),
          samples,
          p50_bytes: Number(rec.bytes_p50 ?? rec.p50_bytes ?? 0),
          p90_bytes: Number(rec.bytes_p90 ?? rec.p90_bytes ?? 0),
          p90_page:
            typeof rec.page_p90 === 'number'
              ? rec.page_p90
              : typeof rec.p90_page === 'number'
                ? rec.p90_page
                : null,
          baselined: typeof rec.baselined === 'boolean' ? rec.baselined : samples >= 5,
        });
      }
    } else {
      for (const [route, r] of Object.entries(raw as Record<string, RouteQuantileInfo>)) {
        const samples = r.bytes_n ?? r.n ?? r.clean_n ?? r.count ?? 0;
        rows.push({
          service: svc,
          route,
          samples,
          p50_bytes: r.bytes_p50 ?? r.p50_bytes ?? 0,
          p90_bytes: r.bytes_p90 ?? r.p90_bytes ?? 0,
          p90_page: r.page_p90 ?? r.p90_page ?? null,
          baselined: typeof r.baselined === 'boolean' ? r.baselined : samples >= 5,
        });
      }
    }
  }
  return rows.sort((a, b) => Number(a.baselined) - Number(b.baselined) || b.samples - a.samples);
}

export const CoverageView: React.FC<CoverageViewProps> = ({
  calibration,
  liveLogs,
  streamState,
  onToast,
  initialTab,
  initialService,
  initialAttribution,
  initialRequestFilter,
  onReturnToAlert,
  onOpenTrace,
  onOpenIdentitySources,
}) => {
  const [subTab, setSubTab] = useState<CoverageTab>(
    initialRequestFilter ? 'requests' : initialTab ?? 'analytics'
  );
  const [range, setRange] = useState<DateRangeKey>('1h');
  const [svcFilter, setSvcFilter] = useState<string>(
    initialRequestFilter?.service || initialService || 'all'
  );
  const [attributionFilter, setAttributionFilter] = useState<AttributionFilter>(initialAttribution ?? 'all');
  const [analytics, setAnalytics] = useState<AnalyticsResponse | null>(null);
  const [loadingAnalytics, setLoadingAnalytics] = useState(true);
  const [analyticsError, setAnalyticsError] = useState<string | null>(null);
  const [showVolLatency, setShowVolLatency] = useState(false);

  // Captured fields / Coverage sources & Identity coverage state
  const [sourcesResp, setSourcesResp] = useState<CoverageSourcesResponse | null>(null);
  const [selectedSourceId, setSelectedSourceId] = useState<string>('');
  const [sourceDetail, setSourceDetail] = useState<CoverageSourceSummary | null>(null);
  const [sourcesError, setSourcesError] = useState<string | null>(null);
  const [identityCov, setIdentityCov] = useState<IdentityCoverageResponse | null>(null);
  const [identityCovError, setIdentityCovError] = useState<string | null>(null);

  // Recent Requests state
  const [logs, setLogs] = useState<TelemetryLogItem[]>([]);
  const [logsError, setLogsError] = useState<string | null>(null);
  const [bufferedLogs, setBufferedLogs] = useState<TelemetryLogItem[]>([]);
  const [paused, setPaused] = useState(false);
  const [searchQ, setSearchQ] = useState(initialRequestFilter?.actorId || '');
  const [returnAlertId, setReturnAlertId] = useState<string | null>(initialRequestFilter?.alertId ?? null);
  const [drawerEvent, setDrawerEvent] = useState<TelemetryLogItem | null>(null);
  const scrollParentRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (initialTab) setSubTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    if (initialService) setSvcFilter(initialService);
  }, [initialService]);

  useEffect(() => {
    if (initialAttribution) setAttributionFilter(initialAttribution);
  }, [initialAttribution]);

  useEffect(() => {
    if (!initialRequestFilter) return;
    setSubTab('requests');
    setSvcFilter(initialRequestFilter.service || 'all');
    setSearchQ(initialRequestFilter.actorId || '');
    setAttributionFilter('all');
    setReturnAlertId(initialRequestFilter.alertId ?? null);
  }, [initialRequestFilter]);

  const loadAnalytics = useCallback(async (r: DateRangeKey, svc: string) => {
    setLoadingAnalytics(true);
    setAnalyticsError(null);
    try {
      const q = new URLSearchParams({ range: r });
      if (svc !== 'all') q.set('service', svc);
      const res = await apiGet<AnalyticsResponse>(`/v1/analytics?${q.toString()}`);
      setAnalytics(res);
    } catch (err) {
      setAnalyticsError(err instanceof Error ? err.message : 'Unable to load coverage telemetry');
    } finally {
      setLoadingAnalytics(false);
    }
  }, []);

  const loadLogs = useCallback(async () => {
    setLogsError(null);
    try {
      const q = new URLSearchParams({ limit: '500' });
      if (attributionFilter !== 'all') q.set('attribution', attributionFilter);
      const res = await apiGet<LogsListResponse>(`/v1/logs?${q.toString()}`);
      setLogs(res.logs ?? []);
    } catch (err) {
      setLogsError(err instanceof Error ? err.message : 'Unable to load recent requests');
    }
  }, [attributionFilter]);

  const loadSources = useCallback(async () => {
    setSourcesError(null);
    try {
      const res = await apiGet<CoverageSourcesResponse>('/v1/coverage/sources');
      setSourcesResp(res);
      if (res.sources?.length > 0) {
        setSelectedSourceId((prev) => prev || res.sources[0].source_id);
      }
    } catch (err) {
      setSourcesError(err instanceof Error ? err.message : 'Captured field diagnostics unavailable');
    }
  }, []);

  const loadIdentityCoverage = useCallback(async (r: DateRangeKey, svc: string) => {
    setIdentityCovError(null);
    const rangeMsMap: Record<DateRangeKey, number> = {
      '15m': 15 * 60 * 1000,
      '1h': 60 * 60 * 1000,
      '6h': 6 * 3600 * 1000,
      '24h': 24 * 3600 * 1000,
      '7d': 7 * 24 * 3600 * 1000,
    };
    try {
      const nowMs = Date.now();
      const q = new URLSearchParams({
        from_ms: String(nowMs - rangeMsMap[r]),
        until_ms: String(nowMs),
      });
      if (svc !== 'all') q.set('service', svc);
      const res = await apiGet<IdentityCoverageResponse>(`/v1/identity/coverage?${q.toString()}`);
      setIdentityCov(res);
    } catch (err) {
      setIdentityCovError(err instanceof Error ? err.message : 'Identity coverage unavailable');
    }
  }, []);

  useEffect(() => {
    void loadAnalytics(range, svcFilter);
    void loadIdentityCoverage(range, svcFilter);
  }, [range, svcFilter, loadAnalytics, loadIdentityCoverage]);

  useEffect(() => {
    void loadLogs();
    void loadSources();
  }, [loadLogs, loadSources]);

  useEffect(() => {
    if (!selectedSourceId) {
      setSourceDetail(null);
      return;
    }
    let cancelled = false;
    void apiGet<CoverageSourceSummary>(`/v1/coverage/sources/${encodeURIComponent(selectedSourceId)}`)
      .then((res) => {
        if (!cancelled) setSourceDetail(res);
      })
      .catch(() => {
        const fallback = sourcesResp?.sources?.find((s) => s.source_id === selectedSourceId) ?? null;
        if (!cancelled) setSourceDetail(fallback);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedSourceId, sourcesResp]);

  // Live SSE log merging with pause-on-scroll / text selection
  const lastLogId = useRef<string | null>(null);
  useEffect(() => {
    if (liveLogs.length === 0) return;
    const newest = liveLogs[0];
    if (newest.event_id === lastLogId.current) return;
    lastLogId.current = newest.event_id;
    const sel = window.getSelection()?.toString() ?? '';
    if (paused || sel.length > 0) {
      if (sel.length > 0 && !paused) setPaused(true);
      setBufferedLogs((prev) => [newest, ...prev].slice(0, 500));
    } else {
      setLogs((prev) => [newest, ...prev].slice(0, 2000));
    }
  }, [liveLogs, paused]);

  const serviceOptions = useMemo(() => {
    const s = new Set<string>([
      ...Object.keys(calibration),
      ...(analytics?.active_services ?? []).map((x) => x.service),
    ]);
    return Array.from(s).sort();
  }, [calibration, analytics]);

  // Reconcile Routes & Baselines 100% with analytics.routes_list when present!
  const routeRows = useMemo<RouteBaselineRow[]>(() => {
    if (Array.isArray(analytics?.routes_list)) {
      return analytics.routes_list
        .filter((r) => svcFilter === 'all' || r.service === svcFilter)
        .map((r) => ({
          service: r.service,
          route: r.route_template,
          samples: r.samples,
          p50_bytes: r.p50_bytes,
          p90_bytes: r.p90_bytes,
          p90_page: r.p90_page ?? null,
          baselined: r.baselined,
        }))
        .sort((a, b) => Number(a.baselined) - Number(b.baselined) || b.samples - a.samples);
    }
    return extractFallbackRouteRows(calibration, svcFilter);
  }, [analytics?.routes_list, calibration, svcFilter]);

  const routesReadyCount = useMemo(
    () => routeRows.filter((r) => r.baselined).length,
    [routeRows]
  );

  const filteredLogs = useMemo(() => {
    const q = searchQ.trim().toLowerCase();
    return logs.filter((e) => {
      if (svcFilter !== 'all' && e.service !== svcFilter) return false;
      const isAnon = e.actor_type === 'anonymous' || e.actor_id.startsWith('anon:');
      if (attributionFilter === 'unattributed' && !isAnon) return false;
      if (attributionFilter === 'attributed' && isAnon) return false;
      if (q) {
        const hay = `${e.service} ${e.method} ${e.route_template} ${e.actor_id} ${e.status_code} ${e.client_ip ?? ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [attributionFilter, logs, svcFilter, searchQ]);

  const rowVirtualizer = useVirtualizer({
    count: filteredLogs.length,
    getScrollElement: () => scrollParentRef.current,
    estimateSize: () => 34,
    overscan: 15,
  });

  const resumeLive = () => {
    setLogs((prev) => {
      const seen = new Set(prev.map((x) => x.event_id));
      const fresh = bufferedLogs.filter((x) => !seen.has(x.event_id));
      return [...fresh, ...prev].slice(0, 2000);
    });
    setBufferedLogs([]);
    setPaused(false);
    scrollParentRef.current?.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const series = analytics?.time_series ?? [];
  const labels = series.map((b) => b.label);
  const gaps = series.map((b) => Boolean(b.has_gap));
  const alertMarkers = series
    .map((b, index) => ({ index, count: Math.round(b.alerts ?? 0) }))
    .filter((m) => m.count > 0);

  return (
    <div className="view-enter">
      {/* Return link when opened from Alerts' "View all N related requests →" */}
      {returnAlertId && onReturnToAlert ? (
        <button
          type="button"
          className="text-action"
          style={{ marginBottom: 10 }}
          onClick={() => onReturnToAlert(returnAlertId)}
        >
          <ArrowLeftIcon size={13} />
          <span>Back to alert</span>
        </button>
      ) : null}

      {/* Editorial Page Header */}
      <div className="decision-head" style={{ marginBottom: 18 }}>
        <div style={{ display: 'flex', alignItems: 'baseline', gap: 14, flexWrap: 'wrap' }}>
          <h1 className="decision-title">Coverage</h1>
          {svcFilter !== 'all' ? (
            <span style={{ fontSize: 13.5, color: 'var(--ink-secondary)' }}>
              Scoped to <strong style={{ color: 'var(--ink-primary)' }}>{svcFilter}</strong>{' '}
              <button
                type="button"
                className="text-action"
                style={{ marginLeft: 4 }}
                onClick={() => setSvcFilter('all')}
              >
                Clear filter
              </button>
            </span>
          ) : null}
        </div>

        <div className="btn-row" style={{ gap: 14 }}>
          <div className="quiet-select-wrap">
            <select
              className="quiet-select"
              aria-label="Filter coverage by service"
              value={svcFilter}
              onChange={(e) => setSvcFilter(e.target.value)}
            >
              <option value="all">All services</option>
              {serviceOptions.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
            <ChevronDownIcon size={12} />
          </div>

          <div className="quiet-select-wrap">
            <select
              className="quiet-select"
              aria-label="Coverage time range"
              value={range}
              onChange={(e) => setRange(e.target.value as DateRangeKey)}
            >
              {RANGES.map((r) => (
                <option key={r.key} value={r.key}>
                  {r.label}
                </option>
              ))}
            </select>
            <ChevronDownIcon size={12} />
          </div>

          <button
            type="button"
            className="icon-btn"
            aria-label="Refresh coverage"
            title="Refresh coverage"
            onClick={() => {
              void loadAnalytics(range, svcFilter);
              void loadIdentityCoverage(range, svcFilter);
              void loadLogs();
              void loadSources();
            }}
          >
            <RefreshIcon size={14} />
          </button>
        </div>
      </div>

      {/* Crisp Hairline Sub-Tabs */}
      <div className="ed-tabs" role="tablist" aria-label="Coverage sections">
        <button
          type="button"
          role="tab"
          aria-selected={subTab === 'analytics'}
          className={`ed-tab ${subTab === 'analytics' ? 'active' : ''}`}
          onClick={() => setSubTab('analytics')}
        >
          Overview
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === 'routes'}
          className={`ed-tab ${subTab === 'routes' ? 'active' : ''}`}
          onClick={() => setSubTab('routes')}
        >
          <span>Routes &amp; Baselines</span>
          <span className="nav-count-text">{routeRows.length}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === 'fields'}
          className={`ed-tab ${subTab === 'fields' ? 'active' : ''}`}
          onClick={() => setSubTab('fields')}
        >
          <span>Captured fields</span>
          {sourcesResp?.sources?.length ? (
            <span className="nav-count-text">{sourcesResp.sources.length}</span>
          ) : null}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === 'requests'}
          className={`ed-tab ${subTab === 'requests' ? 'active' : ''}`}
          onClick={() => setSubTab('requests')}
        >
          Recent requests
        </button>
      </div>

      {/* Fetch error — NEVER misrepresented as an empty installation! */}
      {analyticsError && subTab !== 'requests' ? (
        <div className="error-banner" role="alert" style={{ marginBottom: 20 }}>
          <span>Unable to load coverage telemetry: {analyticsError}</span>
          <button
            type="button"
            className="btn btn-sm btn-crit"
            onClick={() => void loadAnalytics(range, svcFilter)}
          >
            Retry
          </button>
        </div>
      ) : null}

      {/* ==================== TAB 1: OVERVIEW (SOURCES + TIMELINE) ==================== */}
      {subTab === 'analytics' ? (
        loadingAnalytics && !analytics ? (
          <div style={{ padding: '16px 0' }}>
            <div className="skel" style={{ height: 18, width: '40%', marginBottom: 14 }} />
            <div className="skel" style={{ height: 140, width: '100%' }} />
          </div>
        ) : (
          <div>
            {/* Sources Table FIRST */}
            <section aria-label="Observed sources" style={{ marginBottom: 32 }}>
              <div className="section-bar">
                <h2 className="section-h">Sources</h2>
                <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
                  Click a service to scope coverage
                </span>
              </div>

              <table className="ed-table">
                <thead>
                  <tr>
                    <th>Service</th>
                    <th>Last arrival (UTC)</th>
                    <th className="right">Requests</th>
                    <th className="right">Identities</th>
                    <th className="right">Routes</th>
                    <th className="right">Attribution</th>
                    <th className="right">Alerts</th>
                  </tr>
                </thead>
                <tbody>
                  {(analytics?.active_services ?? []).length === 0 ? (
                    <tr>
                      <td colSpan={7} style={{ color: 'var(--ink-muted)', padding: '14px 0' }}>
                        No requests observed in this time window.
                      </td>
                    </tr>
                  ) : (
                    (analytics?.active_services ?? []).map((svc) => {
                      const baselined = svc.routes_baselined ?? svc.routes_learned;
                      const totalR = svc.routes_learned;
                      const unattrib = svc.unattributed_requests ?? 0;
                      const attribPct =
                        svc.events > 0 ? Math.max(0, Math.round(((svc.events - unattrib) / svc.events) * 100)) : 100;
                      const isScoped = svcFilter === svc.service;

                      return (
                        <tr
                          key={svc.service}
                          className={`row-click ${isScoped ? 'row-cited' : ''}`}
                          onClick={() => setSvcFilter(isScoped ? 'all' : svc.service)}
                        >
                          <td style={{ fontWeight: 500, color: 'var(--ink-primary)' }}>{svc.service}</td>
                          <td className="mono" style={{ color: 'var(--ink-secondary)' }}>
                            {svc.last_event_ts_ms ? formatUtcTime(svc.last_event_ts_ms) : '—'}
                          </td>
                          <td className="num-right">{svc.events.toLocaleString()}</td>
                          <td className="num-right">{svc.actors.toLocaleString()}</td>
                          <td className="num-right">
                            <VernierReadinessTicks ready={baselined} total={totalR} />
                          </td>
                          <td className="num-right" style={{ color: attribPct < 100 ? 'var(--amber-ink)' : 'var(--ink-secondary)' }}>
                            {attribPct}%
                          </td>
                          <td
                            className="num-right"
                            style={{
                              color: svc.alerts > 0 ? 'var(--coral)' : 'var(--ink-secondary)',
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
            </section>

            {/* Primary Timeline: Requests over time + aligned integer alert markers */}
            <section aria-label="Requests over time" style={{ paddingBottom: 20, borderBottom: '1px solid var(--border-rule)' }}>
              <div className="section-bar">
                <h2 className="section-h">Requests over time</h2>
                <div style={{ display: 'inline-flex', alignItems: 'center', gap: 16, fontSize: 12.5, color: 'var(--ink-muted)' }}>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                    <span style={{ width: 12, height: 2, background: 'var(--plum)' }} /> Requests
                  </span>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                    <span style={{ width: 7, height: 7, borderRadius: '50%', background: 'var(--coral)' }} /> Alerts
                  </span>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                    <span style={{ width: 10, height: 10, background: 'var(--chart-gap)', border: '1px solid var(--chart-gap-stroke)' }} /> Traffic gap
                  </span>
                </div>
              </div>

              <LineChart
                labels={labels}
                gaps={gaps}
                alertMarkers={alertMarkers}
                height={208}
                ariaLabel="Requests over time with aligned alert markers"
                series={[
                  {
                    key: 'requests',
                    label: 'Requests',
                    color: 'var(--plum)',
                    values: series.map((b) => b.requests),
                  },
                ]}
              />
            </section>

            {/* On-demand Response Volume & Latency Disclosure */}
            <div className="ed-disclosure" style={{ marginTop: 18 }}>
              <button
                type="button"
                className="ed-disclosure-btn"
                aria-expanded={showVolLatency}
                onClick={() => setShowVolLatency((v) => !v)}
              >
                {showVolLatency ? <ChevronDownIcon size={13} /> : <ChevronRightIcon size={13} />}
                <span>Show volume &amp; latency</span>
              </button>

              {showVolLatency ? (
                <div className="grid-2" style={{ marginTop: 16 }}>
                  <div>
                    <div className="section-bar">
                      <h3 style={{ fontSize: 14, fontWeight: 600 }}>Response volume (KB)</h3>
                    </div>
                    <LineChart
                      labels={labels}
                      gaps={gaps}
                      height={164}
                      ariaLabel="Response volume in kilobytes"
                      series={[
                        {
                          key: 'resp_kb',
                          label: 'Volume',
                          color: 'var(--plum)',
                          values: series.map((b) => b.resp_kb ?? 0),
                          unit: ' KB',
                        },
                      ]}
                    />
                  </div>
                  <div>
                    <div className="section-bar">
                      <h3 style={{ fontSize: 14, fontWeight: 600 }}>Average latency (ms)</h3>
                    </div>
                    <LineChart
                      labels={labels}
                      gaps={gaps}
                      height={164}
                      ariaLabel="Average request latency in milliseconds"
                      series={[
                        {
                          key: 'lat',
                          label: 'Latency',
                          color: 'var(--ink-secondary)',
                          values: series.map((b) => b.avg_latency_ms ?? 0),
                          unit: ' ms',
                        },
                      ]}
                    />
                  </div>
                </div>
              ) : null}
            </div>
          </div>
        )
      ) : null}

      {/* ==================== TAB 2: ROUTES & BASELINES (RECONCILED) ==================== */}
      {subTab === 'routes' ? (
        <section aria-label="Learned route baselines">
          <div className="section-bar" style={{ marginBottom: 12 }}>
            <h2 className="section-h">
              {routesReadyCount} of {routeRows.length} {routeRows.length === 1 ? 'route' : 'routes'} ready
            </h2>
            <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
              A route becomes ready after 5 clean samples
            </span>
          </div>

          <table className="ed-table">
            <thead>
              <tr>
                <th>Service</th>
                <th>Route</th>
                <th className="right">Samples</th>
                <th className="right">Median (p50)</th>
                <th className="right">p90</th>
                <th className="right">Page p90</th>
                <th className="right">Status</th>
              </tr>
            </thead>
            <tbody>
              {routeRows.length === 0 ? (
                <tr>
                  <td colSpan={7} style={{ color: 'var(--ink-muted)', padding: '16px 0' }}>
                    {analyticsError ? 'Unable to load routes.' : 'No learned routes observed for this filter.'}
                  </td>
                </tr>
              ) : (
                routeRows.map((r) => (
                  <tr key={`${r.service}:${r.route}`}>
                    <td style={{ fontWeight: 500, color: 'var(--ink-primary)' }}>{r.service}</td>
                    <td className="mono" style={{ color: 'var(--ink-primary)' }}>{r.route}</td>
                    <td className="num-right">{r.samples.toLocaleString()}</td>
                    <td className="num-right-mono">{Math.round(r.p50_bytes).toLocaleString()} B</td>
                    <td className="num-right-mono">{Math.round(r.p90_bytes).toLocaleString()} B</td>
                    <td className="num-right-mono" style={{ color: 'var(--ink-muted)' }}>
                      {r.p90_page !== null ? r.p90_page : '—'}
                    </td>
                    <td
                      className="right"
                      style={{
                        color: r.baselined ? 'var(--green)' : 'var(--amber-ink)',
                        fontWeight: 500,
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {r.baselined ? 'Ready' : `Learning (${r.samples}/5)`}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </section>
      ) : null}

      {/* ==================== TAB 2.5: CAPTURED FIELDS & ARCHIVE STORAGE ==================== */}
      {subTab === 'fields' ? (
        <section aria-label="Captured fields and archive coverage">
          {sourcesError && !sourcesResp ? (
            <div className="error-banner" role="alert" style={{ marginBottom: 16 }}>
              <span>{sourcesError}</span>
              <button type="button" className="btn btn-sm btn-crit" onClick={() => void loadSources()}>
                Retry
              </button>
            </div>
          ) : null}

          <div
            className="identity-strip"
            style={{ paddingBottom: 14, borderBottom: '1px solid var(--border-rule)', marginBottom: 20 }}
          >
            <span>
              <span className="id-label">Storage mode</span>
              <span className="id-val">
                {sourcesResp?.storage_mode === 'recent_only'
                  ? 'Recent requests only'
                  : sourcesResp?.storage_mode === 'external_readonly'
                    ? 'External archive (read-only)'
                    : 'Local archive'}
              </span>
            </span>
            {typeof sourcesResp?.retention_days === 'number' ? (
              <span>
                <span className="id-label">Retention</span>
                <span className="mono id-val">{sourcesResp.retention_days} days</span>
              </span>
            ) : null}
            {typeof sourcesResp?.disk_bytes === 'number' ? (
              <span>
                <span className="id-label">Archive disk</span>
                <span className="mono id-val">
                  {(sourcesResp.disk_bytes / (1024 * 1024)).toFixed(2)} MB
                  {typeof sourcesResp.max_bytes === 'number' && sourcesResp.max_bytes > 0
                    ? ` / ${(sourcesResp.max_bytes / (1024 * 1024)).toFixed(0)} MB`
                    : ''}
                </span>
              </span>
            ) : null}
            {typeof sourcesResp?.queue_dropped === 'number' ? (
              <span>
                <span className="id-label">Archive drops</span>
                <span
                  className="mono id-val"
                  style={{ color: sourcesResp.queue_dropped > 0 ? 'var(--amber-ink)' : 'var(--green)' }}
                >
                  {sourcesResp.queue_dropped}
                </span>
              </span>
            ) : null}
            {sourcesResp?.available_from && sourcesResp?.available_until ? (
              <span>
                <span className="id-label">Available UTC</span>
                <span className="mono id-val">
                  {sourcesResp.available_from.slice(0, 10)} → {sourcesResp.available_until.slice(0, 10)}
                </span>
              </span>
            ) : null}
          </div>

          {/* Identity Evidence Coverage Split (6 Distinct Dimensions — Never Conflating Unverified Projection!) */}
          <section aria-label="Identity evidence coverage" style={{ marginBottom: 28 }}>
            <div className="section-bar" style={{ marginBottom: 10, flexWrap: 'wrap' }}>
              <div>
                <h2 className="section-h">Identity evidence coverage</h2>
                <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
                  Event-deduplicated counts — separates credential presence from verified authentication, roles, and tenants
                </span>
              </div>
              {onOpenIdentitySources ? (
                <button
                  type="button"
                  className="text-action"
                  onClick={() =>
                    onOpenIdentitySources({
                      service: svcFilter !== 'all' ? svcFilter : null,
                      range: range === '7d' ? '7d' : range === '24h' ? '24h' : '1h',
                    })
                  }
                >
                  <span>Configure identity sources</span>
                  <ArrowRightIcon size={12} />
                </button>
              ) : null}
            </div>

            {identityCovError && !identityCov ? (
              <div className="error-banner" role="alert" style={{ marginBottom: 14 }}>
                <span>Unable to load identity coverage: {identityCovError}</span>
                <button
                  type="button"
                  className="btn btn-sm btn-crit"
                  onClick={() => void loadIdentityCoverage(range, svcFilter)}
                >
                  Retry
                </button>
              </div>
            ) : (
              (() => {
                const authEv = identityCov?.authentication_evidence;
                const tokEv = identityCov?.valid_access_tokens;
                const supEv = identityCov?.support_role_coverage;
                const tenEv = identityCov?.tenant_routing_readiness;
                const totalEvents = authEv?.total_events ?? analytics?.identity_coverage?.total_requests ?? 0;
                const credPresentNum =
                  authEv != null
                    ? Math.max(0, authEv.total_events - authEv.public_traffic_events)
                    : analytics?.identity_coverage?.authenticated_requests ?? 0;
                const activeTenantNum = analytics?.identity_coverage?.with_tenant_org ?? 0;
                const activeTenantDen = analytics?.identity_coverage?.total_requests ?? totalEvents;
                const heldReasons = Object.entries(tenEv?.held_back_reasons ?? {})
                  .map(([k, v]) => `${k.replace(/_/g, ' ')}: ${v}`)
                  .join(', ');

                const rows: Array<{
                  key: string;
                  label: string;
                  ratio: string;
                  rate: string;
                  tone?: string;
                  detail: string;
                }> = [
                  {
                    key: 'credential_present',
                    label: 'Credential present',
                    ratio: `${credPresentNum.toLocaleString()} / ${totalEvents.toLocaleString()}`,
                    rate: totalEvents > 0 ? `${Math.round((credPresentNum / totalEvents) * 100)}%` : '—',
                    detail:
                      authEv != null
                        ? `${authEv.public_traffic_events.toLocaleString()} public · ${authEv.denied_attempts.toLocaleString()} denied (401/403)`
                        : 'Non-anonymous requests observed (does not confirm authentication)',
                  },
                  {
                    key: 'validated_token',
                    label: 'Validated token',
                    ratio: tokEv
                      ? `${tokEv.numerator.toLocaleString()} / ${tokEv.denominator.toLocaleString()}`
                      : '0 / 0',
                    rate: tokEv?.pct != null ? `${tokEv.pct.toFixed(1)}%` : '—',
                    detail: tokEv
                      ? `Expired: ${tokEv.expired} · Wrong audience: ${tokEv.wrong_audience} · Unsupported: ${tokEv.unsupported_profile} · Unavailable: ${tokEv.unavailable_verification}`
                      : 'No access tokens evaluated in interval',
                  },
                  {
                    key: 'authenticated_principal',
                    label: 'Authenticated principal',
                    ratio: authEv
                      ? `${authEv.numerator.toLocaleString()} / ${authEv.denominator.toLocaleString()}`
                      : '0 / 0',
                    rate: authEv?.pct != null ? `${authEv.pct.toFixed(1)}%` : '—',
                    tone: authEv && authEv.denominator > 0 && authEv.numerator < authEv.denominator ? 'var(--amber-ink)' : undefined,
                    detail: 'Confirmed gateway or application authentication over eligible requests',
                  },
                  {
                    key: 'role_available',
                    label: 'Role available',
                    ratio: supEv
                      ? `${supEv.overall_role_presence.numerator.toLocaleString()} / ${supEv.overall_role_presence.denominator.toLocaleString()}`
                      : '0 / 0',
                    rate: supEv?.overall_role_presence.pct != null ? `${supEv.overall_role_presence.pct.toFixed(1)}%` : '—',
                    detail: supEv
                      ? supEv.denominator && supEv.denominator > 0
                        ? `Support cohort coverage: ${supEv.display} (${supEv.numerator}/${supEv.denominator})`
                        : 'Support cohort coverage: Unknown (no independent support denominator configured)'
                      : 'Support cohort coverage: Unknown',
                  },
                  {
                    key: 'active_tenant',
                    label: 'Active tenant',
                    ratio: `${activeTenantNum.toLocaleString()} / ${activeTenantDen.toLocaleString()}`,
                    rate: activeTenantDen > 0 ? `${Math.round((activeTenantNum / activeTenantDen) * 100)}%` : '—',
                    detail: 'Verified active tenant only (legacy unsigned jwt_org_hash excluded)',
                  },
                  {
                    key: 'resource_owner',
                    label: 'Resource owner',
                    ratio: tenEv
                      ? `${tenEv.numerator.toLocaleString()} / ${tenEv.denominator.toLocaleString()}`
                      : '0 / 0',
                    rate: tenEv?.pct != null ? `${tenEv.pct.toFixed(1)}%` : '—',
                    tone: (tenEv?.held_back_count ?? 0) > 0 ? 'var(--amber-ink)' : undefined,
                    detail:
                      (tenEv?.held_back_count ?? 0) > 0
                        ? `${tenEv!.held_back_count} held back to internal review${heldReasons ? ` (${heldReasons})` : ''}`
                        : 'Authoritative affected customer tenant for tenant-scoped delivery',
                  },
                ];

                return (
                  <div className="ed-table-scroll">
                    <table className="ed-table">
                      <thead>
                        <tr>
                          <th>Identity dimension</th>
                          <th className="right" style={{ paddingRight: 16 }}>Observed / Eligible</th>
                          <th className="right" style={{ paddingRight: 18 }}>Rate</th>
                          <th style={{ paddingLeft: 6 }}>Breakdown &amp; semantics</th>
                        </tr>
                      </thead>
                      <tbody>
                        {rows.map((r) => (
                          <tr key={r.key}>
                            <td style={{ fontWeight: 500, color: 'var(--ink-primary)', whiteSpace: 'nowrap' }}>
                              {r.label}
                            </td>
                            <td className="num-right-mono" style={{ color: 'var(--ink-secondary)', paddingRight: 16, whiteSpace: 'nowrap' }}>
                              {r.ratio}
                            </td>
                            <td
                              className="num-right-mono"
                              style={{
                                color: r.tone ?? 'var(--ink-primary)',
                                fontWeight: 600,
                                paddingRight: 18,
                                whiteSpace: 'nowrap',
                              }}
                            >
                              {r.rate}
                            </td>
                            <td style={{ color: 'var(--ink-secondary)', fontSize: 12.5, paddingLeft: 6 }}>
                              {r.detail}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                );
              })()
            )}
          </section>

          <div className="section-bar" style={{ marginBottom: 12 }}>
            <div style={{ display: 'inline-flex', alignItems: 'center', gap: 12 }}>
              <h2 className="section-h">Captured fields</h2>
              {(sourcesResp?.sources ?? []).length > 0 ? (
                <>
                  <span className="sep-pipe" aria-hidden="true" />
                  <div className="quiet-select-wrap">
                    <select
                      className="quiet-select"
                      aria-label="Select proxy source"
                      value={selectedSourceId}
                      onChange={(e) => setSelectedSourceId(e.target.value)}
                    >
                      {(sourcesResp?.sources ?? []).map((src) => (
                        <option key={src.source_id} value={src.source_id}>
                          {src.source_id}
                          {src.adapter ? ` (${src.adapter})` : ''}
                        </option>
                      ))}
                    </select>
                    <ChevronDownIcon size={12} />
                  </div>
                </>
              ) : null}
            </div>
            <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
              Request/response bodies and credentials are excluded at the collector
            </span>
          </div>

          {(sourceDetail?.captured_fields ?? []).length === 0 ? (
            <p style={{ color: 'var(--ink-muted)', fontSize: 13.5, padding: '12px 0' }}>
              No field provenance statistics observed yet for this source.
            </p>
          ) : (
            <div className="ed-table-scroll">
              <table className="ed-table">
                <thead>
                  <tr>
                    <th>Field</th>
                    <th className="right" style={{ paddingRight: 16, whiteSpace: 'nowrap' }}>Captured</th>
                    <th className="right" style={{ paddingRight: 18, whiteSpace: 'nowrap' }}>Rate</th>
                    <th style={{ paddingLeft: 6 }}>Last valid value</th>
                    <th className="right" style={{ paddingRight: 18, whiteSpace: 'nowrap' }}>Excluded / Parse err</th>
                    <th style={{ paddingLeft: 6 }}>Guidance</th>
                  </tr>
                </thead>
                <tbody>
                  {(sourceDetail?.captured_fields ?? []).map((f) => {
                    const low = f.availability_pct < 50 && f.total_count > 0;
                    return (
                      <tr key={f.field}>
                        <td style={{ fontWeight: 500, color: 'var(--ink-primary)', whiteSpace: 'nowrap' }}>
                          {f.label || f.field}
                        </td>
                        <td className="num-right-mono" style={{ color: 'var(--ink-secondary)', whiteSpace: 'nowrap', paddingRight: 16 }}>
                          {f.available_count.toLocaleString()} / {f.total_count.toLocaleString()}
                        </td>
                        <td
                          className="num-right-mono"
                          style={{ color: low ? 'var(--amber-ink)' : 'var(--ink-primary)', fontWeight: 500, whiteSpace: 'nowrap', paddingRight: 18 }}
                        >
                          {f.availability_pct.toFixed(0)}%
                        </td>
                        <td
                          className="mono"
                          style={{ color: 'var(--ink-secondary)', maxWidth: 180, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', paddingLeft: 6 }}
                        >
                          {f.last_valid_value !== null && f.last_valid_value !== undefined
                            ? String(f.last_valid_value)
                            : '—'}
                        </td>
                        <td className="num-right-mono" style={{ color: 'var(--ink-muted)', whiteSpace: 'nowrap', paddingRight: 18 }}>
                          {f.excluded_count ?? 0} / {f.parse_failure_count ?? 0}
                        </td>
                        <td style={{ color: low ? 'var(--amber-ink)' : 'var(--ink-muted)', fontSize: 12.5, paddingLeft: 6 }}>
                          {f.guidance || '—'}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {(sourceDetail?.gaps ?? []).length > 0 ? (
            <div style={{ marginTop: 22 }}>
              <div className="section-bar">
                <h3 className="section-h">Recorded collection gaps</h3>
              </div>
              <table className="ed-table">
                <thead>
                  <tr>
                    <th>From (UTC)</th>
                    <th>Until (UTC)</th>
                    <th>Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {(sourceDetail?.gaps ?? []).map((g, i) => (
                    <tr key={`${g.from}-${i}`}>
                      <td className="mono">{g.from}</td>
                      <td className="mono">{g.until}</td>
                      <td style={{ color: 'var(--amber-ink)', fontWeight: 500 }}>{g.reason.replace(/_/g, ' ')}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </section>
      ) : null}

      {/* ==================== TAB 3: RECENT REQUESTS ==================== */}
      {subTab === 'requests' ? (
        <section aria-label="Recent masked requests">
          {logsError ? (
            <div className="error-banner" role="alert" style={{ marginBottom: 14 }}>
              <span>Unable to load recent requests: {logsError}</span>
              <button type="button" className="btn btn-sm btn-crit" onClick={() => void loadLogs()}>
                Retry
              </button>
            </div>
          ) : null}

          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 12,
              flexWrap: 'wrap',
              marginBottom: 12,
            }}
          >
            <div style={{ position: 'relative', flex: '1 1 280px', maxWidth: 420 }}>
              <span style={{ position: 'absolute', left: 10, top: 9, color: 'var(--ink-muted)' }}>
                <SearchIcon size={13} />
              </span>
              <input
                className="input"
                style={{ paddingLeft: 30 }}
                placeholder="Filter by account, route, status, or IP…"
                value={searchQ}
                onChange={(e) => setSearchQ(e.target.value)}
              />
            </div>

            <div className="btn-row">
              <div className="quiet-select-wrap">
                <select
                  className="quiet-select"
                  aria-label="Filter by identity attribution"
                  value={attributionFilter}
                  onChange={(e) => setAttributionFilter(e.target.value as AttributionFilter)}
                >
                  <option value="all">All attribution</option>
                  <option value="unattributed">Unattributed only</option>
                  <option value="attributed">Attributed only</option>
                </select>
                <ChevronDownIcon size={12} />
              </div>
              {attributionFilter !== 'all' ? (
                <button
                  type="button"
                  className="text-action"
                  onClick={() => setAttributionFilter('all')}
                >
                  Clear filter
                </button>
              ) : null}
              {streamState === 'reconnecting' ? (
                <span className="inline-paused">Stream reconnecting</span>
              ) : null}
              <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
                {filteredLogs.length.toLocaleString()} shown
              </span>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => (paused ? resumeLive() : setPaused(true))}
              >
                {paused ? 'Resume live' : 'Pause live'}
              </button>
            </div>
          </div>

          {bufferedLogs.length > 0 ? (
            <button type="button" className="alerts-buffer-banner" onClick={resumeLive} style={{ marginBottom: 8 }}>
              <span>{bufferedLogs.length} new requests arrived while paused</span>
              <span>Show</span>
            </button>
          ) : null}

          <div style={{ borderTop: '1px solid var(--border-rule)', borderBottom: '1px solid var(--border-rule)' }}>
            <div className="log-header">
              <span>Time (UTC)</span>
              <span>Service</span>
              <span>Method</span>
              <span>Path</span>
              <span>Status</span>
              <span>Account</span>
              <span className="num-right">Size</span>
              <span className="num-right">Latency</span>
            </div>

            <div
              ref={scrollParentRef}
              className="log-viewport"
              onScroll={(e) => {
                const top = (e.currentTarget as HTMLDivElement).scrollTop;
                if (top > 40 && !paused) setPaused(true);
              }}
            >
              {filteredLogs.length === 0 ? (
                <div style={{ padding: '24px 14px', color: 'var(--ink-muted)', fontSize: 13.5 }}>
                  No recent requests match the current filter.
                </div>
              ) : (
                <div style={{ height: `${rowVirtualizer.getTotalSize()}px`, position: 'relative' }}>
                  {rowVirtualizer.getVirtualItems().map((vi) => {
                    const row = filteredLogs[vi.index];
                    const isErr = row.status_code >= 400;
                    return (
                      <div
                        key={row.event_id}
                        className={`log-row ${drawerEvent?.event_id === row.event_id ? 'selected' : ''}`}
                        style={{ transform: `translateY(${vi.start}px)` }}
                        onClick={() => setDrawerEvent(row)}
                      >
                        <span style={{ color: 'var(--ink-secondary)' }}>{fmtTimeMs(row.timestamp_ms)}</span>
                        <span style={{ color: 'var(--ink-primary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {row.service}
                        </span>
                        <span style={{ color: 'var(--ink-secondary)' }}>{row.method}</span>
                        <span
                          title={row.route_template}
                          style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: 'var(--ink-secondary)' }}
                        >
                          {(() => {
                            const sp = splitPathLeaf(row.route_template);
                            return (
                              <>
                                <span>{sp.prefix}</span>
                                <span className="path-leaf">{sp.leaf}</span>
                              </>
                            );
                          })()}
                        </span>
                        <span style={{ color: isErr ? 'var(--coral)' : 'var(--ink-secondary)', fontWeight: isErr ? 600 : 400 }}>
                          {row.status_code}
                        </span>
                        <span style={{ color: 'var(--ink-secondary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {row.actor_id}
                        </span>
                        <span className="num-right" style={{ color: 'var(--ink-secondary)' }}>
                          {row.resp_bytes.toLocaleString()} B
                        </span>
                        <span className="num-right" style={{ color: 'var(--ink-muted)' }}>
                          {Math.round(row.latency_ms)}ms
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>

          {/* Masked Request Detail Drawer */}
          {drawerEvent ? (
            <div className="backdrop" onClick={() => setDrawerEvent(null)}>
              <div className="drawer" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Masked request details">
                <div className="card-head">
                  <div>
                    <div style={{ fontWeight: 600, fontSize: 15 }}>Masked request</div>
                    <div className="mono" style={{ fontSize: 12, color: 'var(--ink-muted)', marginTop: 2 }}>
                      {fmtTimeMs(drawerEvent.timestamp_ms)} UTC · {drawerEvent.service}
                    </div>
                  </div>
                  <button type="button" className="icon-btn" onClick={() => setDrawerEvent(null)} aria-label="Close">
                    <CloseIcon />
                  </button>
                </div>
                <div style={{ padding: 20, overflowY: 'auto', flex: 1 }}>
                  <div className="evidence-list">
                    <div className="evidence-row">
                      <span className="evidence-label">Request</span>
                      <span className="mono evidence-val">{drawerEvent.method} {drawerEvent.route_template}</span>
                    </div>
                    <div className="evidence-row">
                      <span className="evidence-label">Status</span>
                      <span className="mono evidence-val">{drawerEvent.status_code}</span>
                    </div>
                    <div className="evidence-row">
                      <span className="evidence-label">Credential</span>
                      <span className="mono evidence-val">{drawerEvent.actor_id}</span>
                    </div>
                    {drawerEvent.principal_id ? (
                      <div className="evidence-row">
                        <span className="evidence-label">Principal</span>
                        <span className="mono evidence-val">
                          {drawerEvent.principal_id}
                          {drawerEvent.authentication_confirmed ? ' · confirmed' : ' · unconfirmed'}
                        </span>
                      </div>
                    ) : null}
                    {drawerEvent.verified_tenant ? (
                      <div className="evidence-row">
                        <span className="evidence-label">Active tenant</span>
                        <span className="mono evidence-val">{drawerEvent.verified_tenant}</span>
                      </div>
                    ) : null}
                    {drawerEvent.resource_owner_tenant ? (
                      <div className="evidence-row">
                        <span className="evidence-label">Resource owner</span>
                        <span className="mono evidence-val">{drawerEvent.resource_owner_tenant}</span>
                      </div>
                    ) : null}
                    {drawerEvent.verified_role ? (
                      <div className="evidence-row">
                        <span className="evidence-label">Verified role</span>
                        <span className="mono evidence-val">{drawerEvent.verified_role} (at event time)</span>
                      </div>
                    ) : null}
                    {!drawerEvent.verified_tenant && drawerEvent.jwt_org_hash ? (
                      <div className="evidence-row">
                        <span className="evidence-label">Unverified org</span>
                        <span className="mono evidence-val" style={{ color: 'var(--ink-muted)' }}>
                          {drawerEvent.jwt_org_hash} · unverified projection (ignored for policy)
                        </span>
                      </div>
                    ) : null}
                    {!drawerEvent.verified_role && drawerEvent.jwt_role ? (
                      <div className="evidence-row">
                        <span className="evidence-label">Unverified role</span>
                        <span className="mono evidence-val" style={{ color: 'var(--ink-muted)' }}>
                          {drawerEvent.jwt_role} · unverified projection (ignored for policy)
                        </span>
                      </div>
                    ) : null}
                    {drawerEvent.client_ip ? (
                      <div className="evidence-row">
                        <span className="evidence-label">Client IP</span>
                        <span className="mono evidence-val">{drawerEvent.client_ip}</span>
                      </div>
                    ) : null}
                    {drawerEvent.user_agent ? (
                      <div className="evidence-row">
                        <span className="evidence-label">User agent</span>
                        <span className="mono evidence-val" style={{ wordBreak: 'break-all' }}>{drawerEvent.user_agent}</span>
                      </div>
                    ) : null}
                    <div className="evidence-row">
                      <span className="evidence-label">Response</span>
                      <span className="mono evidence-val">
                        {drawerEvent.resp_bytes.toLocaleString()} B · {Math.round(drawerEvent.latency_ms)} ms
                      </span>
                    </div>
                  </div>
                  <div className="btn-row">
                    {onOpenTrace ? (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => {
                          const ev = drawerEvent;
                          setDrawerEvent(null);
                          onOpenTrace({
                            service: ev.service,
                            actorId: ev.actor_id,
                            tenant: ev.verified_tenant ?? null,
                            routeTemplate: ev.route_template,
                            eventId: ev.event_id,
                            anchorTsMs: ev.timestamp_ms,
                          });
                        }}
                      >
                        <span>Trace &amp; inspect</span>
                        <ArrowRightIcon size={12} />
                      </button>
                    ) : null}
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => {
                        navigator.clipboard?.writeText(JSON.stringify(drawerEvent, null, 2)).catch(() => {});
                        onToast('Request JSON copied.');
                      }}
                    >
                      Copy masked JSON
                    </button>
                  </div>
                </div>
              </div>
            </div>
          ) : null}
        </section>
      ) : null}
    </div>
  );
};
