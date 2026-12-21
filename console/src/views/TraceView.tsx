import { sampleName, ownerLabel } from '../lib/display';
import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { apiGet, apiPost } from '../lib/api';
import type {
  LogsListResponse,
  TraceDailyBucket,
  TraceEventRow,
  TraceKeyMoment,
  TraceQueryRequest,
  TraceQueryResponse,
} from '../lib/types';
import { splitPathLeaf } from '../lib/alertPresentation';
import {
  ArrowLeftIcon,
  ArrowRightIcon,
  ArrowUpRightIcon,
  ChevronDownIcon,
  CloseIcon,
  CodeIcon,
  CompareIcon,
  CopyIcon,
  DownloadIcon,
  InfoCircleIcon,
  SearchIcon,
} from '../components/Icons';
import { EventInspector } from '../components/EventInspector';

export interface TraceScope {
  alertId?: string | null;
  service: string;
  actorId: string;
  tenant?: string | null;
  routeTemplate?: string | null;
  eventId?: string | null;
  citedEventId?: string | null;
  citedStatusCode?: number | null;
  categories?: string[];
  routeP90Bytes?: number | null;
  anchorTsMs?: number;
  originView?: 'alerts' | 'identities' | 'coverage';
}

interface TraceViewProps {
  scope: TraceScope;
  onBack: () => void;
  onOpenAlert: (alertId: string) => void;
  onOpenCoverageFields: () => void;
  onViewIdentitySource?: (sourceId: string) => void;
  onToast: (msg: string) => void;
}

type TraceRangePreset = 'last_30d' | 'prev_month_utc';
type TraceTab = 'requests' | 'moments' | 'related' | 'mcp';

function computeRangeBounds(preset: TraceRangePreset, anchorTsMs: number): { from: string; until: string; label: string } {
  const anchor = new Date(anchorTsMs || Date.now());
  if (preset === 'prev_month_utc') {
    const year = anchor.getUTCFullYear();
    const month = anchor.getUTCMonth();
    const start = new Date(Date.UTC(month === 0 ? year - 1 : year, month === 0 ? 11 : month - 1, 1, 0, 0, 0));
    const end = new Date(Date.UTC(year, month, 1, 0, 0, 0));
    const lbl = start.toLocaleDateString('en-US', { month: 'short', year: 'numeric', timeZone: 'UTC' });
    return { from: start.toISOString(), until: end.toISOString(), label: lbl };
  }
  // Fixed 30-day UTC window anchored at the cited request / current day (end of UTC day)
  const endDay = new Date(Date.UTC(anchor.getUTCFullYear(), anchor.getUTCMonth(), anchor.getUTCDate() + 1, 0, 0, 0));
  const startDay = new Date(endDay.getTime() - 30 * 24 * 3600 * 1000);
  return { from: startDay.toISOString(), until: endDay.toISOString(), label: 'Last 30 days' };
}

function fmtShortDay(dayStr: string): string {
  const d = new Date(`${dayStr}T00:00:00Z`);
  if (Number.isNaN(d.getTime())) return dayStr;
  return d.toLocaleDateString('en-US', { month: 'short', day: '2-digit', timeZone: 'UTC' });
}

function fmtShortTime(iso: string): string {
  try {
    return iso.slice(11, 19);
  } catch {
    return '--:--:--';
  }
}

async function queryTraceWithFallback(req: TraceQueryRequest): Promise<TraceQueryResponse> {
  try {
    return await apiPost<TraceQueryResponse>('/v1/traces/query', req);
  } catch {
    // Graceful fallback against /v1/logs if archive query endpoint is unavailable
    const q = new URLSearchParams({ limit: '500' });
    if (req.service) q.set('service', req.service);
    if (req.actor_id) q.set('actor_id', req.actor_id);
    const logsRes = await apiGet<LogsListResponse>(`/v1/logs?${q.toString()}`).catch(() => ({
      logs: [],
      count: 0,
      buffer_size: 0,
    }));

    const fromMs = Date.parse(req.from);
    const untilMs = Date.parse(req.until);
    const allInWindow = (logsRes.logs ?? []).filter(
      (l) => l.timestamp_ms >= fromMs && l.timestamp_ms <= untilMs
    );
    const anchorRow = req.after_event_id
      ? allInWindow.find((l) => l.event_id === req.after_event_id)
      : undefined;
    const matching = allInWindow.filter((l) => {
      if (req.route_template && l.route_template !== req.route_template) return false;
      if (req.status_class === '2xx' && (l.status_code < 200 || l.status_code >= 300)) return false;
      if (req.status_class === '4xx' && (l.status_code < 400 || l.status_code >= 500)) return false;
      if (req.status_class === '5xx' && l.status_code < 500) return false;
      if (typeof req.min_resp_bytes === 'number' && l.resp_bytes < req.min_resp_bytes) return false;
      if (req.after_event_id) {
        if (l.event_id === req.after_event_id) return false;
        if (anchorRow && (l.timestamp_ms < anchorRow.timestamp_ms || (l.timestamp_ms === anchorRow.timestamp_ms && l.event_id <= anchorRow.event_id))) {
          return false;
        }
      }
      if (req.q) {
        const s = req.q.toLowerCase();
        if (!`${l.method} ${l.route_template} ${l.status_code}`.toLowerCase().includes(s)) return false;
      }
      return true;
    });

    const dayMap = new Map<string, TraceDailyBucket>();
    for (const l of allInWindow) {
      const date = new Date(l.timestamp_ms).toISOString().slice(0, 10);
      const cur = dayMap.get(date) ?? { date, total: 0, matching: 0, alerts: 0 };
      cur.total = (cur.total ?? 0) + 1;
      if (l.alert_id) cur.alerts = (cur.alerts ?? 0) + 1;
      dayMap.set(date, cur);
    }
    for (const l of matching) {
      const date = new Date(l.timestamp_ms).toISOString().slice(0, 10);
      const cur = dayMap.get(date);
      if (cur) cur.matching = (cur.matching ?? 0) + 1;
    }

    const items: TraceEventRow[] = matching.slice(0, req.limit ?? 100).map((l) => ({
      event_id: l.event_id,
      time: new Date(l.timestamp_ms).toISOString(),
      timestamp_ms: l.timestamp_ms,
      actor_id: l.actor_id,
      service: l.service,
      tenant: l.verified_tenant ?? null,
      client_ref: null,
      method: l.method,
      route_template: l.route_template,
      status_code: l.status_code,
      resp_bytes: l.resp_bytes,
      duration_ms: l.latency_ms,
      alert_id: l.alert_id ?? null,
    }));

    return {
      snapshot_id: 'snap_recent_fallback',
      storage_mode: 'recent_only',
      context_total: allInWindow.length,
      total_in_window: allInWindow.length,
      matching_count: matching.length,
      coverage: { state: 'recent_only', gaps: [] },
      daily: Array.from(dayMap.values()).sort((a, b) => (a.date ?? '').localeCompare(b.date ?? '')),
      moments: [],
      clients: [],
      related_tokens: [],
      items,
      truncated: matching.length > items.length,
      next_cursor: null,
    };
  }
}

function deriveRouteFamily(routeTemplate?: string | null): { stem: string; noun: string } | null {
  if (!routeTemplate) return null;
  if (/export/i.test(routeTemplate)) {
    return { stem: routeTemplate.replace(/export[^/]*$/i, 'export'), noun: 'export' };
  }
  if (/admin/i.test(routeTemplate)) {
    const clean = routeTemplate.replace(/\/[^/]+$/, '');
    return { stem: clean || routeTemplate, noun: 'admin' };
  }
  return null;
}

interface SavedTraceFilters {
  routeFilter: string;
  statusClass: string;
  clientFilter: string;
  searchQ: string;
  selectedDay: string | null;
  afterAlertOnly: boolean;
  minRespBytes: number | null;
  selectedEventId: string | null;
}

export const TraceView: React.FC<TraceViewProps> = ({
  scope,
  onBack,
  onOpenAlert,
  onOpenCoverageFields,
  onViewIdentitySource,
  onToast,
}) => {
  const routeFamily = useMemo(() => deriveRouteFamily(scope.routeTemplate), [scope.routeTemplate]);
  const largeThresholdBytes = useMemo(
    () => (scope.routeP90Bytes && scope.routeP90Bytes > 0 ? Math.max(10_000, Math.round(scope.routeP90Bytes * 2)) : 10_000),
    [scope.routeP90Bytes]
  );

  const [activeActorId, setActiveActorId] = useState(scope.actorId);
  const [pivotedFromActor, setPivotedFromActor] = useState<string | null>(null);
  const [rangePreset, setRangePreset] = useState<TraceRangePreset>('last_30d');
  const [activeTab, setActiveTab] = useState<TraceTab>('requests');

  // Active typed filters — start open to full 30-day context
  const [routeFilter, setRouteFilter] = useState<string>('');
  const [statusClass, setStatusClass] = useState<string>('');
  const [clientFilter, setClientFilter] = useState<string>('');
  const [searchQ, setSearchQ] = useState<string>('');
  const [selectedDay, setSelectedDay] = useState<string | null>(null);
  const [afterAlertOnly, setAfterAlertOnly] = useState(false);
  const [minRespBytes, setMinRespBytes] = useState<number | null>(null);

  const [compareClientsOpen, setCompareClientsOpen] = useState(false);
  const [exportModalOpen, setExportModalOpen] = useState(false);
  const [heuristicOptIn, setHeuristicOptIn] = useState(false);

  // Selected event for side-by-side EventInspector (ONLY opened when explicitly passed or clicked!)
  const [selectedEventId, setSelectedEventId] = useState<string | null>(scope.eventId ?? null);
  const [mobilePane, setMobilePane] = useState<'trace' | 'inspector'>(scope.eventId ? 'inspector' : 'trace');

  // Query state
  const [loading, setLoading] = useState(true);
  const [traceRes, setTraceRes] = useState<TraceQueryResponse | null>(null);
  const [items, setItems] = useState<TraceEventRow[]>([]);
  const [loadingMore, setLoadingMore] = useState(false);

  useEffect(() => {
    setActiveActorId(scope.actorId);
    setPivotedFromActor(null);
    const st = window.history.state as { traceFilters?: SavedTraceFilters } | null;
    if (st?.traceFilters) {
      setRouteFilter(st.traceFilters.routeFilter);
      setSearchQ(st.traceFilters.searchQ);
      setStatusClass(st.traceFilters.statusClass);
      setClientFilter(st.traceFilters.clientFilter);
      setSelectedDay(st.traceFilters.selectedDay);
      setAfterAlertOnly(st.traceFilters.afterAlertOnly);
      setMinRespBytes(st.traceFilters.minRespBytes ?? null);
      setSelectedEventId(st.traceFilters.selectedEventId);
      setMobilePane(st.traceFilters.selectedEventId ? 'inspector' : 'trace');
    } else {
      setRouteFilter('');
      setSearchQ('');
      setStatusClass('');
      setMinRespBytes(null);
      setAfterAlertOnly(false);
      setSelectedEventId(scope.eventId ?? null);
      setMobilePane(scope.eventId ? 'inspector' : 'trace');
    }
  }, [scope.actorId, scope.eventId, scope.routeTemplate]);

  // Restore saved Trace filters when Browser Back returns from "Show surrounding requests"
  useEffect(() => {
    const onPopState = (ev: PopStateEvent) => {
      const st = ev.state as { traceFilters?: SavedTraceFilters } | null;
      if (st?.traceFilters) {
        setRouteFilter(st.traceFilters.routeFilter);
        setStatusClass(st.traceFilters.statusClass);
        setClientFilter(st.traceFilters.clientFilter);
        setSearchQ(st.traceFilters.searchQ);
        setSelectedDay(st.traceFilters.selectedDay);
        setAfterAlertOnly(st.traceFilters.afterAlertOnly);
        setMinRespBytes(st.traceFilters.minRespBytes ?? null);
        setSelectedEventId(st.traceFilters.selectedEventId);
      }
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const bounds = useMemo(
    () => computeRangeBounds(rangePreset, scope.anchorTsMs ?? Date.now()),
    [rangePreset, scope.anchorTsMs]
  );

  const queryPayload = useMemo<TraceQueryRequest>(() => {
    let fromIso = bounds.from;
    let untilIso = bounds.until;
    let afterEventId: string | undefined;
    if (selectedDay) {
      fromIso = `${selectedDay}T00:00:00.000Z`;
      const nextDay = new Date(Date.parse(fromIso) + 24 * 3600 * 1000);
      untilIso = nextDay.toISOString();
    } else if (afterAlertOnly) {
      if (scope.citedEventId) {
        // Strictly excludes the triggering event itself (`>` in TraceQueryService)
        afterEventId = scope.citedEventId;
      } else if (scope.anchorTsMs) {
        fromIso = new Date(scope.anchorTsMs + 1).toISOString();
      }
    }
    return {
      service: scope.service,
      tenant: scope.tenant ?? undefined,
      actor_id: activeActorId,
      alert_id: scope.alertId ?? undefined,
      from: fromIso,
      until: untilIso,
      route_template: routeFilter.trim() || undefined,
      status_class: statusClass || undefined,
      client_ref: clientFilter || undefined,
      after_event_id: afterEventId,
      min_resp_bytes: typeof minRespBytes === 'number' && minRespBytes > 0 ? minRespBytes : undefined,
      q: searchQ.trim() || undefined,
      include: ['coverage', 'daily', 'moments', 'clients', 'related_tokens', 'requests'],
      limit: 100,
    };
  }, [
    activeActorId,
    afterAlertOnly,
    bounds.from,
    bounds.until,
    clientFilter,
    minRespBytes,
    routeFilter,
    scope.alertId,
    scope.anchorTsMs,
    scope.citedEventId,
    scope.service,
    scope.tenant,
    searchQ,
    selectedDay,
    statusClass,
  ]);

  const runTrace = useCallback(async () => {
    setLoading(true);
    try {
      const res = await queryTraceWithFallback(queryPayload);
      setTraceRes(res);
      setItems(res.items ?? []);
    } finally {
      setLoading(false);
    }
  }, [queryPayload]);

  useEffect(() => {
    const t = window.setTimeout(() => {
      void runTrace();
    }, 150);
    return () => window.clearTimeout(t);
  }, [runTrace]);

  const loadMore = async () => {
    if (!traceRes?.next_cursor || loadingMore) return;
    setLoadingMore(true);
    try {
      const res = await queryTraceWithFallback({
        ...queryPayload,
        cursor: traceRes.next_cursor,
        snapshot_id: traceRes.snapshot_id,
      });
      setTraceRes((prev) => (prev ? { ...prev, next_cursor: res.next_cursor, truncated: res.truncated } : res));
      setItems((prev) => {
        const seen = new Set(prev.map((x) => x.event_id));
        return [...prev, ...(res.items ?? []).filter((x) => !seen.has(x.event_id))];
      });
    } finally {
      setLoadingMore(false);
    }
  };

  // J / K keyboard navigation inside Requests list
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement)?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || e.metaKey || e.ctrlKey) return;
      if (items.length === 0 || activeTab !== 'requests') return;
      const curIdx = items.findIndex((i) => i.event_id === selectedEventId);
      if (e.key === 'j' || e.key === 'ArrowDown') {
        e.preventDefault();
        const next = items[curIdx < 0 ? 0 : Math.min(items.length - 1, curIdx + 1)];
        if (next) setSelectedEventId(next.event_id);
      } else if (e.key === 'k' || e.key === 'ArrowUp') {
        e.preventDefault();
        const prev = items[curIdx <= 0 ? 0 : curIdx - 1];
        if (prev) setSelectedEventId(prev.event_id);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [activeTab, items, selectedEventId]);

  const daily = traceRes?.daily ?? [];
  const moments = traceRes?.moments ?? [];
  const clients = traceRes?.clients ?? [];
  const relatedTokens = traceRes?.related_tokens ?? [];
  const gaps = traceRes?.coverage?.gaps ?? [];
  const contextTotal = traceRes?.context_total ?? traceRes?.total_in_window ?? items.length;
  const maxDailyTotal = Math.max(1, ...daily.map((d) => d.total ?? d.total_requests ?? 0));

  const selectedRow = useMemo(
    () => items.find((i) => i.event_id === selectedEventId) ?? null,
    [items, selectedEventId]
  );

  const resetFilters = () => {
    setRouteFilter('');
    setStatusClass('');
    setClientFilter('');
    setSearchQ('');
    setSelectedDay(null);
    setAfterAlertOnly(false);
    setMinRespBytes(null);
  };

  const showOwners = items.some(row => !!row.resource_owner_tenant);
  const hasActiveFilter = Boolean(
    routeFilter || statusClass || clientFilter || searchQ || selectedDay || afterAlertOnly || minRespBytes
  );

  // Identify newest / secondary client for "New clients" contextual shortcut
  const newestSecondaryClient = useMemo(() => {
    const valid = clients.filter((c) => Boolean(c.client_ref));
    if (valid.length <= 1) return valid[0]?.client_ref ?? null;
    const byFirstSeen = [...valid].sort((a, b) => b.first_seen.localeCompare(a.first_seen));
    return byFirstSeen[0]?.client_ref ?? null;
  }, [clients]);

  // Derive contextual investigation mode strictly from alert/scope metadata (ZERO demo hardcoding!)
  const investigationMode = useMemo<'route_denial' | 'large_response' | 'context_shift' | 'general'>(() => {
    const cats = scope.categories ?? [];
    if (
      routeFamily &&
      (scope.citedStatusCode === 401 || scope.citedStatusCode === 403 || cats.includes('error_probing'))
    ) {
      return 'route_denial';
    }
    if (cats.includes('exfiltration_volume')) return 'large_response';
    if (cats.includes('context_shift')) return 'context_shift';
    return 'general';
  }, [routeFamily, scope.categories, scope.citedStatusCode]);

  const handleShowSurrounding = (evId: string) => {
    // Save current filtered state onto history so Browser Back restores it cleanly!
    const snapshot: SavedTraceFilters = {
      routeFilter,
      statusClass,
      clientFilter,
      searchQ,
      selectedDay,
      afterAlertOnly,
      minRespBytes,
      selectedEventId: evId,
    };
    window.history.replaceState({ ...(window.history.state ?? {}), traceFilters: snapshot }, '', window.location.href);
    const nextUrl = new URL(window.location.href);
    nextUrl.searchParams.set('surrounding', '1');
    nextUrl.searchParams.set('event', evId);
    window.history.pushState(
      {
        traceFilters: {
          routeFilter: '',
          statusClass: '',
          clientFilter: '',
          searchQ: '',
          selectedDay: null,
          afterAlertOnly: false,
          minRespBytes: null,
          selectedEventId: evId,
        } satisfies SavedTraceFilters,
      },
      '',
      `${nextUrl.pathname}${nextUrl.search}`
    );
    resetFilters();
    setSelectedEventId(evId);
    setActiveTab('requests');
    onToast('Expanded to surrounding requests while keeping event pinned.');
  };

  // Markdown export summary (strictly read-only preview/copy — zero send!)
  const exportMarkdown = useMemo(() => {
    const lines = [
      `# Oddleaf Activity Trace — ${activeActorId} (${scope.service})`,
      `- **UTC Window:** ${queryPayload.from} → ${queryPayload.until}`,
      `- **Snapshot:** ${traceRes?.snapshot_id ?? 'n/a'}`,
      `- **Matches:** ${traceRes?.matching_count ?? items.length} of ${contextTotal} requests`,
      ...(gaps.length > 0
        ? [`- **Collection gaps:** ${gaps.map((g) => `${g.from.slice(0, 10)} (${g.reason})`).join(', ')}`]
        : []),
      '',
      '| Event | Time (UTC) | Method | Path | Status | Size |',
      '| --- | --- | --- | --- | ---: | ---: |',
      ...items.slice(0, 25).map(
        (it) =>
          `| ${it.event_id} | ${it.time} | ${it.method} | ${it.route_template} | ${it.status_code} | ${it.resp_bytes.toLocaleString()} B |`
      ),
      '',
      '> Response metadata confirms HTTP status and size only; response contents and recipient are unknown.',
    ];
    return lines.join('\n');
  }, [activeActorId, gaps, items, queryPayload.from, queryPayload.until, scope.service, traceRes?.matching_count, traceRes?.snapshot_id, traceRes?.total_in_window]);

  const downloadJson = () => {
    const blob = new Blob(
      [
        JSON.stringify(
          {
            query: queryPayload,
            snapshot_id: traceRes?.snapshot_id,
            coverage: traceRes?.coverage,
            matching_count: traceRes?.matching_count,
            total_in_window: traceRes?.total_in_window,
            items,
          },
          null,
          2
        ),
      ],
      { type: 'application/json' }
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `oddleaf-trace-${activeActorId.replace(/[^a-zA-Z0-9_-]/g, '_')}.json`;
    a.click();
    URL.revokeObjectURL(url);
    onToast('Trace JSON downloaded.');
  };

  const handleMomentClick = (m: TraceKeyMoment) => {
    const mDay = m.date ?? m.day ?? m.time.slice(0, 10);
    if (m.event_id) {
      setSelectedEventId(m.event_id);
      setMobilePane('inspector');
    } else if (mDay) {
      setSelectedDay((prev) => (prev === mDay ? null : mDay));
    }
  };

  return (
    <section
      className={`trace-shell ${selectedEventId ? 'with-inspector' : ''}`}
      data-mobile-pane={mobilePane}
      aria-label="Activity trace workspace"
    >
      <h1 className="sr-only">Activity trace</h1>

      {/* LEFT RAIL: Trace Scope + Chronological Key Moments (Matches Oddleaf-Event-light & Oddleaf-MCP-dark) */}
      <aside className="trace-rail" aria-label="Activity trace key moments">
        <div style={{ padding: '16px 16px 14px', borderBottom: '1px solid var(--border-rule)' }}>
          <div style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: 8, marginBottom: 6 }}>
            <span style={{ fontSize: 14, fontWeight: 600, color: 'var(--ink-primary)' }}>Activity trace</span>
            <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>{bounds.label}</span>
          </div>
          <div className="mono" style={{ fontSize: 13.5, fontWeight: 600, color: 'var(--plum)', marginBottom: 2 }}>
            {sampleName(items.find(item => item.actor_id === activeActorId)?.principal_id) ?? activeActorId}
          </div>
          <div className="mono" style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
            {scope.service}
            {scope.tenant ? ` / ${sampleName(scope.tenant) ?? scope.tenant}` : ''}
          </div>
        </div>

        <div style={{ padding: '10px 16px 6px', fontSize: 12, fontWeight: 500, color: 'var(--ink-muted)' }}>
          Key moments
        </div>

        <div className="alerts-queue-list">
          {moments.length === 0 ? (
            <div style={{ padding: '12px 16px', fontSize: 12.5, color: 'var(--ink-muted)' }}>
              {loading ? 'Loading timeline moments…' : 'No distinct moments recorded in this window.'}
            </div>
          ) : (
            moments.map((m, idx) => {
              const mDay = m.date ?? m.day ?? m.time.slice(0, 10);
              const mKey = m.id ?? `${m.kind}-${m.time}-${idx}`;
              const isSel = (m.event_id && m.event_id === selectedEventId) || (!m.event_id && selectedDay === mDay);
              const dateColor =
                m.kind === 'gap' || m.kind === 'coverage_gap'
                  ? 'var(--amber-ink)'
                  : m.kind === 'alert_burst' || m.kind === 'alert'
                    ? 'var(--coral)'
                    : m.kind === 'success_before_alert' ||
                        m.kind === 'success_after_alert' ||
                        m.kind === 'unalerted_2xx_on_alerted_route' ||
                        m.kind === 'status_2xx'
                      ? 'var(--green)'
                      : 'var(--ink-muted)';

              return (
                <button
                  key={mKey}
                  type="button"
                  className={`trace-moment-btn ${isSel ? 'selected' : ''}`}
                  onClick={() => handleMomentClick(m)}
                >
                  <span className="mono" style={{ fontSize: 11.5, color: dateColor, paddingTop: 1 }}>
                    {fmtShortDay(mDay)}
                  </span>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--ink-primary)', lineHeight: '18px' }}>
                      {m.title}
                    </div>
                    <div style={{ fontSize: 12, color: 'var(--ink-muted)', marginTop: 2 }}>
                      {m.detail ?? m.subtitle ?? ''}
                    </div>
                  </div>
                </button>
              );
            })
          )}
        </div>

        <div className="alerts-rail-foot" style={{ fontSize: 12 }}>
          <span>
            {traceRes?.storage_mode === 'recent_only' ? 'Recent requests only' : 'Local archive'} · UTC
          </span>
        </div>
      </aside>

      {/* MAIN TRACE PANE */}
      <div className="trace-main">
        {/* Top Breadcrumb + Range + API/MCP + Export */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
            flexWrap: 'wrap',
            marginBottom: 14,
          }}
        >
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 13, color: 'var(--ink-muted)' }}>
            <button type="button" className="text-action" onClick={onBack}>
              <ArrowLeftIcon size={13} />
              <span>
                {scope.alertId
                  ? `Alert ${scope.alertId.slice(0, 12)}`
                  : scope.originView === 'identities'
                    ? 'Identities'
                    : 'Back'}
              </span>
            </button>
            <span>›</span>
            <span style={{ color: 'var(--ink-primary)', fontWeight: 500 }}>Trace</span>
            {pivotedFromActor ? (
              <>
                <span className="sep-pipe" aria-hidden="true" />
                <button
                  type="button"
                  className="text-action"
                  onClick={() => {
                    setActiveActorId(pivotedFromActor);
                    setPivotedFromActor(null);
                  }}
                >
                  ← Original trace ({pivotedFromActor})
                </button>
              </>
            ) : null}
          </div>

          <div className="btn-row" style={{ gap: 8 }}>
            <div className="quiet-select-wrap">
              <select
                className="quiet-select"
                aria-label="Trace time range"
                value={rangePreset}
                onChange={(e) => {
                  setRangePreset(e.target.value as TraceRangePreset);
                  setSelectedDay(null);
                }}
              >
                <option value="last_30d">Last 30 days</option>
                <option value="prev_month_utc">Previous calendar month (UTC)</option>
              </select>
              <ChevronDownIcon size={12} />
            </div>

            <button
              type="button"
              className={`btn btn-sm ${activeTab === 'mcp' ? 'active-verdict' : ''}`}
              onClick={() => setActiveTab(activeTab === 'mcp' ? 'requests' : 'mcp')}
            >
              <CodeIcon size={13} />
              <span>API &amp; MCP</span>
            </button>

            <button type="button" className="btn btn-sm" onClick={() => setExportModalOpen(true)}>
              <DownloadIcon size={13} />
              <span>Export</span>
            </button>
          </div>
        </div>

        {/* Denominator Summary + UTC Bounds + Storage Notice */}
        <div
          style={{
            display: 'flex',
            alignItems: 'baseline',
            justifyContent: 'space-between',
            gap: 12,
            flexWrap: 'wrap',
            marginBottom: 10,
            fontSize: 13,
          }}
        >
          <div style={{ display: 'inline-flex', alignItems: 'baseline', gap: 14, flexWrap: 'wrap' }}>
            <span>
              <strong className="mono" style={{ fontSize: 15, color: 'var(--ink-primary)' }}>
                {(traceRes?.matching_count ?? items.length).toLocaleString()}
              </strong>{' '}
              <span style={{ color: 'var(--ink-secondary)' }}>matching</span>
            </span>
            <span style={{ color: 'var(--ink-muted)' }}>
              of <strong className="mono">{contextTotal.toLocaleString()}</strong> total in window
            </span>
            <span className="mono" style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
              {queryPayload.from.slice(0, 10)} → {queryPayload.until.slice(0, 10)} UTC
            </span>
          </div>

          {gaps.length > 0 ? (
            <span style={{ fontSize: 12.5, color: 'var(--amber-ink)', fontWeight: 500 }}>
              {gaps.length} collection {gaps.length === 1 ? 'gap' : 'gaps'} in window ({gaps.map((g) => fmtShortDay(g.from.slice(0, 10))).join(', ')})
            </span>
          ) : traceRes?.storage_mode === 'recent_only' ? (
            <span style={{ fontSize: 12.5, color: 'var(--amber-ink)' }}>
              Recent requests only — local archive not enabled
            </span>
          ) : null}
        </div>

        {/* Vernier Daily Activity Bar Chart (matching subset over faint context series + hatched gap days) */}
        {daily.length > 0 ? (
          <div className="trace-daily-grid" aria-label="Daily activity distribution">
            {daily.map((d, idx) => {
              const dDate = d.date ?? d.day ?? '';
              const dTotal = d.total ?? d.total_requests ?? 0;
              const dMatch = d.matching ?? d.matching_requests ?? 0;
              const totalH = dTotal > 0 ? Math.max(6, (dTotal / maxDailyTotal) * 100) : 0;
              const matchH = dMatch > 0 ? Math.max(6, (dMatch / maxDailyTotal) * 100) : 0;
              const isSel = selectedDay === dDate;
              const showLbl = idx === 0 || idx === daily.length - 1 || idx % Math.max(1, Math.floor(daily.length / 6)) === 0;

              return (
                <button
                  key={dDate || idx}
                  type="button"
                  className={`trace-day-col ${d.has_gap ? 'gap' : ''} ${isSel ? 'selected' : ''}`}
                  title={`${dDate} UTC · ${dMatch} matching / ${dTotal} total${d.has_gap ? ` · Gap: ${d.gap_reason ?? 'collector_offline'}` : ''}`}
                  onClick={() => setSelectedDay((prev) => (prev === dDate ? null : dDate))}
                >
                  {totalH > 0 ? <span className="trace-day-bar-bg" style={{ height: `${totalH}%` }} /> : null}
                  {matchH > 0 ? <span className="trace-day-bar-match" style={{ height: `${matchH}%` }} /> : null}
                  {showLbl ? <span className="trace-day-lbl">{dDate.slice(5)}</span> : null}
                </button>
              );
            })}
          </div>
        ) : null}

        {/* Contextual Investigation Shortcuts (derived dynamically from scope & alert category — ZERO hardcoded demo buttons!) */}
        <div className="btn-row" style={{ marginBottom: 14, gap: 6 }}>
          {clients.length > 1 ? (
            <button
              type="button"
              className={`btn btn-sm ${compareClientsOpen ? 'active-verdict' : ''}`}
              onClick={() => setCompareClientsOpen((v) => !v)}
            >
              <CompareIcon size={12} />
              <span>Compare clients ({clients.length})</span>
            </button>
          ) : null}

          {investigationMode === 'route_denial' && routeFamily ? (
            <>
              <button
                type="button"
                className={`btn btn-sm ${searchQ === routeFamily.stem && !statusClass && !minRespBytes ? 'active-verdict' : ''}`}
                onClick={() => {
                  setRouteFilter('');
                  setSearchQ(routeFamily.stem);
                  setStatusClass('');
                  setMinRespBytes(null);
                  setAfterAlertOnly(false);
                }}
              >
                All {routeFamily.noun} requests
              </button>
              <button
                type="button"
                className={`btn btn-sm ${searchQ === routeFamily.stem && statusClass === '2xx' ? 'active-verdict' : ''}`}
                onClick={() => {
                  setRouteFilter('');
                  setSearchQ(routeFamily.stem);
                  setStatusClass('2xx');
                  setMinRespBytes(null);
                  setAfterAlertOnly(false);
                }}
              >
                Successful {routeFamily.noun}s
              </button>
            </>
          ) : null}

          {investigationMode === 'large_response' ? (
            <>
              {scope.routeTemplate ? (
                <button
                  type="button"
                  className={`btn btn-sm ${routeFilter === scope.routeTemplate && !minRespBytes && !statusClass ? 'active-verdict' : ''}`}
                  onClick={() => {
                    setRouteFilter(scope.routeTemplate!);
                    setSearchQ('');
                    setStatusClass('');
                    setMinRespBytes(null);
                    setAfterAlertOnly(false);
                  }}
                >
                  Same route
                </button>
              ) : null}
              <button
                type="button"
                className={`btn btn-sm ${minRespBytes === largeThresholdBytes ? 'active-verdict' : ''}`}
                onClick={() => {
                  setRouteFilter('');
                  setSearchQ('');
                  setStatusClass('');
                  setMinRespBytes((prev) => (prev === largeThresholdBytes ? null : largeThresholdBytes));
                  setAfterAlertOnly(false);
                }}
              >
                Large responses (≥ {(largeThresholdBytes / 1000).toFixed(0)} KB)
              </button>
              <button
                type="button"
                className={`btn btn-sm ${statusClass === '2xx' && !minRespBytes ? 'active-verdict' : ''}`}
                onClick={() => {
                  setRouteFilter('');
                  setSearchQ('');
                  setStatusClass('2xx');
                  setMinRespBytes(null);
                  setAfterAlertOnly(false);
                }}
              >
                Successful requests
              </button>
            </>
          ) : null}

          {investigationMode === 'context_shift' ? (
            <>
              {newestSecondaryClient ? (
                <button
                  type="button"
                  className={`btn btn-sm ${clientFilter === newestSecondaryClient ? 'active-verdict' : ''}`}
                  onClick={() => {
                    setClientFilter((prev) => (prev === newestSecondaryClient ? '' : newestSecondaryClient));
                  }}
                >
                  New clients
                </button>
              ) : null}
              <button
                type="button"
                className={`btn btn-sm ${statusClass === '4xx' ? 'active-verdict' : ''}`}
                onClick={() => {
                  setStatusClass((prev) => (prev === '4xx' ? '' : '4xx'));
                  setMinRespBytes(null);
                }}
              >
                Denied requests
              </button>
              <button
                type="button"
                className={`btn btn-sm ${statusClass === '2xx' ? 'active-verdict' : ''}`}
                onClick={() => {
                  setStatusClass((prev) => (prev === '2xx' ? '' : '2xx'));
                  setMinRespBytes(null);
                }}
              >
                Successful requests
              </button>
            </>
          ) : null}

          {investigationMode === 'general' ? (
            <>
              <button
                type="button"
                className={`btn btn-sm ${statusClass === '2xx' ? 'active-verdict' : ''}`}
                onClick={() => {
                  setStatusClass((prev) => (prev === '2xx' ? '' : '2xx'));
                  setMinRespBytes(null);
                }}
              >
                Successful requests
              </button>
              <button
                type="button"
                className={`btn btn-sm ${statusClass === '4xx' ? 'active-verdict' : ''}`}
                onClick={() => {
                  setStatusClass((prev) => (prev === '4xx' ? '' : '4xx'));
                  setMinRespBytes(null);
                }}
              >
                Denied requests
              </button>
              <button
                type="button"
                className={`btn btn-sm ${minRespBytes === largeThresholdBytes ? 'active-verdict' : ''}`}
                onClick={() => {
                  setMinRespBytes((prev) => (prev === largeThresholdBytes ? null : largeThresholdBytes));
                }}
              >
                Large responses
              </button>
            </>
          ) : null}

          {scope.citedEventId || scope.anchorTsMs ? (
            <button
              type="button"
              className={`btn btn-sm ${afterAlertOnly ? 'active-verdict' : ''}`}
              onClick={() => {
                setAfterAlertOnly((v) => !v);
                setSelectedDay(null);
              }}
            >
              After alert
            </button>
          ) : null}

          {hasActiveFilter ? (
            <button type="button" className="quiet-action" onClick={resetFilters}>
              Reset view
            </button>
          ) : null}
        </div>

        {/* Inline Compare Clients Panel */}
        {compareClientsOpen && clients.length > 0 ? (
          <div className="ed-inline-panel" style={{ marginTop: 0, marginBottom: 16 }}>
            <div className="section-bar" style={{ marginBottom: 8 }}>
              <h3 className="section-h">Observed client signatures</h3>
              <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                A shared client fingerprint does not identify a person
              </span>
            </div>
            <div className="ed-table-scroll">
              <table className="ed-table">
                <thead>
                  <tr>
                    <th>Client</th>
                    <th className="right">Requests</th>
                    <th className="right">2xx</th>
                    <th className="right">4xx</th>
                    <th>First seen (UTC)</th>
                    <th>Last seen (UTC)</th>
                    <th className="right">Filter</th>
                  </tr>
                </thead>
                <tbody>
                  {clients.map((c, idx) => {
                    const cref = c.client_ref || 'unattributed';
                    const reqCount = c.total_requests ?? c.request_count ?? 0;
                    const s2xx = c.status_2xx ?? c.status_2xx_count ?? 0;
                    const s4xx = c.status_4xx ?? c.status_4xx_count ?? 0;
                    return (
                      <tr key={c.client_ref ?? `cli-${idx}`}>
                        <td className="mono" style={{ fontWeight: 500, color: 'var(--ink-primary)' }}>
                          {cref}
                          {c.network_ref ? <span style={{ color: 'var(--ink-muted)', marginLeft: 6 }}>{c.network_ref}</span> : null}
                        </td>
                        <td className="num-right-mono">{reqCount.toLocaleString()}</td>
                        <td className="num-right-mono" style={{ color: 'var(--green)' }}>
                          {s2xx.toLocaleString()}
                        </td>
                        <td className="num-right-mono" style={{ color: 'var(--ink-secondary)' }}>
                          {s4xx.toLocaleString()}
                        </td>
                        <td className="mono" style={{ color: 'var(--ink-secondary)' }}>{c.first_seen.slice(0, 16)}</td>
                        <td className="mono" style={{ color: 'var(--ink-secondary)' }}>{c.last_seen.slice(0, 16)}</td>
                        <td className="right">
                          {c.client_ref ? (
                            <button
                              type="button"
                              className="text-action"
                              onClick={() => setClientFilter((prev) => (prev === c.client_ref ? '' : c.client_ref!))}
                            >
                              {clientFilter === c.client_ref ? 'Clear' : 'Scope'}
                            </button>
                          ) : (
                            <span style={{ color: 'var(--ink-muted)' }}>—</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        ) : null}

        {/* Trace Sub-Tabs */}
        <div className="ed-tabs" style={{ marginBottom: 16 }} role="tablist" aria-label="Trace views">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'requests'}
            className={`ed-tab ${activeTab === 'requests' ? 'active' : ''}`}
            onClick={() => setActiveTab('requests')}
          >
            <span>Requests</span>
            <span className="nav-count-text">{traceRes?.matching_count ?? items.length}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'moments'}
            className={`ed-tab ${activeTab === 'moments' ? 'active' : ''}`}
            onClick={() => setActiveTab('moments')}
          >
            <span>Key moments</span>
            <span className="nav-count-text">{moments.length}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'related'}
            className={`ed-tab ${activeTab === 'related' ? 'active' : ''}`}
            onClick={() => setActiveTab('related')}
          >
            <span>Heuristic links</span>
            <span className="nav-count-text">{relatedTokens.length}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'mcp'}
            className={`ed-tab ${activeTab === 'mcp' ? 'active' : ''}`}
            onClick={() => setActiveTab('mcp')}
          >
            API &amp; MCP
          </button>
        </div>

        {/* ==================== SUB-TAB 1: REQUESTS ==================== */}
        {activeTab === 'requests' ? (
          <div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12 }}>
              <div style={{ position: 'relative', flex: '1 1 200px', maxWidth: 320 }}>
                <span style={{ position: 'absolute', left: 9, top: 8, color: 'var(--ink-muted)' }}>
                  <SearchIcon size={13} />
                </span>
                <input
                  className="input"
                  style={{ paddingLeft: 28, height: 32, fontSize: 12.5 }}
                  placeholder="Filter path or method…"
                  value={searchQ}
                  onChange={(e) => setSearchQ(e.target.value)}
                />
              </div>

              <select
                aria-label="Filter by status class"
                style={{ width: 126, height: 32, fontSize: 12.5 }}
                value={statusClass}
                onChange={(e) => setStatusClass(e.target.value)}
              >
                <option value="">All statuses</option>
                <option value="2xx">2xx</option>
                <option value="4xx">4xx</option>
                <option value="5xx">5xx</option>
              </select>

              {clients.length > 0 ? (
                <select
                  aria-label="Filter by client signature"
                  style={{ width: 150, height: 32, fontSize: 12.5 }}
                  value={clientFilter}
                  onChange={(e) => setClientFilter(e.target.value)}
                >
                  <option value="">All clients</option>
                  {clients
                    .filter((c) => Boolean(c.client_ref))
                    .map((c) => (
                      <option key={c.client_ref!} value={c.client_ref!}>
                        {c.client_ref}
                      </option>
                    ))}
                </select>
              ) : null}
            </div>

            {loading && items.length === 0 ? (
              <div style={{ padding: '14px 0' }}>
                <div className="skel" style={{ height: 15, width: '90%', marginBottom: 10 }} />
                <div className="skel" style={{ height: 15, width: '84%' }} />
              </div>
            ) : items.length === 0 ? (
              <div style={{ padding: '20px 0', color: 'var(--ink-muted)', fontSize: 13.5 }}>
                No requests match these filters in this UTC window.
              </div>
            ) : (
              <>
                <div className="ed-table-scroll">
                  <table className="ed-table">
                    <thead>
                      <tr>
                        <th>Time (UTC)</th>
                        {!selectedEventId ? <th>Method</th> : null}
                        <th>Path</th>
                        {showOwners && <th>Customer</th>}
                        <th className="right" style={{ paddingRight: 12 }}>Status</th>
                        <th className="right" style={{ paddingRight: 16, whiteSpace: 'nowrap' }}>Size</th>
                        <th style={{ paddingLeft: 14 }}>Client</th>
                      </tr>
                    </thead>
                    <tbody>
                      {items.map((row) => {
                        const isSel = row.event_id === selectedEventId;
                        const sp = splitPathLeaf(row.route_template);
                        const is2xx = row.status_code >= 200 && row.status_code < 300;
                        const isErr = row.status_code >= 400;
                        return (
                          <tr
                            key={row.event_id}
                            className={`row-click ${isSel ? 'row-cited' : ''}`}
                            onClick={() => {
                              setSelectedEventId(row.event_id);
                              setMobilePane('inspector');
                            }}
                          >
                            <td className="mono" style={{ color: 'var(--ink-secondary)', whiteSpace: 'nowrap' }}>
                              {row.time.slice(5, 10)} {fmtShortTime(row.time)}
                            </td>
                            {!selectedEventId ? (
                              <td className="mono" style={{ color: 'var(--ink-secondary)' }}>{row.method}</td>
                            ) : null}
                            <td
                              className="mono"
                              title={row.route_template}
                              style={{ maxWidth: selectedEventId ? 210 : 280, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: 'var(--ink-secondary)' }}
                            >
                              <span>{sp.prefix}</span>
                              <span className="path-leaf">{sp.leaf}</span>
                            </td>
                            {showOwners && <td title={row.resource_owner_tenant ?? undefined}>{ownerLabel(row.resource_owner_tenant)}</td>}
                            <td
                              className="num-right-mono"
                              style={{
                                color: is2xx ? 'var(--green)' : isErr ? 'var(--coral)' : 'var(--ink-primary)',
                                fontWeight: 600,
                                paddingRight: 12,
                                whiteSpace: 'nowrap',
                              }}
                            >
                              {row.status_code}
                            </td>
                            <td
                              className="num-right-mono"
                              style={{ color: 'var(--ink-secondary)', whiteSpace: 'nowrap', paddingRight: 16 }}
                            >
                              {row.resp_bytes.toLocaleString()} B
                            </td>
                            <td className="mono" style={{ color: 'var(--ink-muted)', whiteSpace: 'nowrap', paddingLeft: 14 }}>
                              {row.client_ref || '—'}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>

                {traceRes?.next_cursor ? (
                  <div style={{ marginTop: 14, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
                      Showing {items.length} of {traceRes.matching_count} matching requests
                    </span>
                    <button type="button" className="btn btn-sm" onClick={() => void loadMore()} disabled={loadingMore}>
                      {loadingMore ? 'Loading…' : 'Load more'}
                    </button>
                  </div>
                ) : null}
              </>
            )}
          </div>
        ) : null}

        {/* ==================== SUB-TAB 2: KEY MOMENTS ==================== */}
        {activeTab === 'moments' ? (
          <div>
            {moments.length === 0 ? (
              <p style={{ color: 'var(--ink-muted)', fontSize: 13.5 }}>No key moments recorded in this window.</p>
            ) : (
              <table className="ed-table">
                <thead>
                  <tr>
                    <th>Date (UTC)</th>
                    <th>Moment</th>
                    <th>Details</th>
                    <th className="right">Inspect</th>
                  </tr>
                </thead>
                <tbody>
                  {moments.map((m, idx) => {
                    const mDay = m.date ?? m.day ?? m.time.slice(0, 10);
                    const dateColor =
                      m.kind === 'gap' || m.kind === 'coverage_gap'
                        ? 'var(--amber-ink)'
                        : m.kind === 'alert_burst' || m.kind === 'alert'
                          ? 'var(--coral)'
                          : m.kind === 'success_before_alert' ||
                              m.kind === 'success_after_alert' ||
                              m.kind === 'unalerted_2xx_on_alerted_route'
                            ? 'var(--green)'
                            : 'var(--ink-secondary)';
                    return (
                      <tr key={m.id ?? `${m.kind}-${m.time}-${idx}`} className="row-click" onClick={() => handleMomentClick(m)}>
                        <td className="mono" style={{ color: dateColor }}>
                          {mDay}
                        </td>
                        <td style={{ fontWeight: 500, color: 'var(--ink-primary)' }}>{m.title}</td>
                        <td style={{ color: 'var(--ink-secondary)' }}>{m.detail ?? m.subtitle ?? ''}</td>
                        <td className="right">
                          <span className="text-action">
                            {m.event_id ? 'Inspect' : 'Scope day'} <ArrowRightIcon size={12} />
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        ) : null}

        {/* ==================== SUB-TAB 3: HEURISTIC LINKS (OPT-IN, SEPARATELY LABELED, NEVER AN ALIAS) ==================== */}
        {activeTab === 'related' ? (
          <div>
            <div className="recessed-box" style={{ marginBottom: 14, display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
              <div style={{ fontSize: 13, color: 'var(--ink-secondary)' }}>
                <strong style={{ color: 'var(--ink-primary)' }}>
                  Heuristic links (opt-in · unverified):
                </strong>{' '}
                Other credentials in the same service and tenant that shared a client or network signature. Heuristic links are never aliases and never merge identity or privilege.
              </div>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 7, fontSize: 13, fontWeight: 500, cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={heuristicOptIn}
                  onChange={(e) => setHeuristicOptIn(e.target.checked)}
                />
                <span>Show heuristic links ({relatedTokens.length})</span>
              </label>
            </div>
            {!heuristicOptIn ? (
              <p style={{ color: 'var(--ink-muted)', fontSize: 13.5 }}>
                Heuristic links are hidden by default. Opt in above to inspect unverified client/network overlap candidates in a separate trace.
              </p>
            ) : relatedTokens.length === 0 ? (
              <p style={{ color: 'var(--ink-muted)', fontSize: 13.5 }}>
                No heuristic candidates observed in the same service and tenant during this window.
              </p>
            ) : (
              <table className="ed-table">
                <thead>
                  <tr>
                    <th>Credential (heuristic · unverified)</th>
                    <th className="right">Requests</th>
                    <th>Observed overlap</th>
                    <th>Counterevidence</th>
                    <th className="right">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {relatedTokens.map((rt) => (
                    <tr key={rt.actor_id}>
                      <td className="mono" style={{ fontWeight: 500, color: 'var(--ink-primary)' }}>
                        {rt.actor_id}
                      </td>
                      <td className="num-right-mono">{rt.request_count.toLocaleString()}</td>
                      <td style={{ color: 'var(--ink-secondary)' }}>
                        {rt.reason}
                        {rt.overlap_window
                          ? typeof rt.overlap_window === 'string'
                            ? ` (${rt.overlap_window})`
                            : ` (${rt.overlap_window.from.slice(0, 10)} → ${rt.overlap_window.until.slice(0, 10)})`
                          : ''}
                      </td>
                      <td style={{ color: 'var(--ink-muted)' }}>{rt.counterevidence || 'Heuristic only — separate credential; not a verified alias'}</td>
                      <td className="right">
                        <button
                          type="button"
                          className="text-action"
                          onClick={() => {
                            setPivotedFromActor(activeActorId);
                            setActiveActorId(rt.actor_id);
                            setSelectedEventId(null);
                            setActiveTab('requests');
                          }}
                        >
                          <span>Separate trace</span>
                          <ArrowRightIcon size={12} />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        ) : null}

        {/* ==================== SUB-TAB 4: API & READ-ONLY MCP INVESTIGATION VIEW (Matches Oddleaf-MCP-dark.png) ==================== */}
        {activeTab === 'mcp' ? (
          <div>
            <div style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap', marginBottom: 16 }}>
              <div>
                <h2 className="decision-title" style={{ fontSize: 21 }}>
                  {statusClass === '2xx'
                    ? 'Did any matching requests return 2xx?'
                    : 'Read-only MCP investigation & HTTP query'}
                </h2>
                <div style={{ fontSize: 13, color: 'var(--ink-secondary)', marginTop: 4 }}>
                  Same token and scope · {queryPayload.from.slice(0, 10)} → {queryPayload.until.slice(0, 10)} UTC ·{' '}
                  <span className="mono">{scope.service}{scope.tenant ? ` / ${sampleName(scope.tenant) ?? scope.tenant}` : ''}</span>
                </div>
              </div>
              <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>Read-only MCP · Snapshot {traceRes?.snapshot_id ?? 'live'}</span>
            </div>

            {/* Matching cited events table */}
            <div style={{ marginBottom: 16 }}>
              <div style={{ fontWeight: 600, fontSize: 15, color: 'var(--ink-primary)', marginBottom: 4 }}>
                {items.length} matching {items.length === 1 ? 'request' : 'requests'} observed
              </div>
              <p style={{ fontSize: 13, color: 'var(--ink-secondary)', marginBottom: 12 }}>
                Exact IDs returned by the same shared query service backing both HTTP and MCP tools.
              </p>

              {items.length > 0 ? (
                <div className="ed-table-scroll">
                  <table className="ed-table">
                    <thead>
                      <tr>
                        <th>Event</th>
                        <th>Time (UTC)</th>
                        <th>HTTP response</th>
                        <th>Relative to anchor</th>
                      </tr>
                    </thead>
                    <tbody>
                      {items.slice(0, 10).map((it) => {
                        const evMs = it.timestamp_ms ?? Date.parse(it.time);
                        const rel =
                          scope.anchorTsMs && !Number.isNaN(evMs)
                            ? evMs < scope.anchorTsMs
                              ? 'Before alert'
                              : evMs > scope.anchorTsMs
                                ? 'After alert'
                                : 'At alert'
                            : 'In window';

                        return (
                          <tr
                            key={it.event_id}
                            className="row-click"
                            onClick={() => {
                              setSelectedEventId(it.event_id);
                              setMobilePane('inspector');
                            }}
                          >
                            <td className="mono" style={{ color: 'var(--plum)', fontWeight: 500 }}>
                              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                                <span>{it.event_id}</span>
                                <ArrowUpRightIcon size={11} />
                              </span>
                            </td>
                            <td className="mono" style={{ color: 'var(--ink-secondary)' }}>
                              {fmtShortDay(it.time.slice(0, 10))} {fmtShortTime(it.time)}
                            </td>
                            <td className="mono" style={{ color: 'var(--ink-primary)' }}>
                              {it.status_code} · {it.resp_bytes.toLocaleString()} B
                            </td>
                            <td style={{ color: 'var(--ink-secondary)' }}>{rel}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              ) : null}
            </div>

            {/* Explicit Gap & Metadata Limits Warning (Matches Oddleaf-MCP-dark.png) */}
            <div className="mcp-notice">
              <InfoCircleIcon size={14} />
              <span>
                {gaps.length > 0
                  ? `${gaps.map((g) => fmtShortDay(g.from.slice(0, 10))).join(', ')} missing (${gaps[0].reason.replace(/_/g, ' ')}). `
                  : ''}
                Response metadata cannot establish what data left the service.
              </span>
            </div>

            {/* 3-Call Evidence Trail */}
            <div style={{ marginTop: 18, marginBottom: 20 }}>
              <div className="section-bar" style={{ marginBottom: 8 }}>
                <h3 className="section-h">Evidence trail</h3>
                <span className="mono" style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                  Read-only MCP tools · {traceRes?.snapshot_id ?? 'snapshot'}
                </span>
              </div>
              <table className="ed-table">
                <tbody>
                  <tr>
                    <td className="mono" style={{ width: 34, color: 'var(--ink-muted)' }}>01</td>
                    <td className="mono" style={{ color: 'var(--plum)', fontWeight: 500 }}>oddleaf_get_alert</td>
                    <td style={{ color: 'var(--ink-secondary)' }}>Resolve the cited event and authorized scope</td>
                    <td className="num-right-mono" style={{ color: 'var(--ink-primary)' }}>
                      {scope.alertId ? scope.alertId.slice(0, 14) : activeActorId}
                    </td>
                  </tr>
                  <tr>
                    <td className="mono" style={{ width: 34, color: 'var(--ink-muted)' }}>02</td>
                    <td className="mono" style={{ color: 'var(--plum)', fontWeight: 500 }}>oddleaf_trace</td>
                    <td style={{ color: 'var(--ink-secondary)' }}>Query matching requests in UTC bounds</td>
                    <td className="num-right-mono" style={{ color: 'var(--ink-primary)' }}>
                      {traceRes?.matching_count ?? items.length} matches
                    </td>
                  </tr>
                  <tr>
                    <td className="mono" style={{ width: 34, color: 'var(--ink-muted)' }}>03</td>
                    <td className="mono" style={{ color: 'var(--plum)', fontWeight: 500 }}>oddleaf_get_requests</td>
                    <td style={{ color: 'var(--ink-secondary)' }}>Verify byte counts, timing, and source provenance</td>
                    <td className="num-right-mono" style={{ color: 'var(--ink-primary)' }}>
                      {Math.min(25, items.length)} events
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap', marginBottom: 20 }}>
              <button type="button" className="text-action" onClick={() => setActiveTab('requests')}>
                <span>Open filtered trace</span>
                <ArrowRightIcon size={12} />
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  navigator.clipboard?.writeText(exportMarkdown).catch(() => {});
                  onToast('Investigation summary copied with citations.');
                }}
              >
                <CopyIcon size={12} />
                <span>Copy with citations</span>
              </button>
            </div>

            {/* Live Copyable HTTP Query Payload */}
            <details>
              <summary style={{ cursor: 'pointer', fontSize: 13, fontWeight: 500, color: 'var(--ink-secondary)' }}>
                POST /v1/traces/query JSON payload
              </summary>
              <pre
                className="code-dark"
                style={{
                  marginTop: 8,
                  borderRadius: 'var(--rad-sm)',
                  background: 'var(--bg-code)',
                }}
              >
                {JSON.stringify(queryPayload, null, 2)}
              </pre>
            </details>
          </div>
        ) : null}
      </div>

      {/* SIDE-BY-SIDE EVENT INSPECTOR (Opens beside trace on desktop; full page < 1024px) */}
      {selectedEventId ? (
        <EventInspector
          eventId={selectedEventId}
          snapshotId={traceRes?.snapshot_id}
          fallbackRow={selectedRow}
          originAlertId={scope.alertId}
          siblingEvents={items}
          onClose={() => {
            setSelectedEventId(null);
            setMobilePane('trace');
          }}
          onSelectEvent={(nextId) => {
            setSelectedEventId(nextId);
            setMobilePane('inspector');
          }}
          onOpenAlert={onOpenAlert}
          onShowSurrounding={handleShowSurrounding}
          onOpenCoverageFields={onOpenCoverageFields}
          onViewIdentitySource={onViewIdentitySource}
          onToast={onToast}
        />
      ) : null}

      {/* Export Preview Modal (Copy Markdown / Download JSON — strictly local, zero network send!) */}
      {exportModalOpen ? (
        <div className="backdrop center" onClick={() => setExportModalOpen(false)}>
          <div
            className="modal"
            style={{ width: 'min(640px, 100%)' }}
            onClick={(e) => e.stopPropagation()}
            role="dialog"
            aria-label="Export trace"
          >
            <div className="card-head">
              <div style={{ fontWeight: 600 }}>Export trace (local copy / download only)</div>
              <button type="button" className="icon-btn" onClick={() => setExportModalOpen(false)} aria-label="Close">
                <CloseIcon />
              </button>
            </div>
            <div style={{ padding: 18 }}>
              <pre
                className="code-dark"
                style={{
                  borderRadius: 'var(--rad-sm)',
                  background: 'var(--bg-code)',
                  maxHeight: 280,
                  marginBottom: 16,
                }}
              >
                {exportMarkdown}
              </pre>
              <div className="btn-row" style={{ justifyContent: 'flex-end' }}>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    navigator.clipboard?.writeText(exportMarkdown).catch(() => {});
                    onToast('Markdown copied.');
                  }}
                >
                  <CopyIcon size={12} />
                  <span>Copy Markdown</span>
                </button>
                <button type="button" className="btn btn-sm btn-primary" onClick={downloadJson}>
                  <DownloadIcon size={12} />
                  <span>Download JSON</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      ) : null}
    </section>
  );
};
