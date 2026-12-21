import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import lockupLight from './assets/brand/lockup-light.svg';
import lockupDark from './assets/brand/lockup-dark.svg';
import { apiGet, subscribeStream } from './lib/api';
import type {
  AlertEvent,
  AnalyticsResponse,
  AuditEntry,
  CalibrationMap,
  EventsResponse,
  IdentityRangeKey,
  MeResponse,
  TelemetryLogItem,
  ThemeMode,
} from './lib/types';
import { MoonIcon, SearchIcon, SunIcon } from './components/Icons';
import { CommandPalette, ShortcutsModal, type PaletteCommand } from './components/CommandPalette';
import { ToastShelf, type ToastItem } from './components/Toast';
import { OverviewView } from './views/OverviewView';
import { AlertsView, type AlertReviewFilter } from './views/AlertsView';
import { IdentitiesView } from './views/IdentitiesView';
import { CoverageView, type AttributionFilter, type CoverageTab } from './views/CoverageView';
import { DeliveryView, type DeliveryTab } from './views/DeliveryView';
import { SettingsView, type SettingsTab } from './views/SettingsView';
import { TraceView, type TraceScope } from './views/TraceView';

type ViewId = 'overview' | 'alerts' | 'identities' | 'coverage' | 'delivery' | 'settings' | 'trace';

class ConsoleErrorBoundary extends React.Component<
  { children: React.ReactNode },
  { hasError: boolean; message: string }
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }
  static getDerivedStateFromError(error: Error) {
    return { hasError: true, message: error?.message || 'Unexpected rendering error' };
  }
  render() {
    if (this.state.hasError) {
      return (
        <div className="workspace">
          <div style={{ padding: '48px 0', maxWidth: 480 }}>
            <div style={{ fontWeight: 600, fontSize: 18 }}>This view could not be rendered</div>
            <p className="mono" style={{ fontSize: 12.5, color: 'var(--ink-secondary)', margin: '8px 0 16px' }}>
              {this.state.message}
            </p>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => this.setState({ hasError: false, message: '' })}
            >
              Retry view
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

function readInitialTheme(): ThemeMode {
  try {
    const saved = window.localStorage.getItem('oddleaf-theme');
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    // ignore storage errors
  }
  return 'light';
}

function readUrlState(): {
  view: ViewId;
  service: string;
  alertId: string | null;
  reviewFilter: AlertReviewFilter;
  traceScope: TraceScope | null;
  settingsTab: SettingsTab;
  identitySourceId: string | null;
} {
  const params = new URLSearchParams(window.location.search);
  const raw = params.get('view') || '';
  const aliasMap: Record<string, ViewId> = {
    overview: 'overview',
    alerts: 'alerts',
    identities: 'identities',
    actors: 'identities',
    coverage: 'coverage',
    analytics: 'coverage',
    activity: 'coverage',
    logs: 'coverage',
    delivery: 'delivery',
    automations: 'delivery',
    triggers: 'delivery',
    settings: 'settings',
    access: 'settings',
    policy: 'settings',
    calibration: 'settings',
    identity: 'settings',
    trace: 'trace',
  };
  const view: ViewId = aliasMap[raw] ?? 'overview';
  const service = params.get('service') || 'all';
  const alertId = params.get('alert') || null;
  const rawTab = params.get('tab') || (raw === 'identity' ? 'identity' : '');
  const settingsTab: SettingsTab =
    rawTab === 'identity' || rawTab === 'access' || rawTab === 'diagnostics' || rawTab === 'audit'
      ? rawTab
      : 'expected';
  const identitySourceId = params.get('source') || null;
  const rawState = params.get('state');
  const reviewFilter: AlertReviewFilter =
    rawState === 'all' || rawState === 'reviewed' || rawState === 'needs_review'
      ? rawState
      : 'needs_review';
  const traceScope: TraceScope | null =
    view === 'trace'
      ? {
          alertId,
          service: params.get('service') || '',
          actorId: params.get('actor') || '',
          tenant: params.get('tenant') || null,
          routeTemplate: params.get('route') || null,
          eventId: params.get('event') || null,
          originView: alertId ? 'alerts' : 'coverage',
        }
      : null;
  return { view, service, alertId, reviewFilter, traceScope, settingsTab, identitySourceId };
}

function normalizeCalibrationResponse(raw: unknown): CalibrationMap {
  if (!raw || typeof raw !== 'object') return {};
  const rec = raw as Record<string, unknown>;
  if (rec.services && typeof rec.services === 'object') {
    return rec.services as CalibrationMap;
  }
  return rec as CalibrationMap;
}

export const App: React.FC = () => {
  const initial = useMemo(() => readUrlState(), []);
  const [theme, setTheme] = useState<ThemeMode>(() => readInitialTheme());
  const [view, setView] = useState<ViewId>(initial.view);
  const [serviceFilter, setServiceFilter] = useState<string>(initial.service);
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(initial.alertId);
  const [reviewFilter, setReviewFilter] = useState<AlertReviewFilter>(initial.reviewFilter);
  const [traceScope, setTraceScope] = useState<TraceScope | null>(initial.traceScope);
  const [focusedIdentity, setFocusedIdentity] = useState<{
    service: string;
    actorId: string;
    alertId?: string;
  } | null>(null);
  const [deliveryInitialTab, setDeliveryInitialTab] = useState<DeliveryTab | undefined>(undefined);
  const [draftRuleForService, setDraftRuleForService] = useState<{ service: string; nonce: number } | null>(null);
  const [coverageInitialTab, setCoverageInitialTab] = useState<CoverageTab | undefined>(undefined);
  const [coverageInitialService, setCoverageInitialService] = useState<string | undefined>(undefined);
  const [coverageInitialAttribution, setCoverageInitialAttribution] = useState<AttributionFilter>('all');
  const [coverageRequestFilter, setCoverageRequestFilter] = useState<{
    service: string;
    actorId: string;
    alertId?: string;
    nonce: number;
  } | null>(null);
  const [settingsInitialTab, setSettingsInitialTab] = useState<SettingsTab>(initial.settingsTab);
  const [identitySourceFocus, setIdentitySourceFocus] = useState<string | null>(initial.identitySourceId);
  const [identityServiceFocus, setIdentityServiceFocus] = useState<string | null>(
    initial.service !== 'all' ? initial.service : null
  );
  const [identityRangeFocus, setIdentityRangeFocus] = useState<IdentityRangeKey>('1h');
  const [settingsReturnView, setSettingsReturnView] = useState<{
    view: ViewId;
    label: string;
  } | null>(null);

  const [me, setMe] = useState<MeResponse | null>(null);
  const [analytics, setAnalytics] = useState<AnalyticsResponse | null>(null);
  const [alerts, setAlerts] = useState<AlertEvent[]>([]);
  const [pendingAlerts, setPendingAlerts] = useState<AlertEvent[]>([]);
  const [calibration, setCalibration] = useState<CalibrationMap>({});
  const [liveLogs, setLiveLogs] = useState<TelemetryLogItem[]>([]);
  const [liveAudit, setLiveAudit] = useState<AuditEntry[]>([]);

  const [bootLoading, setBootLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [apiError, setApiError] = useState<string | null>(null);
  const [streamState, setStreamState] = useState<'connected' | 'reconnecting'>('connected');

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const viewRef = useRef<ViewId>(view);
  viewRef.current = view;
  const didMountUrlRef = useRef(false);
  const isPopStateRef = useRef(false);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    try {
      window.localStorage.setItem('oddleaf-theme', theme);
    } catch {
      // ignore
    }
  }, [theme]);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => (prev === 'light' ? 'dark' : 'light'));
  }, []);

  const pushToast = useCallback((message: string, onUndo?: () => void) => {
    const id = `${Date.now()}-${Math.random().toString(16).slice(2, 7)}`;
    setToasts((prev) => [...prev.slice(-2), { id, message, onUndo, undoLabel: onUndo ? 'Undo' : undefined }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, onUndo ? 6000 : 3200);
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  // Shareable URL state synchronization + browser Back support (pushState on alert/view navigation)
  useEffect(() => {
    const params = new URLSearchParams();
    params.set('view', view);
    if (view !== 'trace' && serviceFilter !== 'all') params.set('service', serviceFilter);
    if (view === 'alerts') {
      if (selectedAlertId) params.set('alert', selectedAlertId);
      if (reviewFilter !== 'needs_review') params.set('state', reviewFilter);
    }
    if (view === 'trace' && traceScope) {
      if (traceScope.alertId) params.set('alert', traceScope.alertId);
      if (traceScope.service) params.set('service', traceScope.service);
      if (traceScope.actorId) params.set('actor', traceScope.actorId);
      if (traceScope.tenant) params.set('tenant', traceScope.tenant);
      if (traceScope.eventId) params.set('event', traceScope.eventId);
    }
    if (view === 'settings') {
      if (settingsInitialTab !== 'expected') params.set('tab', settingsInitialTab);
      if (settingsInitialTab === 'identity' && identitySourceFocus) {
        params.set('source', identitySourceFocus);
      }
    }
    const nextSearch = `?${params.toString()}`;
    if (!didMountUrlRef.current) {
      didMountUrlRef.current = true;
      if (window.location.search !== nextSearch) {
        window.history.replaceState(null, '', nextSearch);
      }
      return;
    }
    if (isPopStateRef.current) {
      isPopStateRef.current = false;
      return;
    }
    if (window.location.search !== nextSearch) {
      window.history.pushState(null, '', nextSearch);
    }
  }, [view, serviceFilter, selectedAlertId, reviewFilter, traceScope, settingsInitialTab, identitySourceFocus]);

  useEffect(() => {
    const onPopState = () => {
      isPopStateRef.current = true;
      const next = readUrlState();
      setView(next.view);
      setServiceFilter(next.service);
      setSelectedAlertId(next.alertId);
      setReviewFilter(next.reviewFilter);
      setSettingsInitialTab(next.settingsTab);
      setIdentitySourceFocus(next.identitySourceId);
      if (next.traceScope) setTraceScope(next.traceScope);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const openIdentitySources = useCallback(
    (opts?: {
      sourceId?: string | null;
      service?: string | null;
      range?: IdentityRangeKey;
      fromView?: ViewId;
      fromLabel?: string;
    }) => {
      setSettingsInitialTab('identity');
      setIdentitySourceFocus(opts?.sourceId ?? null);
      setIdentityServiceFocus(opts?.service ?? null);
      if (opts?.range) setIdentityRangeFocus(opts.range);
      if (opts?.fromView && opts?.fromLabel) {
        setSettingsReturnView({ view: opts.fromView, label: opts.fromLabel });
      } else {
        setSettingsReturnView(null);
      }
      setView('settings');
    },
    []
  );

  const fetchCore = useCallback(async (isRefresh = false) => {
    if (isRefresh) {
      setRefreshing(true);
    } else {
      setBootLoading(true);
    }
    try {
      const [meRes, evRes, anRes, calRes] = await Promise.all([
        apiGet<MeResponse>('/v1/me').catch(() => ({
          operator: 'local-admin',
          role: 'admin' as const,
          auth_mode: 'dev-local',
          permissions: { read: true, feedback: true, triggers: true, connectors: true, policy_write: true },
        })),
        apiGet<EventsResponse>('/v1/events?limit=200'),
        apiGet<AnalyticsResponse>('/v1/analytics?range=24h').catch(() => null),
        apiGet<unknown>('/v1/calibration'),
      ]);
      setMe(meRes);
      setAlerts(evRes.events ?? []);
      setPendingAlerts([]);
      if (anRes) setAnalytics(anRes);
      setCalibration(normalizeCalibrationResponse(calRes));
      setApiError(null);
    } catch (err) {
      setApiError(err instanceof Error ? err.message : 'Unable to reach Oddleaf engine');
    } finally {
      setBootLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void fetchCore(false);
  }, [fetchCore]);

  useEffect(() => {
    return subscribeStream({
      onStatusChange: (s) => setStreamState(s),
      onAlert: (data) => {
        const alert = data as AlertEvent;
        if (!alert?.alert_id) return;
        if (viewRef.current === 'alerts') {
          // Buffer incoming alerts while operator is reading in Alerts so scroll/selection never jumps
          setPendingAlerts((prev) =>
            prev.some((a) => a.alert_id === alert.alert_id) ? prev : [alert, ...prev].slice(0, 100)
          );
        } else {
          setAlerts((prev) =>
            prev.some((a) => a.alert_id === alert.alert_id) ? prev : [alert, ...prev].slice(0, 500)
          );
        }
      },
      onLog: (data) => {
        const item = data as TelemetryLogItem;
        if (!item?.event_id) return;
        setLiveLogs((prev) => [item, ...prev].slice(0, 200));
      },
      onAudit: (data) => {
        const entry = data as AuditEntry;
        if (typeof entry?.seq !== 'number') return;
        setLiveAudit((prev) => [entry, ...prev].slice(0, 100));
      },
      onCalibration: (data) => {
        const cal = normalizeCalibrationResponse(data);
        if (Object.keys(cal).length > 0) setCalibration(cal);
      },
    });
  }, []);

  const flushPendingAlerts = useCallback(() => {
    setAlerts((prev) => {
      const seen = new Set(prev.map((a) => a.alert_id));
      const fresh = pendingAlerts.filter((a) => !seen.has(a.alert_id));
      return [...fresh, ...prev].slice(0, 500);
    });
    setPendingAlerts([]);
  }, [pendingAlerts]);

  // Keyboard shortcuts (⌘K, ?, g -> o/a/i/c/d/s)
  const chordRef = useRef<{ key: string; at: number } | null>(null);
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
        return;
      }
      if (e.key === 'Escape') {
        if (paletteOpen) setPaletteOpen(false);
        if (shortcutsOpen) setShortcutsOpen(false);
        return;
      }
      const tag = (e.target as HTMLElement)?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || e.metaKey || e.ctrlKey) return;

      if (e.key === '?') {
        e.preventDefault();
        setShortcutsOpen((v) => !v);
        return;
      }
      const now = Date.now();
      if (e.key === 'g') {
        chordRef.current = { key: 'g', at: now };
        return;
      }
      if (chordRef.current && chordRef.current.key === 'g' && now - chordRef.current.at < 800) {
        chordRef.current = null;
        if (e.key === 'o') setView('overview');
        else if (e.key === 'a') setView('alerts');
        else if (e.key === 'i') setView('identities');
        else if (e.key === 'c') setView('coverage');
        else if (e.key === 'd') setView('delivery');
        else if (e.key === 's') setView('settings');
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [paletteOpen, shortcutsOpen]);

  const handleVerdictChanged = useCallback((alertId: string, verdict: string | undefined) => {
    setAlerts((prev) => prev.map((a) => (a.alert_id === alertId ? { ...a, verdict } : a)));
    void apiGet<AnalyticsResponse>('/v1/analytics?range=24h')
      .then((res) => setAnalytics(res))
      .catch(() => {});
  }, []);

  const unreviewedCount = useMemo(() => {
    const seen = new Set<string>();
    let count = 0;
    for (const a of [...pendingAlerts, ...alerts]) {
      if (seen.has(a.alert_id)) continue;
      seen.add(a.alert_id);
      if (!a.verdict || a.verdict === 'open') count++;
    }
    return count;
  }, [alerts, pendingAlerts]);

  const paletteCommands: PaletteCommand[] = useMemo(() => {
    const base: PaletteCommand[] = [
      { id: 'nav-overview', label: 'Overview', group: 'Navigation', shortcut: 'G O', onRun: () => setView('overview') },
      { id: 'nav-alerts', label: 'Alerts', group: 'Navigation', shortcut: 'G A', onRun: () => setView('alerts') },
      { id: 'nav-id', label: 'Identities', group: 'Navigation', shortcut: 'G I', onRun: () => setView('identities') },
      { id: 'nav-cov', label: 'Coverage', group: 'Navigation', shortcut: 'G C', onRun: () => setView('coverage') },
      { id: 'nav-del', label: 'Delivery', group: 'Navigation', shortcut: 'G D', onRun: () => setView('delivery') },
      { id: 'nav-set', label: 'Settings', group: 'Navigation', shortcut: 'G S', onRun: () => setView('settings') },
      {
        id: 'nav-id-src',
        label: 'Settings · Identity sources',
        group: 'Navigation',
        keywords: 'oidc keycloak gateway mapping identity source',
        onRun: () => openIdentitySources(),
      },
      { id: 'act-theme', label: `Switch to ${theme === 'light' ? 'Dark' : 'Light'} theme`, group: 'Action', onRun: toggleTheme },
      { id: 'act-refresh', label: 'Refresh live telemetry', group: 'Action', onRun: () => void fetchCore(true) },
      { id: 'act-keys', label: 'Keyboard shortcuts', group: 'Action', shortcut: '?', onRun: () => setShortcutsOpen(true) },
    ];
    const alertCmds: PaletteCommand[] = alerts.slice(0, 6).map((a) => ({
      id: `alt-${a.alert_id}`,
      label: `${a.service} · ${a.actor_id} (${a.severity})`,
      group: 'Alert',
      keywords: `${a.alert_id} ${a.summary} ${a.categories.join(' ')}`,
      onRun: () => {
        setSelectedAlertId(a.alert_id);
        setView('alerts');
      },
    }));
    return [...base, ...alertCmds];
  }, [alerts, fetchCore, openIdentitySources, theme, toggleTheme]);

  return (
    <>
      {/* 56px Single-Row Editorial Header — Text-Only Tabs, 2px Plum Underline, Plain Alerts Count */}
      <header className="topbar">
        <div className="topbar-inner">
          <div className="topbar-left">
            <button type="button" className="brand-btn" onClick={() => setView('overview')} aria-label="Oddleaf home">
              <img src={theme === 'dark' ? lockupDark : lockupLight} alt="Oddleaf" />
            </button>

            <nav className="nav-links" aria-label="Primary navigation">
              <button type="button" className={`nav-link ${view === 'overview' ? 'active' : ''}`} onClick={() => setView('overview')}>
                Overview
              </button>
              <button
                type="button"
                className={`nav-link ${view === 'alerts' || (view === 'trace' && (traceScope?.originView ?? 'alerts') === 'alerts') ? 'active' : ''}`}
                onClick={() => setView('alerts')}
              >
                <span>Alerts</span>
                {unreviewedCount > 0 ? <span className="nav-count-text">{unreviewedCount}</span> : null}
              </button>
              <button
                type="button"
                className={`nav-link ${view === 'identities' || (view === 'trace' && traceScope?.originView === 'identities') ? 'active' : ''}`}
                onClick={() => setView('identities')}
              >
                Identities
              </button>
              <button
                type="button"
                className={`nav-link ${view === 'coverage' || (view === 'trace' && traceScope?.originView === 'coverage') ? 'active' : ''}`}
                onClick={() => setView('coverage')}
              >
                Coverage
              </button>
              <button type="button" className={`nav-link ${view === 'delivery' ? 'active' : ''}`} onClick={() => setView('delivery')}>
                Delivery
              </button>
              <button type="button" className={`nav-link ${view === 'settings' ? 'active' : ''}`} onClick={() => setView('settings')}>
                Settings
              </button>
            </nav>
          </div>

          <div className="topbar-right">
            <button type="button" className="cmd-trigger" onClick={() => setPaletteOpen(true)} aria-label="Search">
              <SearchIcon size={14} />
              <span>Search</span>
              <span className="kbd">⌘K</span>
            </button>
            <button
              type="button"
              className="icon-btn"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === 'light' ? 'dark' : 'light'} mode`}
              title={`Switch to ${theme === 'light' ? 'dark' : 'light'} mode`}
            >
              {theme === 'light' ? <MoonIcon /> : <SunIcon />}
            </button>
          </div>
        </div>
      </header>

      <ConsoleErrorBoundary>
        {view === 'alerts' || view === 'identities' || view === 'trace' ? (
          <main>
            {apiError ? (
              <div className="error-banner" role="alert" style={{ margin: '12px 24px' }}>
                <span>Unable to reach Oddleaf engine: {apiError}</span>
                <button type="button" className="btn btn-sm btn-crit" onClick={() => void fetchCore(true)}>
                  Retry
                </button>
              </div>
            ) : null}
            {view === 'alerts' ? (
              <AlertsView
                alerts={alerts}
                pendingAlerts={pendingAlerts}
                calibration={calibration}
                me={me}
                theme={theme}
                loading={bootLoading}
                refreshing={refreshing}
                selectedId={selectedAlertId}
                serviceFilter={serviceFilter}
                reviewFilter={reviewFilter}
                onSelectId={setSelectedAlertId}
                onServiceFilter={setServiceFilter}
                onReviewFilter={setReviewFilter}
                onFlushPendingAlerts={flushPendingAlerts}
                onRefresh={() => void fetchCore(true)}
                onVerdictChanged={handleVerdictChanged}
                onToast={pushToast}
                onOpenIdentity={(service, actorId) => {
                  setFocusedIdentity({ service, actorId, alertId: selectedAlertId ?? undefined });
                  setView('identities');
                }}
                onViewAllRules={() => {
                  setDeliveryInitialTab('rules');
                  setDraftRuleForService(null);
                  setView('delivery');
                }}
                onDraftRuleForService={(service) => {
                  setDeliveryInitialTab('rules');
                  setDraftRuleForService({ service, nonce: Date.now() });
                  setView('delivery');
                }}
                onViewRelatedRequests={(service, actorId, alertId) => {
                  setCoverageInitialTab('requests');
                  setCoverageInitialService(service);
                  setCoverageInitialAttribution('all');
                  setCoverageRequestFilter({ service, actorId, alertId, nonce: Date.now() });
                  setView('coverage');
                }}
                onOpenTrace={(opts) => {
                  setTraceScope({ ...opts, originView: 'alerts' });
                  setView('trace');
                }}
                onViewIdentitySource={(sourceId) =>
                  openIdentitySources({
                    sourceId,
                    fromView: 'alerts',
                    fromLabel: 'Back to alerts',
                  })
                }
              />
            ) : view === 'identities' ? (
              <IdentitiesView
                theme={theme}
                initialFocus={focusedIdentity}
                onOpenAlert={(alertId) => {
                  setSelectedAlertId(alertId);
                  setView('alerts');
                }}
                onReturnToAlert={(alertId) => {
                  setSelectedAlertId(alertId);
                  setView('alerts');
                }}
                onOpenTrace={(opts) => {
                  setTraceScope({ ...opts, originView: 'identities' });
                  setView('trace');
                }}
                onToast={pushToast}
              />
            ) : (
              <TraceView
                scope={
                  traceScope ?? {
                    service: alerts[0]?.service ?? '',
                    actorId: alerts[0]?.actor_id ?? '',
                    alertId: selectedAlertId,
                    originView: 'alerts',
                  }
                }
                onBack={() => {
                  if (traceScope?.originView === 'identities') setView('identities');
                  else if (traceScope?.originView === 'coverage') setView('coverage');
                  else {
                    if (traceScope?.alertId) setSelectedAlertId(traceScope.alertId);
                    setView('alerts');
                  }
                }}
                onOpenAlert={(alertId) => {
                  setSelectedAlertId(alertId);
                  setView('alerts');
                }}
                onOpenCoverageFields={() => {
                  setCoverageInitialTab('fields');
                  setView('coverage');
                }}
                onViewIdentitySource={(sourceId) =>
                  openIdentitySources({
                    sourceId,
                    service: traceScope?.service || null,
                    fromView: 'trace',
                    fromLabel: 'Back to trace',
                  })
                }
                onToast={pushToast}
              />
            )}
          </main>
        ) : (
          <main className="workspace">
            {apiError ? (
              <div className="error-banner" role="alert" style={{ marginBottom: 20 }}>
                <span>Unable to reach Oddleaf engine: {apiError}</span>
                <button type="button" className="btn btn-sm btn-crit" onClick={() => void fetchCore(true)}>
                  Retry
                </button>
              </div>
            ) : null}

            {view === 'overview' ? (
              <OverviewView
                analytics={analytics}
                alerts={alerts}
                theme={theme}
                loading={bootLoading}
                streamPaused={streamState === 'reconnecting'}
                onNavigate={(target, opts) => {
                  if (opts?.alertId) setSelectedAlertId(opts.alertId);
                  if (target === 'coverage') {
                    setCoverageInitialTab(opts?.coverageTab ?? 'analytics');
                    setCoverageInitialService(opts?.service ?? 'all');
                    setCoverageInitialAttribution(opts?.attribution ?? 'all');
                    setCoverageRequestFilter(null);
                  }
                  if (target === 'delivery') {
                    setDeliveryInitialTab('rules');
                    setDraftRuleForService(null);
                  }
                  if (target === 'settings') {
                    if (opts?.settingsTab === 'identity') {
                      openIdentitySources({
                        sourceId: opts?.sourceId ?? null,
                        service: opts?.service ?? null,
                        fromView: 'overview',
                        fromLabel: 'Back to Overview',
                      });
                      return;
                    }
                    setSettingsInitialTab('expected');
                    setSettingsReturnView(null);
                  }
                  setView(target);
                }}
              />
            ) : null}

            {view === 'coverage' ? (
              <CoverageView
                calibration={calibration}
                liveLogs={liveLogs}
                streamState={streamState}
                theme={theme}
                onToast={pushToast}
                initialTab={coverageInitialTab}
                initialService={coverageInitialService}
                initialAttribution={coverageInitialAttribution}
                initialRequestFilter={coverageRequestFilter}
                onReturnToAlert={(alertId) => {
                  setSelectedAlertId(alertId);
                  setView('alerts');
                }}
                onOpenTrace={(opts) => {
                  setTraceScope({ ...opts, originView: 'coverage' });
                  setView('trace');
                }}
                onOpenIdentitySources={(opts) =>
                  openIdentitySources({
                    sourceId: opts?.sourceId ?? null,
                    service: opts?.service ?? null,
                    range: opts?.range ?? '1h',
                    fromView: 'coverage',
                    fromLabel: 'Back to Coverage',
                  })
                }
              />
            ) : null}

            {view === 'delivery' ? (
              <DeliveryView
                me={me}
                theme={theme}
                onToast={pushToast}
                initialTab={deliveryInitialTab}
                draftRuleForService={draftRuleForService}
              />
            ) : null}

            {view === 'settings' ? (
              <SettingsView
                me={me}
                calibration={calibration}
                liveAudit={liveAudit}
                theme={theme}
                initialTab={settingsInitialTab}
                initialIdentitySourceId={identitySourceFocus}
                initialIdentityService={identityServiceFocus}
                initialIdentityRange={identityRangeFocus}
                returnContext={
                  settingsReturnView
                    ? {
                        label: settingsReturnView.label,
                        onBack: () => setView(settingsReturnView.view),
                      }
                    : null
                }
                onViewAffectedRequests={(opts) => {
                  setCoverageInitialTab('requests');
                  setCoverageInitialService(opts.service || 'all');
                  setCoverageInitialAttribution('all');
                  setCoverageRequestFilter(null);
                  setView('coverage');
                }}
                onOpenTrace={(opts) => {
                  setTraceScope({ ...opts, originView: 'coverage' });
                  setView('trace');
                }}
                onRefreshCalibration={() => void fetchCore(true)}
                onToast={pushToast}
              />
            ) : null}
          </main>
        )}
      </ConsoleErrorBoundary>

      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} commands={paletteCommands} />
      <ShortcutsModal open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />
      <ToastShelf toasts={toasts} onDismiss={dismissToast} />
    </>
  );
};
