import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ApiError, apiDelete, apiGet, apiPost, apiPut } from '../lib/api';
import type {
  CalibrationMap,
  CoverageSourcesResponse,
  IdentityCollectorRecord,
  IdentityCoverageResponse,
  IdentityDiagnosticsBundle,
  IdentityRangeKey,
  IdentityRoleMappingConfig,
  IdentitySourceConfig,
  IdentitySourceKind,
  IdentitySourceMode,
  IdentitySourcePreviewResponse,
  IdentitySourceRecord,
  IdentitySourceRevision,
  IdentitySourceRevisionsResponse,
  IdentitySourcesListResponse,
  IdentitySourceStatusResponse,
  IdentitySourceTestResult,
  LogsListResponse,
  MeResponse,
  TelemetryLogItem,
} from '../lib/types';
import {
  IDENTITY_RANGE_LABELS,
  IDENTITY_RANGE_MS,
  buildPreviewFromLogRow,
  buildSyntheticPreviewSample,
  deriveIdentityVerificationStates,
  formatRelativeAge,
  getAdapterSnippets,
  getRepairForReason,
  serializeIdentitySourceYaml,
  sourceHealthBadge,
  sourceKindEvidenceLabel,
  type DerivedIdentityVerificationStates,
  type RepairSpec,
  type VerificationPillTone,
} from '../lib/identityHelpers';
import { formatUtcTime } from '../lib/format';
import {
  IdentityRequestPreview,
  type IdentityPreviewSample,
} from '../components/IdentityRequestPreview';
import {
  ArrowLeftIcon,
  ArrowRightIcon,
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  CloseIcon,
  CopyIcon,
  DownloadIcon,
  InfoCircleIcon,
  RefreshIcon,
} from '../components/Icons';

type DrillTab = 'status' | 'mapping' | 'changes';
type WizardStep = 1 | 2 | 3 | 4;

interface IdentitySourcesViewProps {
  me: MeResponse | null;
  calibration: CalibrationMap;
  initialSourceId?: string | null;
  initialService?: string | null;
  initialRange?: IdentityRangeKey;
  returnContext?: { label: string; onBack: () => void } | null;
  onViewAffectedRequests: (opts: { service?: string; fromMs?: number; untilMs?: number }) => void;
  onOpenExpectedBehavior: (service?: string) => void;
  onOpenTrace?: (opts: { service: string; actorId: string; eventId?: string | null; anchorTsMs?: number }) => void;
  onToast: (msg: string) => void;
}

interface WizardDraft {
  id: string;
  name: string;
  service: string;
  source_kind: IdentitySourceKind;
  adapter: 'envoy' | 'nginx' | 'traefik' | 'caddy' | 'app_middleware';
  issuer: string;
  audience: string;
  callingClient: string;
  algorithms: string;
  privateCaRef: string;
  jwksPinOrigins: string;
  peerRef: string;
  maxAge: string;
  subjectPointer: string;
  clientRoleNamespace: string;
  clientRolePointer: string;
  clientRoleAllow: string;
  realmRoleEnabled: boolean;
  realmRolePointer: string;
  realmRoleAllow: string;
  activeTenantPointer: string;
  resourceTenantPointer: string;
  watchRoute: string;
  savedId: string | null;
  savedRevision: number;
}

function defaultWizardDraft(service: string): WizardDraft {
  const svc = service && service !== 'all' ? service : 'orders-api';
  return {
    id: `${svc}-identity`,
    name: `${svc}-identity`,
    service: svc,
    source_kind: 'gateway_context',
    adapter: 'envoy',
    issuer: 'https://login.example.com/realms/work',
    audience: svc,
    callingClient: 'desk',
    algorithms: 'RS256',
    privateCaRef: '',
    jwksPinOrigins: '',
    peerRef: `${svc}-ingress-mtls`,
    maxAge: '60s',
    subjectPointer: '/principal/id',
    clientRoleNamespace: svc,
    clientRolePointer: `/resource_access/${svc}/roles`,
    clientRoleAllow: 'support=support, reader=reader',
    realmRoleEnabled: false,
    realmRolePointer: '/realm_access/roles',
    realmRoleAllow: '',
    activeTenantPointer: '/context/active_tenant',
    resourceTenantPointer: '/resource/owner_tenant',
    watchRoute: '',
    savedId: null,
    savedRevision: 0,
  };
}

function parseAllowCsv(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of raw.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    if (trimmed.includes('=')) {
      const [k, v] = trimmed.split('=', 2);
      if (k.trim() && v.trim()) out[k.trim()] = v.trim();
    } else {
      out[trimmed] = trimmed;
    }
  }
  return out;
}

function formatAllowCsv(allow?: Record<string, string>): string {
  if (!allow) return '';
  return Object.entries(allow)
    .map(([k, v]) => (k === v ? k : `${k}=${v}`))
    .join(', ');
}

function draftToSourcePayload(d: WizardDraft, mode: IdentitySourceMode, enabled: boolean): {
  id: string;
  name: string;
  source_kind: IdentitySourceKind;
  services: string[];
  mode: IdentitySourceMode;
  enabled: boolean;
  config: IdentitySourceConfig;
} {
  const svc = d.service.trim() || 'orders-api';
  const roles: IdentityRoleMappingConfig[] = [];
  if (d.source_kind !== 'traffic_only' && d.clientRolePointer.trim()) {
    roles.push({
      namespace: d.clientRoleNamespace.trim() || svc,
      pointer: d.clientRolePointer.trim(),
      scope_kind: 'client',
      allow: parseAllowCsv(d.clientRoleAllow),
    });
  }
  if (d.source_kind === 'oidc_jwt' && d.realmRoleEnabled && d.realmRolePointer.trim()) {
    roles.push({
      namespace: 'realm',
      pointer: d.realmRolePointer.trim(),
      scope_kind: 'realm',
      allow: parseAllowCsv(d.realmRoleAllow),
    });
  }
  const config: IdentitySourceConfig = {
    input: d.source_kind === 'oidc_jwt' ? `${svc}-in-memory` : `${svc}-${d.adapter}`,
    verifier:
      d.source_kind === 'oidc_jwt'
        ? {
            type: 'oidc_jwt',
            profile: 'keycloak_access_v1',
            issuer: d.issuer.trim(),
            audiences: d.audience
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean),
            calling_client: d.callingClient.trim() || undefined,
            algorithms: d.algorithms
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean),
            jwks_pin_origins: d.jwksPinOrigins
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean),
            private_ca_ref: d.privateCaRef.trim() || undefined,
          }
        : d.source_kind === 'traffic_only'
          ? { type: 'traffic_only' }
          : {
              type: d.source_kind,
              adapter: d.adapter,
              peerRef: d.peerRef.trim() || `${svc}-ingress-mtls`,
              binding: 'same_record',
              maxAge: d.maxAge.trim() || '60s',
            },
    mapping: {
      subject:
        d.subjectPointer.trim() || (d.source_kind === 'oidc_jwt' ? '/sub' : '/principal/id'),
      namespace: d.source_kind === 'oidc_jwt' ? undefined : `${svc}-app`,
      roles,
      activeTenant: d.activeTenantPointer.trim() || undefined,
      resourceTenant: d.resourceTenantPointer.trim() || undefined,
    },
  };

  return {
    id: d.savedId || d.id.trim() || `${svc}-${d.source_kind}`,
    name: d.name.trim() || d.id.trim() || `${svc}-${d.source_kind}`,
    source_kind: d.source_kind,
    services: [svc],
    mode,
    enabled,
    config,
  };
}

function toneToColor(tone: VerificationPillTone): string {
  switch (tone) {
    case 'green':
      return 'var(--green)';
    case 'amber':
      return 'var(--amber-ink)';
    case 'coral':
      return 'var(--coral)';
    case 'plum':
      return 'var(--plum)';
    default:
      return 'var(--ink-secondary)';
  }
}

function VerificationStateRows({
  states,
  ariaLabel = 'Verification states',
}: {
  states: DerivedIdentityVerificationStates;
  ariaLabel?: string;
}) {
  const rows: Array<{
    key: string;
    label: string;
    pill: DerivedIdentityVerificationStates['keyDiscovery'];
  }> = [
    { key: 'key', label: 'Key discovery / Collector check', pill: states.keyDiscovery },
    { key: 'req', label: 'Verified request', pill: states.verifiedRequest },
    { key: 'pol', label: 'Policy use', pill: states.policyUse },
  ];
  return (
    <div className="id-state-list" role="region" aria-label={ariaLabel}>
      {rows.map(({ key, label, pill }) => (
        <div key={key} className="id-state-row">
          <span className="id-state-label">{label}</span>
          <div className="id-state-body">
            <div className="id-state-pill-line">
              <span className={`id-state-pill tone-${pill.tone}`}>{pill.label}</span>
            </div>
            <span className="id-state-detail">{pill.detail}</span>
            {pill.actionHint ? <span className="id-state-hint mono">{pill.actionHint}</span> : null}
          </div>
        </div>
      ))}
    </div>
  );
}

export const IdentitySourcesView: React.FC<IdentitySourcesViewProps> = ({
  me,
  calibration,
  initialSourceId,
  initialService,
  initialRange = '1h',
  returnContext,
  onViewAffectedRequests,
  onOpenExpectedBehavior,
  onOpenTrace,
  onToast,
}) => {
  const canAdmin = (me?.role ?? 'unknown') === 'admin' && me?.auth_mode !== 'file-managed';
  const [liveAnnouncement, setLiveAnnouncement] = useState('');

  // List filters
  const [serviceFilter, setServiceFilter] = useState<string>(initialService || 'all');
  const [range, setRange] = useState<IdentityRangeKey>(initialRange);

  // Core data
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [sources, setSources] = useState<IdentitySourceRecord[]>([]);
  const [coverage, setCoverage] = useState<IdentityCoverageResponse | null>(null);
  const [archiveSources, setArchiveSources] = useState<CoverageSourcesResponse | null>(null);
  const [collectors, setCollectors] = useState<IdentityCollectorRecord[]>([]);

  // Row menus & dialogs
  const [openMenuId, setOpenMenuId] = useState<string | null>(null);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [lastRowTest, setLastRowTest] = useState<IdentitySourceTestResult | null>(null);
  const [disableTarget, setDisableTarget] = useState<{
    source: IdentitySourceRecord;
    preview: IdentitySourcePreviewResponse | null;
    reason: string;
  } | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<IdentitySourceRecord | null>(null);

  // Diagnostics bundle preview modal
  const [diagOpen, setDiagOpen] = useState(false);
  const [diagLoading, setDiagLoading] = useState(false);
  const [diagBundle, setDiagBundle] = useState<IdentityDiagnosticsBundle | null>(null);
  const [diagError, setDiagError] = useState<string | null>(null);

  // Source drill-down state
  const [selectedSourceId, setSelectedSourceId] = useState<string | null>(initialSourceId ?? null);
  const [drillTab, setDrillTab] = useState<DrillTab>('status');
  const [sourceStatus, setSourceStatus] = useState<IdentitySourceStatusResponse | null>(null);
  const [revisions, setRevisions] = useState<IdentitySourceRevision[]>([]);
  const [drillLoading, setDrillLoading] = useState(false);
  const [drillError, setDrillError] = useState<string | null>(null);
  const [latestSampleLog, setLatestSampleLog] = useState<TelemetryLogItem | null>(null);
  const [activeRepairGuide, setActiveRepairGuide] = useState<RepairSpec | null>(null);
  const [compareRevA, setCompareRevA] = useState<number | null>(null);
  const [compareRevB, setCompareRevB] = useState<number | null>(null);

  // Mapping editor state inside drill-down
  const [mapMode, setMapMode] = useState<IdentitySourceMode>('observe');
  const [mapServices, setMapServices] = useState('');
  const [mapSubject, setMapSubject] = useState('/sub');
  const [mapClientNs, setMapClientNs] = useState('');
  const [mapClientPtr, setMapClientPtr] = useState('');
  const [mapClientAllow, setMapClientAllow] = useState('');
  const [mapRealmPtr, setMapRealmPtr] = useState('');
  const [mapRealmAllow, setMapRealmAllow] = useState('');
  const [mapActiveTenant, setMapActiveTenant] = useState('');
  const [mapResTenant, setMapResTenant] = useState('');
  const [mapIssuer, setMapIssuer] = useState('');
  const [mapAudiences, setMapAudiences] = useState('');
  const [mapPeerRef, setMapPeerRef] = useState('');
  const [mapPreview, setMapPreview] = useState<IdentitySourcePreviewResponse | null>(null);
  const [mapConflict, setMapConflict] = useState<{
    message: string;
    current_revision: number;
    current_config: Record<string, unknown>;
  } | null>(null);
  const [applyingMapping, setApplyingMapping] = useState(false);
  const [rollingBackRev, setRollingBackRev] = useState<number | null>(null);

  // 4-step Guided Wizard state
  const [wizardOpen, setWizardOpen] = useState(false);
  const [wizardStep, setWizardStep] = useState<WizardStep>(1);
  const [wizardDraft, setWizardDraft] = useState<WizardDraft>(() => defaultWizardDraft('orders-api'));
  const [wizardExpandRoles, setWizardExpandRoles] = useState(false);
  const [wizardExpandTls, setWizardExpandTls] = useState(false);
  const [wizardTestRes, setWizardTestRes] = useState<IdentitySourceTestResult | null>(null);
  const [wizardSourceStatus, setWizardSourceStatus] = useState<IdentitySourceStatusResponse | null>(null);
  const [wizardTesting, setWizardTesting] = useState(false);
  const [wizardSaving, setWizardSaving] = useState(false);
  const [wizardPreviewResp, setWizardPreviewResp] = useState<IdentitySourcePreviewResponse | null>(null);
  const [watching, setWatching] = useState(false);
  const [watchSecondsLeft, setWatchSecondsLeft] = useState(60);
  const [watchTimedOut, setWatchTimedOut] = useState(false);
  const [watchedEvent, setWatchedEvent] = useState<TelemetryLogItem | null>(null);
  const [watchedMultipleCount, setWatchedMultipleCount] = useState(0);
  const watchTimerRef = useRef<number | null>(null);
  const watchStartMsRef = useRef<number>(0);

  const announce = useCallback((msg: string) => {
    setLiveAnnouncement(msg);
  }, []);

  useEffect(() => {
    if (initialSourceId) {
      setSelectedSourceId(initialSourceId);
      setWizardOpen(false);
    }
  }, [initialSourceId]);

  useEffect(() => {
    if (initialService) setServiceFilter(initialService);
  }, [initialService]);

  useEffect(() => {
    if (initialRange) setRange(initialRange);
  }, [initialRange]);

  const loadListAndCoverage = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const nowMs = Date.now();
      const fromMs = nowMs - IDENTITY_RANGE_MS[range];
      const srcQ = new URLSearchParams();
      const covQ = new URLSearchParams({ from_ms: String(fromMs), until_ms: String(nowMs) });
      if (serviceFilter !== 'all') {
        srcQ.set('service', serviceFilter);
        covQ.set('service', serviceFilter);
      }
      const [srcRes, covRes, archRes, colRes] = await Promise.all([
        apiGet<IdentitySourcesListResponse>(`/v1/identity/sources${srcQ.toString() ? `?${srcQ.toString()}` : ''}`),
        apiGet<IdentityCoverageResponse>(`/v1/identity/coverage?${covQ.toString()}`),
        apiGet<CoverageSourcesResponse>('/v1/coverage/sources').catch(() => null),
        canAdmin
          ? apiGet<{ collectors: IdentityCollectorRecord[] }>('/v1/identity/collectors').catch(() => ({
              collectors: [],
            }))
          : Promise.resolve({ collectors: [] as IdentityCollectorRecord[] }),
      ]);
      setSources(srcRes.sources ?? []);
      setCoverage(covRes);
      if (archRes) setArchiveSources(archRes);
      setCollectors(colRes.collectors ?? []);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to load identity sources';
      setLoadError(msg);
    } finally {
      setLoading(false);
    }
  }, [canAdmin, range, serviceFilter]);

  useEffect(() => {
    void loadListAndCoverage();
  }, [loadListAndCoverage]);

  // Close secondary row menu on outside click / Escape
  useEffect(() => {
    if (!openMenuId) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpenMenuId(null);
    };
    const onClick = () => setOpenMenuId(null);
    window.addEventListener('keydown', onKey);
    window.addEventListener('click', onClick);
    return () => {
      window.removeEventListener('keydown', onKey);
      window.removeEventListener('click', onClick);
    };
  }, [openMenuId]);

  const selectedSource = useMemo(
    () => sources.find((s) => s.id === selectedSourceId) ?? null,
    [selectedSourceId, sources]
  );

  // Sync mapping editor fields whenever selectedSource changes
  useEffect(() => {
    if (!selectedSource) return;
    const cfg = selectedSource.config ?? {};
    const m = cfg.mapping ?? {};
    const v = cfg.verifier ?? {};
    const roles = Array.isArray(m.roles) ? m.roles : [];
    const clientRole = roles.find((r) => r.scope_kind !== 'realm' && r.namespace !== 'realm') ?? roles[0];
    const realmRole = roles.find((r) => r.scope_kind === 'realm' || r.namespace === 'realm');
    setMapMode(selectedSource.mode);
    setMapServices((selectedSource.services ?? []).join(', '));
    setMapSubject(m.subject || (selectedSource.source_kind === 'oidc_jwt' ? '/sub' : '/principal/id'));
    setMapClientNs(clientRole?.namespace || selectedSource.services?.[0] || '');
    setMapClientPtr(clientRole?.pointer || '');
    setMapClientAllow(formatAllowCsv(clientRole?.allow));
    setMapRealmPtr(realmRole?.pointer || '');
    setMapRealmAllow(formatAllowCsv(realmRole?.allow));
    setMapActiveTenant(m.activeTenant || '');
    setMapResTenant(m.resourceTenant || '');
    setMapIssuer(v.issuer || '');
    setMapAudiences((v.audiences ?? []).join(', '));
    setMapPeerRef(v.peerRef || v.peer_ref || '');
    setMapPreview(null);
    setMapConflict(null);
    setActiveRepairGuide(null);
  }, [selectedSource]);

  const loadDrillDown = useCallback(async (sid: string, primarySvc?: string) => {
    setDrillLoading(true);
    setDrillError(null);
    try {
      const [stRes, revRes, logRes] = await Promise.all([
        apiGet<IdentitySourceStatusResponse>(`/v1/identity/sources/${encodeURIComponent(sid)}/status`),
        apiGet<IdentitySourceRevisionsResponse>(`/v1/identity/sources/${encodeURIComponent(sid)}/revisions?limit=30`),
        apiGet<LogsListResponse>(
          `/v1/logs?limit=40${primarySvc ? `&service=${encodeURIComponent(primarySvc)}` : ''}`
        ).catch(() => ({ logs: [], count: 0, buffer_size: 0 })),
      ]);
      setSourceStatus(stRes);
      const revList = revRes.revisions ?? [];
      setRevisions(revList);
      if (revList.length >= 2) {
        setCompareRevA(revList[1].revision);
        setCompareRevB(revList[0].revision);
      } else if (revList.length === 1) {
        setCompareRevA(revList[0].revision);
        setCompareRevB(revList[0].revision);
      }
      const matched =
        (logRes.logs ?? []).find((l) => l.identity_source_id === sid) ??
        (logRes.logs ?? [])[0] ??
        null;
      setLatestSampleLog(matched);
    } catch (err) {
      setDrillError(err instanceof Error ? err.message : 'Unable to load source status');
    } finally {
      setDrillLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!selectedSourceId) {
      setSourceStatus(null);
      setRevisions([]);
      setLatestSampleLog(null);
      return;
    }
    const svc = sources.find((s) => s.id === selectedSourceId)?.services?.[0];
    void loadDrillDown(selectedSourceId, svc);
  }, [selectedSourceId, loadDrillDown, sources]);

  // Available services dropdown options
  const serviceOptions = useMemo(() => {
    const s = new Set<string>(Object.keys(calibration));
    for (const src of sources) {
      for (const svc of src.services ?? []) {
        if (svc && svc !== '*') s.add(svc);
      }
    }
    for (const asrc of archiveSources?.sources ?? []) {
      for (const svc of asrc.services ?? []) {
        if (svc && svc !== '*') s.add(svc);
      }
    }
    return Array.from(s).sort();
  }, [archiveSources, calibration, sources]);

  const statusBySourceId = useMemo(() => {
    const map = new Map<string, IdentitySourceStatusResponse>();
    for (const st of coverage?.source_health ?? []) {
      map.set(st.source_id, st);
    }
    return map;
  }, [coverage]);

  // Run bounded fixture test on an existing source
  const runRowTest = async (src: IdentitySourceRecord) => {
    if (!canAdmin || testingId) return;
    setTestingId(src.id);
    const fixture =
      src.source_kind === 'oidc_jwt'
        ? 'keycloak'
        : src.source_kind === 'app_middleware'
          ? 'app_middleware'
          : src.source_kind === 'gateway_context'
            ? 'gateway'
            : 'current_config';
    try {
      const res = await apiPost<IdentitySourceTestResult>(
        `/v1/identity/sources/${encodeURIComponent(src.id)}/test`,
        { fixture }
      );
      setLastRowTest(res);
      const derived = deriveIdentityVerificationStates({
        sourceId: src.id,
        sourceKind: src.source_kind,
        mode: src.mode,
        enabled: src.enabled,
        activeRevision: src.active_revision,
        testResult: res,
      });
      const msg = `${src.name}: ${derived.testHeadline}`;
      onToast(msg);
      announce(msg);
      await loadListAndCoverage();
      if (selectedSourceId === src.id) {
        await loadDrillDown(src.id, src.services?.[0]);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Test failed';
      onToast(`Test failed: ${msg}`);
      announce(`Test failed: ${msg}`);
    } finally {
      setTestingId(null);
    }
  };

  // Open Disable impact confirmation
  const openDisablePrompt = async (src: IdentitySourceRecord) => {
    setOpenMenuId(null);
    let preview: IdentitySourcePreviewResponse | null = null;
    if (canAdmin) {
      try {
        preview = await apiPost<IdentitySourcePreviewResponse>(
          `/v1/identity/sources/${encodeURIComponent(src.id)}/preview`,
          { mode: 'disabled', enabled: false }
        );
      } catch {
        preview = null;
      }
    }
    setDisableTarget({ source: src, preview, reason: '' });
  };

  const confirmDisableSource = async () => {
    if (!disableTarget || !canAdmin) return;
    try {
      await apiPost(`/v1/identity/sources/${encodeURIComponent(disableTarget.source.id)}/disable`, {
        reason: disableTarget.reason.trim(),
      });
      const msg = `Disabled ${disableTarget.source.name}. Live eligibility removed immediately.`;
      onToast(msg);
      announce(msg);
      setDisableTarget(null);
      await loadListAndCoverage();
      if (selectedSourceId === disableTarget.source.id) {
        await loadDrillDown(disableTarget.source.id, disableTarget.source.services?.[0]);
      }
    } catch (err) {
      onToast(`Disable failed: ${err instanceof Error ? err.message : 'error'}`);
    }
  };

  const confirmDeleteSource = async () => {
    if (!deleteTarget || !canAdmin) return;
    try {
      await apiDelete(`/v1/identity/sources/${encodeURIComponent(deleteTarget.id)}`);
      onToast(`Removed source ${deleteTarget.name}.`);
      announce(`Removed source ${deleteTarget.name}.`);
      if (selectedSourceId === deleteTarget.id) setSelectedSourceId(null);
      setDeleteTarget(null);
      await loadListAndCoverage();
    } catch (err) {
      onToast(`Remove failed: ${err instanceof Error ? err.message : 'error'}`);
    }
  };

  const openDiagnosticsModal = async () => {
    setDiagOpen(true);
    setDiagLoading(true);
    setDiagError(null);
    try {
      const res = await apiGet<IdentityDiagnosticsBundle>('/v1/identity/diagnostics');
      setDiagBundle(res);
    } catch (err) {
      setDiagError(err instanceof Error ? err.message : 'Unable to generate diagnostics bundle');
    } finally {
      setDiagLoading(false);
    }
  };

  const downloadDiagnostics = () => {
    if (!diagBundle) return;
    const blob = new Blob([JSON.stringify(diagBundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `oddleaf-identity-diagnostics-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    onToast('Redacted diagnostics bundle downloaded.');
  };

  // Build proposed config for Mapping tab preview / apply
  const buildProposedMappingPayload = () => {
    if (!selectedSource) return null;
    const svcs = mapServices
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const roles: IdentityRoleMappingConfig[] = [];
    if (mapClientPtr.trim()) {
      roles.push({
        namespace: mapClientNs.trim() || svcs[0] || 'default',
        pointer: mapClientPtr.trim(),
        scope_kind: 'client',
        allow: parseAllowCsv(mapClientAllow),
      });
    }
    if (mapRealmPtr.trim()) {
      roles.push({
        namespace: 'realm',
        pointer: mapRealmPtr.trim(),
        scope_kind: 'realm',
        allow: parseAllowCsv(mapRealmAllow),
      });
    }
    const curCfg = selectedSource.config ?? {};
    const curVer = curCfg.verifier ?? {};
    const nextVerifier =
      selectedSource.source_kind === 'oidc_jwt'
        ? {
            ...curVer,
            issuer: mapIssuer.trim() || curVer.issuer,
            audiences: mapAudiences
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean),
          }
        : {
            ...curVer,
            peerRef: mapPeerRef.trim() || curVer.peerRef || curVer.peer_ref,
          };
    const nextConfig: IdentitySourceConfig = {
      ...curCfg,
      verifier: nextVerifier,
      mapping: {
        ...(curCfg.mapping ?? {}),
        subject: mapSubject.trim() || '/sub',
        roles,
        activeTenant: mapActiveTenant.trim() || undefined,
        resourceTenant: mapResTenant.trim() || undefined,
      },
    };
    return {
      mode: mapMode,
      enabled: mapMode !== 'disabled',
      services: svcs.length > 0 ? svcs : selectedSource.services,
      config: nextConfig,
    };
  };

  const previewMappingChanges = async () => {
    if (!selectedSource || !canAdmin) return;
    const proposed = buildProposedMappingPayload();
    if (!proposed) return;
    setMapConflict(null);
    try {
      const res = await apiPost<IdentitySourcePreviewResponse>(
        `/v1/identity/sources/${encodeURIComponent(selectedSource.id)}/preview`,
        proposed
      );
      setMapPreview(res);
      announce('Mapping diff preview ready.');
    } catch (err) {
      onToast(`Preview failed: ${err instanceof Error ? err.message : 'error'}`);
    }
  };

  const applyMappingChanges = async () => {
    if (!selectedSource || !canAdmin) return;
    const proposed = buildProposedMappingPayload();
    if (!proposed) return;
    setApplyingMapping(true);
    setMapConflict(null);
    try {
      const idemKey = `console-apply-${selectedSource.id}-r${selectedSource.active_revision}-${Date.now()}`;
      const applied = await apiPost<IdentitySourceRecord>(
        `/v1/identity/sources/${encodeURIComponent(selectedSource.id)}/apply`,
        {
          if_revision: selectedSource.active_revision,
          idempotency_key: idemKey,
          ...proposed,
        }
      );
      const msg = `Applied revision ${applied.active_revision} for ${applied.name}.`;
      onToast(msg);
      announce(msg);
      setMapPreview(null);
      await loadListAndCoverage();
      await loadDrillDown(applied.id, applied.services?.[0]);
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        const p = (err.payload ?? {}) as {
          message?: string;
          current_revision?: number;
          current_config?: Record<string, unknown>;
        };
        setMapConflict({
          message: p.message || err.detail,
          current_revision: p.current_revision ?? selectedSource.active_revision + 1,
          current_config: p.current_config ?? {},
        });
        announce('Revision conflict detected — compare before retrying.');
      } else {
        onToast(`Apply failed: ${err instanceof Error ? err.message : 'error'}`);
      }
    } finally {
      setApplyingMapping(false);
    }
  };

  const performRollback = async (targetRev: number) => {
    if (!selectedSource || !canAdmin || rollingBackRev !== null) return;
    setRollingBackRev(targetRev);
    try {
      const rolled = await apiPost<IdentitySourceRecord>(
        `/v1/identity/sources/${encodeURIComponent(selectedSource.id)}/rollback`,
        {
          target_revision: targetRev,
          if_revision: selectedSource.active_revision,
          idempotency_key: `console-rollback-${selectedSource.id}-to-${targetRev}-${Date.now()}`,
        }
      );
      const msg = `Rolled back to revision ${targetRev} (recorded as audited revision ${rolled.active_revision}).`;
      onToast(msg);
      announce(msg);
      await loadListAndCoverage();
      await loadDrillDown(selectedSource.id, selectedSource.services?.[0]);
    } catch (err) {
      onToast(`Rollback failed: ${err instanceof Error ? err.message : 'error'}`);
    } finally {
      setRollingBackRev(null);
    }
  };

  // ==================== 4-STEP WIZARD HELPERS ====================
  const stopWatch = useCallback(() => {
    if (watchTimerRef.current !== null) {
      window.clearInterval(watchTimerRef.current);
      watchTimerRef.current = null;
    }
    setWatching(false);
  }, []);

  useEffect(() => () => stopWatch(), [stopWatch]);

  const openWizard = () => {
    stopWatch();
    const svc = serviceFilter !== 'all' ? serviceFilter : serviceOptions[0] || 'orders-api';
    setWizardDraft(defaultWizardDraft(svc));
    setWizardStep(1);
    setWizardTestRes(null);
    setWizardSourceStatus(null);
    setWizardPreviewResp(null);
    setWatchedEvent(null);
    setWatchedMultipleCount(0);
    setWatchTimedOut(false);
    setWizardOpen(true);
    setSelectedSourceId(null);
  };

  const saveWizardDraft = async (mode: IdentitySourceMode, enabled: boolean, quiet = false): Promise<IdentitySourceRecord | null> => {
    if (!canAdmin) return null;
    setWizardSaving(true);
    try {
      const payload = draftToSourcePayload(wizardDraft, mode, enabled);
      let saved: IdentitySourceRecord;
      if (wizardDraft.savedId) {
        saved = await apiPut<IdentitySourceRecord>(
          `/v1/identity/sources/${encodeURIComponent(wizardDraft.savedId)}`,
          {
            ...payload,
            if_revision: wizardDraft.savedRevision,
            idempotency_key: `wizard-${wizardDraft.savedId}-${Date.now()}`,
          }
        );
      } else {
        saved = await apiPost<IdentitySourceRecord>('/v1/identity/sources', {
          ...payload,
          idempotency_key: `wizard-create-${payload.id}-${Date.now()}`,
        });
      }
      setWizardDraft((prev) => ({
        ...prev,
        savedId: saved.id,
        savedRevision: saved.active_revision,
      }));
      if (!quiet) {
        const msg = enabled
          ? `Observing started on ${saved.name} (revision ${saved.active_revision}).`
          : `Saved draft ${saved.name} without starting discovery.`;
        onToast(msg);
        announce(msg);
      }
      await loadListAndCoverage();
      return saved;
    } catch (err) {
      onToast(`Save failed: ${err instanceof Error ? err.message : 'error'}`);
      return null;
    } finally {
      setWizardSaving(false);
    }
  };

  const runWizardCollectorTest = async (fixtureOverride?: string) => {
    if (!canAdmin || wizardTesting) return;
    setWizardTesting(true);
    try {
      const saved = await saveWizardDraft('observe', false, true);
      if (!saved) return;
      const sid = saved.id;
      const savedRev = saved.active_revision;
      const fixture =
        fixtureOverride ||
        (wizardDraft.source_kind === 'oidc_jwt'
          ? 'keycloak'
          : wizardDraft.source_kind === 'app_middleware'
            ? 'app_middleware'
            : wizardDraft.source_kind === 'gateway_context'
              ? 'gateway'
              : 'current_config');
      const res = await apiPost<IdentitySourceTestResult>(
        `/v1/identity/sources/${encodeURIComponent(sid)}/test`,
        { fixture }
      );
      setWizardTestRes(res);
      const freshStatus = await apiGet<IdentitySourceStatusResponse>(
        `/v1/identity/sources/${encodeURIComponent(sid)}/status`
      ).catch(() => null);
      setWizardSourceStatus(freshStatus);
      const derived = deriveIdentityVerificationStates({
        sourceId: sid,
        sourceKind: wizardDraft.source_kind,
        mode: 'observe',
        enabled: true,
        activeRevision: savedRev,
        testResult: res,
        sourceStatus: freshStatus,
        watchedEvent,
      });
      announce(derived.testHeadline);
    } catch (err) {
      onToast(`Configuration check failed: ${err instanceof Error ? err.message : 'error'}`);
    } finally {
      setWizardTesting(false);
    }
  };

  const start60sWatch = () => {
    stopWatch();
    setWatchTimedOut(false);
    setWatchSecondsLeft(60);
    setWatching(true);
    watchStartMsRef.current = Date.now();
    let ticks = 0;

    const poll = async () => {
      try {
        const svc = wizardDraft.service.trim();
        const q = new URLSearchParams({ limit: '40' });
        if (svc) q.set('service', svc);
        const res = await apiGet<LogsListResponse>(`/v1/logs?${q.toString()}`);
        const routeNeedle = wizardDraft.watchRoute.trim().toLowerCase();
        const fresh = (res.logs ?? []).filter((l) => {
          if (l.timestamp_ms < watchStartMsRef.current - 5000) return false;
          if (routeNeedle && !l.route_template.toLowerCase().includes(routeNeedle)) return false;
          return true;
        });
        if (fresh.length > 0) {
          setWatchedEvent(fresh[0]);
          setWatchedMultipleCount(fresh.length);
          stopWatch();
          announce(`Observed request ${fresh[0].method} ${fresh[0].route_template}.`);
        }
      } catch {
        // ignore transient poll error
      }
    };

    void poll();
    watchTimerRef.current = window.setInterval(() => {
      ticks += 2;
      const rem = Math.max(0, 60 - ticks);
      setWatchSecondsLeft(rem);
      if (rem <= 0) {
        stopWatch();
        setWatchTimedOut(true);
        announce('Watch timed out after 60 seconds with no matching requests.');
        return;
      }
      void poll();
    }, 2000);
  };

  const loadWizardReviewPreview = useCallback(async () => {
    if (!wizardDraft.savedId || !canAdmin) return;
    try {
      const payload = draftToSourcePayload(wizardDraft, 'observe', true);
      const res = await apiPost<IdentitySourcePreviewResponse>(
        `/v1/identity/sources/${encodeURIComponent(wizardDraft.savedId)}/preview`,
        {
          mode: 'observe',
          enabled: true,
          services: payload.services,
          config: payload.config,
        }
      );
      setWizardPreviewResp(res);
    } catch {
      setWizardPreviewResp(null);
    }
  }, [canAdmin, wizardDraft]);

  useEffect(() => {
    if (wizardOpen && wizardStep === 4 && wizardDraft.savedId) {
      void loadWizardReviewPreview();
    }
  }, [wizardOpen, wizardStep, wizardDraft.savedId, loadWizardReviewPreview]);

  const matchedCollectors = useMemo(() => {
    const targetSourceId = wizardDraft.savedId || wizardDraft.id;
    return collectors.filter(
      (c) =>
        c.enabled &&
        ((c.allowed_services ?? []).includes('*') ||
          (c.allowed_services ?? []).includes(wizardDraft.service)) &&
        ((c.allowed_source_ids ?? []).includes('*') ||
          (c.allowed_source_ids ?? []).includes(targetSourceId))
    );
  }, [collectors, wizardDraft.id, wizardDraft.savedId, wizardDraft.service]);

  const wizardVerificationStates = useMemo(
    () =>
      deriveIdentityVerificationStates({
        sourceId: wizardDraft.savedId || wizardDraft.id,
        sourceKind: wizardDraft.source_kind,
        mode: 'observe',
        enabled: true,
        activeRevision: wizardDraft.savedRevision || 1,
        testResult: wizardTestRes,
        sourceStatus: wizardSourceStatus,
        matchedCollectorsCount: matchedCollectors.length,
        watchedEvent,
      }),
    [
      matchedCollectors.length,
      watchedEvent,
      wizardDraft.id,
      wizardDraft.savedId,
      wizardDraft.savedRevision,
      wizardDraft.source_kind,
      wizardSourceStatus,
      wizardTestRes,
    ]
  );

  // Stable right-hand IdentityRequestPreview sample for the wizard
  const wizardPreviewSample = useMemo<IdentityPreviewSample>(() => {
    if (watchedEvent) {
      return buildPreviewFromLogRow(watchedEvent, {
        sourceId: wizardDraft.savedId || wizardDraft.id,
        sourceKind: wizardDraft.source_kind,
        sourceMode: 'observe',
        sampleNote:
          watchedMultipleCount > 1
            ? `Latest matching request (${watchedMultipleCount} arrived during watch)`
            : 'Live request captured during watch',
      });
    }
    const allowList = Object.values(parseAllowCsv(wizardDraft.clientRoleAllow));
    return buildSyntheticPreviewSample({
      service: wizardDraft.service,
      sourceId: wizardDraft.savedId || wizardDraft.id,
      sourceKind: wizardDraft.source_kind,
      route: wizardDraft.watchRoute || '/customers/{id}/invoices',
      roleNamespace: wizardDraft.clientRoleNamespace || wizardDraft.service,
      roleName: allowList[0] || 'support',
      rolePointer: wizardDraft.clientRolePointer,
      mode: 'observe',
      hasActiveTenant: Boolean(wizardDraft.activeTenantPointer.trim()),
      hasResourceOwner: Boolean(wizardDraft.resourceTenantPointer.trim()),
      testPassed: wizardVerificationStates.configValid,
    });
  }, [watchedEvent, watchedMultipleCount, wizardDraft, wizardVerificationStates.configValid]);

  const observedAdapterForWizardService = useMemo(() => {
    const svc = wizardDraft.service.trim();
    const match = (archiveSources?.sources ?? []).find(
      (s) => !svc || (s.services ?? []).includes(svc)
    );
    return match ?? archiveSources?.sources?.[0] ?? null;
  }, [archiveSources, wizardDraft.service]);

  const wizardRecommendation = useMemo(() => {
    const adapter = observedAdapterForWizardService?.adapter ?? '';
    if (/envoy/i.test(adapter)) {
      return 'Observed Envoy input — verify at your gateway so Oddleaf receives authenticated context without logging bearer tokens.';
    }
    if (/nginx|traefik|caddy/i.test(adapter)) {
      return `Observed ${adapter} access input — connect your gateway auth result or app middleware so opaque sessions and roles are confirmed.`;
    }
    if (collectors.length > 0) {
      return 'An authenticated collector is registered — pick Gateway or App middleware for confirmed authentication, or OIDC access tokens if the collector already taps tokens in memory.';
    }
    return 'Connect your gateway or app middleware for confirmed authentication; choose access logs only if you cannot emit auth context yet.';
  }, [collectors.length, observedAdapterForWizardService]);

  // Verified live evidence ONLY — NEVER satisfied by an offline synthetic /test check!
  const wizardHasVerifiedEvidence = wizardVerificationStates.verifiedRequestObserved;

  // Deduplicated totals for Day-2 footer (NEVER sums percentages across rows!)
  const authEv = coverage?.authentication_evidence;
  const tokEv = coverage?.valid_access_tokens;
  const lackedGatewayIdentity = Math.max(
    0,
    (authEv?.denominator ?? 0) - (authEv?.numerator ?? 0)
  );
  const validTokensCount = tokEv?.numerator ?? 0;
  const totalDistinctEvents = authEv?.total_events ?? 0;

  // ==================== RENDER: 4-STEP GUIDED WIZARD ====================
  if (wizardOpen) {
    const adapterSnippets = getAdapterSnippets(wizardDraft.service, wizardDraft.peerRef);
    const activeSnippet =
      adapterSnippets.find((a) => a.id === wizardDraft.adapter) ?? adapterSnippets[0];
    const wizardYaml = serializeIdentitySourceYaml(
      draftToSourcePayload(wizardDraft, 'observe', true)
    );
    const isSyntheticOrUnboundCheck =
      matchedCollectors.length === 0 ||
      !wizardTestRes ||
      wizardTestRes.network_io_performed === false ||
      (wizardTestRes.collector_bound_count ?? matchedCollectors.length) === 0;

    return (
      <section aria-label="Test your integration wizard">
        <div className="sr-only" role="status" aria-live="polite">
          {liveAnnouncement}
        </div>

        <div className="section-bar" style={{ marginBottom: 14 }}>
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="text-action"
              onClick={() => {
                stopWatch();
                setWizardOpen(false);
              }}
            >
              <ArrowLeftIcon size={13} />
              <span>Identity sources</span>
            </button>
            <span className="sep-pipe" aria-hidden="true" />
            <h2 className="section-h">Test your integration</h2>
          </div>

          <div className="btn-row">
            <button
              type="button"
              className="btn btn-sm"
              disabled={!canAdmin || wizardSaving}
              onClick={() => void saveWizardDraft('observe', false)}
            >
              {wizardSaving ? 'Saving…' : 'Save draft'}
            </button>
          </div>
        </div>

        {/* 4-Step Progress Strip */}
        <nav className="id-step-strip" aria-label="Integration steps">
          {(
            [
              [1, '1. Where is this request authenticated?'],
              [2, '2. Connect the source'],
              [3, '3. Check a request'],
              [4, '4. Review and enable'],
            ] as Array<[WizardStep, string]>
          ).map(([num, label]) => (
            <button
              key={num}
              type="button"
              className={`id-step-btn ${wizardStep === num ? 'current' : wizardStep > num ? 'done' : ''}`}
              aria-current={wizardStep === num ? 'step' : undefined}
              onClick={() => setWizardStep(num)}
            >
              {label}
            </button>
          ))}
        </nav>

        <div className="id-wizard-grid">
          {/* LEFT: Compact Step Content */}
          <div>
            {/* STEP 1 */}
            {wizardStep === 1 ? (
              <div className="form-stack">
                <div className="form-pair">
                  <div className="field">
                    <label htmlFor="wiz-service">Service</label>
                    <input
                      id="wiz-service"
                      list="oddleaf-service-list"
                      className="input"
                      value={wizardDraft.service}
                      onChange={(e) => {
                        const s = e.target.value;
                        setWizardDraft((prev) => ({
                          ...prev,
                          service: s,
                          audience: prev.audience === prev.service ? s : prev.audience,
                          clientRoleNamespace:
                            prev.clientRoleNamespace === prev.service ? s : prev.clientRoleNamespace,
                          clientRolePointer: `/resource_access/${s || 'orders-api'}/roles`,
                        }));
                      }}
                    />
                    <datalist id="oddleaf-service-list">
                      {serviceOptions.map((s) => (
                        <option key={s} value={s} />
                      ))}
                    </datalist>
                  </div>
                  <div className="field">
                    <label htmlFor="wiz-name">Source name</label>
                    <input
                      id="wiz-name"
                      className="input"
                      value={wizardDraft.name}
                      onChange={(e) =>
                        setWizardDraft((prev) => ({
                          ...prev,
                          name: e.target.value,
                          id: prev.savedId
                            ? prev.id
                            : e.target.value
                                .toLowerCase()
                                .replace(/[^a-z0-9-_]+/g, '-')
                                .replace(/^-|-$/g, '') || prev.id,
                        }))
                      }
                    />
                  </div>
                </div>

                {/* Observed Input & Capabilities */}
                <div className="recessed-box" style={{ fontSize: 13 }}>
                  <div style={{ fontWeight: 600, color: 'var(--ink-primary)', marginBottom: 4 }}>
                    Observed input &amp; capabilities
                  </div>
                  <div style={{ color: 'var(--ink-secondary)', marginBottom: 6 }}>
                    {observedAdapterForWizardService ? (
                      <>
                        Input <span className="mono">{observedAdapterForWizardService.source_id}</span> (
                        <span className="mono">{observedAdapterForWizardService.adapter || 'collector_http'}</span>) ·{' '}
                        {matchedCollectors.length} authenticated{' '}
                        {matchedCollectors.length === 1 ? 'collector' : 'collectors'} registered.
                      </>
                    ) : (
                      <>No live input observed for {wizardDraft.service || 'this service'} yet — traffic-only baseline until connected.</>
                    )}
                  </div>
                  <div style={{ color: 'var(--plum)', fontWeight: 500 }}>{wizardRecommendation}</div>
                </div>

                {/* 4 Options */}
                <fieldset style={{ border: 'none', display: 'flex', flexDirection: 'column', gap: 10 }}>
                  <legend style={{ fontSize: 13.5, fontWeight: 600, marginBottom: 8, color: 'var(--ink-primary)' }}>
                    Where is this request authenticated?
                  </legend>
                  {(
                    [
                      {
                        kind: 'gateway_context' as IdentitySourceKind,
                        title: 'At my gateway',
                        desc: 'Envoy, NGINX, Traefik, or Caddy already verifies requests and emits sanitized principal, role, and tenant facts over mTLS or a local socket. Zero IdP credentials or token logging.',
                      },
                      {
                        kind: 'app_middleware' as IdentitySourceKind,
                        title: 'In my app',
                        desc: 'Server-side middleware emits the resolved account for opaque sessions, API keys, delegated actors, and authoritative resource ownership. Never runs in the browser.',
                      },
                      {
                        kind: 'oidc_jwt' as IdentitySourceKind,
                        title: 'The collector already sees access tokens',
                        desc: 'Existing in-memory collector verifies OIDC/Keycloak RS256/ES256 access tokens locally with pinned JWKS. Never put Authorization headers into access logs.',
                      },
                      {
                        kind: 'traffic_only' as IdentitySourceKind,
                        title: 'I only have access logs',
                        desc: 'Observe routes, latency, and status codes now. Account identification and staff rules stay off until you connect a gateway or app.',
                      },
                    ]
                  ).map((opt) => {
                    const sel = wizardDraft.source_kind === opt.kind;
                    return (
                      <button
                        key={opt.kind}
                        type="button"
                        role="radio"
                        aria-checked={sel}
                        className={`id-option-card ${sel ? 'selected' : ''}`}
                        onClick={() => {
                          setWizardTestRes(null);
                          setWizardSourceStatus(null);
                          setWizardDraft((prev) => ({
                            ...prev,
                            source_kind: opt.kind,
                            subjectPointer: opt.kind === 'oidc_jwt' ? '/sub' : '/principal/id',
                            clientRolePointer:
                              opt.kind === 'oidc_jwt'
                                ? `/resource_access/${prev.service || 'orders-api'}/roles`
                                : '/principal/roles',
                            adapter: opt.kind === 'app_middleware' ? 'app_middleware' : prev.adapter,
                          }));
                        }}
                      >
                        <div style={{ fontWeight: 600, fontSize: 14, color: 'var(--ink-primary)' }}>
                          {opt.title}
                        </div>
                        <div style={{ fontSize: 12.5, color: 'var(--ink-secondary)', marginTop: 3 }}>
                          {opt.desc}
                        </div>
                      </button>
                    );
                  })}
                </fieldset>

                <div className="btn-row" style={{ justifyContent: 'flex-end', marginTop: 8 }}>
                  <button type="button" className="btn btn-primary" onClick={() => setWizardStep(2)}>
                    <span>Continue to connect</span>
                    <ArrowRightIcon size={13} />
                  </button>
                </div>
              </div>
            ) : null}

            {/* STEP 2 */}
            {wizardStep === 2 ? (
              <div className="form-stack">
                {wizardDraft.source_kind === 'oidc_jwt' ? (
                  <>
                    <div className="recessed-box" style={{ fontSize: 12.5, color: 'var(--ink-secondary)' }}>
                      <strong style={{ color: 'var(--ink-primary)' }}>Keycloak / OIDC access token profile:</strong>{' '}
                      Ask for the API audience separately from the calling client (e.g. <span className="mono">desk</span> calls{' '}
                      <span className="mono">{wizardDraft.service}</span>). Oddleaf never requests a client secret, admin credential, or raw JWT.
                    </div>

                    <div className="field">
                      <label htmlFor="wiz-issuer">Realm issuer (exact HTTPS URL)</label>
                      <input
                        id="wiz-issuer"
                        className="input"
                        placeholder="https://login.example.com/realms/work"
                        value={wizardDraft.issuer}
                        onChange={(e) => setWizardDraft((p) => ({ ...p, issuer: e.target.value }))}
                      />
                    </div>

                    <div className="form-pair">
                      <div className="field">
                        <label htmlFor="wiz-aud">API audience (receiving service)</label>
                        <input
                          id="wiz-aud"
                          className="input"
                          placeholder="orders-api"
                          value={wizardDraft.audience}
                          onChange={(e) => setWizardDraft((p) => ({ ...p, audience: e.target.value }))}
                        />
                        <div className="field-hint">Required in token `aud` claim</div>
                      </div>
                      <div className="field">
                        <label htmlFor="wiz-calling">Calling client (optional context)</label>
                        <input
                          id="wiz-calling"
                          className="input"
                          placeholder="desk"
                          value={wizardDraft.callingClient}
                          onChange={(e) => setWizardDraft((p) => ({ ...p, callingClient: e.target.value }))}
                        />
                        <div className="field-hint">Separate from API audience (`azp` never replaces `aud`)</div>
                      </div>
                    </div>

                    {/* Expand on demand: Client roles & Realm namespace */}
                    <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: 10 }}>
                      <button
                        type="button"
                        className="ed-disclosure-btn"
                        aria-expanded={wizardExpandRoles}
                        onClick={() => setWizardExpandRoles((v) => !v)}
                      >
                        {wizardExpandRoles ? <ChevronDownIcon size={13} /> : <ChevronRightIcon size={13} />}
                        <span>Client roles &amp; realm role namespace (optional)</span>
                      </button>
                      {wizardExpandRoles ? (
                        <div className="form-stack" style={{ marginTop: 10 }}>
                          <div className="form-pair">
                            <div className="field">
                              <label htmlFor="wiz-role-ns">Client role namespace</label>
                              <input
                                id="wiz-role-ns"
                                className="input"
                                value={wizardDraft.clientRoleNamespace}
                                onChange={(e) => setWizardDraft((p) => ({ ...p, clientRoleNamespace: e.target.value }))}
                              />
                            </div>
                            <div className="field">
                              <label htmlFor="wiz-role-ptr">Client role JSON Pointer</label>
                              <input
                                id="wiz-role-ptr"
                                className="input"
                                value={wizardDraft.clientRolePointer}
                                onChange={(e) => setWizardDraft((p) => ({ ...p, clientRolePointer: e.target.value }))}
                              />
                            </div>
                          </div>
                          <div className="field">
                            <label htmlFor="wiz-role-allow">Exact allowlisted roles (comma-separated)</label>
                            <input
                              id="wiz-role-allow"
                              className="input"
                              value={wizardDraft.clientRoleAllow}
                              onChange={(e) => setWizardDraft((p) => ({ ...p, clientRoleAllow: e.target.value }))}
                            />
                          </div>
                          <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 13 }}>
                            <input
                              type="checkbox"
                              checked={wizardDraft.realmRoleEnabled}
                              onChange={(e) => setWizardDraft((p) => ({ ...p, realmRoleEnabled: e.target.checked }))}
                            />
                            <span>Also map realm roles in a separate `realm` namespace</span>
                          </label>
                          {wizardDraft.realmRoleEnabled ? (
                            <div className="form-pair">
                              <div className="field">
                                <label htmlFor="wiz-realm-ptr">Realm role JSON Pointer</label>
                                <input
                                  id="wiz-realm-ptr"
                                  className="input"
                                  value={wizardDraft.realmRolePointer}
                                  onChange={(e) => setWizardDraft((p) => ({ ...p, realmRolePointer: e.target.value }))}
                                />
                              </div>
                              <div className="field">
                                <label htmlFor="wiz-realm-allow">Allowlisted realm roles</label>
                                <input
                                  id="wiz-realm-allow"
                                  className="input"
                                  placeholder="platform_support"
                                  value={wizardDraft.realmRoleAllow}
                                  onChange={(e) => setWizardDraft((p) => ({ ...p, realmRoleAllow: e.target.value }))}
                                />
                              </div>
                            </div>
                          ) : null}
                        </div>
                      ) : null}
                    </div>

                    {/* Expand on demand: CA & Egress pinning */}
                    <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: 10 }}>
                      <button
                        type="button"
                        className="ed-disclosure-btn"
                        aria-expanded={wizardExpandTls}
                        onClick={() => setWizardExpandTls((v) => !v)}
                      >
                        {wizardExpandTls ? <ChevronDownIcon size={13} /> : <ChevronRightIcon size={13} />}
                        <span>Algorithms, private CA &amp; pinned JWKS origins</span>
                      </button>
                      {wizardExpandTls ? (
                        <div className="form-stack" style={{ marginTop: 10 }}>
                          <div className="form-pair">
                            <div className="field">
                              <label htmlFor="wiz-algs">Allowed asymmetric algorithms</label>
                              <input
                                id="wiz-algs"
                                className="input"
                                value={wizardDraft.algorithms}
                                onChange={(e) => setWizardDraft((p) => ({ ...p, algorithms: e.target.value }))}
                              />
                            </div>
                            <div className="field">
                              <label htmlFor="wiz-ca">Private CA ref (collector local)</label>
                              <input
                                id="wiz-ca"
                                className="input"
                                placeholder="internal-ca-bundle"
                                value={wizardDraft.privateCaRef}
                                onChange={(e) => setWizardDraft((p) => ({ ...p, privateCaRef: e.target.value }))}
                              />
                            </div>
                          </div>
                          <div className="field">
                            <label htmlFor="wiz-jwks">Pinned JWKS origins (optional, comma-separated)</label>
                            <input
                              id="wiz-jwks"
                              className="input"
                              placeholder="https://login.example.com"
                              value={wizardDraft.jwksPinOrigins}
                              onChange={(e) => setWizardDraft((p) => ({ ...p, jwksPinOrigins: e.target.value }))}
                            />
                          </div>
                        </div>
                      ) : null}
                    </div>
                  </>
                ) : wizardDraft.source_kind === 'traffic_only' ? (
                  <div className="recessed-box" style={{ fontSize: 13 }}>
                    <div style={{ fontWeight: 600, color: 'var(--ink-primary)', marginBottom: 6 }}>
                      Redacted access logs qualify as traffic observed only
                    </div>
                    <p style={{ color: 'var(--ink-secondary)', marginBottom: 10 }}>
                      These logs show requests and status codes. Connect the app or gateway to identify accounts.
                    </p>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() =>
                        setWizardDraft((p) => ({ ...p, source_kind: 'gateway_context', adapter: 'nginx' }))
                      }
                    >
                      Show NGINX setup
                    </button>
                  </div>
                ) : (
                  <>
                    <div className="field">
                      <label>Integration adapter</label>
                      <div className="seg" style={{ flexWrap: 'wrap' }}>
                        {adapterSnippets.map((a) => (
                          <button
                            key={a.id}
                            type="button"
                            className={wizardDraft.adapter === a.id ? 'active' : ''}
                            onClick={() =>
                              setWizardDraft((p) => ({
                                ...p,
                                adapter: a.id,
                                source_kind: a.id === 'app_middleware' ? 'app_middleware' : 'gateway_context',
                              }))
                            }
                          >
                            {a.label}
                          </button>
                        ))}
                      </div>
                    </div>

                    <div className="form-pair">
                      <div className="field">
                        <label htmlFor="wiz-peer">Authenticated peerRef (mTLS / local socket)</label>
                        <input
                          id="wiz-peer"
                          className="input"
                          value={wizardDraft.peerRef}
                          onChange={(e) => setWizardDraft((p) => ({ ...p, peerRef: e.target.value }))}
                        />
                      </div>
                      <div className="field">
                        <label htmlFor="wiz-age">Maximum assertion age</label>
                        <input
                          id="wiz-age"
                          className="input"
                          value={wizardDraft.maxAge}
                          onChange={(e) => setWizardDraft((p) => ({ ...p, maxAge: e.target.value }))}
                        />
                      </div>
                    </div>

                    {/* Adapter-specific copyable diff + where/check/undo */}
                    <div className="code-panel">
                      <div className="code-panel-head">
                        <span className="mono" style={{ fontSize: 12 }}>
                          {activeSnippet.label} · secret-free config diff
                        </span>
                        <button
                          type="button"
                          className="quiet-action"
                          style={{ color: 'var(--ink-code)' }}
                          onClick={() => {
                            navigator.clipboard?.writeText(activeSnippet.diffSnippet).catch(() => {});
                            onToast(`${activeSnippet.label} config snippet copied.`);
                          }}
                        >
                          <CopyIcon size={12} />
                          <span>Copy diff</span>
                        </button>
                      </div>
                      <pre className="code-dark">{activeSnippet.diffSnippet}</pre>
                    </div>

                    <div className="evidence-list" style={{ marginBottom: 0 }}>
                      <div className="evidence-row">
                        <span className="evidence-label">Where it goes</span>
                        <span className="evidence-val">{activeSnippet.whereItGoes}</span>
                      </div>
                      <div className="evidence-row">
                        <span className="evidence-label">How to check</span>
                        <span className="mono evidence-val" style={{ fontSize: 12 }}>
                          {activeSnippet.howToCheck}
                        </span>
                      </div>
                      <div className="evidence-row">
                        <span className="evidence-label">How to undo</span>
                        <span className="evidence-val">{activeSnippet.howToUndo}</span>
                      </div>
                    </div>
                  </>
                )}

                {/* Configuration & collector verification block */}
                <div className="recessed-box">
                  <div className="section-bar" style={{ marginBottom: 10 }}>
                    <span style={{ fontWeight: 600, fontSize: 13.5 }}>Configuration &amp; collector check</span>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={!canAdmin || wizardTesting}
                      onClick={() => void runWizardCollectorTest()}
                    >
                      {wizardTesting
                        ? 'Checking…'
                        : isSyntheticOrUnboundCheck
                          ? 'Check configuration'
                          : 'Test from collector'}
                    </button>
                  </div>

                  {wizardTestRes ? (
                    <div
                      style={{
                        fontSize: 13,
                        fontWeight: 600,
                        color: toneToColor(wizardVerificationStates.testHeadlineTone),
                        marginBottom: 10,
                      }}
                    >
                      {wizardVerificationStates.testHeadline}
                    </div>
                  ) : null}

                  <VerificationStateRows
                    states={wizardVerificationStates}
                    ariaLabel="Integration verification states"
                  />

                  {wizardTestRes ? (
                    <div style={{ fontSize: 12.5, marginTop: 10 }}>
                      {wizardTestRes.checks.map((c) => (
                        <div key={c.check} style={{ display: 'flex', gap: 8, padding: '2px 0', flexWrap: 'wrap' }}>
                          <span style={{ color: c.passed ? 'var(--green)' : 'var(--coral)', fontWeight: 600 }}>
                            {c.passed ? 'PASS' : 'FAIL'}
                          </span>
                          <span className="mono" style={{ color: 'var(--ink-secondary)' }}>
                            {c.check}:
                          </span>
                          <span style={{ color: 'var(--ink-primary)' }}>{c.detail}</span>
                        </div>
                      ))}
                      {wizardTestRes.network_io_performed === false ? (
                        <div className="mono" style={{ fontSize: 11.5, color: 'var(--ink-muted)', marginTop: 8 }}>
                          Synthetic engine check · no network I/O performed · rev{' '}
                          {(wizardTestRes.revision ?? wizardDraft.savedRevision) || 1}
                        </div>
                      ) : null}
                    </div>
                  ) : (
                    <div style={{ fontSize: 12.5, color: 'var(--ink-muted)', marginTop: 10 }}>
                      Validates issuer, audiences, JSON Pointers, and collector binding without making outbound network calls or asking for a raw JWT.
                    </div>
                  )}
                </div>

                <div className="btn-row" style={{ justifyContent: 'space-between', marginTop: 8 }}>
                  <button type="button" className="btn" onClick={() => setWizardStep(1)}>
                    <ArrowLeftIcon size={13} />
                    <span>Back</span>
                  </button>
                  <button type="button" className="btn btn-primary" onClick={() => setWizardStep(3)}>
                    <span>Continue to check a request</span>
                    <ArrowRightIcon size={13} />
                  </button>
                </div>
              </div>
            ) : null}

            {/* STEP 3 */}
            {wizardStep === 3 ? (
              <div className="form-stack">
                <div className="recessed-box">
                  <div style={{ fontWeight: 600, fontSize: 14, color: 'var(--ink-primary)', marginBottom: 4 }}>
                    Use the app normally in another tab. We&apos;ll watch{' '}
                    <span className="mono">{wizardDraft.service || 'orders-api'}</span> for 60 seconds.
                  </div>
                  <p style={{ fontSize: 12.5, color: 'var(--ink-secondary)' }}>
                    Oddleaf never asks you to paste a JWT, cookie, or API key. Filter by a safe route below, or run an isolated disposable fixture test.
                  </p>
                </div>

                <div className="form-pair">
                  <div className="field">
                    <label htmlFor="wiz-watch-svc">Watched service</label>
                    <input
                      id="wiz-watch-svc"
                      className="input"
                      value={wizardDraft.service}
                      onChange={(e) => setWizardDraft((p) => ({ ...p, service: e.target.value }))}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="wiz-watch-route">Safe route filter (optional)</label>
                    <input
                      id="wiz-watch-route"
                      className="input"
                      placeholder="/customers/{id}/invoices"
                      value={wizardDraft.watchRoute}
                      onChange={(e) => setWizardDraft((p) => ({ ...p, watchRoute: e.target.value }))}
                    />
                  </div>
                </div>

                <div className="btn-row">
                  {watching ? (
                    <button type="button" className="btn btn-sm" onClick={stopWatch}>
                      Watching ({watchSecondsLeft}s left) · Stop
                    </button>
                  ) : (
                    <button type="button" className="btn btn-primary" onClick={start60sWatch}>
                      Start 60s watch
                    </button>
                  )}

                  <button
                    type="button"
                    className="btn"
                    disabled={!canAdmin || wizardTesting}
                    onClick={() => void runWizardCollectorTest()}
                  >
                    {wizardTesting ? 'Running fixture…' : 'Run disposable fixture test'}
                  </button>
                </div>

                {/* Timeout diagnosis & retry */}
                {watchTimedOut && !watchedEvent ? (
                  <div className="mcp-notice" role="status" style={{ margin: 0, justifyContent: 'space-between', flexWrap: 'wrap' }}>
                    <span>
                      No requests reached this collector in the last minute. Your mappings haven&apos;t been tested.
                    </span>
                    <div className="btn-row">
                      <button type="button" className="btn btn-sm" onClick={start60sWatch}>
                        Retry 60s watch
                      </button>
                      <button
                        type="button"
                        className="text-action"
                        onClick={() => onViewAffectedRequests({ service: wizardDraft.service })}
                      >
                        Check ingestion
                      </button>
                    </div>
                  </div>
                ) : null}

                {/* Distinct verification states + independent stage readouts */}
                <VerificationStateRows
                  states={wizardVerificationStates}
                  ariaLabel="Request verification states"
                />

                <div className="evidence-list" style={{ paddingTop: 10, marginBottom: 0 }}>
                  <div className="evidence-row">
                    <span className="evidence-label">Capture</span>
                    <span className="evidence-val">
                      {watchedEvent
                        ? `${watchedMultipleCount > 1 ? 'Latest matching request' : 'Captured'} · ${watchedEvent.method} ${watchedEvent.route_template} (${formatUtcTime(watchedEvent.timestamp_ms)} UTC)`
                        : wizardTestRes
                          ? 'Synthetic configuration check only (no network I/O, no live request observed)'
                          : 'Waiting for a live request'}
                    </span>
                  </div>
                  <div className="evidence-row">
                    <span className="evidence-label">Auth evidence</span>
                    <span className="evidence-val">
                      {watchedEvent
                        ? watchedEvent.authentication_confirmed
                          ? 'Gateway / app authenticated principal'
                          : wizardDraft.source_kind === 'oidc_jwt' && watchedEvent.principal_id
                            ? 'Valid token presented · Application identity unconfirmed'
                            : 'Traffic observed only (no verified account)'
                        : 'No verified request observed yet'}
                    </span>
                  </div>
                  <div className="evidence-row">
                    <span className="evidence-label">Mapping</span>
                    <span className="mono evidence-val" style={{ fontSize: 12.5 }}>
                      subject={wizardDraft.subjectPointer} · roles={wizardDraft.clientRolePointer || 'none'}
                    </span>
                  </div>
                  <div className="evidence-row">
                    <span className="evidence-label">Policy outcome</span>
                    <span className="evidence-val">No policy changes · observing</span>
                  </div>
                </div>

                <div className="btn-row" style={{ justifyContent: 'space-between', marginTop: 8 }}>
                  <button type="button" className="btn" onClick={() => setWizardStep(2)}>
                    <ArrowLeftIcon size={13} />
                    <span>Back</span>
                  </button>
                  <button type="button" className="btn btn-primary" onClick={() => setWizardStep(4)}>
                    <span>Continue to review</span>
                    <ArrowRightIcon size={13} />
                  </button>
                </div>
              </div>
            ) : null}

            {/* STEP 4 */}
            {wizardStep === 4 ? (
              <div className="form-stack">
                {/* 4 Separate Observable States */}
                <div className="recessed-box">
                  <div style={{ fontWeight: 600, fontSize: 13.5, marginBottom: 8 }}>
                    Observable rollout states
                  </div>
                  <div className="evidence-list" style={{ marginBottom: 0, gap: 5 }}>
                    <div className="evidence-row">
                      <span className="evidence-label">1. Config saved</span>
                      <span className="evidence-val">
                        {wizardDraft.savedId
                          ? `Saved as ${wizardDraft.savedId} (rev ${wizardDraft.savedRevision})`
                          : 'Pending save'}
                      </span>
                    </div>
                    <div className="evidence-row">
                      <span className="evidence-label">2. Collector ack</span>
                      <span className="evidence-val">
                        {wizardSourceStatus?.rollout && wizardSourceStatus.rollout.collectors_total > 0
                          ? `${wizardSourceStatus.rollout.collectors_up_to_date} of ${wizardSourceStatus.rollout.collectors_total} bound collectors on rev ${wizardSourceStatus.rollout.active_revision}`
                          : matchedCollectors.length > 0
                            ? `${matchedCollectors.length} collector${matchedCollectors.length === 1 ? '' : 's'} authorized (${matchedCollectors.map((c) => c.collector_id).join(', ')})`
                            : 'No registered authenticated collector bound to this source yet'}
                      </span>
                    </div>
                    <div className="evidence-row">
                      <span className="evidence-label">3. First evidence</span>
                      <span className="evidence-val">
                        {wizardVerificationStates.verifiedRequest.label} — {wizardVerificationStates.verifiedRequest.detail}
                      </span>
                    </div>
                    <div className="evidence-row">
                      <span className="evidence-label">4. Behavior rules</span>
                      <span className="evidence-val">
                        Off by default (observation-only until you define a scoped staff rule)
                      </span>
                    </div>
                  </div>
                </div>

                {/* Scoped YAML Diff + Impact */}
                <div className="code-panel">
                  <div className="code-panel-head">
                    <span className="mono" style={{ fontSize: 12 }}>
                      IdentitySource YAML (scoped diff)
                    </span>
                    <button
                      type="button"
                      className="quiet-action"
                      style={{ color: 'var(--ink-code)' }}
                      onClick={() => {
                        navigator.clipboard?.writeText(wizardYaml).catch(() => {});
                        onToast('IdentitySource YAML copied.');
                      }}
                    >
                      <CopyIcon size={12} />
                      <span>Copy YAML</span>
                    </button>
                  </div>
                  <pre className="code-dark">{wizardYaml}</pre>
                </div>

                <div className="evidence-list" style={{ marginBottom: 0 }}>
                  <div className="evidence-row">
                    <span className="evidence-label">Field coverage</span>
                    <span className="evidence-val">
                      Subject ({wizardDraft.subjectPointer}), Roles ({wizardDraft.clientRolePointer || 'none'})
                      {wizardDraft.activeTenantPointer ? `, Active tenant (${wizardDraft.activeTenantPointer})` : ''}
                      {wizardDraft.resourceTenantPointer ? `, Resource owner (${wizardDraft.resourceTenantPointer})` : ''}
                    </span>
                  </div>
                  <div className="evidence-row">
                    <span className="evidence-label">Missing fields</span>
                    <span className="evidence-val" style={{ color: 'var(--ink-secondary)' }}>
                      {[
                        !wizardDraft.activeTenantPointer ? 'Active tenant' : null,
                        !wizardDraft.resourceTenantPointer ? 'Resource owner' : null,
                        wizardDraft.source_kind === 'oidc_jwt' ? 'Gateway authentication confirmation' : null,
                      ]
                        .filter(Boolean)
                        .join(', ') || 'None'}
                    </span>
                  </div>
                  <div className="evidence-row">
                    <span className="evidence-label">Downstream rules</span>
                    <span className="evidence-val">
                      {wizardPreviewResp
                        ? `${wizardPreviewResp.downstream_staff_rules.length} staff rules · ${wizardPreviewResp.downstream_triggers_count} delivery rules on ${wizardDraft.service}`
                        : '0 staff rules affected while in observe mode'}
                    </span>
                  </div>
                  <div className="evidence-row">
                    <span className="evidence-label">Last check</span>
                    <span className="evidence-val">
                      {wizardTestRes
                        ? `${wizardVerificationStates.testHeadline} (${wizardTestRes.fixture}${wizardTestRes.network_io_performed === false ? ' · synthetic, no network I/O' : ''}, ${formatUtcTime(wizardTestRes.tested_at_ms)} UTC)`
                        : 'Not run yet'}
                    </span>
                  </div>
                </div>

                <div className="btn-row" style={{ justifyContent: 'space-between', marginTop: 10 }}>
                  <button type="button" className="btn" onClick={() => setWizardStep(3)}>
                    <ArrowLeftIcon size={13} />
                    <span>Back</span>
                  </button>

                  <div className="btn-row">
                    {wizardHasVerifiedEvidence ? (
                      <button
                        type="button"
                        className="btn"
                        onClick={() => {
                          setWizardOpen(false);
                          onOpenExpectedBehavior(wizardDraft.service);
                        }}
                      >
                        <span>Define expected behavior</span>
                        <ArrowRightIcon size={12} />
                      </button>
                    ) : null}

                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={!canAdmin || wizardSaving}
                      onClick={async () => {
                        const saved = await saveWizardDraft('observe', true);
                        if (saved) {
                          setWizardOpen(false);
                          setSelectedSourceId(saved.id);
                          setDrillTab('status');
                        }
                      }}
                    >
                      {wizardSaving ? 'Saving…' : 'Start observing'}
                    </button>
                  </div>
                </div>
              </div>
            ) : null}
          </div>

          {/* RIGHT: Stable Inline Request Preview */}
          <div className="id-wizard-sticky">
            <div style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--ink-secondary)', marginBottom: 8 }}>
              Live evidence preview
            </div>
            <IdentityRequestPreview
              sample={wizardPreviewSample}
              compact
              onViewTrace={
                watchedEvent && onOpenTrace
                  ? () =>
                      onOpenTrace({
                        service: watchedEvent.service,
                        actorId: watchedEvent.actor_id,
                        eventId: watchedEvent.event_id,
                        anchorTsMs: watchedEvent.timestamp_ms,
                      })
                  : undefined
              }
            />
          </div>
        </div>
      </section>
    );
  }

  // ==================== RENDER: SOURCE DRILL-DOWN (STATUS · MAPPING · CHANGES) ====================
  if (selectedSource) {
    const isFileManaged =
      selectedSource.managed_by === 'file' ||
      selectedSource.managed_by === 'file-managed' ||
      me?.auth_mode === 'file-managed';
    const mappingReadOnly = !canAdmin || isFileManaged;
    const primarySvc = selectedSource.services?.[0] || 'orders-api';
    const cfgRoles = selectedSource.config?.mapping?.roles ?? [];
    const clientRoleCfg = cfgRoles.find((r) => r.scope_kind !== 'realm' && r.namespace !== 'realm');
    const realmRoleCfg = cfgRoles.find((r) => r.scope_kind === 'realm' || r.namespace === 'realm');
    const rollout = sourceStatus?.rollout;
    const driftedFirst = rollout?.rollout_drift?.[0];

    // Assemble ranked repair conditions for Status tab
    const rankedRepairs: Array<{ reasonCode: string; count: number; spec: RepairSpec }> = [];
    for (const fr of sourceStatus?.failure_reasons_ranked ?? []) {
      rankedRepairs.push({
        reasonCode: fr.reason_code,
        count: fr.affected_requests,
        spec: getRepairForReason(fr.reason_code, {
          service: primarySvc,
          rolePointer: clientRoleCfg?.pointer,
          deadlineUtc: sourceStatus?.key_trust_deadline,
          upToDate: rollout?.collectors_up_to_date,
          totalCollectors: rollout?.collectors_total,
          driftedCollector: driftedFirst?.collector_id,
          driftedRev: driftedFirst?.reported_revision,
          activeRev: rollout?.active_revision,
        }),
      });
    }
    if ((rollout?.rollout_drift?.length ?? 0) > 0 && !rankedRepairs.some((r) => r.reasonCode === 'mapping_drift')) {
      rankedRepairs.unshift({
        reasonCode: 'mapping_drift',
        count: rollout!.rollout_drift.length,
        spec: getRepairForReason('mapping_drift', {
          service: primarySvc,
          upToDate: rollout?.collectors_up_to_date,
          totalCollectors: rollout?.collectors_total,
          driftedCollector: driftedFirst?.collector_id,
          driftedRev: driftedFirst?.reported_revision,
          activeRev: rollout?.active_revision,
        }),
      });
    }
    if (sourceStatus?.health_state === 'no_traffic' && rankedRepairs.length === 0) {
      rankedRepairs.push({
        reasonCode: 'no_traffic',
        count: 0,
        spec: getRepairForReason('no_traffic', { service: primarySvc }),
      });
    }
    if (selectedSource.source_kind === 'traffic_only' && !rankedRepairs.some((r) => r.reasonCode === 'traffic_only_no_identity')) {
      rankedRepairs.push({
        reasonCode: 'traffic_only_no_identity',
        count: sourceStatus?.events_observed ?? 0,
        spec: getRepairForReason('traffic_only_no_identity', { service: primarySvc }),
      });
    }

    // Time series buckets for this source (clickable to open those exact requests!)
    const sourceBuckets = (coverage?.buckets ?? []).filter(
      (b) => !b.source_id || b.source_id === selectedSource.id
    );
    const aggBuckets = Array.from(
      sourceBuckets.reduce((acc, b) => {
        const cur = acc.get(b.bucket_ts_ms) ?? { ts: b.bucket_ts_ms, total: 0, failures: 0 };
        cur.total += b.event_count;
        if (
          b.status !== 'verified' &&
          b.status !== 'authenticated' &&
          b.status !== 'token_valid_unconfirmed'
        ) {
          cur.failures += b.event_count;
        }
        acc.set(b.bucket_ts_ms, cur);
        return acc;
      }, new Map<number, { ts: number; total: number; failures: number }>()).values()
    )
      .sort((a, b) => a.ts - b.ts)
      .slice(-24);
    const maxBucketTotal = Math.max(1, ...aggBuckets.map((b) => b.total));

    const revObjA = revisions.find((r) => r.revision === compareRevA) ?? revisions[1] ?? revisions[0];
    const revObjB = revisions.find((r) => r.revision === compareRevB) ?? revisions[0];
    const badge = sourceHealthBadge(selectedSource, sourceStatus);
    const sourceYaml = serializeIdentitySourceYaml(selectedSource);
    const drillVerificationStates = deriveIdentityVerificationStates({
      sourceId: selectedSource.id,
      sourceKind: selectedSource.source_kind,
      mode: selectedSource.mode,
      enabled: selectedSource.enabled,
      activeRevision: selectedSource.active_revision,
      testResult:
        lastRowTest?.source_id === selectedSource.id
          ? lastRowTest
          : selectedSource.last_test ?? sourceStatus?.last_test ?? null,
      sourceStatus,
    });

    return (
      <section aria-label={`Identity source ${selectedSource.name}`}>
        <div className="sr-only" role="status" aria-live="polite">
          {liveAnnouncement}
        </div>

        {/* Top Bar */}
        <div className="section-bar" style={{ marginBottom: 14, flexWrap: 'wrap' }}>
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="text-action"
              onClick={() => {
                setSelectedSourceId(null);
                setActiveRepairGuide(null);
              }}
            >
              <ArrowLeftIcon size={13} />
              <span>All identity sources</span>
            </button>
            <span className="sep-pipe" aria-hidden="true" />
            <h2 className="section-h mono" style={{ fontSize: 16 }}>
              {selectedSource.name}
            </h2>
            <span style={{ fontSize: 13, fontWeight: 500, color: badge.color }}>{badge.label}</span>
            <span className="mono" style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
              rev {selectedSource.active_revision} · {isFileManaged ? 'file-managed' : 'console-managed'}
            </span>
          </div>

          <div className="btn-row">
            <button
              type="button"
              className="btn btn-sm"
              disabled={!canAdmin || testingId === selectedSource.id}
              onClick={() => void runRowTest(selectedSource)}
            >
              {testingId === selectedSource.id ? 'Testing…' : 'Test'}
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                navigator.clipboard?.writeText(sourceYaml).catch(() => {});
                onToast('Source YAML copied.');
              }}
            >
              <CopyIcon size={12} />
              <span>Copy YAML diff</span>
            </button>
            {selectedSource.enabled ? (
              <button
                type="button"
                className="btn btn-sm"
                disabled={!canAdmin}
                onClick={() => void openDisablePrompt(selectedSource)}
              >
                Disable
              </button>
            ) : null}
          </div>
        </div>

        {/* Drill-Down Sub-Tabs: Status · Mapping · Changes */}
        <div className="ed-tabs" role="tablist" aria-label="Source detail sections">
          {(['status', 'mapping', 'changes'] as DrillTab[]).map((t) => (
            <button
              key={t}
              type="button"
              role="tab"
              aria-selected={drillTab === t}
              className={`ed-tab ${drillTab === t ? 'active' : ''}`}
              onClick={() => setDrillTab(t)}
            >
              {t === 'status' ? 'Status' : t === 'mapping' ? 'Mapping' : `Changes (${revisions.length})`}
            </button>
          ))}
        </div>

        {drillError ? (
          <div className="error-banner" role="alert" style={{ marginBottom: 16 }}>
            <span>Source status unavailable: {drillError}</span>
            <button
              type="button"
              className="btn btn-sm btn-crit"
              onClick={() => void loadDrillDown(selectedSource.id, primarySvc)}
            >
              Retry
            </button>
          </div>
        ) : null}

        {/* ==================== DRILL TAB 1: STATUS ==================== */}
        {drillTab === 'status' ? (
          drillLoading && !sourceStatus ? (
            <div style={{ padding: '12px 0' }}>
              <div className="skel" style={{ height: 16, width: '55%', marginBottom: 10 }} />
              <div className="skel" style={{ height: 90, width: '100%' }} />
            </div>
          ) : (
            <div className="stack-24">
              {/* Distinct state notice for partial data / disconnected collectors / no eligible requests */}
              {(rollout?.collectors_disconnected ?? 0) > 0 ? (
                <div className="mcp-notice" style={{ margin: 0 }}>
                  <InfoCircleIcon size={14} />
                  <span>
                    Partial fleet data: {rollout!.collectors_disconnected} of {rollout!.collectors_total} collectors
                    haven&apos;t checked in within 5 minutes.
                  </span>
                </div>
              ) : (authEv?.denominator ?? 0) === 0 && (authEv?.public_traffic_events ?? 0) > 0 ? (
                <div className="recessed-box" style={{ fontSize: 13, color: 'var(--ink-secondary)' }}>
                  No eligible authenticated requests observed in this interval ({authEv!.public_traffic_events.toLocaleString()}{' '}
                  public traffic requests excluded from denominator).
                </div>
              ) : null}

              {/* Distinct Verification States: Key discovery / Verified request / Policy use */}
              <VerificationStateRows
                states={drillVerificationStates}
                ariaLabel={`Verification states for ${selectedSource.name}`}
              />

              {/* Key Trust Deadline & Collector Rollout */}
              <div className="evidence-list" style={{ marginBottom: 0 }}>
                <div className="evidence-row">
                  <span className="evidence-label">Evidence type</span>
                  <span className="evidence-val">{sourceKindEvidenceLabel(selectedSource.source_kind)}</span>
                </div>
                <div className="evidence-row">
                  <span className="evidence-label">Services</span>
                  <span className="mono evidence-val">{(selectedSource.services ?? []).join(', ') || 'None'}</span>
                </div>
                <div className="evidence-row">
                  <span className="evidence-label">Last valid bucket</span>
                  <span className="mono evidence-val">
                    {sourceStatus?.last_event_bucket_at
                      ? `${sourceStatus.last_event_bucket_at} (${formatRelativeAge(sourceStatus.last_event_bucket_at)})`
                      : 'No requests observed in interval'}
                  </span>
                </div>
                <div className="evidence-row">
                  <span className="evidence-label">Key trust deadline</span>
                  <span className="mono evidence-val">
                    {sourceStatus?.key_trust_deadline || 'Not applicable / static'}
                  </span>
                </div>
                <div className="evidence-row">
                  <span className="evidence-label">Collector rollout</span>
                  <span className="evidence-val">
                    {rollout && rollout.collectors_total > 0 ? (
                      <>
                        <strong>
                          {rollout.collectors_up_to_date} of {rollout.collectors_total} collectors
                        </strong>{' '}
                        using revision {rollout.active_revision}
                        {rollout.rollout_drift.length > 0
                          ? ` · ${rollout.rollout_drift.map((d) => `${d.collector_id} still uses ${d.reported_revision}`).join(', ')}`
                          : ''}
                        {rollout.collectors_disconnected > 0
                          ? ` · ${rollout.collectors_disconnected} disconnected`
                          : ''}
                      </>
                    ) : (
                      'No registered collectors scoped to this source'
                    )}
                  </span>
                </div>
              </div>

              {/* Ranked Failure Reasons with Exact Inline Repair Copy */}
              <section aria-label="Failure reasons and repairs">
                <div className="section-bar" style={{ marginBottom: 6 }}>
                  <h3 className="section-h">Failure reasons &amp; repairs</h3>
                  <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
                    Ranked by affected requests
                  </span>
                </div>

                {rankedRepairs.length === 0 ? (
                  <p style={{ fontSize: 13.5, color: 'var(--ink-secondary)' }}>
                    No verification failures recorded in {IDENTITY_RANGE_LABELS[range].toLowerCase()}.
                  </p>
                ) : (
                  <div style={{ borderTop: '1px solid var(--border-rule)', borderBottom: '1px solid var(--border-rule)' }}>
                    {rankedRepairs.map((item) => (
                      <div key={item.reasonCode} className="id-repair-row">
                        <div style={{ minWidth: 0, flex: '1 1 320px' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                            <strong style={{ fontSize: 13.5, color: 'var(--ink-primary)' }}>
                              {item.spec.condition}
                            </strong>
                            {item.count > 0 ? (
                              <span className="mono" style={{ fontSize: 12, color: 'var(--amber-ink)' }}>
                                {item.count.toLocaleString()} affected
                              </span>
                            ) : null}
                          </div>
                          <div style={{ fontSize: 13, color: 'var(--ink-secondary)', marginTop: 3 }}>
                            {item.spec.copy}
                          </div>
                        </div>

                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => {
                            if (item.spec.actionKind === 'test_collector') {
                              void runRowTest(selectedSource);
                              setActiveRepairGuide(item.spec);
                            } else if (item.spec.actionKind === 'compare_evidence' || item.spec.actionKind === 'check_ingestion') {
                              setActiveRepairGuide(item.spec);
                            } else {
                              setActiveRepairGuide(item.spec);
                            }
                          }}
                        >
                          {item.spec.actionLabel}
                        </button>
                      </div>
                    ))}
                  </div>
                )}

                {/* Inline Repair Guidance Panel */}
                {activeRepairGuide ? (
                  <div className="ed-inline-panel" style={{ marginTop: 12 }}>
                    <div className="section-bar" style={{ marginBottom: 8 }}>
                      <strong style={{ fontSize: 14 }}>{activeRepairGuide.guideTitle}</strong>
                      <button
                        type="button"
                        className="icon-btn"
                        aria-label="Close repair guide"
                        onClick={() => setActiveRepairGuide(null)}
                      >
                        <CloseIcon size={13} />
                      </button>
                    </div>
                    <ol style={{ paddingLeft: 18, fontSize: 13, color: 'var(--ink-secondary)', display: 'flex', flexDirection: 'column', gap: 5 }}>
                      {activeRepairGuide.guideSteps.map((st, idx) => (
                        <li key={idx}>{st}</li>
                      ))}
                    </ol>
                    {activeRepairGuide.snippet ? (
                      <pre className="code-dark" style={{ marginTop: 10, borderRadius: 'var(--rad-sm)', background: 'var(--bg-code)' }}>
                        {activeRepairGuide.snippet}
                      </pre>
                    ) : null}
                    {activeRepairGuide.actionKind === 'inspect_rollout' && rollout?.collectors?.length ? (
                      <table className="ed-table" style={{ marginTop: 12 }}>
                        <thead>
                          <tr>
                            <th>Collector</th>
                            <th>Status</th>
                            <th className="right">Revision</th>
                            <th className="right">Last seen</th>
                          </tr>
                        </thead>
                        <tbody>
                          {rollout.collectors.map((c) => (
                            <tr key={c.collector_id}>
                              <td className="mono">{c.collector_id}</td>
                              <td style={{ color: c.connected ? 'var(--green)' : 'var(--amber-ink)' }}>
                                {c.connected ? 'Connected' : 'Disconnected'}
                              </td>
                              <td className="num-right-mono">
                                {c.reported_revision ?? '—'}
                                {!c.matches_active_revision ? ` (expected ${rollout.active_revision})` : ''}
                              </td>
                              <td className="num-right-mono">{formatRelativeAge(c.last_seen_at)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    ) : null}
                    {(activeRepairGuide.actionKind === 'compare_evidence' || activeRepairGuide.actionKind === 'check_ingestion') ? (
                      <div style={{ marginTop: 10 }}>
                        <button
                          type="button"
                          className="text-action"
                          onClick={() => onViewAffectedRequests({ service: primarySvc })}
                        >
                          <span>Open affected requests in Coverage</span>
                          <ArrowRightIcon size={12} />
                        </button>
                      </div>
                    ) : null}
                  </div>
                ) : null}
              </section>

              {/* Clickable Time Series with Revision Markers */}
              <section aria-label="Verification timeline">
                <div className="section-bar" style={{ marginBottom: 8 }}>
                  <h3 className="section-h">Evidence over time (click a slice to inspect requests)</h3>
                  <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                    Dashed markers indicate config revisions
                  </span>
                </div>

                {aggBuckets.length === 0 ? (
                  <p style={{ fontSize: 13, color: 'var(--ink-muted)' }}>
                    No time buckets recorded for this source in {IDENTITY_RANGE_LABELS[range].toLowerCase()}.
                  </p>
                ) : (
                  <div className="id-series-grid">
                    {aggBuckets.map((b, idx) => {
                      const totalH = Math.max(8, (b.total / maxBucketTotal) * 100);
                      const failH = b.failures > 0 ? Math.max(6, (b.failures / maxBucketTotal) * 100) : 0;
                      const nextTs = aggBuckets[idx + 1]?.ts ?? b.ts + 60_000;
                      const revHit = revisions.find(
                        (r) => r.created_at_ms >= b.ts && r.created_at_ms < nextTs
                      );
                      const showLbl = idx === 0 || idx === aggBuckets.length - 1 || idx % 6 === 0;
                      return (
                        <button
                          key={b.ts}
                          type="button"
                          className="id-series-bar-btn"
                          title={`${formatUtcTime(b.ts)} UTC · ${b.total} requests (${b.failures} unverified/failed)${revHit ? ` · rev ${revHit.revision}` : ''}`}
                          onClick={() =>
                            onViewAffectedRequests({
                              service: primarySvc,
                              fromMs: b.ts,
                              untilMs: nextTs,
                            })
                          }
                        >
                          <span
                            className="trace-day-bar-bg"
                            style={{ height: `${totalH}%`, background: 'var(--plum-fill)', opacity: 0.75 }}
                          />
                          {failH > 0 ? (
                            <span
                              className="trace-day-bar-match"
                              style={{ height: `${failH}%`, background: 'var(--amber-ink)' }}
                            />
                          ) : null}
                          {revHit ? (
                            <span className="id-rev-marker" title={`Revision ${revHit.revision}`} />
                          ) : null}
                          {showLbl ? (
                            <span className="trace-day-lbl">{formatUtcTime(b.ts).slice(0, 5)}</span>
                          ) : null}
                        </button>
                      );
                    })}
                  </div>
                )}
              </section>

              {/* Last Valid Request Preview */}
              <section aria-label="Latest request sample">
                <div className="section-bar" style={{ marginBottom: 8 }}>
                  <h3 className="section-h">Last observed request</h3>
                </div>
                {latestSampleLog ? (
                  <IdentityRequestPreview
                    sample={buildPreviewFromLogRow(latestSampleLog, {
                      sourceId: selectedSource.id,
                      sourceKind: selectedSource.source_kind,
                      sourceMode: selectedSource.mode,
                    })}
                    onViewTrace={
                      onOpenTrace
                        ? () =>
                            onOpenTrace({
                              service: latestSampleLog.service,
                              actorId: latestSampleLog.actor_id,
                              eventId: latestSampleLog.event_id,
                              anchorTsMs: latestSampleLog.timestamp_ms,
                            })
                        : undefined
                    }
                  />
                ) : (
                  <p style={{ fontSize: 13, color: 'var(--ink-muted)' }}>
                    No recent requests captured in memory for this source yet.
                  </p>
                )}
              </section>
            </div>
          )
        ) : null}

        {/* ==================== DRILL TAB 2: MAPPING ==================== */}
        {drillTab === 'mapping' ? (
          <div className="stack-24">
            {isFileManaged ? (
              <div className="recessed-box" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
                <div style={{ fontSize: 13 }}>
                  <strong>File-managed source (read-only)</strong> — edit{' '}
                  <span className="mono">{selectedSource.config?.file_path_hint || 'identity.yaml'}</span> and apply atomically via{' '}
                  <span className="mono">oddleaf-collector identity apply</span>.
                </div>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    navigator.clipboard?.writeText(sourceYaml).catch(() => {});
                    onToast('YAML diff copied.');
                  }}
                >
                  <CopyIcon size={12} />
                  <span>Copy YAML diff</span>
                </button>
              </div>
            ) : null}

            {/* Configured Fields Table */}
            <div className="ed-table-scroll">
              <table className="ed-table">
                <thead>
                  <tr>
                    <th>Configured field</th>
                    <th>Observed type</th>
                    <th>JSON Pointer</th>
                    <th>Namespace / authority</th>
                    <th>Safe example</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td style={{ fontWeight: 500 }}>Subject</td>
                    <td className="mono" style={{ color: 'var(--ink-secondary)' }}>string → HMAC</td>
                    <td className="mono">{selectedSource.config?.mapping?.subject || '/sub'}</td>
                    <td>{sourceKindEvidenceLabel(selectedSource.source_kind)}</td>
                    <td className="mono" style={{ color: 'var(--ink-muted)' }}>
                      {latestSampleLog?.principal_id ? `${latestSampleLog.principal_id.slice(0, 12)}…` : 'usr_70bf…'}
                    </td>
                  </tr>
                  <tr>
                    <td style={{ fontWeight: 500 }}>Client roles</td>
                    <td className="mono" style={{ color: 'var(--ink-secondary)' }}>string[] (exact allowlist)</td>
                    <td className="mono">{clientRoleCfg?.pointer || '—'}</td>
                    <td className="mono">{clientRoleCfg?.namespace || primarySvc} · client</td>
                    <td className="mono" style={{ color: 'var(--ink-muted)' }}>
                      {latestSampleLog?.verified_role || Object.values(clientRoleCfg?.allow ?? {})[0] || '—'}
                    </td>
                  </tr>
                  <tr>
                    <td style={{ fontWeight: 500 }}>Realm roles</td>
                    <td className="mono" style={{ color: 'var(--ink-secondary)' }}>string[] (separate namespace)</td>
                    <td className="mono">{realmRoleCfg?.pointer || 'Not mapped'}</td>
                    <td className="mono">realm · optional</td>
                    <td className="mono" style={{ color: 'var(--ink-muted)' }}>
                      {Object.values(realmRoleCfg?.allow ?? {})[0] || '—'}
                    </td>
                  </tr>
                  <tr>
                    <td style={{ fontWeight: 500 }}>Active tenant</td>
                    <td className="mono" style={{ color: 'var(--ink-secondary)' }}>string → HMAC</td>
                    <td className="mono">{selectedSource.config?.mapping?.activeTenant || 'Not mapped'}</td>
                    <td>Actor session / claim</td>
                    <td className="mono" style={{ color: 'var(--ink-muted)' }}>
                      {latestSampleLog?.verified_tenant || '—'}
                    </td>
                  </tr>
                  <tr>
                    <td style={{ fontWeight: 500 }}>Resource owner</td>
                    <td className="mono" style={{ color: 'var(--ink-secondary)' }}>string → HMAC</td>
                    <td className="mono">{selectedSource.config?.mapping?.resourceTenant || 'Not mapped'}</td>
                    <td>Authoritative backend only</td>
                    <td className="mono" style={{ color: 'var(--ink-muted)' }}>
                      {latestSampleLog?.resource_owner_tenant || '—'}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>

            <p style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
              Unmapped observed values are counted without auto-granting privileges. Newly observed role strings never enable Expected behavior rules automatically.
            </p>

            {/* Editable Mapping Form (Console-Managed Admin) */}
            <div className="ed-inline-panel" style={{ margin: 0 }}>
              <div className="section-bar" style={{ marginBottom: 12 }}>
                <h3 className="section-h">Edit mapping (revision {selectedSource.active_revision})</h3>
                {!canAdmin ? (
                  <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>Admin role required to apply changes</span>
                ) : null}
              </div>

              <div className="form-stack">
                <div className="form-pair">
                  <div className="field">
                    <label htmlFor="map-mode">Source mode</label>
                    <select
                      id="map-mode"
                      disabled={mappingReadOnly}
                      value={mapMode}
                      onChange={(e) => setMapMode(e.target.value as IdentitySourceMode)}
                    >
                      <option value="observe">observe (record provenance only)</option>
                      <option value="active">active (eligible for scoped Expected behavior rules)</option>
                      <option value="disabled">disabled</option>
                    </select>
                  </div>
                  <div className="field">
                    <label htmlFor="map-svcs">Bound services (comma-separated)</label>
                    <input
                      id="map-svcs"
                      className="input"
                      disabled={mappingReadOnly}
                      value={mapServices}
                      onChange={(e) => setMapServices(e.target.value)}
                    />
                  </div>
                </div>

                {selectedSource.source_kind === 'oidc_jwt' ? (
                  <div className="form-pair">
                    <div className="field">
                      <label htmlFor="map-issuer">Realm issuer</label>
                      <input
                        id="map-issuer"
                        className="input"
                        disabled={mappingReadOnly}
                        value={mapIssuer}
                        onChange={(e) => setMapIssuer(e.target.value)}
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="map-aud">Pinned API audiences</label>
                      <input
                        id="map-aud"
                        className="input"
                        disabled={mappingReadOnly}
                        value={mapAudiences}
                        onChange={(e) => setMapAudiences(e.target.value)}
                      />
                    </div>
                  </div>
                ) : selectedSource.source_kind !== 'traffic_only' ? (
                  <div className="field">
                    <label htmlFor="map-peer">Authenticated peerRef</label>
                    <input
                      id="map-peer"
                      className="input"
                      disabled={mappingReadOnly}
                      value={mapPeerRef}
                      onChange={(e) => setMapPeerRef(e.target.value)}
                    />
                  </div>
                ) : null}

                <div className="form-pair">
                  <div className="field">
                    <label htmlFor="map-sub">Subject JSON Pointer</label>
                    <input
                      id="map-sub"
                      className="input"
                      disabled={mappingReadOnly}
                      value={mapSubject}
                      onChange={(e) => setMapSubject(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="map-cns">Client role namespace</label>
                    <input
                      id="map-cns"
                      className="input"
                      disabled={mappingReadOnly}
                      value={mapClientNs}
                      onChange={(e) => setMapClientNs(e.target.value)}
                    />
                  </div>
                </div>

                <div className="form-pair">
                  <div className="field">
                    <label htmlFor="map-cptr">Client role JSON Pointer</label>
                    <input
                      id="map-cptr"
                      className="input"
                      disabled={mappingReadOnly}
                      value={mapClientPtr}
                      onChange={(e) => setMapClientPtr(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="map-callow">Client role allowlist (src=mapped)</label>
                    <input
                      id="map-callow"
                      className="input"
                      disabled={mappingReadOnly}
                      value={mapClientAllow}
                      onChange={(e) => setMapClientAllow(e.target.value)}
                    />
                  </div>
                </div>

                <div className="form-pair">
                  <div className="field">
                    <label htmlFor="map-rptr">Realm role JSON Pointer (separate namespace)</label>
                    <input
                      id="map-rptr"
                      className="input"
                      disabled={mappingReadOnly}
                      placeholder="/realm_access/roles"
                      value={mapRealmPtr}
                      onChange={(e) => setMapRealmPtr(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="map-rallow">Realm role allowlist</label>
                    <input
                      id="map-rallow"
                      className="input"
                      disabled={mappingReadOnly}
                      value={mapRealmAllow}
                      onChange={(e) => setMapRealmAllow(e.target.value)}
                    />
                  </div>
                </div>

                <div className="form-pair">
                  <div className="field">
                    <label htmlFor="map-at">Active tenant JSON Pointer (optional)</label>
                    <input
                      id="map-at"
                      className="input"
                      disabled={mappingReadOnly}
                      value={mapActiveTenant}
                      onChange={(e) => setMapActiveTenant(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="map-rt">Resource owner JSON Pointer (optional)</label>
                    <input
                      id="map-rt"
                      className="input"
                      disabled={mappingReadOnly}
                      value={mapResTenant}
                      onChange={(e) => setMapResTenant(e.target.value)}
                    />
                  </div>
                </div>

                {/* 409 Conflict Diff Display */}
                {mapConflict ? (
                  <div className="error-banner" role="alert" style={{ flexDirection: 'column', alignItems: 'stretch', gap: 10 }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
                      <strong>Revision conflict (HTTP 409): {mapConflict.message}</strong>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => {
                          setMapConflict(null);
                          void loadListAndCoverage();
                          void loadDrillDown(selectedSource.id, primarySvc);
                        }}
                      >
                        Reload revision {mapConflict.current_revision}
                      </button>
                    </div>
                    <div className="id-diff-grid">
                      <div>
                        <div style={{ fontSize: 12, marginBottom: 4 }}>
                          Your proposed config (expected rev {selectedSource.active_revision})
                        </div>
                        <pre className="code-dark" style={{ maxHeight: 160, borderRadius: 4 }}>
                          {JSON.stringify(buildProposedMappingPayload()?.config ?? {}, null, 2)}
                        </pre>
                      </div>
                      <div>
                        <div style={{ fontSize: 12, marginBottom: 4 }}>
                          Server current config (rev {mapConflict.current_revision})
                        </div>
                        <pre className="code-dark" style={{ maxHeight: 160, borderRadius: 4 }}>
                          {JSON.stringify(mapConflict.current_config, null, 2)}
                        </pre>
                      </div>
                    </div>
                  </div>
                ) : null}

                {/* Diff & Validation Preview Before Apply */}
                {mapPreview ? (
                  <div className="recessed-box">
                    <div style={{ fontWeight: 600, fontSize: 13.5, marginBottom: 8 }}>
                      Validated diff: rev {mapPreview.current_revision} → rev {mapPreview.proposed_next_revision}
                    </div>
                    <div style={{ fontSize: 12.5, color: 'var(--ink-secondary)', marginBottom: 10 }}>
                      Mode: <span className="mono">{mapPreview.diff.mode.before}</span> →{' '}
                      <span className="mono">{mapPreview.diff.mode.after}</span> · Collectors affected:{' '}
                      <span className="mono">
                        {mapPreview.collectors_affected.join(', ') || 'none'}
                      </span>{' '}
                      · Downstream staff rules: {mapPreview.downstream_staff_rules.length} · Delivery rules:{' '}
                      {mapPreview.downstream_triggers_count}
                    </div>
                    <div className="id-diff-grid">
                      <div>
                        <div style={{ fontSize: 12, color: 'var(--ink-muted)', marginBottom: 4 }}>Before</div>
                        <pre className="code-dark" style={{ maxHeight: 160, borderRadius: 4 }}>
                          {JSON.stringify(mapPreview.diff.config_before, null, 2)}
                        </pre>
                      </div>
                      <div>
                        <div style={{ fontSize: 12, color: 'var(--ink-muted)', marginBottom: 4 }}>After</div>
                        <pre className="code-dark" style={{ maxHeight: 160, borderRadius: 4 }}>
                          {JSON.stringify(mapPreview.diff.config_after, null, 2)}
                        </pre>
                      </div>
                    </div>
                  </div>
                ) : null}

                <div className="btn-row" style={{ justifyContent: 'flex-end' }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={mappingReadOnly}
                    onClick={() => void previewMappingChanges()}
                  >
                    Preview diff
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    disabled={mappingReadOnly || !mapPreview || applyingMapping}
                    onClick={() => void applyMappingChanges()}
                  >
                    {applyingMapping ? 'Applying…' : `Apply revision ${selectedSource.active_revision + 1}`}
                  </button>
                </div>
              </div>
            </div>
          </div>
        ) : null}

        {/* ==================== DRILL TAB 3: CHANGES ==================== */}
        {drillTab === 'changes' ? (
          <div className="stack-24">
            <div className="ed-table-scroll">
              <table className="ed-table">
                <thead>
                  <tr>
                    <th>Revision</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Mode</th>
                    <th>Affected services</th>
                    <th>Time (UTC)</th>
                    <th className="right">Rollback</th>
                  </tr>
                </thead>
                <tbody>
                  {revisions.length === 0 ? (
                    <tr>
                      <td colSpan={7} style={{ color: 'var(--ink-muted)', padding: '14px 0' }}>
                        No revision history recorded yet.
                      </td>
                    </tr>
                  ) : (
                    revisions.map((r) => {
                      const isCurrent = r.revision === selectedSource.active_revision;
                      return (
                        <tr key={r.revision}>
                          <td className="mono" style={{ fontWeight: 600 }}>
                            rev {r.revision}
                            {isCurrent ? ' (active)' : ''}
                          </td>
                          <td className="mono">{r.actor}</td>
                          <td>{r.action.replace(/_/g, ' ')}</td>
                          <td className="mono" style={{ color: r.enabled ? 'var(--ink-primary)' : 'var(--ink-muted)' }}>
                            {r.mode}
                            {!r.enabled ? ' (disabled)' : ''}
                          </td>
                          <td className="mono" style={{ color: 'var(--ink-secondary)' }}>
                            {(selectedSource.services ?? []).join(', ') || '—'}
                          </td>
                          <td className="mono" style={{ color: 'var(--ink-secondary)' }}>
                            {formatUtcTime(r.created_at_ms)}
                          </td>
                          <td className="right">
                            {isCurrent ? (
                              <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>Current</span>
                            ) : (
                              <button
                                type="button"
                                className="quiet-action"
                                disabled={mappingReadOnly || rollingBackRev === r.revision}
                                onClick={() => void performRollback(r.revision)}
                              >
                                {rollingBackRev === r.revision ? 'Rolling back…' : `Roll back to ${r.revision}`}
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>

            {/* Side-by-Side Revision Comparison */}
            {revisions.length >= 2 && revObjA && revObjB ? (
              <div className="recessed-box">
                <div className="section-bar" style={{ marginBottom: 10 }}>
                  <h3 className="section-h">Compare revisions</h3>
                  <div className="btn-row">
                    <select
                      aria-label="Base revision"
                      style={{ width: 112, height: 30 }}
                      value={revObjA.revision}
                      onChange={(e) => setCompareRevA(Number(e.target.value))}
                    >
                      {revisions.map((r) => (
                        <option key={`a-${r.revision}`} value={r.revision}>
                          rev {r.revision}
                        </option>
                      ))}
                    </select>
                    <span style={{ color: 'var(--ink-muted)' }}>→</span>
                    <select
                      aria-label="Target revision"
                      style={{ width: 112, height: 30 }}
                      value={revObjB.revision}
                      onChange={(e) => setCompareRevB(Number(e.target.value))}
                    >
                      {revisions.map((r) => (
                        <option key={`b-${r.revision}`} value={r.revision}>
                          rev {r.revision}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
                <div className="id-diff-grid">
                  <div>
                    <div className="mono" style={{ fontSize: 12, color: 'var(--ink-muted)', marginBottom: 4 }}>
                      rev {revObjA.revision} · {revObjA.mode} ({revObjA.actor})
                    </div>
                    <pre className="code-dark" style={{ maxHeight: 200, borderRadius: 4 }}>
                      {JSON.stringify(revObjA.config, null, 2)}
                    </pre>
                  </div>
                  <div>
                    <div className="mono" style={{ fontSize: 12, color: 'var(--ink-muted)', marginBottom: 4 }}>
                      rev {revObjB.revision} · {revObjB.mode} ({revObjB.actor})
                    </div>
                    <pre className="code-dark" style={{ maxHeight: 200, borderRadius: 4 }}>
                      {JSON.stringify(revObjB.config, null, 2)}
                    </pre>
                  </div>
                </div>
              </div>
            ) : null}
          </div>
        ) : null}

        {/* Disable impact dialog (also accessible from drill-down) */}
        {disableTarget ? (
          <div className="backdrop center" onClick={() => setDisableTarget(null)}>
            <div className="modal" style={{ width: 'min(500px, 100%)' }} onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Disable identity source">
              <div className="card-head">
                <span style={{ fontWeight: 600 }}>Disable {disableTarget.source.name}</span>
                <button type="button" className="icon-btn" onClick={() => setDisableTarget(null)} aria-label="Close">
                  <CloseIcon />
                </button>
              </div>
              <div style={{ padding: 18 }} className="form-stack">
                <p style={{ fontSize: 13.5, color: 'var(--ink-secondary)' }}>
                  Disabling immediately revokes live eligibility at the engine (even if a collector is disconnected), retains historical provenance, and requires a fresh revision to recover.
                </p>
                {disableTarget.preview ? (
                  <div className="recessed-box" style={{ fontSize: 12.5 }}>
                    <div>
                      <strong>Affected collectors:</strong>{' '}
                      <span className="mono">{disableTarget.preview.collectors_affected.join(', ') || 'None'}</span>
                    </div>
                    <div style={{ marginTop: 4 }}>
                      <strong>Downstream staff rules paused:</strong> {disableTarget.preview.downstream_staff_rules.length}
                    </div>
                    <div style={{ marginTop: 4 }}>
                      <strong>Delivery rules held back to internal review:</strong> {disableTarget.preview.downstream_triggers_count}
                    </div>
                  </div>
                ) : null}
                <div className="field">
                  <label htmlFor="dis-reason">Audit reason (optional)</label>
                  <input
                    id="dis-reason"
                    className="input"
                    placeholder="e.g. Investigating role mapping drift"
                    value={disableTarget.reason}
                    onChange={(e) =>
                      setDisableTarget((prev) => (prev ? { ...prev, reason: e.target.value } : null))
                    }
                  />
                </div>
                <div className="btn-row" style={{ justifyContent: 'flex-end' }}>
                  <button type="button" className="btn btn-sm" onClick={() => setDisableTarget(null)}>
                    Cancel
                  </button>
                  <button type="button" className="btn btn-sm btn-crit" onClick={() => void confirmDisableSource()}>
                    Disable source
                  </button>
                </div>
              </div>
            </div>
          </div>
        ) : null}
      </section>
    );
  }

  // ==================== RENDER: DAY-2 DENSE LIST ====================
  return (
    <section aria-label="Identity sources">
      <div className="sr-only" role="status" aria-live="polite">
        {liveAnnouncement}
      </div>

      {returnContext ? (
        <button
          type="button"
          className="text-action"
          style={{ marginBottom: 10 }}
          onClick={returnContext.onBack}
        >
          <ArrowLeftIcon size={13} />
          <span>{returnContext.label}</span>
        </button>
      ) : null}

      {/* Header Row: Title + Subtitle + Service filter + Time range + Diagnostics + Add source */}
      <div className="section-bar" style={{ alignItems: 'flex-start', marginBottom: 16, flexWrap: 'wrap' }}>
        <div>
          <h2 className="section-h" style={{ fontSize: 17 }}>
            Identity sources
          </h2>
          <p style={{ fontSize: 13, color: 'var(--ink-secondary)', marginTop: 3 }}>
            Identify accounts and services in API traffic. Observed API roles stay strictly separate from Console access.
          </p>
        </div>

        <div className="btn-row" style={{ gap: 10 }}>
          <div className="quiet-select-wrap">
            <select
              className="quiet-select"
              aria-label="Filter identity sources by service"
              value={serviceFilter}
              onChange={(e) => setServiceFilter(e.target.value)}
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
              aria-label="Identity sources time range"
              value={range}
              onChange={(e) => setRange(e.target.value as IdentityRangeKey)}
            >
              {(['1h', '24h', '7d', '30d'] as IdentityRangeKey[]).map((k) => (
                <option key={k} value={k}>
                  {IDENTITY_RANGE_LABELS[k]}
                </option>
              ))}
            </select>
            <ChevronDownIcon size={12} />
          </div>

          <button type="button" className="btn btn-sm" onClick={() => void openDiagnosticsModal()}>
            <DownloadIcon size={13} />
            <span>Diagnostics bundle</span>
          </button>

          <button
            type="button"
            className="btn btn-sm btn-primary"
            disabled={!canAdmin}
            title={!canAdmin ? 'Admin role required to add identity sources' : undefined}
            onClick={openWizard}
          >
            Add source
          </button>

          <button
            type="button"
            className="icon-btn"
            aria-label="Refresh identity sources"
            onClick={() => void loadListAndCoverage()}
          >
            <RefreshIcon size={14} />
          </button>
        </div>
      </div>

      {!canAdmin ? (
        <p style={{ fontSize: 12.5, color: 'var(--ink-muted)', marginBottom: 14 }}>
          Read-only access — admin role is required to add, test, modify, disable, or roll back identity sources.
        </p>
      ) : null}

      {loadError ? (
        <div className="error-banner" role="alert" style={{ marginBottom: 16 }}>
          <span>Unable to load identity sources: {loadError}</span>
          <button type="button" className="btn btn-sm btn-crit" onClick={() => void loadListAndCoverage()}>
            Retry
          </button>
        </div>
      ) : null}

      {lastRowTest ? (() => {
        const testedSrc = sources.find((s) => s.id === lastRowTest.source_id);
        const derived = deriveIdentityVerificationStates({
          sourceId: lastRowTest.source_id,
          sourceKind: testedSrc?.source_kind ?? 'oidc_jwt',
          mode: testedSrc?.mode ?? 'observe',
          enabled: testedSrc?.enabled ?? true,
          activeRevision: testedSrc?.active_revision ?? lastRowTest.revision ?? 1,
          testResult: lastRowTest,
        });
        const isAccepted =
          derived.keysVerifiedByCollector && lastRowTest.network_io_performed !== false;
        return (
          <div
            className={`receipt-strip ${isAccepted ? 'accepted' : 'unmatched'}`}
            style={{ marginBottom: 14 }}
            role="status"
          >
            <span>
              <strong>{lastRowTest.source_id}</strong> ({lastRowTest.fixture}
              {lastRowTest.network_io_performed === false ? ' · synthetic config check, no network I/O' : ''}):{' '}
              {derived.testHeadline}
            </span>
            <button type="button" className="receipt-strip-btn" onClick={() => setLastRowTest(null)}>
              Dismiss
            </button>
          </div>
        );
      })() : null}

      {/* Dense Hairline Table: Source | Evidence | Requests | Last seen | State */}
      {loading && sources.length === 0 ? (
        <div style={{ padding: '16px 0' }}>
          <div className="skel" style={{ height: 16, width: '75%', marginBottom: 10 }} />
          <div className="skel" style={{ height: 16, width: '64%' }} />
        </div>
      ) : sources.length === 0 ? (
        <div className="recessed-box" style={{ padding: '22px 20px' }}>
          <div style={{ fontWeight: 600, fontSize: 15, color: 'var(--ink-primary)', marginBottom: 6 }}>
            No identity sources configured yet
          </div>
          <p style={{ fontSize: 13.5, color: 'var(--ink-secondary)', marginBottom: 14, maxWidth: 640 }}>
            Connect an existing gateway (Envoy, NGINX, Traefik, Caddy), server-side app middleware, or in-memory OIDC access token verifier to confirm accounts and scoped roles.
          </p>
          <button type="button" className="btn btn-sm btn-primary" disabled={!canAdmin} onClick={openWizard}>
            Test your integration
          </button>
        </div>
      ) : (
        <div className="ed-table-scroll">
          <table className="ed-table">
            <thead>
              <tr>
                <th>Source</th>
                <th>Evidence</th>
                <th className="right" style={{ paddingRight: 16 }}>Requests</th>
                <th className="right" style={{ paddingRight: 20 }}>Last seen</th>
                <th style={{ paddingLeft: 4 }}>State</th>
                <th className="right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {sources.map((src) => {
                const st = statusBySourceId.get(src.id);
                const badge = sourceHealthBadge(src, st);
                const reqObserved = src.events_observed ?? st?.events_observed ?? 0;
                const denom = Math.max(reqObserved, totalDistinctEvents);
                const isMenuOpen = openMenuId === src.id;
                return (
                  <tr
                    key={src.id}
                    className="row-click"
                    onClick={() => {
                      setSelectedSourceId(src.id);
                      setDrillTab('status');
                    }}
                  >
                    <td>
                      <div className="mono" style={{ fontWeight: 600, color: 'var(--ink-primary)' }}>
                        {src.name}
                      </div>
                      <div className="mono" style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>
                        {(src.services ?? []).join(', ') || '*'} · rev {src.active_revision}
                      </div>
                    </td>
                    <td style={{ color: 'var(--ink-secondary)' }}>
                      {sourceKindEvidenceLabel(src.source_kind)}
                    </td>
                    <td className="num-right-mono" style={{ color: 'var(--ink-primary)', paddingRight: 16, whiteSpace: 'nowrap' }}>
                      {denom > 0 ? `${reqObserved.toLocaleString()} / ${denom.toLocaleString()}` : '0'}
                    </td>
                    <td className="num-right-mono" style={{ color: 'var(--ink-secondary)', paddingRight: 20, whiteSpace: 'nowrap' }}>
                      {formatRelativeAge(src.last_seen_bucket_at ?? st?.last_event_bucket_at)}
                    </td>
                    <td style={{ color: badge.color, fontWeight: 500, paddingLeft: 4, whiteSpace: 'nowrap' }}>{badge.label}</td>
                    <td
                      className="right"
                      style={{ whiteSpace: 'nowrap' }}
                      onClick={(e) => e.stopPropagation()}
                    >
                      <button
                        type="button"
                        className="quiet-action"
                        disabled={!canAdmin || testingId === src.id}
                        onClick={() => void runRowTest(src)}
                      >
                        {testingId === src.id ? 'Testing…' : 'Test'}
                      </button>

                      <div className="ed-menu-wrap">
                        <button
                          type="button"
                          className="quiet-action"
                          aria-label={`More actions for ${src.name}`}
                          aria-expanded={isMenuOpen}
                          onClick={(e) => {
                            e.stopPropagation();
                            setOpenMenuId(isMenuOpen ? null : src.id);
                          }}
                        >
                          ⋯
                        </button>
                        {isMenuOpen ? (
                          <div className="ed-menu-pop" role="menu">
                            <button
                              type="button"
                              role="menuitem"
                              className="ed-menu-item"
                              disabled={!canAdmin || !src.enabled}
                              onClick={() => void openDisablePrompt(src)}
                            >
                              Pause / Disable
                            </button>
                            <button
                              type="button"
                              role="menuitem"
                              className="ed-menu-item"
                              onClick={() => {
                                setOpenMenuId(null);
                                setSelectedSourceId(src.id);
                                setDrillTab('changes');
                              }}
                            >
                              Rollback / Changes
                            </button>
                            <button
                              type="button"
                              role="menuitem"
                              className="ed-menu-item"
                              onClick={() => {
                                setOpenMenuId(null);
                                navigator.clipboard
                                  ?.writeText(serializeIdentitySourceYaml(src))
                                  .catch(() => {});
                                onToast(`Copied YAML for ${src.name}.`);
                              }}
                            >
                              Copy YAML diff
                            </button>
                            <button
                              type="button"
                              role="menuitem"
                              className="ed-menu-item danger"
                              disabled={!canAdmin}
                              onClick={() => {
                                setOpenMenuId(null);
                                setDeleteTarget(src);
                              }}
                            >
                              Remove
                            </button>
                          </div>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Deduplicated Event Summary Footer (NEVER sums source percentages across rows!) */}
      <div
        style={{
          marginTop: 16,
          paddingTop: 14,
          borderTop: '1px solid var(--border-subtle)',
          display: 'flex',
          flexDirection: 'column',
          gap: 8,
        }}
      >
        <div style={{ fontSize: 13.5, color: 'var(--ink-primary)' }}>
          {totalDistinctEvents > 0 ? (
            <>
              <strong className="mono">{lackedGatewayIdentity.toLocaleString()}</strong> requests lacked gateway
              identity.{' '}
              <strong className="mono">{validTokensCount.toLocaleString()}</strong> had valid tokens.
              <span style={{ fontSize: 12, color: 'var(--ink-muted)', marginLeft: 10 }}>
                Deduplicated by distinct request across {totalDistinctEvents.toLocaleString()} events ({IDENTITY_RANGE_LABELS[range].toLowerCase()})
              </span>
            </>
          ) : (
            <span style={{ color: 'var(--ink-muted)' }}>
              No requests observed in {IDENTITY_RANGE_LABELS[range].toLowerCase()}. Distinct event totals appear here once traffic arrives.
            </span>
          )}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
          <button
            type="button"
            className="text-action"
            onClick={() =>
              onViewAffectedRequests({
                service: serviceFilter !== 'all' ? serviceFilter : undefined,
              })
            }
          >
            <span>View affected requests</span>
            <ArrowRightIcon size={12} />
          </button>

          {sources.length > 0 ? (
            <button
              type="button"
              className="text-action"
              onClick={() => {
                setSelectedSourceId(sources[0].id);
                setDrillTab('changes');
              }}
            >
              <span>Compare with previous revision</span>
              <ArrowRightIcon size={12} />
            </button>
          ) : null}
        </div>
      </div>

      {/* Diagnostics Bundle Preview Modal (Zero raw secrets!) */}
      {diagOpen ? (
        <div className="backdrop center" onClick={() => setDiagOpen(false)}>
          <div
            className="modal"
            style={{ width: 'min(680px, 100%)' }}
            onClick={(e) => e.stopPropagation()}
            role="dialog"
            aria-label="Redacted diagnostics bundle preview"
          >
            <div className="card-head">
              <div>
                <div style={{ fontWeight: 600 }}>Diagnostics bundle preview</div>
                <div style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                  Exact redacted JSON exported — zero raw tokens, private keys, config secrets, or raw events
                </div>
              </div>
              <button type="button" className="icon-btn" onClick={() => setDiagOpen(false)} aria-label="Close">
                <CloseIcon />
              </button>
            </div>
            <div style={{ padding: 18 }}>
              {diagLoading ? (
                <div className="skel" style={{ height: 180, width: '100%' }} />
              ) : diagError ? (
                <div className="error-banner" role="alert">
                  <span>{diagError}</span>
                </div>
              ) : diagBundle ? (
                <>
                  <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', marginBottom: 10, fontSize: 12.5 }}>
                    <span className="pill ok">
                      <CheckIcon size={11} /> Redacted: {String(diagBundle.redacted)}
                    </span>
                    <span className="pill ok">Secrets: {String(diagBundle.contains_secrets)}</span>
                    <span className="pill ok">Raw events: {String(diagBundle.contains_raw_events)}</span>
                  </div>
                  <pre className="code-dark" style={{ maxHeight: 320, borderRadius: 5, marginBottom: 14 }}>
                    {JSON.stringify(diagBundle, null, 2)}
                  </pre>
                  <div className="btn-row" style={{ justifyContent: 'flex-end' }}>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => {
                        navigator.clipboard?.writeText(JSON.stringify(diagBundle, null, 2)).catch(() => {});
                        onToast('Redacted diagnostics JSON copied.');
                      }}
                    >
                      <CopyIcon size={12} />
                      <span>Copy JSON</span>
                    </button>
                    <button type="button" className="btn btn-sm btn-primary" onClick={downloadDiagnostics}>
                      <DownloadIcon size={12} />
                      <span>Download JSON</span>
                    </button>
                  </div>
                </>
              ) : null}
            </div>
          </div>
        </div>
      ) : null}

      {/* Disable Source Modal */}
      {disableTarget ? (
        <div className="backdrop center" onClick={() => setDisableTarget(null)}>
          <div className="modal" style={{ width: 'min(500px, 100%)' }} onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Disable identity source">
            <div className="card-head">
              <span style={{ fontWeight: 600 }}>Disable {disableTarget.source.name}</span>
              <button type="button" className="icon-btn" onClick={() => setDisableTarget(null)} aria-label="Close">
                <CloseIcon />
              </button>
            </div>
            <div style={{ padding: 18 }} className="form-stack">
              <p style={{ fontSize: 13.5, color: 'var(--ink-secondary)' }}>
                Disabling removes live eligibility immediately at the engine (even if collectors are disconnected), retains historical provenance, and requires an explicit fresh revision to recover.
              </p>
              {disableTarget.preview ? (
                <div className="recessed-box" style={{ fontSize: 12.5 }}>
                  <div>
                    <strong>Affected collectors:</strong>{' '}
                    <span className="mono">{disableTarget.preview.collectors_affected.join(', ') || 'None'}</span>
                  </div>
                  <div style={{ marginTop: 4 }}>
                    <strong>Staff rules affected:</strong> {disableTarget.preview.downstream_staff_rules.length}
                  </div>
                  <div style={{ marginTop: 4 }}>
                    <strong>Delivery rules affected:</strong> {disableTarget.preview.downstream_triggers_count}
                  </div>
                </div>
              ) : null}
              <div className="field">
                <label htmlFor="list-dis-reason">Audit reason (optional)</label>
                <input
                  id="list-dis-reason"
                  className="input"
                  placeholder="e.g. Suspending untrusted role feed"
                  value={disableTarget.reason}
                  onChange={(e) =>
                    setDisableTarget((prev) => (prev ? { ...prev, reason: e.target.value } : null))
                  }
                />
              </div>
              <div className="btn-row" style={{ justifyContent: 'flex-end' }}>
                <button type="button" className="btn btn-sm" onClick={() => setDisableTarget(null)}>
                  Cancel
                </button>
                <button type="button" className="btn btn-sm btn-crit" onClick={() => void confirmDisableSource()}>
                  Disable source
                </button>
              </div>
            </div>
          </div>
        </div>
      ) : null}

      {/* Confirm Remove Source Modal */}
      {deleteTarget ? (
        <div className="backdrop center" onClick={() => setDeleteTarget(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Remove identity source">
            <div className="card-head">
              <span style={{ fontWeight: 600 }}>Remove {deleteTarget.name}</span>
              <button type="button" className="icon-btn" onClick={() => setDeleteTarget(null)} aria-label="Close">
                <CloseIcon />
              </button>
            </div>
            <div style={{ padding: 18 }}>
              <p style={{ fontSize: 13.5, color: 'var(--ink-secondary)', marginBottom: 16 }}>
                Remove <strong className="mono">{deleteTarget.name}</strong>? Historical event snapshots stay immutable; new events from this source will no longer be trusted.
              </p>
              <div className="btn-row" style={{ justifyContent: 'flex-end' }}>
                <button type="button" className="btn btn-sm" onClick={() => setDeleteTarget(null)}>
                  Cancel
                </button>
                <button type="button" className="btn btn-sm btn-crit" onClick={() => void confirmDeleteSource()}>
                  Remove
                </button>
              </div>
            </div>
          </div>
        </div>
      ) : null}
    </section>
  );
};
