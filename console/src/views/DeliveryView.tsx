import React, { useCallback, useEffect, useMemo, useState } from 'react';
import yaml from 'js-yaml';
import { apiDelete, apiGet, apiPost, apiPut } from '../lib/api';
import type {
  ConnectorKind,
  ConnectorRecord,
  ConnectorsListResponse,
  ConnectorTestResponse,
  DeliveriesResponse,
  DeliveryRecord,
  MeResponse,
  ThemeMode,
  TriggerDryRunResponse,
  TriggerRecord,
  TriggersListResponse,
  TriggerWhen,
} from '../lib/types';
import { formatUtcTime, safeText } from '../lib/format';
import { CheckIcon, ChevronDownIcon, ChevronRightIcon, CloseIcon, CopyIcon, RefreshIcon, TrashIcon } from '../components/Icons';

export type DeliveryTab = 'rules' | 'destinations' | 'history';

const ALL_DETECTOR_CATEGORIES = [
  'idor_cross_actor',
  'exfiltration_volume',
  'context_shift',
  'error_probing',
  'step0_recon_to_api',
  'sequence_surprisal',
  'id_enumeration',
  'workflow_transition_anomaly',
  'vector_drift',
  'cadence_anomaly',
];

interface DeliveryViewProps {
  me: MeResponse | null;
  theme: ThemeMode;
  onToast: (msg: string) => void;
  initialTab?: DeliveryTab;
  draftRuleForService?: { service: string; nonce: number } | null;
}

interface RuleDraft {
  id?: string;
  name: string;
  enabled: boolean;
  service: string;
  min_evidence_bits: number;
  min_risk_score: number;
  min_severity: string;
  categories_any: string[];
  target_mode: 'internal_review' | 'resource_owner';
  tenant_org_hash: string;
  resource_owner_tenant: string;
  has_tenant_org: boolean;
  connector_ids: string[];
  action_hint: string;
}

function emptyRuleDraft(service = '*'): RuleDraft {
  return {
    name: service && service !== '*' ? `${service}-alerts` : '',
    enabled: true,
    service: service || '*',
    min_evidence_bits: 0,
    min_risk_score: 0,
    min_severity: 'high',
    categories_any: [],
    target_mode: 'internal_review',
    tenant_org_hash: '',
    resource_owner_tenant: '',
    has_tenant_org: false,
    connector_ids: [],
    action_hint: 'observe',
  };
}

function triggerToDraft(t: TriggerRecord): RuleDraft {
  const w = t.when ?? {};
  const tMode =
    w.target_mode === 'resource_owner' || Boolean(w.resource_owner_tenant)
      ? 'resource_owner'
      : 'internal_review';
  return {
    id: t.id,
    name: t.name,
    enabled: t.enabled,
    service: w.service || '*',
    min_evidence_bits: typeof w.min_evidence_bits === 'number' ? w.min_evidence_bits : 0,
    min_risk_score: typeof w.min_risk_score === 'number' ? w.min_risk_score : 0,
    min_severity: w.min_severity || 'any',
    categories_any: Array.isArray(w.categories_any) ? w.categories_any.map(String) : [],
    target_mode: tMode,
    tenant_org_hash: w.actor_tenant || w.tenant_org_hash || '',
    resource_owner_tenant: w.resource_owner_tenant || '',
    has_tenant_org: Boolean(w.has_tenant_org || w.tenant_org_hash || w.actor_tenant || w.resource_owner_tenant),
    connector_ids: [...(t.connector_ids ?? [])],
    action_hint: t.action_hint || 'observe',
  };
}

function draftToWhen(d: RuleDraft): TriggerWhen {
  const when: TriggerWhen = {
    target_mode: d.target_mode,
  };
  if (d.service && d.service.trim() && d.service.trim() !== '*') when.service = d.service.trim();
  if (!Number.isNaN(d.min_evidence_bits) && d.min_evidence_bits > 0) when.min_evidence_bits = d.min_evidence_bits;
  if (!Number.isNaN(d.min_risk_score) && d.min_risk_score > 0) when.min_risk_score = d.min_risk_score;
  if (d.min_severity && d.min_severity !== 'any') when.min_severity = d.min_severity;
  if (d.categories_any.length > 0) when.categories_any = d.categories_any;
  if (d.target_mode === 'resource_owner' && d.resource_owner_tenant.trim()) {
    when.resource_owner_tenant = d.resource_owner_tenant.trim();
    when.has_tenant_org = true;
  } else if (d.tenant_org_hash.trim()) {
    when.actor_tenant = d.tenant_org_hash.trim();
    when.tenant_org_hash = d.tenant_org_hash.trim();
    when.has_tenant_org = true;
  } else if (d.has_tenant_org) {
    when.has_tenant_org = true;
  }
  return when;
}

function summarizeAdvancedDraft(d: RuleDraft): string {
  const parts: string[] = [];
  if (d.min_evidence_bits > 0) parts.push(`Evidence ≥ ${d.min_evidence_bits}b`);
  if (d.min_risk_score > 0) parts.push(`Risk ≥ ${d.min_risk_score}`);
  if (d.categories_any.length > 0) parts.push(`Categories: ${d.categories_any.join(', ')}`);
  if (d.resource_owner_tenant.trim()) parts.push(`Resource owner: ${d.resource_owner_tenant.trim()}`);
  if (d.tenant_org_hash.trim()) parts.push(`Actor org: ${d.tenant_org_hash.trim()}`);
  else if (d.has_tenant_org) parts.push('Verified tenant required');
  if (d.action_hint && d.action_hint !== 'observe') parts.push(`Hook hint: ${d.action_hint}`);
  return parts.length > 0 ? parts.join(' · ') : 'None configured';
}

function serializeYaml(d: RuleDraft): string {
  return `# oddleaf.yaml — Alert Routing Rule\n${yaml.dump(
    {
      triggers: [
        {
          name: d.name || 'unnamed-rule',
          enabled: d.enabled,
          when: draftToWhen(d),
          then: { connector_ids: d.connector_ids, action_hint: d.action_hint || 'observe' },
        },
      ],
    },
    { lineWidth: 88, noRefs: true }
  )}`;
}

function summarizeConditions(when: TriggerWhen): string {
  const parts: string[] = [];
  if (when.target_mode === 'resource_owner') parts.push('target = resource owner');
  else parts.push('target = internal review');
  if (when.service) parts.push(`service = ${when.service}`);
  if (when.min_severity) parts.push(`severity >= ${when.min_severity}`);
  if (typeof when.min_evidence_bits === 'number' && when.min_evidence_bits > 0) {
    parts.push(`evidence >= ${when.min_evidence_bits} bits`);
  }
  if (Array.isArray(when.categories_any) && when.categories_any.length > 0) {
    parts.push(`category in [${when.categories_any.join(', ')}]`);
  }
  if (when.resource_owner_tenant) parts.push(`resource_owner = ${when.resource_owner_tenant}`);
  else if (when.actor_tenant || when.tenant_org_hash) parts.push(`actor_org = ${when.actor_tenant || when.tenant_org_hash}`);
  return parts.length > 0 ? parts.join(' · ') : 'All alerts';
}

function isTestDelivery(d: DeliveryRecord): boolean {
  return Boolean(d.is_test) || d.status === 'test_accepted' || d.status === 'test_failed';
}

function deliveryOutcomeLabel(d: DeliveryRecord): { text: string; color: string } {
  const s = d.status;
  if (s === 'accepted' || s === 'test_accepted') {
    return {
      text: `Accepted${d.http_status ? ` · HTTP ${d.http_status}` : ''}`,
      color: 'var(--green)',
    };
  }
  if (s === 'pending') {
    return { text: 'Pending', color: 'var(--ink-secondary)' };
  }
  if (s === 'unmatched') {
    return { text: 'Unmatched', color: 'var(--amber-ink)' };
  }
  return {
    text: `Failed${d.http_status ? ` · HTTP ${d.http_status}` : d.error ? ` · ${d.error}` : ''}`,
    color: 'var(--coral)',
  };
}

export const DeliveryView: React.FC<DeliveryViewProps> = ({
  me,
  onToast,
  initialTab,
  draftRuleForService,
}) => {
  const [subTab, setSubTab] = useState<DeliveryTab>(initialTab ?? 'rules');
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [connectors, setConnectors] = useState<ConnectorRecord[]>([]);
  const [triggers, setTriggers] = useState<TriggerRecord[]>([]);
  const [deliveries, setDeliveries] = useState<DeliveryRecord[]>([]);

  // Rule Editor — CLOSED by default (no prefilled example rule!)
  const [editorOpen, setEditorOpen] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [draft, setDraft] = useState<RuleDraft>(() => emptyRuleDraft());
  const [draftFromAlertService, setDraftFromAlertService] = useState<string | null>(null);
  const [showYaml, setShowYaml] = useState(false);
  const [yamlText, setYamlText] = useState('');
  const [yamlError, setYamlError] = useState<string | null>(null);
  const [copiedYaml, setCopiedYaml] = useState(false);
  const [dryRun, setDryRun] = useState<TriggerDryRunResponse | null>(null);
  const [dryRunning, setDryRunning] = useState(false);
  const [savingRule, setSavingRule] = useState(false);

  // Add Destination Drawer
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [destName, setDestName] = useState('');
  const [destKind, setDestKind] = useState<ConnectorKind>('webhook');
  const [destUrl, setDestUrl] = useState('');
  const [destSecret, setDestSecret] = useState('');
  const [destAuthTenants, setDestAuthTenants] = useState('');
  const [destTimeout, setDestTimeout] = useState('2000');
  const [destUrlErr, setDestUrlErr] = useState<string | null>(null);
  const [savingDest, setSavingDest] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [lastTestBanner, setLastTestBanner] = useState<{ name: string; status?: number | null; ok: boolean; error?: string | null } | null>(null);

  // History filter: Live deliveries vs Test deliveries
  const [historyFilter, setHistoryFilter] = useState<'live' | 'test'>('live');

  const [deleteTarget, setDeleteTarget] = useState<{ kind: 'rule' | 'destination'; id: string; name: string } | null>(
    null
  );

  const canWriteTriggers = me?.permissions?.triggers ?? false;
  const canWriteConnectors = me?.permissions?.connectors ?? false;

  const loadAll = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [coRes, trRes, delRes] = await Promise.all([
        apiGet<ConnectorsListResponse>('/v1/connectors'),
        apiGet<TriggersListResponse>('/v1/triggers'),
        apiGet<DeliveriesResponse>('/v1/deliveries?limit=150').catch(() => ({
          deliveries: [],
          count: 0,
          accepted_count: 0,
          failed_count: 0,
        })),
      ]);
      setConnectors(coRes.connectors ?? []);
      setTriggers(trRes.triggers ?? []);
      setDeliveries(delRes.deliveries ?? []);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to load delivery settings';
      setLoadError(msg);
      onToast(`Failed to load delivery settings: ${msg}`);
    } finally {
      setLoading(false);
    }
  }, [onToast]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  useEffect(() => {
    if (initialTab) setSubTab(initialTab);
  }, [initialTab]);

  // Unsaved draft handoff from Alerts -> "Draft rule for <service>" (NO destination selected, NO send fired!)
  useEffect(() => {
    if (!draftRuleForService) return;
    const svc = draftRuleForService.service;
    const next = emptyRuleDraft(svc);
    setSubTab('rules');
    setDraft(next);
    setYamlText(serializeYaml(next));
    setYamlError(null);
    setDryRun(null);
    setDraftFromAlertService(svc);
    setEditorOpen(true);
  }, [draftRuleForService]);

  const connectorNameMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const c of connectors) map.set(c.id, c.name);
    return map;
  }, [connectors]);

  const updateDraft = (patch: Partial<RuleDraft>) => {
    setDraft((prev) => {
      const next = { ...prev, ...patch };
      setYamlText(serializeYaml(next));
      setYamlError(null);
      return next;
    });
  };

  const openNewRule = () => {
    const next = emptyRuleDraft('*');
    setDraft(next);
    setYamlText(serializeYaml(next));
    setYamlError(null);
    setDryRun(null);
    setDraftFromAlertService(null);
    setAdvancedOpen(false);
    setEditorOpen(true);
  };

  const openEditRule = (t: TriggerRecord) => {
    const next = triggerToDraft(t);
    setDraft(next);
    setYamlText(serializeYaml(next));
    setYamlError(null);
    setDryRun(null);
    setDraftFromAlertService(null);
    setAdvancedOpen(false);
    setEditorOpen(true);
  };

  const onYamlChange = (text: string) => {
    setYamlText(text);
    try {
      const parsed = yaml.load(text) as { triggers?: Array<Record<string, unknown>> } | null;
      const first = parsed?.triggers?.[0];
      if (!first || typeof first !== 'object') {
        setYamlError('Expected a top-level `triggers:` list.');
        return;
      }
      const when = (first.when ?? {}) as Record<string, unknown>;
      const thenBlock = (first.then ?? {}) as Record<string, unknown>;
      setYamlError(null);
      setDraft((prev) => ({
        ...prev,
        name: safeText(first.name, 'unnamed-rule'),
        enabled: first.enabled !== false,
        service: safeText(when.service, '*'),
        min_evidence_bits: Number(when.min_evidence_bits ?? 0),
        min_risk_score: Number(when.min_risk_score ?? 0),
        min_severity: safeText(when.min_severity, 'any'),
        categories_any: Array.isArray(when.categories_any) ? when.categories_any.map((x) => safeText(x)).filter(Boolean) : [],
        target_mode:
          when.target_mode === 'resource_owner' || Boolean(when.resource_owner_tenant)
            ? 'resource_owner'
            : 'internal_review',
        tenant_org_hash: safeText(when.actor_tenant ?? when.tenant_org_hash),
        resource_owner_tenant: safeText(when.resource_owner_tenant),
        has_tenant_org: Boolean(when.has_tenant_org || when.tenant_org_hash || when.resource_owner_tenant),
        connector_ids: Array.isArray(thenBlock.connector_ids) ? thenBlock.connector_ids.map((x) => safeText(x)) : [],
        action_hint: safeText(thenBlock.action_hint, 'observe'),
      }));
    } catch (err) {
      setYamlError(err instanceof Error ? err.message.split('\n')[0] : 'Invalid YAML syntax');
    }
  };

  // Explicit read-only Preview dry-run (never sends anything!)
  const runPreview = useCallback(async () => {
    if (yamlError) return;
    setDryRunning(true);
    try {
      const res = await apiPost<TriggerDryRunResponse>('/v1/triggers/dry-run', {
        when: draftToWhen(draft),
        connector_ids: draft.connector_ids,
        name: draft.name,
      });
      setDryRun(res);
    } catch (err) {
      onToast(`Preview failed: ${err instanceof Error ? err.message : 'error'}`);
    } finally {
      setDryRunning(false);
    }
  }, [draft, onToast, yamlError]);

  // Run read-only preview automatically when editor opens or conditions change
  useEffect(() => {
    if (!editorOpen || yamlError) return;
    const t = window.setTimeout(() => {
      void runPreview();
    }, 260);
    return () => window.clearTimeout(t);
  }, [
    editorOpen,
    draft.service,
    draft.min_severity,
    draft.min_evidence_bits,
    draft.min_risk_score,
    draft.categories_any,
    draft.target_mode,
    draft.resource_owner_tenant,
    draft.tenant_org_hash,
    draft.has_tenant_org,
    draft.connector_ids,
    yamlError,
    runPreview,
  ]);

  const saveRule = async () => {
    if (!canWriteTriggers || yamlError) return;
    if (!draft.name.trim()) {
      onToast('Enter a rule name before saving.');
      return;
    }
    setSavingRule(true);
    const payload = {
      name: draft.name.trim(),
      enabled: draft.enabled,
      when: draftToWhen(draft),
      connector_ids: draft.connector_ids,
      action_hint: draft.action_hint || 'observe',
    };
    try {
      if (draft.id) {
        await apiPut(`/v1/triggers/${encodeURIComponent(draft.id)}`, payload);
        onToast(`Rule "${draft.name.trim()}" updated.`);
      } else {
        await apiPost('/v1/triggers', payload);
        onToast(`Rule "${draft.name.trim()}" saved.`);
      }
      setEditorOpen(false);
      setDraftFromAlertService(null);
      await loadAll();
    } catch (err) {
      onToast(`Save rule failed: ${err instanceof Error ? err.message : 'error'}`);
    } finally {
      setSavingRule(false);
    }
  };

  const toggleRuleEnabled = async (rule: TriggerRecord) => {
    if (!canWriteTriggers) return;
    try {
      await apiPut(`/v1/triggers/${encodeURIComponent(rule.id)}`, {
        name: rule.name,
        enabled: !rule.enabled,
        when: rule.when,
        connector_ids: rule.connector_ids,
        action_hint: rule.action_hint,
      });
      await loadAll();
    } catch (err) {
      onToast(`Update failed: ${err instanceof Error ? err.message : 'error'}`);
    }
  };

  const saveDestination = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canWriteConnectors) return;
    const url = destUrl.trim();
    if (!/^https?:\/\/.+/.test(url)) {
      setDestUrlErr('Enter a valid http:// or https:// endpoint URL.');
      return;
    }
    setDestUrlErr(null);
    setSavingDest(true);
    try {
      await apiPost('/v1/connectors', {
        name: destName.trim() || 'Internal webhook',
        kind: destKind,
        url,
        hmac_secret: destSecret.trim() || undefined,
        authorized_tenants: destAuthTenants
          .split(',')
          .map((t) => t.trim())
          .filter(Boolean),
        timeout_ms: Math.max(500, Number(destTimeout) || 2000),
        enabled: true,
      });
      setDrawerOpen(false);
      setDestName('');
      setDestUrl('');
      setDestSecret('');
      setDestAuthTenants('');
      onToast('Destination added.');
      await loadAll();
    } catch (err) {
      onToast(`Add destination failed: ${err instanceof Error ? err.message : 'error'}`);
    } finally {
      setSavingDest(false);
    }
  };

  const sendTestNotification = async (c: ConnectorRecord) => {
    if (!canWriteConnectors || testingId) return;
    setTestingId(c.id);
    try {
      const res = await apiPost<ConnectorTestResponse>(`/v1/connectors/${encodeURIComponent(c.id)}/test`, {});
      setLastTestBanner({
        name: c.name,
        status: res.status_code,
        ok: res.ok,
        error: res.error,
      });
      if (res.ok) {
        onToast(`Test accepted by ${c.name} (HTTP ${res.status_code ?? 200}).`);
      } else {
        onToast(`Test failed for ${c.name}: ${res.error ?? `HTTP ${res.status_code ?? 'error'}`}`);
      }
      await loadAll();
    } catch (err) {
      onToast(`Test failed: ${err instanceof Error ? err.message : 'error'}`);
    } finally {
      setTestingId(null);
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    try {
      if (deleteTarget.kind === 'rule') {
        await apiDelete(`/v1/triggers/${encodeURIComponent(deleteTarget.id)}`);
        onToast(`Deleted rule "${deleteTarget.name}".`);
      } else {
        await apiDelete(`/v1/connectors/${encodeURIComponent(deleteTarget.id)}`);
        onToast(`Deleted destination "${deleteTarget.name}".`);
      }
      setDeleteTarget(null);
      await loadAll();
    } catch (err) {
      onToast(`Delete failed: ${err instanceof Error ? err.message : 'error'}`);
    }
  };

  const liveDeliveries = useMemo(() => deliveries.filter((d) => !isTestDelivery(d)), [deliveries]);
  const testDeliveries = useMemo(() => deliveries.filter((d) => isTestDelivery(d)), [deliveries]);
  const shownHistory = historyFilter === 'live' ? liveDeliveries : testDeliveries;
  const hasAny202 = useMemo(
    () =>
      lastTestBanner?.status === 202 ||
      connectors.some((c) => c.last_status_code === 202) ||
      shownHistory.some((d) => d.http_status === 202),
    [connectors, lastTestBanner, shownHistory]
  );

  return (
    <div className="view-enter">
      {/* Editorial Header */}
      <div className="decision-head" style={{ marginBottom: 18 }}>
        <h1 className="decision-title">Delivery</h1>

        <div className="btn-row">
          {subTab === 'rules' ? (
            <button
              type="button"
              className="btn btn-sm"
              disabled={!canWriteTriggers}
              onClick={openNewRule}
            >
              New rule
            </button>
          ) : null}
          {subTab === 'destinations' ? (
            <button
              type="button"
              className="btn btn-sm"
              disabled={!canWriteConnectors}
              onClick={() => setDrawerOpen(true)}
            >
              Add destination
            </button>
          ) : null}
          <button type="button" className="icon-btn" onClick={() => void loadAll()} aria-label="Refresh delivery">
            <RefreshIcon size={14} />
          </button>
        </div>
      </div>

      {/* Hairline Sub-Tabs */}
      <div className="ed-tabs" role="tablist" aria-label="Delivery sections">
        <button
          type="button"
          role="tab"
          aria-selected={subTab === 'rules'}
          className={`ed-tab ${subTab === 'rules' ? 'active' : ''}`}
          onClick={() => setSubTab('rules')}
        >
          <span>Rules</span>
          <span className="nav-count-text">{triggers.length}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === 'destinations'}
          className={`ed-tab ${subTab === 'destinations' ? 'active' : ''}`}
          onClick={() => setSubTab('destinations')}
        >
          <span>Destinations</span>
          <span className="nav-count-text">{connectors.length}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === 'history'}
          className={`ed-tab ${subTab === 'history' ? 'active' : ''}`}
          onClick={() => setSubTab('history')}
        >
          <span>History</span>
          <span className="nav-count-text">{liveDeliveries.length}</span>
        </button>
      </div>

      {loadError ? (
        <div className="error-banner" role="alert" style={{ marginBottom: 18 }}>
          <span>{loadError}</span>
          <button type="button" className="btn btn-sm btn-crit" onClick={() => void loadAll()}>
            Retry
          </button>
        </div>
      ) : null}

      {!canWriteTriggers || !canWriteConnectors ? (
        <p style={{ fontSize: 13, color: 'var(--ink-muted)', marginBottom: 16 }}>
          Read-only access — admin role is required to create or modify rules, destinations, or send test notifications.
        </p>
      ) : null}

      {/* ==================== TAB 1: RULES (SAVED RULES ABOVE EDITOR, NO PREFILLED EXAMPLE) ==================== */}
      {subTab === 'rules' ? (
        <div>
          <section aria-label="Saved routing rules" style={{ marginBottom: 24 }}>
            <div className="section-bar">
              <h2 className="section-h">Saved rules</h2>
              <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
                Matching alerts emit signed webhooks to selected destinations
              </span>
            </div>

            {loading && triggers.length === 0 ? (
              <div style={{ padding: '12px 0' }}>
                <div className="skel" style={{ height: 16, width: '80%' }} />
              </div>
            ) : triggers.length === 0 ? (
              <div style={{ padding: '18px 0', borderBottom: '1px solid var(--border-subtle)', color: 'var(--ink-secondary)', fontSize: 13.5 }}>
                No routing rules configured yet. Alerts remain in the console until a rule routes them to a destination.
              </div>
            ) : (
              <table className="ed-table">
                <thead>
                  <tr>
                    <th>Rule</th>
                    <th>Conditions</th>
                    <th>Destinations</th>
                    <th>Status</th>
                    <th className="right">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {triggers.map((t) => {
                    const destNames = (t.connector_ids ?? []).map((id) => connectorNameMap.get(id) ?? 'Unknown destination');
                    const noDest = destNames.length === 0;
                    return (
                      <tr key={t.id}>
                        <td style={{ fontWeight: 500, color: 'var(--ink-primary)' }}>{t.name}</td>
                        <td className="mono" style={{ fontSize: 12.5, color: 'var(--ink-secondary)' }}>
                          {summarizeConditions(t.when)}
                        </td>
                        <td style={{ color: noDest ? 'var(--amber-ink)' : 'var(--ink-primary)' }}>
                          {noDest ? 'No destination selected' : destNames.join(', ')}
                        </td>
                        <td style={{ color: !t.enabled ? 'var(--ink-muted)' : noDest ? 'var(--amber-ink)' : 'var(--green)', fontWeight: 500 }}>
                          {!t.enabled ? 'Paused' : noDest ? 'Conditions match · No destination selected' : 'Active'}
                        </td>
                        <td className="right" style={{ whiteSpace: 'nowrap' }}>
                          <button
                            type="button"
                            className="quiet-action"
                            disabled={!canWriteTriggers}
                            onClick={() => openEditRule(t)}
                          >
                            Edit
                          </button>
                          <button
                            type="button"
                            className="quiet-action"
                            disabled={!canWriteTriggers}
                            onClick={() => void toggleRuleEnabled(t)}
                          >
                            {t.enabled ? 'Pause' : 'Enable'}
                          </button>
                          <button
                            type="button"
                            className="quiet-action"
                            disabled={!canWriteTriggers}
                            aria-label={`Delete ${t.name}`}
                            onClick={() => setDeleteTarget({ kind: 'rule', id: t.id, name: t.name })}
                          >
                            <TrashIcon size={13} />
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </section>

          {/* On-Demand Inline Rule Editor (ONLY shown when clicking New rule, Edit, or Draft rule for <service>) */}
          {editorOpen ? (
            <section className="ed-inline-panel" aria-label="Rule editor">
              <div className="section-bar" style={{ marginBottom: 14 }}>
                <div>
                  <h3 className="section-h">
                    {draft.id
                      ? `Edit rule: ${draft.name}`
                      : draftFromAlertService
                        ? `Unsaved draft for ${draftFromAlertService}`
                        : 'New routing rule (unsaved draft)'}
                  </h3>
                  <div style={{ fontSize: 12.5, color: 'var(--ink-muted)', marginTop: 2 }}>
                    Preview evaluates historical alerts without sending any webhook.
                  </div>
                </div>
                <div className="btn-row">
                  <button type="button" className="quiet-action" onClick={() => setShowYaml((v) => !v)}>
                    {showYaml ? 'Form view' : 'YAML view'}
                  </button>
                  <button
                    type="button"
                    className="icon-btn"
                    onClick={() => {
                      setEditorOpen(false);
                      setDraftFromAlertService(null);
                    }}
                    aria-label="Close rule editor"
                  >
                    <CloseIcon />
                  </button>
                </div>
              </div>

              {showYaml ? (
                <div style={{ marginBottom: 16 }}>
                  <div className="code-panel">
                    <div className="code-panel-head">
                      <span className="mono" style={{ fontSize: 12 }}>oddleaf.yaml snippet</span>
                      <button
                        type="button"
                        className="quiet-action"
                        style={{ color: 'var(--ink-code)' }}
                        onClick={() => {
                          navigator.clipboard?.writeText(yamlText).catch(() => {});
                          setCopiedYaml(true);
                          window.setTimeout(() => setCopiedYaml(false), 1400);
                        }}
                      >
                        {copiedYaml ? <CheckIcon size={12} /> : <CopyIcon size={12} />}
                        <span>{copiedYaml ? 'Copied' : 'Copy'}</span>
                      </button>
                    </div>
                    <textarea
                      className="yaml-editor"
                      value={yamlText}
                      onChange={(e) => onYamlChange(e.target.value)}
                      spellCheck={false}
                    />
                  </div>
                  {yamlError ? <div className="field-error">{yamlError}</div> : null}
                </div>
              ) : (
                <div className="form-stack" style={{ marginBottom: 16 }}>
                  <div className="form-pair">
                    <div className="field">
                      <label htmlFor="rule-name">Rule name</label>
                      <input
                        id="rule-name"
                        className="input"
                        placeholder="e.g. gitea-critical-alerts"
                        value={draft.name}
                        onChange={(e) => updateDraft({ name: e.target.value })}
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="rule-service">Service (* for any)</label>
                      <input
                        id="rule-service"
                        className="input"
                        value={draft.service}
                        onChange={(e) => updateDraft({ service: e.target.value })}
                      />
                    </div>
                  </div>

                  <div className="form-pair">
                    <div className="field">
                      <label htmlFor="rule-target-mode">Recipient routing scope</label>
                      <select
                        id="rule-target-mode"
                        value={draft.target_mode}
                        onChange={(e) =>
                          updateDraft({
                            target_mode: e.target.value as 'internal_review' | 'resource_owner',
                          })
                        }
                      >
                        <option value="internal_review">Internal review (default — SOC / platform team)</option>
                        <option value="resource_owner">Affected resource owner (requires verified ownership + authorized destination)</option>
                      </select>
                    </div>
                    <div className="field">
                      <label htmlFor="rule-sev">Minimum priority</label>
                      <select
                        id="rule-sev"
                        value={draft.min_severity}
                        onChange={(e) => updateDraft({ min_severity: e.target.value })}
                      >
                        <option value="any">Any priority</option>
                        <option value="low">Low and above</option>
                        <option value="medium">Medium and above</option>
                        <option value="high">High and above</option>
                        <option value="critical">Critical only</option>
                      </select>
                    </div>
                  </div>

                  <div className="form-pair">
                    <div className="field">
                      <label htmlFor="rule-res-owner">Resource owner filter (affected customer)</label>
                      <input
                        id="rule-res-owner"
                        className="input"
                        placeholder="e.g. org_039f… (never inferred from actor org)"
                        value={draft.resource_owner_tenant}
                        onChange={(e) => updateDraft({ resource_owner_tenant: e.target.value })}
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="rule-tenant">Actor organization filter (optional)</label>
                      <input
                        id="rule-tenant"
                        className="input"
                        placeholder="e.g. org_018e… (leave blank for all)"
                        value={draft.tenant_org_hash}
                        onChange={(e) => updateDraft({ tenant_org_hash: e.target.value })}
                      />
                    </div>
                  </div>

                  <div className="field">
                    <label>Destinations (none selected by default)</label>
                    {connectors.length === 0 ? (
                      <div style={{ fontSize: 13, color: 'var(--ink-muted)' }}>
                        No destinations configured yet. Add one under the Destinations tab.
                      </div>
                    ) : (
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 14, paddingTop: 4 }}>
                        {connectors.map((c) => {
                          const checked = draft.connector_ids.includes(c.id);
                          return (
                            <label
                              key={c.id}
                              style={{
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: 7,
                                fontSize: 13.5,
                                color: 'var(--ink-primary)',
                                cursor: 'pointer',
                                margin: 0,
                              }}
                            >
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => {
                                  const nextIds = checked
                                    ? draft.connector_ids.filter((id) => id !== c.id)
                                    : [...draft.connector_ids, c.id];
                                  updateDraft({ connector_ids: nextIds });
                                }}
                              />
                              <span>
                                {c.name}
                                {(c.authorized_tenants ?? []).length > 0 ? (
                                  <span className="mono" style={{ fontSize: 11.5, color: 'var(--ink-muted)', marginLeft: 5 }}>
                                    [tenants: {c.authorized_tenants!.join(', ')}]
                                  </span>
                                ) : (
                                  <span style={{ fontSize: 11.5, color: 'var(--ink-muted)', marginLeft: 5 }}>
                                    (internal only)
                                  </span>
                                )}
                              </span>
                            </label>
                          );
                        })}
                      </div>
                    )}
                  </div>

                  {/* Collapsed Advanced Conditions Disclosure with Inline Active Summary */}
                  <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: 12 }}>
                    <button
                      type="button"
                      className="ed-disclosure-btn"
                      aria-expanded={advancedOpen}
                      onClick={() => setAdvancedOpen((v) => !v)}
                      style={{ width: '100%', justifyContent: 'flex-start', textAlign: 'left', flexWrap: 'wrap' }}
                    >
                      {advancedOpen ? <ChevronDownIcon size={13} /> : <ChevronRightIcon size={13} />}
                      <span style={{ fontWeight: 600, color: 'var(--ink-primary)' }}>Advanced conditions</span>
                      <span style={{ color: 'var(--ink-muted)', fontSize: 12.5 }}>
                        · {summarizeAdvancedDraft(draft)}
                      </span>
                    </button>

                    {advancedOpen ? (
                      <div className="form-stack" style={{ marginTop: 12, paddingTop: 12, borderTop: '1px solid var(--border-subtle)' }}>
                        <div className="form-pair">
                          <div className="field">
                            <label htmlFor="rule-min-bits">Minimum evidence (bits, 0 = any)</label>
                            <input
                              id="rule-min-bits"
                              type="number"
                              step="0.5"
                              min={0}
                              className="input"
                              value={draft.min_evidence_bits}
                              onChange={(e) => updateDraft({ min_evidence_bits: Number(e.target.value) || 0 })}
                            />
                          </div>
                          <div className="field">
                            <label htmlFor="rule-min-risk">Minimum risk score (0 = any)</label>
                            <input
                              id="rule-min-risk"
                              type="number"
                              step="1"
                              min={0}
                              max={100}
                              className="input"
                              value={draft.min_risk_score}
                              onChange={(e) => updateDraft({ min_risk_score: Number(e.target.value) || 0 })}
                            />
                          </div>
                        </div>

                        <div className="form-pair">
                          <div className="field">
                            <label htmlFor="rule-action-hint">Advisory hook action hint (emit-only)</label>
                            <select
                              id="rule-action-hint"
                              value={draft.action_hint}
                              onChange={(e) => updateDraft({ action_hint: e.target.value })}
                            >
                              <option value="observe">observe</option>
                              <option value="step_up_auth">step_up_auth</option>
                              <option value="revoke_token">revoke_token</option>
                              <option value="throttle">throttle</option>
                              <option value="shadow_sandbox">shadow_sandbox</option>
                            </select>
                          </div>
                          <div className="field" style={{ display: 'flex', alignItems: 'flex-end', paddingBottom: 6 }}>
                            <label
                              style={{
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: 7,
                                fontSize: 13,
                                color: 'var(--ink-primary)',
                                cursor: 'pointer',
                                margin: 0,
                              }}
                            >
                              <input
                                type="checkbox"
                                checked={draft.has_tenant_org}
                                onChange={(e) =>
                                  updateDraft({
                                    has_tenant_org: e.target.checked,
                                    tenant_org_hash: e.target.checked ? draft.tenant_org_hash : '',
                                  })
                                }
                              />
                              <span>Require verified tenant identifier (has_tenant_org)</span>
                            </label>
                          </div>
                        </div>

                        <div className="field">
                          <label>Match detector categories (any selected)</label>
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px 14px', paddingTop: 4 }}>
                            {ALL_DETECTOR_CATEGORIES.map((cat) => {
                              const checked = draft.categories_any.includes(cat);
                              return (
                                <label
                                  key={cat}
                                  className="mono"
                                  style={{
                                    display: 'inline-flex',
                                    alignItems: 'center',
                                    gap: 6,
                                    fontSize: 12,
                                    color: checked ? 'var(--plum)' : 'var(--ink-secondary)',
                                    cursor: 'pointer',
                                    margin: 0,
                                  }}
                                >
                                  <input
                                    type="checkbox"
                                    checked={checked}
                                    onChange={() => {
                                      const nextCats = checked
                                        ? draft.categories_any.filter((c) => c !== cat)
                                        : [...draft.categories_any, cat];
                                      updateDraft({ categories_any: nextCats });
                                    }}
                                  />
                                  <span>{cat}</span>
                                </label>
                              );
                            })}
                          </div>
                        </div>
                      </div>
                    ) : null}
                  </div>
                </div>
              )}

              {/* Tenant Authorization & Redacted Outbound Payload Preview */}
              {(() => {
                const selectedConns = connectors.filter((c) => draft.connector_ids.includes(c.id));
                const previewResOwner =
                  draft.resource_owner_tenant.trim() ||
                  dryRun?.matched_alerts?.[0]?.selected_recipient_tenant ||
                  'org_039f…4121';
                const previewActorOrg = draft.tenant_org_hash.trim() || 'org_018e…7c20';
                const authChecks = selectedConns.map((c) => {
                  const list = c.authorized_tenants ?? [];
                  const authorized =
                    draft.target_mode !== 'resource_owner' || list.includes(previewResOwner);
                  return { connector: c, authorized, list };
                });
                const redactedPayload =
                  draft.target_mode === 'resource_owner'
                    ? {
                        event_type: 'oddleaf.alert.v1',
                        service: draft.service === '*' ? 'orders-api' : draft.service,
                        severity: draft.min_severity === 'any' ? 'high' : draft.min_severity,
                        delivery_scope: {
                          mode: 'resource_owner',
                          recipient_tenant: previewResOwner,
                          actor_org_redacted: true,
                        },
                        signals: {
                          resource_owner_tenant: previewResOwner,
                          recipient_tenant: previewResOwner,
                          identity_decision: {
                            principal: { principal_kind: 'human' },
                            tenant_evidence: {
                              resource_owner_tenant: previewResOwner,
                              status: 'present',
                            },
                          },
                        },
                      }
                    : {
                        event_type: 'oddleaf.alert.v1',
                        service: draft.service === '*' ? 'orders-api' : draft.service,
                        severity: draft.min_severity === 'any' ? 'high' : draft.min_severity,
                        delivery_scope: { mode: 'internal_review' },
                        signals: {
                          actor_tenant: previewActorOrg,
                          resource_owner_tenant: previewResOwner,
                        },
                      };

                return (
                  <div className="recessed-box" style={{ marginBottom: 14, fontSize: 12.5 }}>
                    <div className="section-bar" style={{ marginBottom: 8 }}>
                      <strong style={{ color: 'var(--ink-primary)' }}>
                        Tenant selection &amp; redacted payload preview
                      </strong>
                      <span style={{ color: 'var(--ink-muted)' }}>
                        Recipient is never inferred from the actor&apos;s home organization
                      </span>
                    </div>

                    <div className="evidence-list" style={{ marginBottom: 10, gap: 5 }}>
                      <div className="evidence-row">
                        <span className="evidence-label">Selected tenant</span>
                        <span className="mono evidence-val">
                          {draft.target_mode === 'resource_owner'
                            ? `Resource owner (${previewResOwner}) — Actor org (${previewActorOrg}) stripped`
                            : `Internal review — displays both Actor org (${previewActorOrg}) and Resource owner (${previewResOwner})`}
                        </span>
                      </div>
                      <div className="evidence-row">
                        <span className="evidence-label">Destination auth</span>
                        <span className="evidence-val">
                          {authChecks.length === 0 ? (
                            <span style={{ color: 'var(--amber-ink)' }}>
                              No destination selected — alert stays in Internal review
                            </span>
                          ) : (
                            authChecks.map((ac) => (
                              <span
                                key={ac.connector.id}
                                style={{
                                  display: 'inline-block',
                                  marginRight: 12,
                                  color: ac.authorized ? 'var(--green)' : 'var(--coral)',
                                  fontWeight: 500,
                                }}
                              >
                                {ac.connector.name}:{' '}
                                {ac.authorized
                                  ? draft.target_mode === 'resource_owner'
                                    ? `Authorized for ${previewResOwner}`
                                    : 'Authorized (internal review)'
                                  : `Held back · Not authorized for ${previewResOwner}`}
                              </span>
                            ))
                          )}
                        </span>
                      </div>
                    </div>

                    <details>
                      <summary style={{ cursor: 'pointer', fontWeight: 500, color: 'var(--ink-secondary)' }}>
                        Preview redacted outbound payload (JSON)
                      </summary>
                      <pre className="code-dark" style={{ marginTop: 8, maxHeight: 170, borderRadius: 4 }}>
                        {JSON.stringify(redactedPayload, null, 2)}
                      </pre>
                    </details>
                  </div>
                );
              })()}

              {/* Read-only Preview Result + Actions */}
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 12,
                  flexWrap: 'wrap',
                  paddingTop: 12,
                  borderTop: '1px solid var(--border-rule)',
                }}
              >
                <div style={{ fontSize: 13, color: 'var(--ink-secondary)' }}>
                  {dryRunning ? (
                    <span>Evaluating preview…</span>
                  ) : dryRun ? (
                    dryRun.matched_count > 0 && draft.connector_ids.length === 0 ? (
                      <span style={{ color: 'var(--amber-ink)', fontWeight: 500 }}>
                        Conditions match ({dryRun.matched_count} of {dryRun.total_evaluated} recent alerts) · No destination selected
                      </span>
                    ) : (
                      <span>
                        Preview: matches <strong style={{ color: 'var(--ink-primary)' }}>{dryRun.matched_count}</strong> of{' '}
                        {dryRun.total_evaluated} recent alerts
                        {(dryRun.held_back_count ?? 0) > 0
                          ? ` · ${dryRun.held_back_count} held back to internal review`
                          : ''}
                        {' · '}Nothing sent
                      </span>
                    )
                  ) : (
                    <span>Preview only · Nothing sent</span>
                  )}
                </div>

                <div className="btn-row">
                  <button type="button" className="btn btn-sm" onClick={() => void runPreview()} disabled={dryRunning}>
                    Preview
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    disabled={!canWriteTriggers || savingRule || Boolean(yamlError)}
                    onClick={() => void saveRule()}
                  >
                    {savingRule ? 'Saving…' : 'Save rule'}
                  </button>
                </div>
              </div>
            </section>
          ) : null}
        </div>
      ) : null}

      {/* ==================== TAB 2: DESTINATIONS ==================== */}
      {subTab === 'destinations' ? (
        <section aria-label="Alert destinations">
          {lastTestBanner ? (
            <div
              className={`receipt-strip ${lastTestBanner.ok ? 'accepted' : 'failed'}`}
              style={{ marginBottom: 16 }}
            >
              <span>
                Test notification to <strong>{lastTestBanner.name}</strong>:{' '}
                {lastTestBanner.ok
                  ? `Accepted (HTTP ${lastTestBanner.status ?? 200})`
                  : `Failed (${lastTestBanner.error ?? `HTTP ${lastTestBanner.status ?? 'error'}`})`}
              </span>
              <button type="button" className="receipt-strip-btn" onClick={() => setLastTestBanner(null)}>
                Dismiss
              </button>
            </div>
          ) : null}

          <table className="ed-table">
            <thead>
              <tr>
                <th>Destination</th>
                <th>Type</th>
                <th>Endpoint</th>
                <th>Authorized tenants</th>
                <th>Signing</th>
                <th className="right">Deliveries</th>
                <th>Last status</th>
                <th className="right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {connectors.length === 0 ? (
                <tr>
                  <td colSpan={8} style={{ color: 'var(--ink-muted)', padding: '16px 0' }}>
                    No destinations configured yet. Alerts remain in this console until you add a webhook destination.
                  </td>
                </tr>
              ) : (
                connectors.map((c) => (
                  <tr key={c.id}>
                    <td style={{ fontWeight: 500, color: 'var(--ink-primary)' }}>{c.name}</td>
                    <td style={{ color: 'var(--ink-secondary)' }}>{c.kind}</td>
                    <td
                      className="mono"
                      title={c.url}
                      style={{ maxWidth: 240, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: 'var(--ink-secondary)' }}
                    >
                      {c.url}
                    </td>
                    <td className="mono" style={{ fontSize: 12, color: (c.authorized_tenants ?? []).length > 0 ? 'var(--ink-primary)' : 'var(--ink-muted)' }}>
                      {(c.authorized_tenants ?? []).length > 0 ? c.authorized_tenants!.join(', ') : 'Internal only'}
                    </td>
                    <td style={{ color: c.has_secret ? 'var(--green)' : 'var(--ink-muted)' }}>
                      {c.has_secret ? 'HMAC-SHA256' : 'Unsigned'}
                    </td>
                    <td className="num-right">
                      {c.delivery_ok ?? 0} ok
                      {(c.delivery_err ?? 0) > 0 ? ` · ${c.delivery_err} err` : ''}
                    </td>
                    <td className="mono" style={{ color: c.last_status_code && c.last_status_code < 400 ? 'var(--green)' : 'var(--ink-muted)' }}>
                      {c.last_status_code ? `HTTP ${c.last_status_code}` : '—'}
                    </td>
                    <td className="right" style={{ whiteSpace: 'nowrap' }}>
                      <button
                        type="button"
                        className="quiet-action"
                        disabled={!canWriteConnectors || testingId === c.id}
                        onClick={() => void sendTestNotification(c)}
                      >
                        {testingId === c.id ? 'Sending…' : 'Send test'}
                      </button>
                      <button
                        type="button"
                        className="quiet-action"
                        disabled={!canWriteConnectors}
                        aria-label={`Delete ${c.name}`}
                        onClick={() => setDeleteTarget({ kind: 'destination', id: c.id, name: c.name })}
                      >
                        <TrashIcon size={13} />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>

          {hasAny202 ? (
            <p style={{ fontSize: 12.5, color: 'var(--ink-muted)', marginTop: 14 }}>
              HTTP 202 confirms endpoint acceptance only and does not prove downstream actions (such as MFA or token revocation) completed.
            </p>
          ) : null}
        </section>
      ) : null}

      {/* ==================== TAB 3: HISTORY (LIVE VS TEST SEPARATED) ==================== */}
      {subTab === 'history' ? (
        <section aria-label="Delivery history">
          <div className="section-bar" style={{ marginBottom: 14 }}>
            <div className="seg" role="group" aria-label="Filter delivery history">
              <button
                type="button"
                className={historyFilter === 'live' ? 'active' : ''}
                onClick={() => setHistoryFilter('live')}
              >
                Live deliveries ({liveDeliveries.length})
              </button>
              <button
                type="button"
                className={historyFilter === 'test' ? 'active' : ''}
                onClick={() => setHistoryFilter('test')}
              >
                Test deliveries ({testDeliveries.length})
              </button>
            </div>
            <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
              {historyFilter === 'live'
                ? 'Receipts emitted for real alerts'
                : 'Synthetic test notifications triggered manually'}
            </span>
          </div>

          <table className="ed-table">
            <thead>
              <tr>
                <th>Time (UTC)</th>
                <th>Destination</th>
                <th>Rule</th>
                <th>Outcome</th>
                <th className="right">Latency</th>
              </tr>
            </thead>
            <tbody>
              {shownHistory.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ color: 'var(--ink-muted)', padding: '16px 0' }}>
                    {historyFilter === 'live'
                      ? 'No live alert deliveries recorded yet.'
                      : 'No test notifications recorded yet.'}
                  </td>
                </tr>
              ) : (
                shownHistory.map((d) => {
                  const outcome = deliveryOutcomeLabel(d);
                  return (
                    <tr key={d.id}>
                      <td className="mono" style={{ color: 'var(--ink-secondary)', whiteSpace: 'nowrap' }}>
                        {formatUtcTime(d.ts_ms)}
                      </td>
                      <td style={{ fontWeight: 500, color: 'var(--ink-primary)' }}>{d.connector_name}</td>
                      <td style={{ color: 'var(--ink-secondary)' }}>
                        {d.trigger_name ?? (isTestDelivery(d) ? 'Manual test' : '—')}
                      </td>
                      <td style={{ color: outcome.color, fontWeight: 500 }}>{outcome.text}</td>
                      <td className="num-right-mono" style={{ color: 'var(--ink-muted)' }}>
                        {typeof d.latency_ms === 'number' ? `${Math.round(d.latency_ms)} ms` : '—'}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>

          {hasAny202 ? (
            <p style={{ fontSize: 12.5, color: 'var(--ink-muted)', marginTop: 14 }}>
              HTTP 202 confirms endpoint acceptance only and does not prove downstream actions (such as MFA or token revocation) completed.
            </p>
          ) : null}
        </section>
      ) : null}

      {/* Add Destination Side Drawer */}
      {drawerOpen ? (
        <div className="backdrop" onClick={() => setDrawerOpen(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Add destination">
            <div className="card-head">
              <div style={{ fontWeight: 600, fontSize: 15 }}>Add destination</div>
              <button type="button" className="icon-btn" onClick={() => setDrawerOpen(false)} aria-label="Close">
                <CloseIcon />
              </button>
            </div>
            <form onSubmit={(e) => void saveDestination(e)} style={{ padding: 20, flex: 1, overflowY: 'auto' }}>
              <div className="form-stack">
                <div className="field">
                  <label htmlFor="dest-name">Name</label>
                  <input
                    id="dest-name"
                    className="input"
                    required
                    placeholder="e.g. Security Webhook"
                    value={destName}
                    onChange={(e) => setDestName(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="dest-kind">Type</label>
                  <select id="dest-kind" value={destKind} onChange={(e) => setDestKind(e.target.value as ConnectorKind)}>
                    <option value="webhook">Webhook (HMAC-SHA256)</option>
                    <option value="slack">Slack Incoming Webhook</option>
                    <option value="pagerduty">PagerDuty Events</option>
                    <option value="ndjson">NDJSON Stream</option>
                  </select>
                </div>
                <div className="field">
                  <label htmlFor="dest-url">Endpoint URL</label>
                  <input
                    id="dest-url"
                    className={`input ${destUrlErr ? 'invalid' : ''}`}
                    required
                    placeholder="https://internal.example/hooks/oddleaf"
                    value={destUrl}
                    onChange={(e) => setDestUrl(e.target.value)}
                  />
                  {destUrlErr ? <div className="field-error">{destUrlErr}</div> : null}
                </div>
                <div className="field">
                  <label htmlFor="dest-tenants">Authorized resource-owner tenants (comma-separated, optional)</label>
                  <input
                    id="dest-tenants"
                    className="input"
                    placeholder="Leave blank for internal review only"
                    value={destAuthTenants}
                    onChange={(e) => setDestAuthTenants(e.target.value)}
                  />
                  <div className="field-hint">
                    Rechecked at send and retry. External resource-owner delivery is blocked unless the affected tenant is listed here.
                  </div>
                </div>
                <div className="field">
                  <label htmlFor="dest-secret">HMAC signing secret (recommended)</label>
                  <input
                    id="dest-secret"
                    type="password"
                    className="input"
                    placeholder="Optional shared secret"
                    value={destSecret}
                    onChange={(e) => setDestSecret(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="dest-timeout">Timeout (ms)</label>
                  <input
                    id="dest-timeout"
                    className="input"
                    type="number"
                    min={500}
                    max={15000}
                    value={destTimeout}
                    onChange={(e) => setDestTimeout(e.target.value)}
                  />
                </div>
                <div className="btn-row" style={{ justifyContent: 'flex-end', marginTop: 8 }}>
                  <button type="button" className="btn" onClick={() => setDrawerOpen(false)}>
                    Cancel
                  </button>
                  <button type="submit" className="btn btn-primary" disabled={savingDest}>
                    {savingDest ? 'Saving…' : 'Save destination'}
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      ) : null}

      {/* Confirm Delete Modal */}
      {deleteTarget ? (
        <div className="backdrop center" onClick={() => setDeleteTarget(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Confirm deletion">
            <div className="card-head">
              <div style={{ fontWeight: 600 }}>Delete {deleteTarget.kind}</div>
              <button type="button" className="icon-btn" onClick={() => setDeleteTarget(null)} aria-label="Close">
                <CloseIcon />
              </button>
            </div>
            <div style={{ padding: 18 }}>
              <p style={{ fontSize: 13.5, color: 'var(--ink-secondary)', marginBottom: 18 }}>
                Remove <strong style={{ color: 'var(--ink-primary)' }}>{deleteTarget.name}</strong>? This change is recorded in the audit log.
              </p>
              <div className="btn-row" style={{ justifyContent: 'flex-end' }}>
                <button type="button" className="btn btn-sm" onClick={() => setDeleteTarget(null)}>
                  Cancel
                </button>
                <button type="button" className="btn btn-sm btn-crit" onClick={() => void confirmDelete()}>
                  Delete
                </button>
              </div>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
};
