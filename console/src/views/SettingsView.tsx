import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { apiGet, apiPost, apiPut } from '../lib/api';
import type {
  AbacRule,
  AllowedStaffContext,
  AuditEntry,
  AuditListResponse,
  AuditVerifyResponse,
  CalibrationMap,
  IdentityRangeKey,
  IdentitySourceRecord,
  IdentitySourcesListResponse,
  IdentityStaffRule,
  MeResponse,
  PolicyEvaluateResponse,
  PolicyRbacState,
  ThemeMode,
} from '../lib/types';
import { formatEffectBadges, formatUtcTime, safeText } from '../lib/format';
import { ArrowRightIcon, ChevronDownIcon, ChevronRightIcon, CloseIcon, RefreshIcon, TrashIcon } from '../components/Icons';
import { IdentitySourcesView } from './IdentitySourcesView';

export type SettingsTab = 'expected' | 'identity' | 'access' | 'diagnostics' | 'audit';

interface SettingsViewProps {
  me: MeResponse | null;
  calibration: CalibrationMap;
  liveAudit: AuditEntry[];
  theme: ThemeMode;
  initialTab?: SettingsTab;
  initialIdentitySourceId?: string | null;
  initialIdentityService?: string | null;
  initialIdentityRange?: IdentityRangeKey;
  returnContext?: { label: string; onBack: () => void } | null;
  onViewAffectedRequests?: (opts: { service?: string; fromMs?: number; untilMs?: number }) => void;
  onOpenTrace?: (opts: { service: string; actorId: string; eventId?: string | null; anchorTsMs?: number }) => void;
  onRefreshCalibration: () => void;
  onToast: (msg: string) => void;
}

const CONSOLE_PERMS: Array<{ label: string; viewer: boolean; responder: boolean; admin: boolean }> = [
  { label: 'View Overview, Alerts, Identities, Coverage, Identity summaries & Audit log', viewer: true, responder: true, admin: true },
  { label: 'Preview delivery rules & inspect per-event identity explanations', viewer: false, responder: true, admin: true },
  { label: 'Record alert reviews (Confirm threat / Expected behavior / False alarm)', viewer: false, responder: true, admin: true },
  { label: 'Manage alert destinations, send test notifications & edit delivery rules', viewer: false, responder: false, admin: true },
  { label: 'Configure, test, apply, disable, or roll back Identity sources', viewer: false, responder: false, admin: true },
  { label: 'Edit Expected behavior (configured networks & source-bound staff rules)', viewer: false, responder: false, admin: true },
];

const CONTEXT_LABELS: Record<AllowedStaffContext, string> = {
  office_only: 'Office CIDR only',
  familiar_client: 'Familiar client or office',
  any_authenticated: 'Any confirmed auth',
};

export const SettingsView: React.FC<SettingsViewProps> = ({
  me,
  calibration,
  liveAudit,
  initialTab,
  initialIdentitySourceId,
  initialIdentityService,
  initialIdentityRange,
  returnContext,
  onViewAffectedRequests,
  onOpenTrace,
  onRefreshCalibration,
  onToast,
}) => {
  const [subTab, setSubTab] = useState<SettingsTab>(initialTab ?? 'expected');
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [policy, setPolicy] = useState<PolicyRbacState | null>(null);
  const [identitySources, setIdentitySources] = useState<IdentitySourceRecord[]>([]);
  const [saving, setSaving] = useState(false);

  // Focused contextual help disclosure (replaces 3-card explainer wall)
  const [helpOpen, setHelpOpen] = useState(false);

  // Add/Edit network inline editor with "Do many accounts use this IP?" + live effect preview
  const [netEditorOpen, setNetEditorOpen] = useState(false);
  const [netAddress, setNetAddress] = useState('');
  const [netManyAccounts, setNetManyAccounts] = useState<'yes' | 'no'>('yes');
  const [netPreviewRole, setNetPreviewRole] = useState('support');
  const [netPreviewRoute, setNetPreviewRoute] = useState('/api/records');
  const [netPreviewRes, setNetPreviewRes] = useState<PolicyEvaluateResponse | null>(null);

  // Source-bound IdentityStaffRule inline editor (replaces unscoped free-text role input!)
  const [ruleEditorOpen, setRuleEditorOpen] = useState(false);
  const [ruleName, setRuleName] = useState('');
  const [ruleSourceId, setRuleSourceId] = useState('');
  const [ruleService, setRuleService] = useState('');
  const [ruleNamespace, setRuleNamespace] = useState('');
  const [ruleRole, setRuleRole] = useState('support');
  const [ruleContext, setRuleContext] = useState<AllowedStaffContext>('familiar_client');
  const [ruleRequireAuth, setRuleRequireAuth] = useState(true);
  const [ruleEnabled, setRuleEnabled] = useState(false);

  useEffect(() => {
    if (initialTab) setSubTab(initialTab);
  }, [initialTab]);

  // Audit state
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [chainStatus, setChainStatus] = useState<AuditVerifyResponse | null>(null);
  const [verifying, setVerifying] = useState(false);

  // Diagnostics service picker
  const serviceNames = useMemo(() => Object.keys(calibration).sort(), [calibration]);
  const [diagSvc, setDiagSvc] = useState('');
  const selectedSvc = diagSvc && calibration[diagSvc] ? diagSvc : serviceNames[0] ?? '';
  const activeCal = selectedSvc ? calibration[selectedSvc] : null;

  const canWrite = me?.permissions?.policy_write ?? true;
  const isFileManaged = me?.auth_mode === 'file-managed';
  const mutationsDisabled = !canWrite || isFileManaged;

  const loadSettings = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [polRes, audRes, verRes, idRes] = await Promise.all([
        apiGet<PolicyRbacState>('/v1/policy/rbac'),
        apiGet<AuditListResponse>('/v1/audit?limit=200'),
        apiGet<AuditVerifyResponse>('/v1/audit/verify'),
        apiGet<IdentitySourcesListResponse>('/v1/identity/sources').catch(() => ({ sources: [], count: 0 })),
      ]);
      setPolicy(polRes);
      setAuditEntries(audRes.entries ?? []);
      setChainStatus(verRes);
      setIdentitySources(idRes.sources ?? []);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to load settings';
      setLoadError(msg);
      onToast(`Failed to load settings: ${msg}`);
    } finally {
      setLoading(false);
    }
  }, [onToast]);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  useEffect(() => {
    if (liveAudit.length === 0) return;
    const newest = liveAudit[0];
    setAuditEntries((prev) => (prev.some((e) => e.seq === newest.seq) ? prev : [newest, ...prev].slice(0, 500)));
  }, [liveAudit]);

  // Live service effect preview when editing a network entry
  useEffect(() => {
    if (!netEditorOpen) return;
    const ipCandidate = netAddress.trim().split('/')[0] || '10.50.14.22';
    const t = window.setTimeout(async () => {
      try {
        const res = await apiPost<PolicyEvaluateResponse>('/v1/policy/rbac/evaluate', {
          jwt_role: netPreviewRole.trim(),
          client_ip: ipCandidate,
          route_template: netPreviewRoute.trim(),
          cadence_rpm: 12,
        });
        setNetPreviewRes(res);
      } catch {
        setNetPreviewRes(null);
      }
    }, 220);
    return () => window.clearTimeout(t);
  }, [netEditorOpen, netAddress, netPreviewRole, netPreviewRoute, policy]);

  const persistPolicy = async (patch: Partial<PolicyRbacState>, successMsg: string) => {
    if (!policy || mutationsDisabled) return;
    setSaving(true);
    const rawMode = patch.mode ?? policy.mode;
    const normalizedMode: 'observe' | 'enforce' | undefined =
      rawMode === 'observe' ? 'observe' : rawMode === 'active' || rawMode === 'enforce' ? 'enforce' : undefined;
    try {
      const updated = await apiPut<PolicyRbacState>('/v1/policy/rbac', {
        ...(normalizedMode ? { mode: normalizedMode } : {}),
        trusted_cidrs: patch.trusted_cidrs ?? policy.trusted_cidrs,
        known_nat_ips: patch.known_nat_ips ?? policy.known_nat_ips,
        staff_roles: patch.staff_roles ?? policy.staff_roles,
        identity_staff_rules: patch.identity_staff_rules ?? policy.identity_staff_rules ?? [],
        abac_rules: patch.abac_rules ?? policy.abac_rules,
      });
      setPolicy(updated);
      onToast(successMsg);
    } catch (err) {
      onToast(`Save failed: ${err instanceof Error ? err.message : 'error'}`);
    } finally {
      setSaving(false);
    }
  };

  const addNetworkEntry = async (e: React.FormEvent) => {
    e.preventDefault();
    const val = netAddress.trim();
    if (!val || !policy) return;
    if (netManyAccounts === 'yes') {
      const nextNat = Array.from(new Set([...(policy.known_nat_ips ?? []), val]));
      await persistPolicy({ known_nat_ips: nextNat }, `Added shared network ${val}.`);
    } else {
      const nextCidrs = Array.from(new Set([...(policy.trusted_cidrs ?? []), val]));
      await persistPolicy({ trusted_cidrs: nextCidrs }, `Added office location ${val}.`);
    }
    setNetAddress('');
    setNetEditorOpen(false);
  };

  const removeNetworkEntry = async (kind: 'nat' | 'cidr', value: string) => {
    if (!policy) return;
    if (kind === 'nat') {
      await persistPolicy(
        { known_nat_ips: (policy.known_nat_ips ?? []).filter((x) => x !== value) },
        `Removed shared network ${value}.`
      );
    } else {
      await persistPolicy(
        { trusted_cidrs: (policy.trusted_cidrs ?? []).filter((x) => x !== value) },
        `Removed office location ${value}.`
      );
    }
  };

  const openStaffRuleEditor = (presetService?: string) => {
    const firstSrc =
      (presetService
        ? identitySources.find((s) => (s.services ?? []).includes(presetService))
        : null) ?? identitySources[0];
    const svc = presetService || firstSrc?.services?.[0] || serviceNames[0] || 'orders-api';
    const firstRoleMap = firstSrc?.config?.mapping?.roles?.[0];
    const ns = firstRoleMap?.namespace || svc;
    const roleVal = Object.values(firstRoleMap?.allow ?? {})[0] || 'support';
    setRuleSourceId(firstSrc?.id || '');
    setRuleService(svc);
    setRuleNamespace(ns);
    setRuleRole(roleVal);
    setRuleName(`${svc}-${roleVal}`);
    setRuleContext('familiar_client');
    setRuleRequireAuth(true);
    setRuleEnabled(false);
    setRuleEditorOpen(true);
  };

  const addIdentityStaffRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!policy || mutationsDisabled) return;
    const sid = ruleSourceId.trim();
    const svc = ruleService.trim();
    const ns = ruleNamespace.trim();
    const roleVal = ruleRole.trim().toLowerCase();
    if (!sid || !svc || !ns || !roleVal) {
      onToast('Source, service, namespace, and exact role are all required.');
      return;
    }
    const nextRule: IdentityStaffRule = {
      id: `staff-${Date.now().toString(36)}`,
      name: ruleName.trim() || `${svc}/${ns}:${roleVal}`,
      source_id: sid,
      service: svc,
      namespace: ns,
      role: roleVal,
      allowed_context: ruleContext,
      require_auth_confirmed: ruleRequireAuth,
      enabled: ruleEnabled,
    };
    const nextRules = [...(policy.identity_staff_rules ?? []), nextRule];
    await persistPolicy(
      { identity_staff_rules: nextRules },
      `Saved source-bound rule "${nextRule.name}"${nextRule.enabled ? '' : ' (disabled by default)'}.`
    );
    setRuleEditorOpen(false);
  };

  const toggleStaffRuleEnabled = async (rule: IdentityStaffRule) => {
    if (!policy || mutationsDisabled) return;
    const nextRules = (policy.identity_staff_rules ?? []).map((r) =>
      r.id === rule.id ? { ...r, enabled: !r.enabled } : r
    );
    await persistPolicy(
      { identity_staff_rules: nextRules },
      `${!rule.enabled ? 'Enabled' : 'Disabled'} staff rule "${rule.name}".`
    );
  };

  const removeStaffRule = async (ruleId: string, name: string) => {
    if (!policy || mutationsDisabled) return;
    await persistPolicy(
      { identity_staff_rules: (policy.identity_staff_rules ?? []).filter((r) => r.id !== ruleId) },
      `Removed staff rule "${name}".`
    );
  };

  const removeLegacyStaffRole = async (role: string) => {
    if (!policy) return;
    await persistPolicy(
      { staff_roles: (policy.staff_roles ?? []).filter((r) => r !== role) },
      `Removed legacy unscoped role "${role}".`
    );
  };

  const selectedRuleSourceObj = useMemo(
    () => identitySources.find((s) => s.id === ruleSourceId) ?? null,
    [identitySources, ruleSourceId]
  );

  const policyIsObserve = (policy?.mode ?? 'observe') === 'observe';

  // Live explanation of why the drafted IdentityStaffRule applies or stays off
  const staffRulePreview = useMemo(() => {
    const reasonsOff: string[] = [];
    if (policyIsObserve) {
      reasonsOff.push('Deployment policy is in Observe only mode (all staff exceptions stay off).');
    }
    if (!ruleEnabled) {
      reasonsOff.push('This rule is currently unchecked (disabled by default).');
    }
    if (!ruleSourceId.trim()) {
      reasonsOff.push('No identity source is bound to this rule.');
    } else if (selectedRuleSourceObj) {
      if (!selectedRuleSourceObj.enabled || selectedRuleSourceObj.mode === 'disabled') {
        reasonsOff.push(`Bound source "${selectedRuleSourceObj.name}" is disabled.`);
      } else if (selectedRuleSourceObj.mode === 'observe') {
        reasonsOff.push(`Bound source "${selectedRuleSourceObj.name}" is in observe mode.`);
      } else if (selectedRuleSourceObj.source_kind === 'oidc_jwt' && ruleRequireAuth) {
        reasonsOff.push(
          `Bound source "${selectedRuleSourceObj.name}" is token-only — stays off while "Require confirmed authentication" is enabled unless gateway/app confirms the principal.`
        );
      }
    }
    if (ruleContext === 'office_only' && (policy?.trusted_cidrs?.length ?? 0) === 0) {
      reasonsOff.push('Context is Office CIDR only, but no Office CIDR ranges are configured above.');
    }
    const applies = reasonsOff.length === 0;
    return {
      applies,
      reasonsOff,
      summary: applies
        ? `Applies only to exact role "${ruleRole.trim().toLowerCase() || 'role'}" in namespace "${ruleNamespace.trim() || 'ns'}" from source "${ruleSourceId}" on ${ruleService || 'service'} (${CONTEXT_LABELS[ruleContext]}). Bulk exports, writes, and novel-context misuse remain monitored.`
        : reasonsOff[0],
    };
  }, [
    policy?.trusted_cidrs?.length,
    policyIsObserve,
    ruleContext,
    ruleEnabled,
    ruleNamespace,
    ruleRequireAuth,
    ruleRole,
    ruleService,
    ruleSourceId,
    selectedRuleSourceObj,
  ]);

  const toggleAbacRule = async (rule: AbacRule) => {
    if (!policy || mutationsDisabled) return;
    const nextRules = (policy.abac_rules ?? []).map((r) =>
      r.id === rule.id ? { ...r, enabled: !r.enabled } : r
    );
    await persistPolicy({ abac_rules: nextRules }, `Updated rule "${rule.name ?? rule.id}".`);
  };

  const verifyAuditChain = async () => {
    setVerifying(true);
    try {
      const res = await apiGet<AuditVerifyResponse>('/v1/audit/verify');
      setChainStatus(res);
      onToast(res.valid ? `Audit chain intact (${res.count} entries).` : `Chain mismatch at seq #${res.broken_seq}.`);
    } catch (err) {
      onToast(`Verification failed: ${err instanceof Error ? err.message : 'error'}`);
    } finally {
      setVerifying(false);
    }
  };

  const configuredNetworks = useMemo(() => {
    const rows: Array<{ address: string; kind: 'nat' | 'cidr'; label: string; effect: string }> = [];
    for (const ip of policy?.known_nat_ips ?? []) {
      rows.push({
        address: ip,
        kind: 'nat',
        label: 'Shared network (NAT)',
        effect: 'Reduces co-location clustering across coworkers behind one IP',
      });
    }
    for (const cidr of policy?.trusted_cidrs ?? []) {
      rows.push({
        address: cidr,
        kind: 'cidr',
        label: 'Office location (CIDR)',
        effect: 'Treats corporate range as familiar sign-in context',
      });
    }
    return rows;
  }, [policy]);

  return (
    <div className="view-enter">
      {/* Editorial Header */}
      <div className="decision-head" style={{ marginBottom: 18 }}>
        <h1 className="decision-title">Settings</h1>
        <button
          type="button"
          className="icon-btn"
          onClick={() => {
            void loadSettings();
            onRefreshCalibration();
          }}
          aria-label="Refresh settings"
        >
          <RefreshIcon size={14} />
        </button>
      </div>

      {/* Hairline Sub-Tabs (Identity sources adjacent to Expected behavior; Console access separate) */}
      <div className="ed-tabs" role="tablist" aria-label="Settings sections">
        <button
          type="button"
          role="tab"
          aria-selected={subTab === 'expected'}
          className={`ed-tab ${subTab === 'expected' ? 'active' : ''}`}
          onClick={() => setSubTab('expected')}
        >
          Expected behavior
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === 'identity'}
          className={`ed-tab ${subTab === 'identity' ? 'active' : ''}`}
          onClick={() => setSubTab('identity')}
        >
          <span>Identity sources</span>
          {identitySources.length > 0 ? <span className="nav-count-text">{identitySources.length}</span> : null}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === 'access'}
          className={`ed-tab ${subTab === 'access' ? 'active' : ''}`}
          onClick={() => setSubTab('access')}
        >
          Console access
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === 'diagnostics'}
          className={`ed-tab ${subTab === 'diagnostics' ? 'active' : ''}`}
          onClick={() => setSubTab('diagnostics')}
        >
          Diagnostics
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === 'audit'}
          className={`ed-tab ${subTab === 'audit' ? 'active' : ''}`}
          onClick={() => setSubTab('audit')}
        >
          <span>Audit log</span>
          <span className="nav-count-text">{auditEntries.length}</span>
        </button>
      </div>

      {/* ==================== TAB 1.5: IDENTITY SOURCES ==================== */}
      {subTab === 'identity' ? (
        <IdentitySourcesView
          me={me}
          calibration={calibration}
          initialSourceId={initialIdentitySourceId}
          initialService={initialIdentityService}
          initialRange={initialIdentityRange}
          returnContext={returnContext}
          onViewAffectedRequests={(opts) => onViewAffectedRequests?.(opts)}
          onOpenExpectedBehavior={(svc) => {
            setSubTab('expected');
            void loadSettings();
            if (svc && !mutationsDisabled) {
              openStaffRuleEditor(svc);
            }
          }}
          onOpenTrace={onOpenTrace}
          onToast={onToast}
        />
      ) : null}

      {loadError ? (
        <div className="error-banner" role="alert" style={{ marginBottom: 18 }}>
          <span>{loadError}</span>
          <button type="button" className="btn btn-sm btn-crit" onClick={() => void loadSettings()}>
            Retry
          </button>
        </div>
      ) : null}

      {/* ==================== TAB 1: EXPECTED BEHAVIOR ==================== */}
      {subTab === 'expected' ? (
        loading && !policy ? (
          <div style={{ padding: '14px 0' }}>
            <div className="skel" style={{ height: 16, width: '65%', marginBottom: 10 }} />
            <div className="skel" style={{ height: 16, width: '80%' }} />
          </div>
        ) : (
          <div>
            {mutationsDisabled ? (
              <p style={{ fontSize: 13, color: 'var(--ink-muted)', marginBottom: 16 }}>
                {isFileManaged
                  ? 'Managed by configuration file — edit your YAML policy file to change these entries.'
                  : 'Read-only access — admin role is required to edit Expected behavior settings.'}
              </p>
            ) : null}

            {/* 1. Configured Networks FIRST */}
            <section aria-label="Configured networks" style={{ marginBottom: 32 }}>
              <div className="section-bar">
                <div style={{ display: 'inline-flex', alignItems: 'center', gap: 14 }}>
                  <h2 className="section-h">Configured networks</h2>
                  <button
                    type="button"
                    className="quiet-action"
                    style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}
                    aria-expanded={helpOpen}
                    onClick={() => setHelpOpen((v) => !v)}
                  >
                    {helpOpen ? <ChevronDownIcon size={12} /> : <ChevronRightIcon size={12} />}
                    <span>How this affects detection</span>
                  </button>
                </div>

                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={mutationsDisabled}
                  onClick={() => setNetEditorOpen((v) => !v)}
                >
                  Add network
                </button>
              </div>

              {helpOpen ? (
                <div className="ed-inline-panel" style={{ marginTop: 8, marginBottom: 16, fontSize: 13, color: 'var(--ink-secondary)' }}>
                  <div style={{ marginBottom: 6 }}>
                    <strong style={{ color: 'var(--ink-primary)' }}>Shared networks (NAT):</strong> Reduces false co-location alerts when multiple coworkers share one egress IP. Per-account anomalies, bulk exports, and cross-tenant scraping remain monitored.
                  </div>
                  <div style={{ marginBottom: 6 }}>
                    <strong style={{ color: 'var(--ink-primary)' }}>Office locations (CIDR):</strong> Treats corporate VPN ranges as familiar network context. Unusual exports and tokens used outside the office remain monitored.
                  </div>
                  <div>
                    <strong style={{ color: 'var(--ink-primary)' }}>Source-bound staff rules:</strong> Applies verified per-event role evidence from an authenticated identity source to human-cadence triage. Unverified claims, bulk exports, writes, and novel-context misuse remain monitored.
                  </div>
                </div>
              ) : null}

              {/* Add Shared Network Inline Editor with "Do many accounts use this IP?" + Live Effect Preview */}
              {netEditorOpen ? (
                <form className="ed-inline-panel" onSubmit={(e) => void addNetworkEntry(e)}>
                  <div className="section-bar" style={{ marginBottom: 12 }}>
                    <h3 style={{ fontSize: 14.5, fontWeight: 600 }}>Add network</h3>
                    <button type="button" className="icon-btn" onClick={() => setNetEditorOpen(false)} aria-label="Close">
                      <CloseIcon />
                    </button>
                  </div>

                  <div className="form-stack">
                    <div className="form-pair">
                      <div className="field">
                        <label htmlFor="net-addr">IP address or CIDR range</label>
                        <input
                          id="net-addr"
                          className="input"
                          required
                          placeholder="e.g. 203.0.113.10 or 10.50.0.0/16"
                          value={netAddress}
                          onChange={(e) => setNetAddress(e.target.value)}
                        />
                      </div>

                      <div className="field">
                        <label>Do many accounts use this IP?</label>
                        <div className="seg" style={{ marginTop: 2 }}>
                          <button
                            type="button"
                            className={netManyAccounts === 'yes' ? 'active' : ''}
                            onClick={() => setNetManyAccounts('yes')}
                          >
                            Yes · Shared NAT
                          </button>
                          <button
                            type="button"
                            className={netManyAccounts === 'no' ? 'active' : ''}
                            onClick={() => setNetManyAccounts('no')}
                          >
                            No · Office CIDR
                          </button>
                        </div>
                      </div>
                    </div>

                    {/* Live Service Effect Preview */}
                    <div style={{ paddingTop: 10, borderTop: '1px solid var(--border-subtle)', fontSize: 13 }}>
                      <div style={{ fontWeight: 600, color: 'var(--ink-primary)', marginBottom: 6 }}>
                        Live effect preview
                      </div>
                      <div className="form-pair" style={{ marginBottom: 8 }}>
                        <div className="field">
                          <label htmlFor="prev-role">Test role</label>
                          <input
                            id="prev-role"
                            className="input"
                            value={netPreviewRole}
                            onChange={(e) => setNetPreviewRole(e.target.value)}
                          />
                        </div>
                        <div className="field">
                          <label htmlFor="prev-route">Test route</label>
                          <input
                            id="prev-route"
                            className="input"
                            value={netPreviewRoute}
                            onChange={(e) => setNetPreviewRoute(e.target.value)}
                          />
                        </div>
                      </div>
                      <div style={{ color: 'var(--ink-secondary)' }}>
                        <span>
                          Proposed change:{' '}
                          {netManyAccounts === 'yes'
                            ? 'Treats this IP as shared NAT (weaker cross-account clustering).'
                            : 'Treats this CIDR as an expected office range.'}
                        </span>{' '}
                        {netPreviewRes ? (
                          <span>
                            Current policy evaluation:{' '}
                            <strong style={{ color: 'var(--ink-primary)' }}>
                              {formatEffectBadges(netPreviewRes.effect, netPreviewRes.effect_summary)
                                .map((b) => b.label)
                                .join(', ')}
                            </strong>
                            .
                          </span>
                        ) : null}{' '}
                        <span style={{ color: 'var(--ink-muted)' }}>
                          Still monitored: bulk data exports, unauthorized writes, and stolen tokens used outside trusted ranges.
                        </span>
                      </div>
                    </div>

                    <div className="btn-row" style={{ justifyContent: 'flex-end' }}>
                      <button type="button" className="btn btn-sm" onClick={() => setNetEditorOpen(false)}>
                        Cancel
                      </button>
                      <button type="submit" className="btn btn-sm btn-primary" disabled={saving}>
                        {saving ? 'Saving…' : 'Save network'}
                      </button>
                    </div>
                  </div>
                </form>
              ) : null}

              <table className="ed-table">
                <thead>
                  <tr>
                    <th>Address</th>
                    <th>Type</th>
                    <th>Detection effect</th>
                    <th className="right">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {configuredNetworks.length === 0 ? (
                    <tr>
                      <td colSpan={4} style={{ color: 'var(--ink-muted)', padding: '14px 0' }}>
                        No shared networks or office locations configured yet.
                      </td>
                    </tr>
                  ) : (
                    configuredNetworks.map((n) => (
                      <tr key={`${n.kind}:${n.address}`}>
                        <td className="mono" style={{ color: 'var(--ink-primary)', fontWeight: 500 }}>
                          {n.address}
                        </td>
                        <td style={{ color: 'var(--ink-secondary)' }}>{n.label}</td>
                        <td style={{ color: 'var(--ink-secondary)' }}>{n.effect}</td>
                        <td className="right">
                          <button
                            type="button"
                            className="quiet-action"
                            disabled={mutationsDisabled || saving}
                            aria-label={`Remove ${n.address}`}
                            onClick={() => void removeNetworkEntry(n.kind, n.address)}
                          >
                            <TrashIcon size={13} />
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </section>

            {/* 2. Source-Bound Staff Rules (Replaces Unscoped Free-Text Role Input!) */}
            <section aria-label="Source-bound staff rules">
              <div className="section-bar" style={{ flexWrap: 'wrap' }}>
                <div>
                  <h2 className="section-h">Source-bound staff rules</h2>
                  <p style={{ fontSize: 12.5, color: 'var(--ink-muted)', marginTop: 2 }}>
                    Bind each role to an authenticated identity source, service, namespace, and allowed context. Policy defaults to observation only.
                  </p>
                </div>
                <div className="btn-row">
                  <div className="seg" role="group" aria-label="Staff policy evaluation mode">
                    <button
                      type="button"
                      disabled={mutationsDisabled || saving}
                      className={policyIsObserve ? 'active' : ''}
                      onClick={() => void persistPolicy({ mode: 'observe' }, 'Switched staff policy to Observe only.')}
                    >
                      Observe only
                    </button>
                    <button
                      type="button"
                      disabled={mutationsDisabled || saving}
                      className={!policyIsObserve ? 'active' : ''}
                      onClick={() =>
                        void persistPolicy(
                          { mode: 'enforce' },
                          'Enabled evaluation of active source-bound staff rules.'
                        )
                      }
                    >
                      Apply enabled rules
                    </button>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={mutationsDisabled}
                    onClick={() => (ruleEditorOpen ? setRuleEditorOpen(false) : openStaffRuleEditor())}
                  >
                    Add staff rule
                  </button>
                </div>
              </div>

              {policyIsObserve ? (
                <div className="recessed-box" style={{ fontSize: 12.5, color: 'var(--ink-secondary)', marginBottom: 14 }}>
                  <strong>Observe only:</strong> Verified role evidence is recorded on each request without adjusting alert scores until you switch to &ldquo;Apply enabled rules&rdquo; and enable a scoped rule below.
                </div>
              ) : null}

              {ruleEditorOpen ? (
                <form className="ed-inline-panel" onSubmit={(e) => void addIdentityStaffRule(e)}>
                  <div className="section-bar" style={{ marginBottom: 12 }}>
                    <h3 style={{ fontSize: 14.5, fontWeight: 600 }}>Add source-bound staff rule</h3>
                    <button type="button" className="icon-btn" onClick={() => setRuleEditorOpen(false)} aria-label="Close">
                      <CloseIcon />
                    </button>
                  </div>

                  <div className="form-stack">
                    <div className="form-pair">
                      <div className="field">
                        <label htmlFor="sr-source">Identity source</label>
                        {identitySources.length > 0 ? (
                          <select
                            id="sr-source"
                            value={ruleSourceId}
                            onChange={(e) => {
                              const sid = e.target.value;
                              setRuleSourceId(sid);
                              const src = identitySources.find((s) => s.id === sid);
                              if (src?.services?.[0]) setRuleService(src.services[0]);
                              const firstMap = src?.config?.mapping?.roles?.[0];
                              if (firstMap?.namespace) setRuleNamespace(firstMap.namespace);
                            }}
                          >
                            {identitySources.map((s) => (
                              <option key={s.id} value={s.id}>
                                {s.name} ({s.source_kind} · {s.mode})
                              </option>
                            ))}
                          </select>
                        ) : (
                          <input
                            id="sr-source"
                            className="input"
                            required
                            placeholder="e.g. orders-edge"
                            value={ruleSourceId}
                            onChange={(e) => setRuleSourceId(e.target.value)}
                          />
                        )}
                      </div>

                      <div className="field">
                        <label htmlFor="sr-service">Service</label>
                        <input
                          id="sr-service"
                          className="input"
                          required
                          placeholder="e.g. orders-api"
                          value={ruleService}
                          onChange={(e) => setRuleService(e.target.value)}
                        />
                      </div>
                    </div>

                    <div className="form-pair">
                      <div className="field">
                        <label htmlFor="sr-ns">Role namespace (client vs realm)</label>
                        <input
                          id="sr-ns"
                          className="input"
                          required
                          placeholder="e.g. orders-api (or realm)"
                          value={ruleNamespace}
                          onChange={(e) => setRuleNamespace(e.target.value)}
                        />
                      </div>

                      <div className="field">
                        <label htmlFor="sr-role">Exact mapped role</label>
                        <input
                          id="sr-role"
                          className="input"
                          required
                          placeholder="e.g. support"
                          value={ruleRole}
                          onChange={(e) => setRuleRole(e.target.value)}
                        />
                      </div>
                    </div>

                    <div className="form-pair">
                      <div className="field">
                        <label htmlFor="sr-ctx">Allowed context</label>
                        <select
                          id="sr-ctx"
                          value={ruleContext}
                          onChange={(e) => setRuleContext(e.target.value as AllowedStaffContext)}
                        >
                          <option value="office_only">Office CIDR only (office_only)</option>
                          <option value="familiar_client">Familiar client or office (familiar_client)</option>
                          <option value="any_authenticated">Any confirmed authentication (any_authenticated)</option>
                        </select>
                      </div>

                      <div className="field">
                        <label htmlFor="sr-name">Rule label</label>
                        <input
                          id="sr-name"
                          className="input"
                          placeholder="e.g. orders-api support triage"
                          value={ruleName}
                          onChange={(e) => setRuleName(e.target.value)}
                        />
                      </div>
                    </div>

                    <div style={{ display: 'flex', gap: 18, flexWrap: 'wrap', fontSize: 13 }}>
                      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 7, cursor: 'pointer' }}>
                        <input
                          type="checkbox"
                          checked={ruleRequireAuth}
                          onChange={(e) => setRuleRequireAuth(e.target.checked)}
                        />
                        <span>Require confirmed application/gateway authentication</span>
                      </label>
                      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 7, cursor: 'pointer' }}>
                        <input
                          type="checkbox"
                          checked={ruleEnabled}
                          onChange={(e) => setRuleEnabled(e.target.checked)}
                        />
                        <span>Enable this rule</span>
                      </label>
                    </div>

                    {/* Live Preview: Why this rule applies or stays off */}
                    <div
                      className="recessed-box"
                      style={{
                        borderColor: staffRulePreview.applies ? 'var(--green-border)' : 'var(--amber-border)',
                        background: staffRulePreview.applies ? 'var(--green-tint)' : 'var(--bg-canvas)',
                        fontSize: 12.5,
                      }}
                    >
                      <div
                        style={{
                          fontWeight: 600,
                          color: staffRulePreview.applies ? 'var(--green)' : 'var(--amber-ink)',
                          marginBottom: 4,
                        }}
                      >
                        {staffRulePreview.applies ? 'Live preview: rule eligible' : 'Live preview: rule stays off'}
                      </div>
                      <div style={{ color: 'var(--ink-primary)' }}>{staffRulePreview.summary}</div>
                      {staffRulePreview.reasonsOff.length > 1 ? (
                        <ul style={{ marginTop: 6, paddingLeft: 18, color: 'var(--ink-secondary)' }}>
                          {staffRulePreview.reasonsOff.slice(1).map((r, i) => (
                            <li key={i}>{r}</li>
                          ))}
                        </ul>
                      ) : null}
                    </div>

                    <div className="btn-row" style={{ justifyContent: 'flex-end' }}>
                      <button type="button" className="btn btn-sm" onClick={() => setRuleEditorOpen(false)}>
                        Cancel
                      </button>
                      <button type="submit" className="btn btn-sm btn-primary" disabled={saving}>
                        {saving ? 'Saving…' : 'Save staff rule'}
                      </button>
                    </div>
                  </div>
                </form>
              ) : null}

              <div className="ed-table-scroll" style={{ marginBottom: 22 }}>
                <table className="ed-table">
                  <thead>
                    <tr>
                      <th>Source</th>
                      <th>Service</th>
                      <th>Namespace : Role</th>
                      <th>Allowed context</th>
                      <th>Evaluation</th>
                      <th className="right">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(policy?.identity_staff_rules ?? []).length === 0 ? (
                      <tr>
                        <td colSpan={6} style={{ color: 'var(--ink-muted)', padding: '14px 0' }}>
                          No source-bound staff rules configured.{' '}
                          <button
                            type="button"
                            className="text-action"
                            style={{ marginLeft: 6 }}
                            onClick={() => setSubTab('identity')}
                          >
                            <span>Configure an identity source first</span>
                            <ArrowRightIcon size={12} />
                          </button>
                        </td>
                      </tr>
                    ) : (
                      (policy?.identity_staff_rules ?? []).map((rule) => {
                        const srcObj = identitySources.find((s) => s.id === rule.source_id);
                        const stayedOffReason = policyIsObserve
                          ? 'Stays off · Policy in observe mode'
                          : !rule.enabled
                            ? 'Disabled'
                            : srcObj && (!srcObj.enabled || srcObj.mode === 'disabled')
                              ? 'Stays off · Source disabled'
                              : srcObj && srcObj.mode === 'observe'
                                ? 'Stays off · Source observing'
                                : 'Active · Confirmed auth required';
                        const isLive = !policyIsObserve && rule.enabled && (!srcObj || (srcObj.enabled && srcObj.mode === 'active'));
                        return (
                          <tr key={rule.id}>
                            <td className="mono" style={{ fontWeight: 500, color: 'var(--ink-primary)' }}>
                              {rule.source_id}
                            </td>
                            <td className="mono">{rule.service}</td>
                            <td className="mono" style={{ color: 'var(--ink-primary)' }}>
                              {rule.namespace}:{rule.role}
                            </td>
                            <td style={{ color: 'var(--ink-secondary)' }}>
                              {CONTEXT_LABELS[rule.allowed_context] ?? rule.allowed_context}
                            </td>
                            <td style={{ color: isLive ? 'var(--green)' : 'var(--amber-ink)', fontWeight: 500 }}>
                              {stayedOffReason}
                            </td>
                            <td className="right" style={{ whiteSpace: 'nowrap' }}>
                              <button
                                type="button"
                                className="quiet-action"
                                disabled={mutationsDisabled || saving}
                                onClick={() => void toggleStaffRuleEnabled(rule)}
                              >
                                {rule.enabled ? 'Disable' : 'Enable'}
                              </button>
                              <button
                                type="button"
                                className="quiet-action"
                                disabled={mutationsDisabled || saving}
                                aria-label={`Remove rule ${rule.name}`}
                                onClick={() => void removeStaffRule(rule.id, rule.name)}
                              >
                                <TrashIcon size={13} />
                              </button>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>

              {/* Legacy unscoped staff_roles (read-only deprecation notice — never grants trust on unsigned claims!) */}
              {(policy?.staff_roles ?? []).length > 0 ? (
                <div className="recessed-box" style={{ marginBottom: 22, fontSize: 12.5 }}>
                  <div style={{ fontWeight: 600, color: 'var(--amber-ink)', marginBottom: 4 }}>
                    Legacy unscoped roles (ignored for verified policy)
                  </div>
                  <p style={{ color: 'var(--ink-secondary)', marginBottom: 8 }}>
                    Unscoped role strings never grant staff exceptions on unverified claims. Migrate each role to a source-bound rule above.
                  </p>
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                    {(policy?.staff_roles ?? []).map((r) => (
                      <span key={r} className="pill neutral" style={{ gap: 6 }}>
                        <span className="mono">{r}</span>
                        {!mutationsDisabled ? (
                          <button
                            type="button"
                            className="quiet-action"
                            style={{ padding: 0 }}
                            aria-label={`Remove legacy role ${r}`}
                            onClick={() => void removeLegacyStaffRole(r)}
                          >
                            <CloseIcon size={11} />
                          </button>
                        ) : null}
                      </span>
                    ))}
                  </div>
                </div>
              ) : null}

              {(policy?.abac_rules ?? []).length > 0 ? (
                <>
                  <div className="section-bar">
                    <h3 className="section-h">Attribute rules</h3>
                  </div>
                  <table className="ed-table">
                    <thead>
                      <tr>
                        <th>Rule</th>
                        <th>Role &amp; condition</th>
                        <th>Effect</th>
                        <th className="right">Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(policy?.abac_rules ?? []).map((rule) => {
                        const badges = formatEffectBadges(rule.effect, rule.effect_summary);
                        const roleVal =
                          rule.role ?? safeText((rule.match as Record<string, unknown> | undefined)?.jwt_role, 'Any');
                        return (
                          <tr key={rule.id}>
                            <td style={{ fontWeight: 500, color: 'var(--ink-primary)' }}>
                              {rule.name || rule.id}
                            </td>
                            <td className="mono" style={{ fontSize: 12.5, color: 'var(--ink-secondary)' }}>
                              role={roleVal}
                              {rule.require_trusted_cidr ? ' · office CIDR' : ''}
                              {rule.route_prefix ? ` · ${rule.route_prefix}` : ''}
                            </td>
                            <td style={{ color: 'var(--ink-secondary)' }}>
                              {badges.map((b) => b.label).join(' · ')}
                            </td>
                            <td className="right">
                              <button
                                type="button"
                                className="quiet-action"
                                disabled={mutationsDisabled || saving}
                                style={{ color: rule.enabled ? 'var(--green)' : 'var(--ink-muted)' }}
                                onClick={() => void toggleAbacRule(rule)}
                              >
                                {rule.enabled ? 'Enabled' : 'Disabled'}
                              </button>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </>
              ) : null}
            </section>
          </div>
        )
      ) : null}

      {/* ==================== TAB 2: CONSOLE ACCESS (SEPARATE FROM APPLICATION ROLES) ==================== */}
      {subTab === 'access' ? (
        <section aria-label="Console operator access">
          <div
            className="identity-strip"
            style={{ paddingBottom: 16, borderBottom: '1px solid var(--border-rule)', marginBottom: 22 }}
          >
            <span>
              <span className="id-label">Signed-in operator</span>
              <span className="mono id-val">{me?.operator ?? 'local-admin'}</span>
            </span>
            <span>
              <span className="id-label">Console role</span>
              <span className="id-val" style={{ textTransform: 'capitalize' }}>{me?.role ?? 'admin'}</span>
            </span>
            <span>
              <span className="id-label">Auth mode</span>
              <span className="mono id-val">{me?.auth_mode ?? 'dev-local'}</span>
            </span>
          </div>

          <div className="section-bar">
            <h2 className="section-h">Console role permissions</h2>
            <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
              Controls access to this console only — an observed API role never grants console access
            </span>
          </div>

          <table className="ed-table">
            <thead>
              <tr>
                <th>Capability</th>
                <th className="right">Viewer</th>
                <th className="right">Responder</th>
                <th className="right">Admin</th>
              </tr>
            </thead>
            <tbody>
              {CONSOLE_PERMS.map((p) => (
                <tr key={p.label}>
                  <td style={{ color: 'var(--ink-primary)' }}>{p.label}</td>
                  <td className="right" style={{ color: p.viewer ? 'var(--green)' : 'var(--ink-muted)' }}>
                    {p.viewer ? 'Yes' : '—'}
                  </td>
                  <td className="right" style={{ color: p.responder ? 'var(--green)' : 'var(--ink-muted)' }}>
                    {p.responder ? 'Yes' : '—'}
                  </td>
                  <td className="right" style={{ color: p.admin ? 'var(--green)' : 'var(--ink-muted)' }}>
                    {p.admin ? 'Yes' : '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      ) : null}

      {/* ==================== TAB 3: DIAGNOSTICS ==================== */}
      {subTab === 'diagnostics' ? (
        <section aria-label="Calibration diagnostics">
          <div className="section-bar" style={{ marginBottom: 16 }}>
            <h2 className="section-h">Calibration health</h2>
            {serviceNames.length > 0 ? (
              <div className="quiet-select-wrap">
                <select
                  className="quiet-select"
                  aria-label="Select service for diagnostics"
                  value={selectedSvc}
                  onChange={(e) => setDiagSvc(e.target.value)}
                >
                  {serviceNames.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </select>
                <ChevronDownIcon size={12} />
              </div>
            ) : null}
          </div>

          {!activeCal ? (
            <p style={{ color: 'var(--ink-muted)' }}>No services calibrated yet.</p>
          ) : (
            <>
              <div className="evidence-list" style={{ paddingBottom: 18, borderBottom: '1px solid var(--border-rule)', marginBottom: 22 }}>
                <div className="evidence-row">
                  <span className="evidence-label">Status</span>
                  <span className="evidence-val" style={{ fontWeight: 500 }}>
                    {safeText(activeCal.status, 'active')}
                  </span>
                </div>
                <div className="evidence-row">
                  <span className="evidence-label">Emit threshold</span>
                  <span className="mono evidence-val">
                    {typeof activeCal.effective_emit_bits === 'number'
                      ? `${activeCal.effective_emit_bits.toFixed(2)} bits`
                      : '—'}
                    {typeof activeCal.t_conformal === 'number'
                      ? ` (conformal ${activeCal.t_conformal.toFixed(2)} bits)`
                      : ''}
                  </span>
                </div>
                <div className="evidence-row">
                  <span className="evidence-label">Clean samples</span>
                  <span className="mono evidence-val">
                    {(activeCal.clean_samples ?? activeCal.clean_n ?? 0).toLocaleString()}
                  </span>
                </div>
              </div>

              {(activeCal.canaries ?? []).length > 0 ? (
                <>
                  <div className="section-bar">
                    <h3 className="section-h">Canary checks</h3>
                  </div>
                  <table className="ed-table" style={{ marginBottom: 24 }}>
                    <thead>
                      <tr>
                        <th>Canary</th>
                        <th className="right">Evidence</th>
                        <th className="right">Result</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(activeCal.canaries ?? []).map((c, idx) => (
                        <tr key={c.name ?? idx}>
                          <td className="mono">{c.name ?? `canary-${idx + 1}`}</td>
                          <td className="num-right-mono">
                            {typeof (c.evidence_bits ?? c.bits) === 'number'
                              ? `${(c.evidence_bits ?? c.bits)!.toFixed(1)} bits`
                              : '—'}
                          </td>
                          <td
                            className="right"
                            style={{ color: c.passed ? 'var(--green)' : 'var(--coral)', fontWeight: 500 }}
                          >
                            {c.passed ? 'Passed' : 'Failed'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </>
              ) : null}

              {(policy?.abac_rules ?? []).some((r) => {
                const eff = typeof r.effect === 'object' && r.effect ? (r.effect as Record<string, unknown>) : null;
                return (
                  typeof r.prior_adjustment_bits === 'number' ||
                  typeof r.prior_bits === 'number' ||
                  typeof eff?.cross_tenant_read_prior_bits === 'number' ||
                  typeof eff?.prior_bits === 'number'
                );
              }) ? (
                <>
                  <div className="section-bar">
                    <h3 className="section-h">Statistical prior adjustments</h3>
                    <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
                      Diagnostic scoring weights for configured attribute rules
                    </span>
                  </div>
                  <table className="ed-table">
                    <thead>
                      <tr>
                        <th>Attribute rule</th>
                        <th className="right">Prior adjustment</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(policy?.abac_rules ?? []).map((rule) => {
                        const eff = typeof rule.effect === 'object' && rule.effect ? (rule.effect as Record<string, unknown>) : null;
                        const prior =
                          typeof rule.prior_adjustment_bits === 'number'
                            ? rule.prior_adjustment_bits
                            : typeof eff?.cross_tenant_read_prior_bits === 'number'
                              ? eff.cross_tenant_read_prior_bits
                              : typeof eff?.prior_bits === 'number'
                                ? eff.prior_bits
                                : typeof rule.prior_bits === 'number'
                                  ? rule.prior_bits
                                  : null;
                        if (prior === null) return null;
                        return (
                          <tr key={`diag-${rule.id}`}>
                            <td style={{ fontWeight: 500, color: 'var(--ink-primary)' }}>{rule.name || rule.id}</td>
                            <td className="num-right-mono" style={{ color: 'var(--ink-secondary)' }}>
                              {prior > 0 ? `+${prior}` : prior} bits
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </>
              ) : null}
            </>
          )}
        </section>
      ) : null}

      {/* ==================== TAB 4: AUDIT LOG ==================== */}
      {subTab === 'audit' ? (
        <section aria-label="Tamper-evident audit log">
          {chainStatus ? (
            <div
              className={`receipt-strip ${chainStatus.valid ? 'accepted' : 'failed'}`}
              style={{ marginBottom: 18 }}
            >
              <span>
                {chainStatus.valid
                  ? `Audit hash chain verified intact (${chainStatus.count} entries)`
                  : `Audit chain mismatch at sequence #${chainStatus.broken_seq}`}
              </span>
              <button
                type="button"
                className="receipt-strip-btn"
                disabled={verifying}
                onClick={() => void verifyAuditChain()}
              >
                {verifying ? 'Verifying…' : 'Verify chain'}
              </button>
            </div>
          ) : null}

          <table className="ed-table">
            <thead>
              <tr>
                <th>Seq</th>
                <th>Time (UTC)</th>
                <th>Operator</th>
                <th>Action</th>
                <th>Resource</th>
                <th className="right">Entry hash</th>
              </tr>
            </thead>
            <tbody>
              {auditEntries.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ color: 'var(--ink-muted)', padding: '16px 0' }}>
                    No operator changes recorded yet.
                  </td>
                </tr>
              ) : (
                auditEntries.slice(0, 100).map((entry) => (
                  <tr key={entry.seq}>
                    <td className="mono" style={{ color: 'var(--ink-muted)' }}>#{entry.seq}</td>
                    <td className="mono" style={{ color: 'var(--ink-secondary)', whiteSpace: 'nowrap' }}>
                      {formatUtcTime(entry.ts_ms)}
                    </td>
                    <td className="mono" style={{ color: 'var(--ink-primary)' }}>
                      {entry.operator} ({entry.operator_role})
                    </td>
                    <td style={{ color: 'var(--ink-primary)', fontWeight: 500 }}>{entry.action}</td>
                    <td className="mono" style={{ color: 'var(--ink-secondary)' }}>{entry.resource}</td>
                    <td className="num-right-mono" style={{ color: 'var(--ink-muted)' }}>
                      {entry.entry_hash.slice(0, 10)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </section>
      ) : null}
    </div>
  );
};
