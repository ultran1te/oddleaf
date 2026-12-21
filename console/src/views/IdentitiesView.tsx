import { sampleName } from '../lib/display';
import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { apiGet } from '../lib/api';
import type {
  ActorSummary,
  ActorsListResponse,
  ProfileDetail,
  ThemeMode,
} from '../lib/types';
import { formatUtcTime, safeText } from '../lib/format';
import { deriveQueueFact } from '../lib/alertPresentation';
import {
  ArrowLeftIcon,
  ArrowRightIcon,
  ChevronDownIcon,
  PriorityGlyph,
  RefreshIcon,
  SearchIcon,
} from '../components/Icons';
import { splitPathLeaf } from '../lib/alertPresentation';

interface IdentitiesViewProps {
  theme: ThemeMode;
  initialFocus?: { service: string; actorId: string; alertId?: string } | null;
  onOpenAlert: (alertId: string) => void;
  onReturnToAlert?: (alertId: string) => void;
  onOpenTrace?: (opts: {
    service: string;
    actorId: string;
    tenant?: string | null;
    anchorTsMs?: number;
  }) => void;
  onToast: (msg: string) => void;
}

type MaturityTier = 'veteran' | 'established' | 'probation' | 'anonymous';

function deriveMaturity(a: ActorSummary): MaturityTier {
  if (a.trust_tier === 'veteran' || a.is_veteran) return 'veteran';
  if (a.actor_type === 'anonymous' || a.actor_id.startsWith('anon:')) return 'anonymous';
  if (
    a.trust_tier === 'probation' ||
    a.trust_tier === 'low_trust' ||
    a.freshly_provisioned ||
    (a.baseline_events ?? 0) < 10
  ) {
    return 'probation';
  }
  return 'established';
}

const MATURITY_LABELS: Record<MaturityTier, string> = {
  veteran: 'Veteran',
  established: 'Established',
  probation: 'Probation',
  anonymous: 'Anonymous',
};

function extractStringValues(items?: Array<{ value?: string; ip?: string; count?: number } | string>): string[] {
  if (!Array.isArray(items)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const it of items) {
    const val = typeof it === 'string' ? it.trim() : safeText(it.value ?? it.ip).trim();
    if (val && !seen.has(val)) {
      seen.add(val);
      out.push(val);
    }
  }
  return out;
}

function fmtTimeMs(ms: number): string {
  try {
    return new Date(ms).toISOString().slice(11, 23);
  } catch {
    return '--:--:--.---';
  }
}

export const IdentitiesView: React.FC<IdentitiesViewProps> = ({
  initialFocus,
  onOpenAlert,
  onReturnToAlert,
  onOpenTrace,
  onToast,
}) => {
  const [loading, setLoading] = useState(true);
  const [actors, setActors] = useState<ActorSummary[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [serviceFilter, setServiceFilter] = useState('all');
  const [tierFilter, setTierFilter] = useState<'all' | 'flagged' | MaturityTier>('all');
  const [selectedKey, setSelectedKey] = useState<string | null>(
    initialFocus ? `${initialFocus.service}::${initialFocus.actorId}` : null
  );
  const [returnAlertId, setReturnAlertId] = useState<string | null>(initialFocus?.alertId ?? null);
  const [mobilePane, setMobilePane] = useState<'list' | 'detail'>(initialFocus ? 'detail' : 'list');

  const [dossier, setDossier] = useState<ProfileDetail | null>(null);
  const [loadingDossier, setLoadingDossier] = useState(false);
  const [showHeuristicLinks, setShowHeuristicLinks] = useState(false);

  const loadActors = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const res = await apiGet<ActorsListResponse>('/v1/actors?limit=300');
      setActors(res.actors ?? []);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to load identities';
      setLoadError(msg);
      onToast(`Failed to load identities: ${msg}`);
    } finally {
      setLoading(false);
    }
  }, [onToast]);

  useEffect(() => {
    void loadActors();
  }, [loadActors]);

  useEffect(() => {
    if (initialFocus) {
      setSelectedKey(`${initialFocus.service}::${initialFocus.actorId}`);
      setReturnAlertId(initialFocus.alertId ?? null);
      setMobilePane('detail');
    }
  }, [initialFocus]);

  const services = useMemo(() => {
    const s = new Set<string>();
    actors.forEach((a) => s.add(a.service));
    return Array.from(s).sort();
  }, [actors]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return actors
      .filter((a) => {
        if (serviceFilter !== 'all' && a.service !== serviceFilter) return false;
        const mat = deriveMaturity(a);
        if (tierFilter === 'flagged' && a.alert_count <= 0) return false;
        if (tierFilter !== 'all' && tierFilter !== 'flagged' && mat !== tierFilter) return false;
        if (q) {
          const hay = `${sampleName(a.verified_principal_id) ?? ''} ${a.actor_id} ${a.verified_principal_id ?? ''} ${(a.credential_ids ?? []).join(' ')} ${a.service} ${a.verified_role ?? ''} ${a.tenant_org_hash ?? ''} ${(a.seen_ips ?? []).join(' ')} ${(a.seen_uas ?? []).join(' ')}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      })
      .sort((a, b) => b.alert_count - a.alert_count || b.total_events - a.total_events);
  }, [actors, query, serviceFilter, tierFilter]);

  // Group verified credential rotations under one verified principal_id while preserving individual credentials!
  const groupedIdentities = useMemo(() => {
    const byGroupKey = new Map<
      string,
      {
        groupKey: string;
        primary: ActorSummary;
        members: ActorSummary[];
        verifiedPrincipalId: string | null;
        principalKind: string | null;
        credentials: string[];
        totalEvents: number;
        totalAlerts: number;
      }
    >();
    for (const a of filtered) {
      const gKey = a.verified_principal_id
        ? `${a.service}::principal::${a.verified_principal_id}`
        : `${a.service}::${a.actor_id}`;
      const existing = byGroupKey.get(gKey);
      const creds = Array.from(
        new Set([...(a.credential_ids ?? []), a.actor_id].filter(Boolean))
      );
      if (!existing) {
        byGroupKey.set(gKey, {
          groupKey: gKey,
          primary: a,
          members: [a],
          verifiedPrincipalId: a.verified_principal_id ?? null,
          principalKind: a.principal_kind ?? null,
          credentials: creds,
          totalEvents: a.total_events,
          totalAlerts: a.alert_count,
        });
      } else {
        existing.members.push(a);
        existing.credentials = Array.from(new Set([...existing.credentials, ...creds]));
        existing.totalEvents += a.total_events;
        existing.totalAlerts += a.alert_count;
      }
    }
    return Array.from(byGroupKey.values());
  }, [filtered]);

  const selectedActor = useMemo(() => {
    if (filtered.length === 0) return null;
    if (selectedKey) {
      const found = filtered.find((a) => `${a.service}::${a.actor_id}` === selectedKey);
      if (found) return found;
    }
    return filtered[0];
  }, [filtered, selectedKey]);

  const selectedGroup = useMemo(() => {
    if (!selectedActor) return null;
    return (
      groupedIdentities.find((g) =>
        g.members.some((m) => m.service === selectedActor.service && m.actor_id === selectedActor.actor_id)
      ) ?? null
    );
  }, [groupedIdentities, selectedActor]);

  useEffect(() => {
    setShowHeuristicLinks(false);
  }, [selectedActor?.actor_id, selectedActor?.service]);

  useEffect(() => {
    if (!selectedActor) {
      setDossier(null);
      return;
    }
    let cancelled = false;
    setLoadingDossier(true);
    void apiGet<ProfileDetail>(
      `/v1/profiles/${encodeURIComponent(selectedActor.service)}/${encodeURIComponent(selectedActor.actor_id)}`
    )
      .then((res) => {
        if (!cancelled) setDossier(res);
      })
      .catch(() => {
        if (!cancelled) setDossier(null);
      })
      .finally(() => {
        if (!cancelled) setLoadingDossier(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedActor]);

  const baselineIps = useMemo(() => {
    const fromDossier = extractStringValues(dossier?.identity_context?.baseline_ips);
    if (fromDossier.length > 0) return fromDossier;
    const allDossier = extractStringValues(dossier?.identity_context?.all_ips);
    if (allDossier.length > 0) return allDossier;
    return selectedActor?.seen_ips ?? [];
  }, [dossier, selectedActor]);

  const untrustedIps = useMemo(
    () => extractStringValues(dossier?.identity_context?.untrusted_ips),
    [dossier]
  );

  const knownUas = useMemo(() => {
    const fromDossier = extractStringValues(dossier?.identity_context?.baseline_uas);
    if (fromDossier.length > 0) return fromDossier;
    if (Array.isArray(dossier?.seen_uas) && dossier.seen_uas.length > 0) return dossier.seen_uas;
    const fromFams = extractStringValues(dossier?.identity_context?.baseline_ua_families);
    if (fromFams.length > 0) return fromFams;
    return selectedActor?.seen_uas ?? [];
  }, [dossier, selectedActor]);

  const untrustedUas = useMemo(
    () => extractStringValues(dossier?.identity_context?.untrusted_uas),
    [dossier]
  );

  const topRoutes = useMemo(() => {
    const raw = dossier?.top_routes ?? selectedActor?.top_routes ?? [];
    return raw
      .map((r) => (typeof r === 'string' ? { route: r, count: null as number | null } : { route: safeText(r.route), count: r.count ?? null }))
      .filter((r) => r.route);
  }, [dossier, selectedActor]);

  const verifiedCredentials = useMemo(() => {
    const s = new Set<string>();
    for (const c of selectedGroup?.credentials ?? []) s.add(c);
    for (const c of dossier?.credential_ids ?? selectedActor?.credential_ids ?? []) s.add(c);
    if (selectedActor?.actor_id) s.add(selectedActor.actor_id);
    return Array.from(s);
  }, [dossier?.credential_ids, selectedActor?.actor_id, selectedActor?.credential_ids, selectedGroup?.credentials]);

  const sessionIds = useMemo(
    () => dossier?.session_ids ?? selectedActor?.session_ids ?? [],
    [dossier?.session_ids, selectedActor?.session_ids]
  );

  const heuristicLinks = useMemo(() => {
    const rawHeur = dossier?.heuristic_linked_tokens ?? selectedActor?.heuristic_linked_tokens ?? [];
    const rawLinked = (dossier?.linked_tokens ?? [])
      .map((t) =>
        typeof t === 'string'
          ? t
          : safeText((t as Record<string, unknown>).actor_id ?? (t as Record<string, unknown>).token ?? t)
      )
      .filter(Boolean);
    const verifiedSet = new Set(verifiedCredentials);
    return Array.from(new Set([...rawHeur, ...rawLinked])).filter(
      (tok) => tok && tok !== selectedActor?.actor_id && !verifiedSet.has(tok)
    );
  }, [dossier?.heuristic_linked_tokens, dossier?.linked_tokens, selectedActor?.actor_id, selectedActor?.heuristic_linked_tokens, verifiedCredentials]);

  const profileAlerts = dossier?.recent_alerts ?? dossier?.alerts ?? [];
  const regimes = dossier?.regimes ?? [];
  const idorVictims = dossier?.idor_victims ?? [];
  const idorIntruders = dossier?.idor_intruders ?? [];
  const recentWindow = dossier?.recent_window ?? [];

  const maturity = selectedActor ? deriveMaturity(selectedActor) : 'established';
  const verifiedPrincipal = dossier?.verified_principal_id ?? selectedActor?.verified_principal_id ?? null;
  const principalKind = dossier?.principal_kind ?? selectedActor?.principal_kind ?? null;
  const tenant = dossier?.tenant_org_hash ?? selectedActor?.tenant_org_hash ?? null;
  const role = dossier?.verified_role ?? selectedActor?.verified_role ?? null;

  return (
    <section className="alerts-shell" data-mobile-pane={mobilePane} aria-label="Identities workspace">
      <h1 className="sr-only">Identities</h1>

      {/* LEFT RAIL (326px, warm paper tint) */}
      <aside className="alerts-rail" aria-label="Tracked identities">
        <div className="alerts-rail-head">
          <div className="quiet-select-wrap">
            <select
              className="quiet-select"
              aria-label="Filter by identity status"
              value={tierFilter}
              onChange={(e) => setTierFilter(e.target.value as 'all' | 'flagged' | MaturityTier)}
            >
              <option value="all">All identities</option>
              <option value="flagged">Flagged</option>
              <option value="veteran">Veteran</option>
              <option value="established">Established</option>
              <option value="probation">Probation</option>
              <option value="anonymous">Anonymous</option>
            </select>
            <ChevronDownIcon size={12} />
          </div>

          <div className="quiet-select-wrap">
            <select
              className="quiet-select"
              aria-label="Filter identities by service"
              value={serviceFilter}
              onChange={(e) => setServiceFilter(e.target.value)}
            >
              <option value="all">All services</option>
              {services.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
            <ChevronDownIcon size={12} />
          </div>
        </div>

        <div style={{ padding: '10px 14px', borderBottom: '1px solid var(--border-subtle)' }}>
          <div style={{ position: 'relative' }}>
            <span style={{ position: 'absolute', left: 9, top: 8, color: 'var(--ink-muted)' }}>
              <SearchIcon size={13} />
            </span>
            <input
              className="input"
              style={{ paddingLeft: 28, height: 30, fontSize: 12.5 }}
              placeholder="Search account, IP, role…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
        </div>

        <div className="alerts-queue-list" role="listbox" aria-label="Identity list">
          {loading && actors.length === 0 ? (
            <div style={{ padding: 18 }}>
              <div className="skel" style={{ height: 14, width: '70%', marginBottom: 12 }} />
              <div className="skel" style={{ height: 14, width: '56%', marginBottom: 20 }} />
              <div className="skel" style={{ height: 14, width: '64%' }} />
            </div>
          ) : loadError ? (
            <div style={{ padding: 18, color: 'var(--coral)', fontSize: 13 }}>
              {loadError}
            </div>
          ) : groupedIdentities.length === 0 ? (
            <div style={{ padding: '24px 18px', color: 'var(--ink-muted)', fontSize: 13.5 }}>
              No identities match the current filter.
            </div>
          ) : (
            groupedIdentities.map((grp) => {
              const a = grp.primary;
              const isSel = selectedActor
                ? grp.members.some(
                    (m) => m.service === selectedActor.service && m.actor_id === selectedActor.actor_id
                  )
                : false;
              const mat = deriveMaturity(a);
              const heading = sampleName(grp.verifiedPrincipalId) ?? grp.verifiedPrincipalId ?? a.actor_id;
              return (
                <button
                  key={grp.groupKey}
                  type="button"
                  role="option"
                  aria-selected={isSel}
                  className={`alerts-queue-row ${isSel ? 'selected' : ''}`}
                  onClick={() => {
                    setSelectedKey(`${a.service}::${a.actor_id}`);
                    setMobilePane('detail');
                  }}
                >
                  <div className="queue-row-top">
                    <span className="mono" style={{ fontSize: 13.5, fontWeight: 600, color: 'var(--ink-primary)', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                      {heading}
                    </span>
                    {grp.totalAlerts > 0 ? (
                      <span style={{ fontSize: 12, fontWeight: 600, color: 'var(--coral)', flexShrink: 0 }}>
                        {grp.totalAlerts} alert{grp.totalAlerts === 1 ? '' : 's'}
                      </span>
                    ) : (
                      <span style={{ fontSize: 12, color: 'var(--ink-muted)', flexShrink: 0 }}>
                        {grp.totalEvents.toLocaleString()} req
                      </span>
                    )}
                  </div>
                  <div className="queue-row-meta">
                    {a.service} · {MATURITY_LABELS[mat]}
                    {grp.verifiedPrincipalId
                      ? ` · ${grp.principalKind || 'verified'} · ${grp.credentials.length} cred${grp.credentials.length === 1 ? '' : 's'}`
                      : ''}
                    {a.verified_role ? ` · ${a.verified_role}` : ''}
                  </div>
                </button>
              );
            })
          )}
        </div>

        <div className="alerts-rail-foot">
          <span>
            {groupedIdentities.length} {groupedIdentities.length === 1 ? 'account' : 'accounts'}
          </span>
          <button
            type="button"
            className="icon-btn"
            onClick={() => void loadActors()}
            aria-label="Refresh identities"
            title="Refresh identities"
          >
            <RefreshIcon size={14} />
          </button>
        </div>
      </aside>

      {/* RIGHT DOSSIER PANE */}
      <div className="alerts-detail-pane">
        <div className="alerts-detail-scroll">
          <button
            type="button"
            className="quiet-action mobile-back-btn"
            onClick={() => setMobilePane('list')}
          >
            <ArrowLeftIcon size={14} />
            Back to identities
          </button>

          {returnAlertId && onReturnToAlert ? (
            <button
              type="button"
              className="text-action"
              style={{ marginBottom: 12 }}
              onClick={() => onReturnToAlert(returnAlertId)}
            >
              <ArrowLeftIcon size={13} />
              <span>Back to alert</span>
            </button>
          ) : null}

          {!selectedActor ? (
            <div style={{ paddingTop: 40, color: 'var(--ink-secondary)' }}>
              Select an identity from the left rail to inspect its observed behavior and linked alerts.
            </div>
          ) : (
            <>
              {/* Top Meta: Service · Baseline Maturity (kept separate from Flagged status!) */}
              <div className="detail-top-meta">
                <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span style={{ fontWeight: 500, color: 'var(--ink-primary)' }}>{selectedActor.service}</span>
                  <span style={{ color: 'var(--ink-muted)' }}>·</span>
                  <span>
                    Baseline maturity: <strong style={{ color: 'var(--ink-primary)' }}>{MATURITY_LABELS[maturity]}</strong>{' '}
                    ({(dossier?.baseline_events ?? selectedActor.baseline_events).toLocaleString()} clean samples)
                  </span>
                </div>
                {selectedActor.last_seen_ms ? (
                  <span className="mono" style={{ color: 'var(--ink-muted)', fontSize: 12.5 }}>
                    Last seen {formatUtcTime(selectedActor.last_seen_ms)} UTC
                  </span>
                ) : null}
              </div>

              {/* Account Heading + Trace activity action */}
              <div style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
                <div>
                  <h2 className="detail-headline mono" style={{ fontSize: 22 }}>
                    {sampleName(verifiedPrincipal) ?? verifiedPrincipal ?? selectedActor.actor_id}
                  </h2>
                  {verifiedPrincipal ? (
                    <div style={{ fontSize: 12.5, color: 'var(--ink-muted)', marginTop: -4, marginBottom: 8 }}>
                      Verified principal ({principalKind || 'unknown'}) · inspecting credential{' '}
                      <span className="mono" style={{ color: 'var(--ink-primary)' }}>{selectedActor.actor_id}</span>
                    </div>
                  ) : null}
                </div>
                {onOpenTrace ? (
                  <button
                    type="button"
                    className="text-action"
                    onClick={() =>
                      onOpenTrace({
                        service: selectedActor.service,
                        actorId: selectedActor.actor_id,
                        tenant,
                        anchorTsMs: selectedActor.last_seen_ms ?? Date.now(),
                      })
                    }
                  >
                    <span>Trace activity</span>
                    <ArrowRightIcon size={12} />
                  </button>
                ) : null}
              </div>

              {/* Identity Metadata Strip — clearly separates Flagged/Alert status from Baseline Maturity */}
              <div className="identity-strip" style={{ paddingBottom: 16, borderBottom: '1px solid var(--border-rule)', marginBottom: 22 }}>
                <span>
                  <span className="id-label">Alert status</span>
                  <span
                    className="id-val"
                    style={{ color: selectedActor.alert_count > 0 ? 'var(--coral)' : 'var(--green)' }}
                  >
                    {selectedActor.alert_count > 0
                      ? `Flagged (${selectedActor.alert_count} alert${selectedActor.alert_count === 1 ? '' : 's'})`
                      : 'No active alerts'}
                  </span>
                </span>
                {tenant ? (
                  <span>
                    <span className="id-label">Active tenant</span>
                    <span className="mono id-val">{tenant}</span>
                  </span>
                ) : null}
                {role ? (
                  <span>
                    <span className="id-label">Last event role</span>
                    <span className="id-val">{role} (event time only)</span>
                  </span>
                ) : null}
                <span>
                  <span className="id-label">Observed</span>
                  <span className="id-val tabular">
                    {(dossier?.total_events ?? selectedActor.total_events).toLocaleString()} requests
                  </span>
                </span>
              </div>

              {/* Verified Credentials & Separate Sessions for This Principal (Individual Credentials Always Inspectable!) */}
              {verifiedPrincipal && (verifiedCredentials.length > 0 || sessionIds.length > 0) ? (
                <section style={{ marginBottom: 22 }}>
                  <div className="section-bar" style={{ marginBottom: 8 }}>
                    <h3 className="section-h">
                      Verified credentials ({verifiedCredentials.length})
                    </h3>
                    <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
                      Grouped under one verified principal — select any credential to inspect individually
                    </span>
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: sessionIds.length > 0 ? 10 : 0 }}>
                    {verifiedCredentials.map((cred) => {
                      const member = selectedGroup?.members.find((m) => m.actor_id === cred);
                      const isCurrent = cred === selectedActor.actor_id;
                      return (
                        <button
                          key={cred}
                          type="button"
                          className={`btn btn-sm ${isCurrent ? 'active-verdict' : ''}`}
                          onClick={() => {
                            if (member) {
                              setSelectedKey(`${member.service}::${member.actor_id}`);
                            } else if (onOpenTrace) {
                              onOpenTrace({
                                service: selectedActor.service,
                                actorId: cred,
                                tenant,
                                anchorTsMs: selectedActor.last_seen_ms ?? Date.now(),
                              });
                            }
                          }}
                        >
                          <span className="mono">{cred}</span>
                          {isCurrent ? <span style={{ fontSize: 11 }}>(selected)</span> : null}
                        </button>
                      );
                    })}
                  </div>
                  {sessionIds.length > 0 ? (
                    <div style={{ fontSize: 12.5, color: 'var(--ink-secondary)' }}>
                      Separate sessions preserved:{' '}
                      <span className="mono">{sessionIds.join(', ')}</span>
                    </div>
                  ) : null}
                </section>
              ) : null}

              {loadingDossier && !dossier ? (
                <div style={{ padding: '12px 0' }}>
                  <div className="skel" style={{ height: 14, width: '75%', marginBottom: 10 }} />
                  <div className="skel" style={{ height: 14, width: '62%' }} />
                </div>
              ) : (
                <>
                  {/* 1. LINKED ALERTS FIRST (1-click jump straight to alert) */}
                  {profileAlerts.length > 0 ? (
                    <section style={{ marginBottom: 26 }}>
                      <div className="section-bar">
                        <h3 className="section-h">Linked alerts ({profileAlerts.length})</h3>
                        <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
                          Click any row to inspect alert
                        </span>
                      </div>
                      <table className="ed-table">
                        <thead>
                          <tr>
                            <th style={{ width: 112 }}>Priority</th>
                            <th>What changed</th>
                            <th className="right">Time (UTC)</th>
                          </tr>
                        </thead>
                        <tbody>
                          {profileAlerts.slice(0, 6).map((al) => (
                            <tr
                              key={al.alert_id}
                              className="row-click"
                              onClick={() => onOpenAlert(al.alert_id)}
                            >
                              <td>
                                <PriorityGlyph severity={al.severity} showLabel />
                              </td>
                              <td style={{ fontWeight: 500, color: 'var(--ink-primary)' }}>
                                {deriveQueueFact(al)}
                              </td>
                              <td className="num-right-mono" style={{ color: 'var(--ink-secondary)' }}>
                                {formatUtcTime(al.timestamp_ms)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </section>
                  ) : null}

                  {/* 2. CHANGED ATTRIBUTES & COMPARABLE HISTORY (Actual IP / UA / Route Values — NEVER "1 IP(s)") */}
                  <section style={{ marginBottom: 26 }}>
                    <div className="section-bar">
                      <h3 className="section-h">Observed context &amp; baseline history</h3>
                    </div>

                    <div className="evidence-list" style={{ marginBottom: 0 }}>
                      {untrustedIps.length > 0 ? (
                        <div className="evidence-row">
                          <span className="evidence-label">Unfamiliar IP</span>
                          <span className="mono evidence-val" style={{ color: 'var(--amber-ink)' }}>
                            {untrustedIps.join(', ')}
                          </span>
                        </div>
                      ) : null}

                      {untrustedUas.length > 0 ? (
                        <div className="evidence-row">
                          <span className="evidence-label">Unfamiliar client</span>
                          <span className="mono evidence-val" style={{ color: 'var(--amber-ink)', wordBreak: 'break-all' }}>
                            {untrustedUas.join(' · ')}
                          </span>
                        </div>
                      ) : null}

                      <div className="evidence-row">
                        <span className="evidence-label">Known networks</span>
                        <span className="mono evidence-val">
                          {baselineIps.length > 0 ? baselineIps.join(', ') : 'No network baseline recorded yet'}
                        </span>
                      </div>

                      <div className="evidence-row">
                        <span className="evidence-label">Known clients</span>
                        <span className="mono evidence-val" style={{ wordBreak: 'break-word' }}>
                          {knownUas.length > 0 ? knownUas.join(' · ') : 'No client baseline recorded yet'}
                        </span>
                      </div>

                      {topRoutes.length > 0 ? (
                        <div className="evidence-row">
                          <span className="evidence-label">Usual routes</span>
                          <span className="mono evidence-val" style={{ fontSize: 13 }}>
                            {topRoutes
                              .slice(0, 4)
                              .map((r) => (r.count ? `${r.route} (${r.count})` : r.route))
                              .join(', ')}
                          </span>
                        </div>
                      ) : null}

                      {dossier?.cadence_and_mix ? (
                        <div className="evidence-row">
                          <span className="evidence-label">Typical pace</span>
                          <span className="evidence-val">
                            {typeof dossier.cadence_and_mix.baseline_mean_resp_bytes === 'number'
                              ? `Mean response ${Math.round(dossier.cadence_and_mix.baseline_mean_resp_bytes).toLocaleString()} B`
                              : 'Baseline volume learning'}
                            {typeof dossier.cadence_and_mix.baseline_median_iat_s === 'number'
                              ? ` · Median gap ${dossier.cadence_and_mix.baseline_median_iat_s.toFixed(1)}s`
                              : ''}
                            {typeof dossier.cadence_and_mix.error_4xx_rate === 'number'
                              ? ` · ${(dossier.cadence_and_mix.error_4xx_rate * 100).toFixed(1)}% 4xx`
                              : ''}
                          </span>
                        </div>
                      ) : null}

                      {/* Only render operating patterns with concrete routes/labels — NEVER "1 learned operating mode(s)" */}
                      {regimes.length > 0 ? (
                        <div className="evidence-row">
                          <span className="evidence-label">Usage patterns</span>
                          <div className="evidence-val" style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                            {regimes.map((reg, idx) => {
                              const cnt = reg.count ?? reg.sample_count;
                              const routes = (reg.top_routes ?? []).slice(0, 3).join(', ');
                              return (
                                <div key={reg.index ?? idx}>
                                  <span>{reg.label || `Pattern ${idx + 1}`}</span>
                                  {routes ? (
                                    <span className="mono" style={{ color: 'var(--ink-secondary)', fontSize: 12.5 }}>
                                      {' '}— {routes}
                                    </span>
                                  ) : null}
                                  {typeof cnt === 'number' ? (
                                    <span style={{ color: 'var(--ink-muted)', fontSize: 12.5 }}>
                                      {' '}({cnt} samples)
                                    </span>
                                  ) : null}
                                </div>
                              );
                            })}
                          </div>
                        </div>
                      ) : null}

                      {/* Heuristic links strictly opt-in & separately labeled — NEVER merged as verified alias! */}
                      {heuristicLinks.length > 0 ? (
                        <div className="evidence-row">
                          <span className="evidence-label">Heuristic links</span>
                          <div className="evidence-val">
                            <button
                              type="button"
                              className="text-action"
                              aria-expanded={showHeuristicLinks}
                              onClick={() => setShowHeuristicLinks((v) => !v)}
                            >
                              <span>
                                {showHeuristicLinks
                                  ? 'Hide heuristic candidates'
                                  : `Show ${heuristicLinks.length} opt-in heuristic candidate${heuristicLinks.length === 1 ? '' : 's'} (unverified)`}
                              </span>
                            </button>
                            {showHeuristicLinks ? (
                              <div style={{ marginTop: 6, fontSize: 12.5 }}>
                                <div style={{ color: 'var(--amber-ink)', marginBottom: 4 }}>
                                  Heuristic similarity only — not a verified alias and never used for privilege or baseline merges.
                                </div>
                                <div className="mono" style={{ color: 'var(--ink-secondary)' }}>
                                  {heuristicLinks.join(', ')}
                                </div>
                              </div>
                            ) : null}
                          </div>
                        </div>
                      ) : null}
                    </div>
                  </section>

                  {/* 3. Cross-tenant access (only when present) */}
                  {idorVictims.length > 0 || idorIntruders.length > 0 ? (
                    <section style={{ marginBottom: 26 }}>
                      <div className="section-bar">
                        <h3 className="section-h">Cross-account access observed</h3>
                      </div>
                      <table className="ed-table">
                        <thead>
                          <tr>
                            <th>Direction</th>
                            <th>Other account</th>
                            <th className="right">Foreign records</th>
                          </tr>
                        </thead>
                        <tbody>
                          {idorVictims.map((v) => (
                            <tr key={`v-${v.owner_actor_id}`}>
                              <td style={{ color: 'var(--coral)', fontWeight: 500 }}>Accessed records of</td>
                              <td className="mono">{v.owner_actor_id}</td>
                              <td className="num-right">{v.foreign_ids_count}</td>
                            </tr>
                          ))}
                          {idorIntruders.map((v) => (
                            <tr key={`i-${v.intruder_actor_id}`}>
                              <td style={{ color: 'var(--amber-ink)', fontWeight: 500 }}>Records accessed by</td>
                              <td className="mono">{v.intruder_actor_id}</td>
                              <td className="num-right">{v.foreign_ids_count}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </section>
                  ) : null}

                  {/* 4. Recent Requests Window */}
                  {recentWindow.length > 0 ? (
                    <section>
                      <div className="section-bar">
                        <h3 className="section-h">Recent requests</h3>
                      </div>
                      <table className="ed-table">
                        <thead>
                          <tr>
                            <th>Time (UTC)</th>
                            <th>Method</th>
                            <th>Path</th>
                            <th>Status</th>
                            <th className="right">Size</th>
                          </tr>
                        </thead>
                        <tbody>
                          {recentWindow.slice(0, 12).map((rw, idx) => (
                            <tr key={`${rw.timestamp_ms}-${idx}`}>
                              <td className="mono" style={{ color: 'var(--ink-secondary)', whiteSpace: 'nowrap' }}>
                                {fmtTimeMs(rw.timestamp_ms)}
                              </td>
                              <td className="mono" style={{ color: 'var(--ink-secondary)' }}>{rw.method}</td>
                              <td
                                className="mono"
                                title={rw.route_template}
                                style={{ maxWidth: 300, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: 'var(--ink-secondary)' }}
                              >
                                {(() => {
                                  const sp = splitPathLeaf(rw.route_template);
                                  return (
                                    <>
                                      <span>{sp.prefix}</span>
                                      <span className="path-leaf">{sp.leaf}</span>
                                    </>
                                  );
                                })()}
                              </td>
                              <td
                                className="mono"
                                style={{ color: rw.status_code >= 400 ? 'var(--coral)' : 'var(--ink-secondary)' }}
                              >
                                {rw.status_code}
                              </td>
                              <td className="num-right-mono" style={{ color: 'var(--ink-secondary)' }}>
                                {rw.resp_bytes.toLocaleString()} B
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </section>
                  ) : null}
                </>
              )}
            </>
          )}
        </div>
      </div>
    </section>
  );
};
