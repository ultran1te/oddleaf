import { SessionReach } from '../components/SessionReach';
import { sampleName, ownerLabel } from '../lib/display';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { apiGet, apiPost } from '../lib/api';
import type {
  AlertContextResponse,
  AlertDeliverySummary,
  AlertEvent,
  CalibrationMap,
  ComparableAlertItem,
  DeliveriesResponse,
  DeliveryRecord,
  FeedbackResponse,
  IdentityDecisionSnapshot,
  LogsListResponse,
  MeResponse,
  RelatedRequestRow,
  RoutingMismatch,
  RoutingPreviewRule,
  ThemeMode,
  TriggerRecord,
  TriggersListResponse,
} from '../lib/types';
import { formatUtcTime, humanizeAction, humanizeCategory, safeText } from '../lib/format';
import {
  deriveEventHeadline,
  deriveEvidenceRows,
  deriveQueueMetricValue,
  deriveRelatedHeading,
  deriveShortAlertTitle,
  extractEvidenceBits,
  extractEvidenceChannels,
  splitPathLeaf,
} from '../lib/alertPresentation';
import {
  ArrowLeftIcon,
  ArrowRightIcon,
  ArrowUpRightIcon,
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  ChevronUpIcon,
  CompareIcon,
  CopyIcon,
  InfoCircleIcon,
  LinkIcon,
  PriorityGlyph,
  RefreshIcon,
  RouteBranchIcon,
} from '../components/Icons';
import { VernierBurstScale, selectBurstCluster } from '../components/VernierScale';
import { IdentityRequestPreview, type IdentityPreviewSample } from '../components/IdentityRequestPreview';

export type AlertReviewFilter = 'needs_review' | 'all' | 'reviewed';

interface AlertsViewProps {
  alerts: AlertEvent[];
  pendingAlerts: AlertEvent[];
  calibration: CalibrationMap;
  me: MeResponse | null;
  theme: ThemeMode;
  loading: boolean;
  refreshing: boolean;
  selectedId: string | null;
  serviceFilter: string;
  reviewFilter: AlertReviewFilter;
  onSelectId: (id: string | null) => void;
  onServiceFilter: (svc: string) => void;
  onReviewFilter: (state: AlertReviewFilter) => void;
  onFlushPendingAlerts: () => void;
  onRefresh: () => void;
  onVerdictChanged: (alertId: string, verdict: string | undefined) => void;
  onToast: (message: string, onUndo?: () => void) => void;
  onOpenIdentity: (service: string, actorId: string) => void;
  onViewAllRules: () => void;
  onDraftRuleForService: (service: string) => void;
  onViewRelatedRequests: (service: string, actorId: string, alertId: string) => void;
  onOpenTrace: (opts: {
    alertId: string;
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
  }) => void;
  onViewIdentitySource?: (sourceId: string) => void;
}

const VERDICT_LABELS: Record<string, string> = {
  true_positive: 'Confirmed threat',
  expected_behavior: 'Expected behavior',
  false_positive: 'False alarm',
};

function fmtUtcMs(tsMs: number): string {
  try {
    return new Date(tsMs).toISOString().slice(11, 23);
  } catch {
    return '--:--:--.---';
  }
}

function fmtBytes(bytes: number): string {
  return `${Math.round(bytes).toLocaleString()} B`;
}

function isUnreviewed(alert: AlertEvent): boolean {
  return !alert.verdict || alert.verdict === 'open';
}

function relationLabel(relation: string): string {
  switch (relation) {
    case 'this_alert':
      return 'This alert';
    case 'earlier_alert':
      return 'Earlier alert';
    case 'later_alert':
      return 'Later alert';
    case 'after_alert':
      return 'After alert';
    case 'before_alert':
      return '';
    default:
      return '';
  }
}

function evaluateRuleFallback(trigger: TriggerRecord, alert: AlertEvent): RoutingPreviewRule {
  const when = trigger.when ?? {};
  const mismatches: RoutingMismatch[] = [];
  const sevOrder: Record<string, number> = { low: 1, medium: 2, high: 3, critical: 4 };

  if (when.service && when.service !== '*' && when.service !== alert.service) {
    mismatches.push({
      field: 'service',
      label: 'service',
      required: when.service,
      actual: alert.service,
    });
  }
  if (when.min_severity) {
    const req = sevOrder[when.min_severity] ?? 0;
    const act = sevOrder[alert.severity] ?? 0;
    if (act < req) {
      mismatches.push({
        field: 'min_severity',
        label: 'severity',
        required: `>= ${when.min_severity}`,
        actual: alert.severity,
      });
    }
  }
  const bits = extractEvidenceBits(alert);
  if (typeof when.min_evidence_bits === 'number' && bits < when.min_evidence_bits) {
    mismatches.push({
      field: 'min_evidence_bits',
      label: 'evidence bits',
      required: `>= ${when.min_evidence_bits}`,
      actual: bits.toFixed(1),
    });
  }
  if (Array.isArray(when.categories_any) && when.categories_any.length > 0) {
    const hit = when.categories_any.some((c) => alert.categories.includes(c));
    if (!hit) {
      mismatches.push({
        field: 'categories_any',
        label: 'category',
        required: when.categories_any.join(', '),
        actual: alert.categories.join(', ') || 'none',
      });
    }
  }
  const verifiedActorTenant =
    typeof alert.signals?.actor_tenant === 'string'
      ? alert.signals.actor_tenant
      : typeof alert.signals?.tenant_org_hash === 'string'
        ? alert.signals.tenant_org_hash
        : '';
  if (when.tenant_org_hash && when.tenant_org_hash !== verifiedActorTenant) {
    mismatches.push({
      field: 'tenant_org_hash',
      label: 'tenant',
      required: when.tenant_org_hash,
      actual: verifiedActorTenant || 'none',
    });
  }

  const conditionsMatched = trigger.enabled && mismatches.length === 0;
  const hasDest = (trigger.connector_ids ?? []).length > 0;
  const matched = conditionsMatched && hasDest;
  let resultLabel = 'Did not match';
  if (!trigger.enabled) resultLabel = 'Rule disabled';
  else if (conditionsMatched && !hasDest) resultLabel = 'Conditions match · No destination selected';
  else if (matched) resultLabel = 'Matched';
  else if (mismatches[0]?.field === 'service') resultLabel = 'Service mismatch';

  return {
    trigger_id: trigger.id,
    trigger_name: trigger.name,
    enabled: trigger.enabled,
    matched,
    conditions_matched: conditionsMatched,
    has_destinations: hasDest,
    connector_ids: trigger.connector_ids ?? [],
    connector_names: [],
    mismatches,
    result_label: resultLabel,
  };
}

async function fetchAlertContextWithFallback(
  alert: AlertEvent,
  allAlerts: AlertEvent[]
): Promise<AlertContextResponse> {
  try {
    return await apiGet<AlertContextResponse>(`/v1/alerts/${encodeURIComponent(alert.alert_id)}/context`);
  } catch {
    const [delRes, trigRes, logsRes] = await Promise.all([
      apiGet<DeliveriesResponse>(`/v1/deliveries?alert_id=${encodeURIComponent(alert.alert_id)}&limit=10`).catch(
        () => ({ deliveries: [] as DeliveryRecord[], count: 0, accepted_count: 0, failed_count: 0 })
      ),
      apiGet<TriggersListResponse>('/v1/triggers').catch(() => ({ triggers: [] as TriggerRecord[], count: 0 })),
      apiGet<LogsListResponse>(
        `/v1/logs?service=${encodeURIComponent(alert.service)}&actor_id=${encodeURIComponent(alert.actor_id)}&limit=40`
      ).catch(() => ({ logs: [], count: 0, buffer_size: 0 })),
    ]);

    const rules = (trigRes.triggers ?? []).map((t) => evaluateRuleFallback(t, alert));
    const sortedLogs = [...(logsRes.logs ?? [])].sort((a, b) => a.timestamp_ms - b.timestamp_ms);
    const alertTs = alert.timestamp_ms;
    const citedRoute =
      typeof alert.signals?.cited_route_template === 'string' ? alert.signals.cited_route_template : null;

    let citedIdx = sortedLogs.findIndex((l) => l.alert_id === alert.alert_id);
    if (citedIdx < 0 && citedRoute) {
      citedIdx = sortedLogs.findIndex(
        (l) => l.route_template === citedRoute && Math.abs(l.timestamp_ms - alertTs) <= 5000
      );
    }
    if (citedIdx < 0 && sortedLogs.length > 0) {
      let best = 0;
      let bestDiff = Math.abs(sortedLogs[0].timestamp_ms - alertTs);
      for (let i = 1; i < sortedLogs.length; i++) {
        const d = Math.abs(sortedLogs[i].timestamp_ms - alertTs);
        if (d < bestDiff) {
          bestDiff = d;
          best = i;
        }
      }
      citedIdx = best;
    }

    const start = Math.max(0, citedIdx - 3);
    const slice = sortedLogs.slice(start, start + 6);
    const relatedItems: RelatedRequestRow[] = slice.map((l, idx) => {
      const absIdx = start + idx;
      let relation: RelatedRequestRow['relation'] = 'after_alert';
      if (absIdx === citedIdx) relation = 'this_alert';
      else if (l.alert_id && l.timestamp_ms <= alertTs) relation = 'earlier_alert';
      else if (l.alert_id && l.timestamp_ms > alertTs) relation = 'later_alert';
      else if (absIdx < citedIdx) relation = 'before_alert';

      return {
        event_id: l.event_id,
        timestamp_ms: l.timestamp_ms,
        method: l.method,
        route_template: l.route_template,
        status_code: l.status_code,
        resp_bytes: l.resp_bytes,
        latency_ms: l.latency_ms,
        client_ip: l.client_ip,
        user_agent: l.user_agent,
        relation,
        linked_alert_id: l.alert_id ?? null,
      };
    });

    const peerComparable: ComparableAlertItem[] = allAlerts
      .filter(
        (other) =>
          other.alert_id !== alert.alert_id &&
          other.service === alert.service &&
          other.actor_id === alert.actor_id &&
          (typeof other.signals?.tenant_org_hash === 'string' ? other.signals.tenant_org_hash : null) ===
            (typeof alert.signals?.tenant_org_hash === 'string' ? alert.signals.tenant_org_hash : null)
      )
      .slice(0, 3)
      .map((other) => {
        const curSet = new Set(alert.categories);
        const othSet = new Set(other.categories);
        return {
          alert_id: other.alert_id,
          timestamp_ms: other.timestamp_ms,
          severity: other.severity,
          verdict: other.verdict ?? null,
          cited_route_template:
            typeof other.signals?.cited_route_template === 'string' ? other.signals.cited_route_template : null,
          cited_status_code:
            typeof other.signals?.cited_status_code === 'number' ? other.signals.cited_status_code : null,
          cited_resp_bytes:
            typeof other.signals?.cited_resp_bytes === 'number' ? other.signals.cited_resp_bytes : null,
          shared_categories: alert.categories.filter((c) => othSet.has(c)),
          added_categories: alert.categories.filter((c) => !othSet.has(c)),
          removed_categories: other.categories.filter((c) => !curSet.has(c)),
        };
      });

    return {
      alert,
      deliveries: (delRes.deliveries ?? []).filter((d) => !d.is_test),
      routing_preview: {
        preview_only: true,
        nothing_sent: true,
        rules,
      },
      related_requests: {
        items: relatedItems,
        total_related_count: sortedLogs.length,
        reliable_association: citedIdx >= 0 && sortedLogs.length > 0 && sortedLogs[citedIdx]?.alert_id === alert.alert_id,
        burst_summary: null,
      },
      comparable_alerts: peerComparable,
    };
  }
}

function summarizeReceipt(
  alert: AlertEvent,
  deliveries: DeliveryRecord[]
): {
  tone: 'accepted' | 'failed' | 'unmatched';
  text: string;
} {
  const realDeliveries = deliveries.filter((d) => !d.is_test);
  if (realDeliveries.length > 0) {
    const accepted = realDeliveries.find((d) => d.status === 'accepted');
    if (accepted) {
      const code = accepted.http_status ? ` · ${accepted.http_status}` : '';
      return {
        tone: 'accepted',
        text: `Accepted by ${accepted.connector_name}${code}`,
      };
    }
    const failed = realDeliveries[0];
    const code = failed.http_status ? ` · ${failed.http_status}` : failed.error ? ` · ${failed.error}` : '';
    return {
      tone: 'failed',
      text: `Delivery failed${code}`,
    };
  }

  const ds: AlertDeliverySummary | undefined = alert.delivery_summary;
  if (ds?.status === 'accepted') {
    const code = ds.http_status ? ` ${ds.http_status}` : '';
    return { tone: 'accepted', text: `Accepted${code}` };
  }
  if (ds?.status === 'failed') {
    const code = ds.http_status ? ` ${ds.http_status}` : '';
    return { tone: 'failed', text: `Delivery failed${code}` };
  }
  return { tone: 'unmatched', text: 'No destination matched' };
}

export const AlertsView: React.FC<AlertsViewProps> = ({
  alerts,
  pendingAlerts,
  calibration,
  me,
  loading,
  refreshing,
  selectedId,
  serviceFilter,
  reviewFilter,
  onSelectId,
  onServiceFilter,
  onReviewFilter,
  onFlushPendingAlerts,
  onRefresh,
  onVerdictChanged,
  onToast,
  onOpenIdentity,
  onViewAllRules,
  onDraftRuleForService,
  onViewRelatedRequests,
  onOpenTrace,
  onViewIdentitySource,
}) => {
  const [context, setContext] = useState<AlertContextResponse | null>(null);
  const [contextLoading, setContextLoading] = useState(false);

  const [routingOpen, setRoutingOpen] = useState(false);
  const [compareOpen, setCompareOpen] = useState(false);
  const [relatedExpandedDuringRouting, setRelatedExpandedDuringRouting] = useState(false);
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [reviewHelpOpen, setReviewHelpOpen] = useState(false);
  const [expandedEvidenceIdx, setExpandedEvidenceIdx] = useState<number | null>(null);

  const [submitting, setSubmitting] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [copiedLink, setCopiedLink] = useState(false);
  const [copiedId, setCopiedId] = useState(false);
  const [mobilePane, setMobilePane] = useState<'list' | 'detail'>(selectedId ? 'detail' : 'list');

  const rowRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const canFeedback = me?.permissions.feedback ?? false;

  const services = useMemo(() => {
    const set = new Set<string>();
    alerts.forEach((a) => set.add(a.service));
    return Array.from(set).sort();
  }, [alerts]);

  const filtered = useMemo(() => {
    return alerts.filter((a) => {
      if (serviceFilter !== 'all' && a.service !== serviceFilter) return false;
      if (reviewFilter === 'needs_review') return isUnreviewed(a);
      if (reviewFilter === 'reviewed') return !isUnreviewed(a);
      return true;
    });
  }, [alerts, serviceFilter, reviewFilter]);

  const selectedAlert = useMemo(() => {
    if (selectedId) {
      const inFiltered = filtered.find((a) => a.alert_id === selectedId);
      if (inFiltered) return inFiltered;
      const inAll = alerts.find((a) => a.alert_id === selectedId);
      if (inAll && reviewFilter !== 'needs_review') return inAll;
    }
    return filtered[0] ?? null;
  }, [alerts, filtered, reviewFilter, selectedId]);

  useEffect(() => {
    if (loading && alerts.length === 0) return;
    if (!selectedAlert && selectedId !== null && filtered.length === 0) {
      onSelectId(null);
    } else if (selectedAlert && selectedAlert.alert_id !== selectedId) {
      onSelectId(selectedAlert.alert_id);
    }
  }, [alerts.length, filtered.length, loading, onSelectId, selectedAlert, selectedId]);

  useEffect(() => {
    setCompareOpen(false);
    setRelatedExpandedDuringRouting(false);
    setDetailsOpen(false);
    setExpandedEvidenceIdx(null);
    setSaveError(null);
  }, [selectedAlert?.alert_id]);

  useEffect(() => {
    if (!selectedAlert) {
      setContext(null);
      return;
    }
    let cancelled = false;
    setContextLoading(true);
    void fetchAlertContextWithFallback(selectedAlert, alerts)
      .then((res) => {
        if (!cancelled) setContext(res);
      })
      .finally(() => {
        if (!cancelled) setContextLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedAlert?.alert_id]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement)?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || e.metaKey || e.ctrlKey || e.altKey) {
        return;
      }
      if (filtered.length === 0) return;
      const curIdx = filtered.findIndex((a) => a.alert_id === selectedAlert?.alert_id);
      if (e.key === 'j' || e.key === 'ArrowDown') {
        e.preventDefault();
        const nextIdx = curIdx < 0 ? 0 : Math.min(filtered.length - 1, curIdx + 1);
        const next = filtered[nextIdx];
        if (next) {
          onSelectId(next.alert_id);
          rowRefs.current.get(next.alert_id)?.scrollIntoView({ block: 'nearest' });
        }
      } else if (e.key === 'k' || e.key === 'ArrowUp') {
        e.preventDefault();
        const prevIdx = curIdx <= 0 ? 0 : curIdx - 1;
        const prev = filtered[prevIdx];
        if (prev) {
          onSelectId(prev.alert_id);
          rowRefs.current.get(prev.alert_id)?.scrollIntoView({ block: 'nearest' });
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [filtered, onSelectId, selectedAlert?.alert_id]);

  const effectiveAlert = context?.alert ?? selectedAlert;

  const submitVerdict = useCallback(
    async (verdict: 'true_positive' | 'expected_behavior' | 'false_positive') => {
      if (!effectiveAlert || !canFeedback || submitting) return;
      setSubmitting(true);
      setSaveError(null);
      const targetId = effectiveAlert.alert_id;
      const prevVerdict = effectiveAlert.verdict;
      const curIdx = filtered.findIndex((a) => a.alert_id === targetId);
      const nextCandidate =
        reviewFilter === 'needs_review'
          ? (filtered[curIdx + 1] ?? filtered[curIdx - 1] ?? null)
          : null;

      try {
        await apiPost<FeedbackResponse>('/v1/feedback', {
          alert_id: targetId,
          service: effectiveAlert.service,
          actor_id: effectiveAlert.actor_id,
          verdict,
          note: `${VERDICT_LABELS[verdict]} via Alerts workspace`,
        });
        onVerdictChanged(targetId, verdict);
        if (nextCandidate) {
          onSelectId(nextCandidate.alert_id);
        }
        onToast(`${VERDICT_LABELS[verdict]} saved.`, () => {
          void apiPost<FeedbackResponse>('/v1/feedback', {
            alert_id: targetId,
            service: effectiveAlert.service,
            actor_id: effectiveAlert.actor_id,
            verdict: 'undo',
            note: 'Undo review',
          })
            .then(() => {
              onVerdictChanged(targetId, prevVerdict);
              onSelectId(targetId);
              onToast('Review undone.');
            })
            .catch(() => {
              onToast('Unable to undo review.');
            });
        });
      } catch (err) {
        setSaveError(err instanceof Error ? err.message : 'Unable to save review decision.');
      } finally {
        setSubmitting(false);
      }
    },
    [canFeedback, effectiveAlert, filtered, onSelectId, onToast, onVerdictChanged, reviewFilter, submitting]
  );

  const copyShareLink = useCallback(() => {
    if (!effectiveAlert) return;
    const url = new URL(window.location.href);
    url.searchParams.set('view', 'alerts');
    url.searchParams.set('alert', effectiveAlert.alert_id);
    if (serviceFilter !== 'all') url.searchParams.set('service', serviceFilter);
    else url.searchParams.delete('service');
    url.searchParams.set('state', reviewFilter);

    navigator.clipboard?.writeText(url.toString()).catch(() => {});
    setCopiedLink(true);
    onToast('Link copied.');
    window.setTimeout(() => setCopiedLink(false), 1600);
  }, [effectiveAlert, onToast, reviewFilter, serviceFilter]);

  const copyAlertId = useCallback(() => {
    if (!effectiveAlert) return;
    navigator.clipboard?.writeText(effectiveAlert.alert_id).catch(() => {});
    setCopiedId(true);
    onToast('Alert ID copied.');
    window.setTimeout(() => setCopiedId(false), 1600);
  }, [effectiveAlert, onToast]);

  const identityDecision = useMemo<IdentityDecisionSnapshot | null>(() => {
    const fromCtx = context?.actor_context?.identity_decision;
    if (fromCtx && typeof fromCtx === 'object') return fromCtx;
    const fromSig = effectiveAlert?.signals?.identity_decision;
    if (fromSig && typeof fromSig === 'object') return fromSig as IdentityDecisionSnapshot;
    return null;
  }, [context?.actor_context?.identity_decision, effectiveAlert]);

  const principalId = useMemo(() => {
    if (identityDecision?.principal?.principal_id) return identityDecision.principal.principal_id;
    if (context?.actor_context?.principal_id) return context.actor_context.principal_id;
    const sigP = effectiveAlert?.signals?.principal_id;
    return typeof sigP === 'string' && sigP.trim() ? sigP.trim() : null;
  }, [context?.actor_context?.principal_id, effectiveAlert, identityDecision]);

  const tenant = useMemo(() => {
    if (!effectiveAlert) return null;
    if (identityDecision?.tenant_evidence?.status === 'present') {
      const active = identityDecision.tenant_evidence.active_tenant;
      if (active) return active;
    }
    const candidates = [
      context?.actor_context?.actor_tenant,
      effectiveAlert.signals?.actor_tenant,
      effectiveAlert.signals?.tenant_org_hash,
      context?.actor_context?.tenant_org_hash,
    ];
    for (const c of candidates) {
      if (typeof c === 'string' && c.trim()) return c.trim();
    }
    return null;
  }, [context?.actor_context?.actor_tenant, context?.actor_context?.tenant_org_hash, effectiveAlert, identityDecision]);

  const resourceOwnerTenant = useMemo(() => {
    if (identityDecision?.tenant_evidence?.status === 'present') {
      const ro = identityDecision.tenant_evidence.resource_owner_tenant;
      if (ro) return ro;
    }
    const candidates = [
      context?.actor_context?.resource_owner_tenant,
      effectiveAlert?.signals?.resource_owner_tenant,
    ];
    for (const c of candidates) {
      if (typeof c === 'string' && c.trim()) return c.trim();
    }
    return null;
  }, [context?.actor_context?.resource_owner_tenant, effectiveAlert, identityDecision]);

  const role = useMemo(() => {
    if (!effectiveAlert) return null;
    if (identityDecision?.role_evidence?.status === 'present' && identityDecision.role_evidence.roles.length > 0) {
      return identityDecision.role_evidence.roles.join(', ');
    }
    const candidates = [
      effectiveAlert.signals?.verified_role,
      context?.actor_context?.verified_role,
    ];
    for (const c of candidates) {
      if (typeof c === 'string' && c.trim()) return c.trim();
    }
    return null;
  }, [context?.actor_context?.verified_role, effectiveAlert, identityDecision]);

  const receipt = useMemo(
    () => (effectiveAlert ? summarizeReceipt(effectiveAlert, context?.deliveries ?? []) : null),
    [context?.deliveries, effectiveAlert]
  );

  const evidenceRows = useMemo(
    () => (effectiveAlert ? deriveEvidenceRows(effectiveAlert) : []),
    [effectiveAlert]
  );

  const comparableAlert = context?.comparable_alerts?.[0] ?? null;

  const routingRules = context?.routing_preview?.rules ?? [];
  const routingColumnMeta = useMemo(() => {
    const primaryFields = new Set<string>();
    const labels = new Map<string, string>();
    for (const r of routingRules) {
      const m = r.mismatches?.[0];
      if (!m) continue;
      primaryFields.add(m.field);
      const cleanLabel = (m.label || m.field)
        .replace(/^required\s+/i, '')
        .replace(/\s+mismatch$/i, '')
        .toLowerCase();
      labels.set(m.field, cleanLabel);
    }
    if (primaryFields.size === 1) {
      const field = Array.from(primaryFields)[0];
      const lbl = field === 'service' ? 'service' : labels.get(field) ?? field;
      return {
        singleField: field,
        reqCol: `Required ${lbl}`,
        actCol: `Alert ${lbl}`,
      };
    }
    return {
      singleField: null as string | null,
      reqCol: 'Condition',
      actCol: 'Alert value',
    };
  }, [routingRules]);

  const relatedItems = context?.related_requests?.items ?? [];
  const showOwners = relatedItems.some(row => !!row.resource_owner_tenant);
  const totalRelated = context?.related_requests?.total_related_count ?? relatedItems.length;
  const relatedHeading = deriveRelatedHeading(context);
  const showRelatedExpanded = !routingOpen || relatedExpandedDuringRouting;

  const citedTsMs = useMemo(() => {
    const citedRow = relatedItems.find((r) => r.relation === 'this_alert');
    if (citedRow) return citedRow.timestamp_ms;
    if (typeof effectiveAlert?.signals?.cited_timestamp_ms === 'number') {
      return effectiveAlert.signals.cited_timestamp_ms;
    }
    return effectiveAlert?.timestamp_ms ?? 0;
  }, [effectiveAlert, relatedItems]);

  // Compute average spacing across the tight burst cluster (e.g. "800 ms between requests")
  const burstCadenceLabel = useMemo(() => {
    const cluster = selectBurstCluster(relatedItems, citedTsMs);
    if (cluster.length < 2) return null;
    const sorted = [...cluster].sort((a, b) => a.timestamp_ms - b.timestamp_ms);
    const totalSpan = sorted[sorted.length - 1].timestamp_ms - sorted[0].timestamp_ms;
    if (totalSpan <= 0) return null;
    const avgGapMs = totalSpan / (sorted.length - 1);
    if (avgGapMs < 1000) return `${Math.round(avgGapMs)} ms between requests`;
    if (avgGapMs < 60_000) return `${(avgGapMs / 1000).toFixed(1)} s between requests`;
    return null;
  }, [citedTsMs, relatedItems]);

  const citedRoute = useMemo(() => {
    if (context?.trace_scope?.route_template) return context.trace_scope.route_template;
    if (typeof effectiveAlert?.signals?.cited_route_template === 'string') {
      return effectiveAlert.signals.cited_route_template;
    }
    return null;
  }, [context?.trace_scope?.route_template, effectiveAlert]);

  const citedEventId = useMemo(
    () =>
      context?.cited_event_id ??
      (typeof effectiveAlert?.signals?.cited_event_id === 'string'
        ? effectiveAlert.signals.cited_event_id
        : relatedItems.find((r) => r.relation === 'this_alert')?.event_id ?? null),
    [context?.cited_event_id, effectiveAlert, relatedItems]
  );

  const alertIdentitySample = useMemo<IdentityPreviewSample | null>(() => {
    if (!effectiveAlert || !identityDecision) return null;
    const flags = Array.isArray(effectiveAlert.signals?.context_shift_flags)
      ? (effectiveAlert.signals.context_shift_flags as string[])
      : [];
    const ctxNote = flags.length > 0 ? 'New device and network' : null;
    return {
      event_id: citedEventId,
      service: effectiveAlert.service,
      method:
        typeof effectiveAlert.signals?.cited_method === 'string'
          ? effectiveAlert.signals.cited_method
          : relatedItems.find((r) => r.relation === 'this_alert')?.method ?? 'GET',
      route_template: citedRoute ?? effectiveAlert.sample_routes?.[0] ?? '—',
      timestamp_ms: citedTsMs || effectiveAlert.timestamp_ms,
      status_code:
        typeof effectiveAlert.signals?.cited_status_code === 'number'
          ? effectiveAlert.signals.cited_status_code
          : relatedItems.find((r) => r.relation === 'this_alert')?.status_code ?? 200,
      policy_context_note: ctxNote,
      decision: identityDecision,
      delivery_rules: routingRules,
    };
  }, [citedEventId, citedRoute, citedTsMs, effectiveAlert, identityDecision, relatedItems, routingRules]);

  const evidenceBits = effectiveAlert ? extractEvidenceBits(effectiveAlert) : 0;
  const calEmitBits = effectiveAlert
    ? calibration[effectiveAlert.service]?.effective_emit_bits ??
      (typeof effectiveAlert.signals?.calibration_emit_bits === 'number'
        ? effectiveAlert.signals.calibration_emit_bits
        : null)
    : null;
  const channels = useMemo(
    () => (effectiveAlert ? extractEvidenceChannels(effectiveAlert) : []),
    [effectiveAlert]
  );

  return (
    <section className="alerts-shell" data-mobile-pane={mobilePane} aria-label="Alerts workspace">
      <h1 className="sr-only">Alerts</h1>

      {/* LEFT QUEUE RAIL (326px, cooled alabaster / charcoal-plum rail) */}
      <aside className="alerts-rail" aria-label="Alert queue">
        <div className="alerts-rail-head">
          <div className="quiet-select-wrap">
            <select
              className="quiet-select"
              aria-label="Filter by review state"
              value={reviewFilter}
              onChange={(e) => onReviewFilter(e.target.value as AlertReviewFilter)}
            >
              <option value="needs_review">Needs review</option>
              <option value="all">All alerts</option>
              <option value="reviewed">Reviewed</option>
            </select>
            <ChevronDownIcon size={12} />
          </div>

          <div className="quiet-select-wrap">
            <select
              className="quiet-select"
              aria-label="Filter by service"
              value={serviceFilter}
              onChange={(e) => onServiceFilter(e.target.value)}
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

        {pendingAlerts.length > 0 ? (
          <button type="button" className="alerts-buffer-banner" onClick={onFlushPendingAlerts}>
            <span>
              {pendingAlerts.length} new {pendingAlerts.length === 1 ? 'alert' : 'alerts'}
            </span>
            <span>Show</span>
          </button>
        ) : null}

        <div className="alerts-queue-list" role="listbox" aria-label="Alert list">
          {loading && alerts.length === 0 ? (
            <div style={{ padding: 18 }}>
              <div className="skel" style={{ height: 14, width: '62%', marginBottom: 10 }} />
              <div className="skel" style={{ height: 14, width: '84%', marginBottom: 22 }} />
              <div className="skel" style={{ height: 14, width: '58%', marginBottom: 10 }} />
              <div className="skel" style={{ height: 14, width: '76%' }} />
            </div>
          ) : filtered.length === 0 ? (
            <div style={{ padding: '28px 18px', color: 'var(--ink-secondary)', fontSize: 13.5 }}>
              {reviewFilter === 'needs_review' && alerts.length > 0 ? (
                <>
                  <div style={{ fontWeight: 600, color: 'var(--ink-primary)', marginBottom: 6 }}>
                    All alerts reviewed
                  </div>
                  <p style={{ marginBottom: 12, color: 'var(--ink-muted)' }}>
                    Nothing in the current filter awaits review.
                  </p>
                  <button type="button" className="text-action" onClick={() => onReviewFilter('all')}>
                    <span>Show all alerts</span>
                    <ArrowRightIcon size={12} />
                  </button>
                </>
              ) : (
                <>
                  <div style={{ fontWeight: 600, color: 'var(--ink-primary)', marginBottom: 6 }}>
                    No alerts matching filter
                  </div>
                  <p style={{ color: 'var(--ink-muted)' }}>
                    New alerts appear here as traffic is observed.
                  </p>
                </>
              )}
            </div>
          ) : (
            filtered.map((a) => {
              const isSel = selectedAlert?.alert_id === a.alert_id;
              const metricVal = deriveQueueMetricValue(a);
              return (
                <button
                  key={a.alert_id}
                  ref={(el) => {
                    if (el) rowRefs.current.set(a.alert_id, el);
                    else rowRefs.current.delete(a.alert_id);
                  }}
                  type="button"
                  role="option"
                  aria-selected={isSel}
                  className={`alerts-queue-row ${isSel ? 'selected' : ''}`}
                  onClick={() => {
                    onSelectId(a.alert_id);
                    setMobilePane('detail');
                  }}
                >
                  <div className="queue-row-top">
                    <PriorityGlyph severity={a.severity} showLabel />
                    <span className="mono" style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                      {formatUtcTime(a.timestamp_ms)}
                    </span>
                  </div>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'baseline',
                      justifyContent: 'space-between',
                      gap: 10,
                    }}
                  >
                    <span className="queue-row-fact">{deriveShortAlertTitle(a)}</span>
                    {metricVal ? (
                      <span className="mono" style={{ fontSize: 12, color: 'var(--ink-secondary)', flexShrink: 0 }}>
                        {metricVal}
                      </span>
                    ) : null}
                  </div>
                  <div className="queue-row-meta">
                    {a.service} · {sampleName(a.signals?.principal_id) ?? a.actor_id}
                    {a.verdict && a.verdict !== 'open' ? ` · ${VERDICT_LABELS[a.verdict] ?? a.verdict}` : ''}
                  </div>
                </button>
              );
            })
          )}
        </div>

        <div className="alerts-rail-foot">
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <span className="kbd">J</span>
            <span className="kbd">K</span>
            <span style={{ marginLeft: 2 }}>Move selection</span>
          </div>
          <button
            type="button"
            className="icon-btn"
            onClick={onRefresh}
            aria-label="Refresh alerts"
            title="Refresh alerts"
            disabled={refreshing}
          >
            <RefreshIcon size={14} />
          </button>
        </div>
      </aside>

      {/* RIGHT DETAIL WORKSPACE (Matches Oddleaf-Timing-{light,dark}.png) */}
      <div className="alerts-detail-pane">
        {!effectiveAlert ? (
          <div className="alerts-detail-scroll">
            <div style={{ paddingTop: 48, maxWidth: 460 }}>
              <div style={{ fontSize: 18, fontWeight: 600, color: 'var(--ink-primary)', marginBottom: 6 }}>
                {reviewFilter === 'needs_review' && alerts.length > 0
                  ? 'Queue cleared'
                  : 'Select an alert to inspect'}
              </div>
              <p style={{ fontSize: 14, color: 'var(--ink-secondary)', marginBottom: 14 }}>
                {reviewFilter === 'needs_review' && alerts.length > 0
                  ? 'All observed alerts have a recorded review. Switch to All alerts to inspect past decisions.'
                  : 'Choose an alert from the left queue to inspect its evidence, routing status, and related requests.'}
              </p>
              {reviewFilter === 'needs_review' && alerts.length > 0 ? (
                <button type="button" className="btn btn-sm" onClick={() => onReviewFilter('all')}>
                  Show all alerts
                </button>
              ) : null}
            </div>
          </div>
        ) : (
          <>
            <div className="alerts-detail-scroll">
              <button
                type="button"
                className="quiet-action mobile-back-btn"
                onClick={() => setMobilePane('list')}
              >
                <ArrowLeftIcon size={14} />
                Back to alerts
              </button>

              {saveError ? (
                <div className="error-banner" role="alert" style={{ marginBottom: 14 }}>
                  <span>Unable to save review: {saveError}</span>
                  <button type="button" className="quiet-action" onClick={() => setSaveError(null)}>
                    Dismiss
                  </button>
                </div>
              ) : null}

              {/* Top Meta Line: Priority · Service · HH:MM:SS.mmm UTC  |  Copy link */}
              <div className="detail-top-meta">
                <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <PriorityGlyph severity={effectiveAlert.severity} showLabel />
                  {sampleName(principalId) && <span style={{color: 'var(--plum)'}}>Synthetic demo</span>}
                  <span aria-hidden="true" style={{ color: 'var(--ink-muted)' }}>·</span>
                  <span style={{ color: 'var(--ink-primary)', fontWeight: 500 }}>{effectiveAlert.service}</span>
                  <span aria-hidden="true" style={{ color: 'var(--ink-muted)' }}>·</span>
                  <span className="mono" style={{ color: 'var(--ink-secondary)' }}>
                    {fmtUtcMs(citedTsMs)} UTC
                  </span>
                </div>

                <button type="button" className="quiet-action" onClick={copyShareLink}>
                  {copiedLink ? <CheckIcon size={13} /> : <LinkIcon size={13} />}
                  <span>{copiedLink ? 'Copied' : 'Copy link'}</span>
                </button>
              </div>

              {/* Precision Headline (22px semibold) */}
              <h2 className="detail-headline">{deriveEventHeadline(effectiveAlert)}</h2>

              {/* Actor Metadata Row + Quiet Inline Delivery Receipt (replaces full-width amber banner!) */}
              <div className="actor-meta-bar">
                <div style={{ display: 'inline-flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="identity-link"
                    onClick={() => onOpenIdentity(effectiveAlert.service, effectiveAlert.actor_id)}
                  >
                    <span title={principalId ?? undefined}>{sampleName(principalId) ?? principalId ?? effectiveAlert.actor_id}</span>
                    <ArrowUpRightIcon size={12} />
                  </button>
                  {principalId && principalId !== effectiveAlert.actor_id ? (
                    <>
                      <span className="sep-pipe" aria-hidden="true" />
                      <span className="mono" style={{ color: 'var(--ink-muted)', fontSize: 12 }}>
                        cred {effectiveAlert.actor_id}
                      </span>
                    </>
                  ) : null}
                  {tenant ? (
                    <>
                      <span className="sep-pipe" aria-hidden="true" />
                      <span className="mono" style={{ color: 'var(--ink-secondary)', fontSize: 12.5 }}>
                        actor org {sampleName(tenant) ?? tenant}
                      </span>
                    </>
                  ) : null}
                  {resourceOwnerTenant && resourceOwnerTenant !== tenant ? (
                    <>
                      <span className="sep-pipe" aria-hidden="true" />
                      <span className="mono" style={{ color: 'var(--plum)', fontSize: 12.5, fontWeight: 500 }}>
                        resource owner {sampleName(resourceOwnerTenant) ?? resourceOwnerTenant}
                      </span>
                    </>
                  ) : null}
                  {role ? (
                    <>
                      <span className="sep-pipe" aria-hidden="true" />
                      <span style={{ color: 'var(--ink-secondary)' }}>{role} (at event time)</span>
                    </>
                  ) : null}
                </div>

                {receipt ? (
                  <div className={`inline-receipt ${receipt.tone}`} data-testid="delivery-receipt">
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                      {receipt.tone === 'accepted' ? <CheckIcon size={13} /> : <RouteBranchIcon size={13} />}
                      <span>{receipt.text}</span>
                    </span>
                    <button
                      type="button"
                      className="receipt-strip-btn"
                      style={{ color: 'var(--ink-primary)', fontWeight: 500 }}
                      aria-expanded={routingOpen}
                      onClick={() => setRoutingOpen((v) => !v)}
                    >
                      {routingOpen ? (
                        <>
                          <span>Hide routing</span>
                          <ChevronUpIcon size={13} />
                        </>
                      ) : (
                        <>
                          <span>Inspect routing</span>
                          <ArrowRightIcon size={13} />
                        </>
                      )}
                    </button>
                  </div>
                ) : null}
              </div>

              {context?.owner_activity && <SessionReach activity={context.owner_activity} />}

              {/* Inline Routing Inspection (Preview only · Nothing sent) */}
              {routingOpen ? (
                <div className="routing-inline" aria-label="Current routing rules preview">
                  <div className="section-bar">
                    <h3 className="section-h">Current rules</h3>
                    <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
                      Preview only · Nothing sent
                    </span>
                  </div>

                  {routingRules.length === 0 ? (
                    <p style={{ fontSize: 13.5, color: 'var(--ink-secondary)', marginBottom: 12 }}>
                      No routing rules are configured yet.
                    </p>
                  ) : (
                    <div className="ed-table-scroll" style={{ marginBottom: 14 }}>
                      <table className="ed-table">
                        <thead>
                          <tr>
                            <th>Rule</th>
                            <th>{routingColumnMeta.reqCol}</th>
                            <th>{routingColumnMeta.actCol}</th>
                            <th className="right">Result</th>
                          </tr>
                        </thead>
                        <tbody>
                          {routingRules.map((rule) => {
                            const firstMismatch = rule.mismatches?.[0];
                            const reqVal = firstMismatch
                              ? routingColumnMeta.singleField
                                ? firstMismatch.required
                                : `${firstMismatch.label.replace(/\s+mismatch$/i, '')}: ${firstMismatch.required}`
                              : rule.matched
                                ? 'All conditions'
                                : rule.enabled
                                  ? 'No destination selected'
                                  : 'Rule paused';
                            const actVal = firstMismatch
                              ? firstMismatch.actual
                              : rule.matched
                                ? rule.connector_names.join(', ') || 'Matched'
                                : effectiveAlert.service;

                            return (
                              <tr key={rule.trigger_id}>
                                <td style={{ color: 'var(--ink-primary)', fontWeight: 500 }}>
                                  {rule.trigger_name}
                                </td>
                                <td className="mono" style={{ color: 'var(--ink-secondary)' }}>
                                  {reqVal}
                                </td>
                                <td className="mono" style={{ color: 'var(--ink-secondary)' }}>
                                  {actVal}
                                </td>
                                <td
                                  className="right"
                                  style={{
                                    color: rule.matched
                                      ? 'var(--green)'
                                      : (rule.mismatches?.length ?? 0) > 0
                                        ? 'var(--amber-ink)'
                                        : 'var(--ink-muted)',
                                    fontWeight: rule.matched ? 600 : 500,
                                  }}
                                >
                                  {rule.result_label}
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  )}

                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12 }}>
                    <button type="button" className="text-action" onClick={onViewAllRules}>
                      <span>View all rules</span>
                      <ArrowRightIcon size={12} />
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => onDraftRuleForService(effectiveAlert.service)}
                    >
                      Draft rule for {effectiveAlert.service}
                    </button>
                  </div>
                </div>
              ) : null}

              {/* Signature Identity Provenance Preview for Cited Request (when identity_decision is present) */}
              {alertIdentitySample ? (
                <div style={{ marginBottom: 18 }}>
                  <IdentityRequestPreview
                    sample={alertIdentitySample}
                    eventId={citedEventId}
                    compact
                    onViewTrace={() =>
                      onOpenTrace({
                        alertId: effectiveAlert.alert_id,
                        service: effectiveAlert.service,
                        actorId: effectiveAlert.actor_id,
                        tenant,
                        routeTemplate: citedRoute,
                        eventId: citedEventId,
                        citedEventId,
                        citedStatusCode:
                          typeof effectiveAlert.signals?.cited_status_code === 'number'
                            ? effectiveAlert.signals.cited_status_code
                            : null,
                        categories: effectiveAlert.categories,
                        routeP90Bytes:
                          typeof effectiveAlert.signals?.route_clean_p90_bytes === 'number'
                            ? effectiveAlert.signals.route_clean_p90_bytes
                            : null,
                        anchorTsMs: citedTsMs,
                      })
                    }
                    onViewSource={onViewIdentitySource}
                  />
                </div>
              ) : null}

              {/* Related Requests + Vernier Caliper Burst Timeline (Primary focus per Oddleaf-Timing!) */}
              {!showRelatedExpanded ? (
                <div className="ed-disclosure" style={{ marginTop: 4, marginBottom: 16 }}>
                  <button
                    type="button"
                    className="ed-disclosure-btn"
                    aria-expanded={false}
                    onClick={() => setRelatedExpandedDuringRouting(true)}
                  >
                    <ChevronRightIcon size={13} />
                    <span>{relatedHeading}</span>
                  </button>
                </div>
              ) : (
                <div style={{ marginBottom: 20 }}>
                  <div className="section-bar" style={{ marginBottom: 8 }}>
                    <div style={{ display: 'inline-flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                      {routingOpen ? (
                        <button
                          type="button"
                          className="ed-disclosure-btn"
                          style={{ padding: 0, color: 'var(--ink-primary)', fontWeight: 600, fontSize: 15 }}
                          aria-expanded={true}
                          onClick={() => setRelatedExpandedDuringRouting(false)}
                        >
                          <ChevronDownIcon size={13} />
                          <span>{relatedHeading}</span>
                        </button>
                      ) : (
                        <h3 className="section-h">{relatedHeading}</h3>
                      )}
                      {burstCadenceLabel ? (
                        <>
                          <span className="sep-pipe" aria-hidden="true" />
                          <span style={{ fontSize: 13, color: 'var(--ink-secondary)' }}>{burstCadenceLabel}</span>
                        </>
                      ) : null}
                    </div>

                    <div style={{ display: 'inline-flex', alignItems: 'center', gap: 14, flexWrap: 'wrap' }}>
                      <button
                        type="button"
                        className="text-action"
                        onClick={() =>
                          onOpenTrace({
                            alertId: effectiveAlert.alert_id,
                            service: effectiveAlert.service,
                            actorId: effectiveAlert.actor_id,
                            tenant,
                            routeTemplate: citedRoute,
                            eventId: null,
                            citedEventId:
                              context?.cited_event_id ??
                              (typeof effectiveAlert.signals?.cited_event_id === 'string'
                                ? effectiveAlert.signals.cited_event_id
                                : relatedItems.find((r) => r.relation === 'this_alert')?.event_id ?? null),
                            citedStatusCode:
                              typeof effectiveAlert.signals?.cited_status_code === 'number'
                                ? effectiveAlert.signals.cited_status_code
                                : relatedItems.find((r) => r.relation === 'this_alert')?.status_code ?? null,
                            categories: effectiveAlert.categories,
                            routeP90Bytes:
                              typeof effectiveAlert.signals?.route_clean_p90_bytes === 'number'
                                ? effectiveAlert.signals.route_clean_p90_bytes
                                : null,
                            anchorTsMs: citedTsMs,
                          })
                        }
                      >
                        <span>Trace activity</span>
                        <ArrowRightIcon size={12} />
                      </button>

                      {totalRelated > 0 ? (
                        <button
                          type="button"
                          className="text-action"
                          style={{ color: 'var(--ink-secondary)' }}
                          onClick={() =>
                            onViewRelatedRequests(
                              effectiveAlert.service,
                              effectiveAlert.actor_id,
                              effectiveAlert.alert_id
                            )
                          }
                        >
                          <span>All {totalRelated} related requests</span>
                          <ArrowRightIcon size={12} />
                        </button>
                      ) : null}
                    </div>
                  </div>

                  {/* Calibrated Vernier Caliper Burst Timeline */}
                  <VernierBurstScale
                    items={relatedItems}
                    anchorTsMs={citedTsMs}
                    onSelectEvent={(req) =>
                      onOpenTrace({
                        alertId: effectiveAlert.alert_id,
                        service: effectiveAlert.service,
                        actorId: effectiveAlert.actor_id,
                        tenant,
                        routeTemplate: req.route_template,
                        eventId: req.event_id,
                        citedEventId:
                          context?.cited_event_id ??
                          relatedItems.find((r) => r.relation === 'this_alert')?.event_id ??
                          null,
                        citedStatusCode:
                          typeof effectiveAlert.signals?.cited_status_code === 'number'
                            ? effectiveAlert.signals.cited_status_code
                            : null,
                        categories: effectiveAlert.categories,
                        routeP90Bytes:
                          typeof effectiveAlert.signals?.route_clean_p90_bytes === 'number'
                            ? effectiveAlert.signals.route_clean_p90_bytes
                            : null,
                        anchorTsMs: citedTsMs,
                      })
                    }
                  />

                  {contextLoading && relatedItems.length === 0 ? (
                    <div style={{ padding: '10px 0' }}>
                      <div className="skel" style={{ height: 14, width: '92%', marginBottom: 10 }} />
                      <div className="skel" style={{ height: 14, width: '86%' }} />
                    </div>
                  ) : relatedItems.length === 0 ? (
                    <p style={{ fontSize: 13.5, color: 'var(--ink-muted)', padding: '6px 0 12px' }}>
                      No recent request rows retained in buffer for this account.
                    </p>
                  ) : (
                    <div className="ed-table-scroll">
                      <table className="ed-table">
                        <thead>
                          <tr>
                            <th>Time (UTC)</th>
                            <th>Method</th>
                            <th>Path</th>
                            {showOwners && <th>Customer</th>}
                            <th className="right">Status</th>
                            <th className="right" style={{ paddingRight: 10 }}>Size</th>
                            <th style={{ paddingLeft: 18 }}>Context</th>
                          </tr>
                        </thead>
                        <tbody>
                          {relatedItems.map((req) => {
                            const isCited = req.relation === 'this_alert';
                            const isError = req.status_code >= 400;
                            const canJumpLinked =
                              !isCited &&
                              req.linked_alert_id &&
                              (req.relation === 'earlier_alert' || req.relation === 'later_alert');
                            const split = splitPathLeaf(req.route_template);

                            return (
                              <tr
                                key={req.event_id}
                                className={`row-click ${isCited ? 'row-cited' : ''}`}
                                onClick={() =>
                                  onOpenTrace({
                                    alertId: effectiveAlert.alert_id,
                                    service: effectiveAlert.service,
                                    actorId: effectiveAlert.actor_id,
                                    tenant,
                                    routeTemplate: req.route_template,
                                    eventId: req.event_id,
                                    citedEventId:
                                      context?.cited_event_id ??
                                      relatedItems.find((r) => r.relation === 'this_alert')?.event_id ??
                                      null,
                                    citedStatusCode:
                                      typeof effectiveAlert.signals?.cited_status_code === 'number'
                                        ? effectiveAlert.signals.cited_status_code
                                        : null,
                                    categories: effectiveAlert.categories,
                                    routeP90Bytes:
                                      typeof effectiveAlert.signals?.route_clean_p90_bytes === 'number'
                                        ? effectiveAlert.signals.route_clean_p90_bytes
                                        : null,
                                    anchorTsMs: citedTsMs,
                                  })
                                }
                              >
                                <td className="mono" style={{ color: 'var(--ink-secondary)', whiteSpace: 'nowrap' }}>
                                  {fmtUtcMs(req.timestamp_ms)}
                                </td>
                                <td className="mono" style={{ color: 'var(--ink-secondary)' }}>
                                  {req.method}
                                </td>
                                <td
                                  className="mono"
                                  title={req.route_template}
                                  style={{
                                    maxWidth: 270,
                                    overflow: 'hidden',
                                    textOverflow: 'ellipsis',
                                    whiteSpace: 'nowrap',
                                    color: 'var(--ink-secondary)',
                                  }}
                                >
                                  <span>{split.prefix}</span>
                                  <span
                                    className="path-leaf"
                                    style={isCited ? { color: 'var(--plum)' } : undefined}
                                  >
                                    {split.leaf}
                                  </span>
                                </td>
                                {showOwners && <td title={req.resource_owner_tenant ?? undefined}>{ownerLabel(req.resource_owner_tenant)}</td>}
                                <td
                                  className="num-right-mono"
                                  style={{
                                    color: isError ? 'var(--ink-primary)' : 'var(--ink-secondary)',
                                    fontWeight: isError ? 600 : 400,
                                  }}
                                >
                                  {req.status_code}
                                </td>
                                <td className="num-right-mono" style={{ color: 'var(--ink-secondary)', paddingRight: 10 }}>
                                  {fmtBytes(req.resp_bytes)}
                                </td>
                                <td
                                  style={{
                                    color: isCited ? 'var(--plum)' : 'var(--ink-muted)',
                                    fontWeight: isCited ? 600 : 400,
                                    whiteSpace: 'nowrap',
                                    paddingLeft: 18,
                                  }}
                                >
                                  {canJumpLinked && req.linked_alert_id ? (
                                    <button
                                      type="button"
                                      className="text-action"
                                      style={{ fontSize: 12.5, padding: 0 }}
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        onSelectId(req.linked_alert_id!);
                                      }}
                                    >
                                      {relationLabel(req.relation)}
                                    </button>
                                  ) : (
                                    relationLabel(req.relation)
                                  )}
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}

              {/* What changed (Evidence Section — matches Oddleaf-Timing-{light,dark}.png) */}
              <div>
                <div className="section-bar" style={{ marginBottom: 8 }}>
                  <h3 className="section-h">What changed</h3>
                  {comparableAlert ? (
                    <button
                      type="button"
                      className="text-action"
                      aria-expanded={compareOpen}
                      onClick={() => setCompareOpen((v) => !v)}
                    >
                      <CompareIcon size={13} />
                      <span>
                        {compareOpen
                          ? 'Close comparison'
                          : `Compare with ${formatUtcTime(comparableAlert.timestamp_ms)}`}
                      </span>
                    </button>
                  ) : null}
                </div>

                {compareOpen && comparableAlert ? (
                  <div className="compare-panel" aria-label="Comparison with nearby alert">
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 10,
                        marginBottom: 8,
                      }}
                    >
                      <span style={{ fontWeight: 600, color: 'var(--ink-primary)' }}>
                        Compared with {formatUtcTime(comparableAlert.timestamp_ms)} UTC alert ({comparableAlert.severity})
                      </span>
                      <button
                        type="button"
                        className="text-action"
                        onClick={() => onSelectId(comparableAlert.alert_id)}
                      >
                        <span>Open {formatUtcTime(comparableAlert.timestamp_ms)} alert</span>
                        <ArrowRightIcon size={12} />
                      </button>
                    </div>
                    <div
                      style={{
                        display: 'grid',
                        gridTemplateColumns: '116px minmax(0, 1fr)',
                        gap: '5px 14px',
                        color: 'var(--ink-secondary)',
                      }}
                    >
                      <span style={{ color: 'var(--ink-muted)' }}>This ({formatUtcTime(effectiveAlert.timestamp_ms)})</span>
                      <span className="mono" style={{ fontSize: 12.5, wordBreak: 'break-all' }}>
                        {typeof effectiveAlert.signals?.cited_route_template === 'string'
                          ? effectiveAlert.signals.cited_route_template
                          : effectiveAlert.sample_routes?.[0] ?? '—'}
                        {typeof effectiveAlert.signals?.cited_status_code === 'number'
                          ? ` · HTTP ${effectiveAlert.signals.cited_status_code}`
                          : ''}
                      </span>
                      <span style={{ color: 'var(--ink-muted)' }}>Other ({formatUtcTime(comparableAlert.timestamp_ms)})</span>
                      <span className="mono" style={{ fontSize: 12.5, wordBreak: 'break-all' }}>
                        {comparableAlert.cited_route_template ?? '—'}
                        {comparableAlert.cited_status_code ? ` · HTTP ${comparableAlert.cited_status_code}` : ''}
                      </span>
                      <span style={{ color: 'var(--ink-muted)' }}>Shared</span>
                      <span>
                        {comparableAlert.shared_categories.length > 0
                          ? comparableAlert.shared_categories.map(humanizeCategory).join(', ')
                          : 'Same tenant, service, and account'}
                      </span>
                      <span style={{ color: 'var(--ink-muted)' }}>Difference</span>
                      <span>
                        {comparableAlert.added_categories.length > 0
                          ? `Added in ${formatUtcTime(effectiveAlert.timestamp_ms)}: ${comparableAlert.added_categories.map(humanizeCategory).join(', ')}`
                          : comparableAlert.removed_categories.length > 0
                            ? `Only in ${formatUtcTime(comparableAlert.timestamp_ms)}: ${comparableAlert.removed_categories.map(humanizeCategory).join(', ')}`
                            : 'Separate request event — review decisions stay independent.'}
                      </span>
                    </div>
                  </div>
                ) : null}

                <div style={{ borderTop: '1px solid var(--border-subtle)', marginBottom: 14 }}>
                  {evidenceRows.map((row, idx) => {
                    const isExpanded = expandedEvidenceIdx === idx;
                    return (
                      <div key={row.label} style={{ borderBottom: '1px solid var(--border-subtle)' }}>
                        <div
                          style={{
                            display: 'grid',
                            gridTemplateColumns: '106px minmax(0, 1fr) auto',
                            gap: 14,
                            alignItems: 'center',
                            padding: '8px 0',
                            fontSize: 13.5,
                          }}
                        >
                          <span className="evidence-label">{row.label}</span>
                          <span className="evidence-val">{row.value}</span>
                          {row.detail ? (
                            <button
                              type="button"
                              className="icon-btn"
                              style={{ width: 24, height: 24 }}
                              aria-label={isExpanded ? `Hide ${row.label} detail` : `Show ${row.label} detail`}
                              aria-expanded={isExpanded}
                              onClick={() => setExpandedEvidenceIdx(isExpanded ? null : idx)}
                            >
                              {isExpanded ? <ChevronDownIcon size={12} /> : <ChevronRightIcon size={12} />}
                            </button>
                          ) : (
                            <span />
                          )}
                        </div>
                        {isExpanded && row.detail ? (
                          <div
                            className="mono"
                            style={{
                              paddingLeft: 120,
                              paddingBottom: 9,
                              fontSize: 12,
                              color: 'var(--ink-muted)',
                            }}
                          >
                            {row.detail}
                          </div>
                        ) : null}
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Collapsible Detection Details */}
              <div className="ed-disclosure" style={{ marginTop: 8 }}>
                <button
                  type="button"
                  className="ed-disclosure-btn"
                  aria-expanded={detailsOpen}
                  onClick={() => setDetailsOpen((v) => !v)}
                >
                  {detailsOpen ? <ChevronDownIcon size={13} /> : <ChevronRightIcon size={13} />}
                  <span>Detection details</span>
                </button>

                {detailsOpen ? (
                  <div className="ed-disclosure-body">
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 12,
                        flexWrap: 'wrap',
                        marginBottom: 12,
                        paddingBottom: 10,
                        borderBottom: '1px solid var(--border-subtle)',
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: 18, flexWrap: 'wrap', fontSize: 13 }}>
                        <span>
                          <span style={{ color: 'var(--ink-muted)', marginRight: 6 }}>Alert ID</span>
                          <span className="mono">{effectiveAlert.alert_id}</span>
                        </span>
                        <span>
                          <span style={{ color: 'var(--ink-muted)', marginRight: 6 }}>Score</span>
                          <span className="mono">
                            {evidenceBits.toFixed(1)} bits
                            {calEmitBits !== null ? ` (threshold ${calEmitBits.toFixed(1)} bits)` : ''}
                          </span>
                        </span>
                        <span>
                          <span style={{ color: 'var(--ink-muted)', marginRight: 6 }}>
                            Advisory response guidance (emit-only — Oddleaf took no action)
                          </span>
                          <span>{humanizeAction(effectiveAlert.recommended_hook_action)}</span>
                        </span>
                      </div>

                      <button type="button" className="quiet-action" onClick={copyAlertId}>
                        {copiedId ? <CheckIcon size={12} /> : <CopyIcon size={12} />}
                        <span>{copiedId ? 'Copied' : 'Copy ID'}</span>
                      </button>
                    </div>

                    {channels.length > 0 ? (
                      <div style={{ marginBottom: 12 }}>
                        {channels.map((ch) => {
                          const maxBits = Math.max(channels[0]?.bits ?? 1, 1);
                          const pct = Math.min(100, (ch.bits / maxBits) * 100);
                          return (
                            <div key={ch.key} className="wf-row">
                              <span className="wf-name">{ch.label}</span>
                              <div className="wf-track">
                                <div className="wf-fill" style={{ width: `${pct}%`, background: 'var(--plum-fill)' }} />
                              </div>
                              <span className="wf-val">+{ch.bits.toFixed(1)}b</span>
                            </div>
                          );
                        })}
                      </div>
                    ) : null}

                    {effectiveAlert.summary ? (
                      <p style={{ fontSize: 13, color: 'var(--ink-secondary)', marginBottom: 10 }}>
                        {safeText(effectiveAlert.summary)}
                      </p>
                    ) : null}

                    <p style={{ fontSize: 12, color: 'var(--ink-muted)', marginBottom: 10 }}>
                      Oddleaf observes mirrored traffic and emits signed webhooks to downstream hooks; it does not block requests inline.
                    </p>

                    <details>
                      <summary
                        style={{
                          cursor: 'pointer',
                          fontSize: 12.5,
                          fontWeight: 500,
                          color: 'var(--ink-secondary)',
                        }}
                      >
                        Raw signal payload (JSON)
                      </summary>
                      <pre
                        className="code-dark"
                        style={{
                          marginTop: 8,
                          borderRadius: 'var(--rad-sm)',
                          background: 'var(--bg-code)',
                          maxHeight: 220,
                        }}
                      >
                        {JSON.stringify(effectiveAlert.signals ?? {}, null, 2)}
                      </pre>
                    </details>
                  </div>
                ) : null}
              </div>
            </div>

            {reviewHelpOpen ? (
              <div className="review-help-popover" role="region" aria-label="How reviews affect detection">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12 }}>
                  <div>
                    <strong style={{ color: 'var(--ink-primary)' }}>How reviews affect detection: </strong>
                    <span>
                      <strong>Confirm threat</strong> records the alert as a confirmed threat in the audit trail.{' '}
                      <strong>Expected behavior</strong> records legitimate activity so future calibration learns this pattern.{' '}
                      <strong>False alarm</strong> adjusts conformal calibration thresholds for this service without blocking traffic.
                    </span>
                  </div>
                  <button type="button" className="quiet-action" onClick={() => setReviewHelpOpen(false)}>
                    Close
                  </button>
                </div>
              </div>
            ) : null}

            {/* Pinned Sticky Bottom Review Bar (Matches Oddleaf-Timing-{light,dark}.png) */}
            <div className="review-bar" role="region" aria-label="Review this alert">
              <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <span style={{ fontSize: 14, fontWeight: 600, color: 'var(--ink-primary)' }}>
                  {effectiveAlert.verdict && effectiveAlert.verdict !== 'open'
                    ? `Reviewed: ${VERDICT_LABELS[effectiveAlert.verdict] ?? effectiveAlert.verdict}`
                    : 'Review this alert'}
                </span>
                {canFeedback ? (
                  <button
                    type="button"
                    className="icon-btn"
                    style={{ width: 24, height: 24 }}
                    aria-label="How reviews affect detection"
                    title="How reviews affect detection"
                    aria-expanded={reviewHelpOpen}
                    onClick={() => setReviewHelpOpen((v) => !v)}
                  >
                    <InfoCircleIcon size={14} />
                  </button>
                ) : (
                  <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
                    Read-only access — responder or admin role required.
                  </span>
                )}
              </div>

              <div className="btn-row">
                <button
                  type="button"
                  className={`btn ${effectiveAlert.verdict === 'true_positive' ? 'active-verdict' : ''}`}
                  disabled={!canFeedback || submitting}
                  onClick={() => void submitVerdict('true_positive')}
                >
                  Confirm threat
                </button>
                <button
                  type="button"
                  className={`btn ${effectiveAlert.verdict === 'expected_behavior' ? 'active-verdict' : ''}`}
                  disabled={!canFeedback || submitting}
                  onClick={() => void submitVerdict('expected_behavior')}
                >
                  Expected behavior
                </button>
                <button
                  type="button"
                  className={`btn ${effectiveAlert.verdict === 'false_positive' ? 'active-verdict' : ''}`}
                  disabled={!canFeedback || submitting}
                  onClick={() => void submitVerdict('false_positive')}
                >
                  False alarm
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </section>
  );
};
