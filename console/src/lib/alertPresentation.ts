import type { AlertContextResponse, AlertEvent } from './types';
import { humanizeCategory, humanizeChannel } from './format';

/**
 * Pure structured-signal derivation helpers for the Alerts & Overview editorial UI.
 * NEVER parses free-text detector summary paragraphs to manufacture facts.
 */

const HTTP_STATUS_TEXT: Record<number, string> = {
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  404: 'Not Found',
  429: 'Too Many Requests',
  500: 'Internal Server Error',
  502: 'Bad Gateway',
  503: 'Service Unavailable',
};

function getCitedRoute(alert: AlertEvent): string | null {
  const s = alert.signals ?? {};
  if (typeof s.cited_route_template === 'string' && s.cited_route_template.trim()) {
    return s.cited_route_template.trim();
  }
  if (Array.isArray(alert.sample_routes) && alert.sample_routes.length > 0) {
    const raw = alert.sample_routes[0];
    // Strip leading HTTP method if sample_routes contains "GET /path"
    const parts = raw.trim().split(/\s+/);
    return parts.length >= 2 && /^[A-Z]{3,7}$/.test(parts[0]) ? parts.slice(1).join(' ') : raw.trim();
  }
  return null;
}

function getRouteLeaf(route: string): string {
  const clean = route.split('?')[0].replace(/\/+$/, '');
  const segs = clean.split('/').filter(Boolean);
  if (segs.length === 0) return route;
  const last = segs[segs.length - 1];
  // If leaf is generic like "records" or a placeholder "{id}", use the collection noun before it
  if ((last === 'records' || /^\{.+\}$/.test(last)) && segs.length >= 2) {
    return segs[segs.length - 2];
  }
  return last;
}

function singularizeNoun(noun: string): string {
  if (noun.endsWith('ies') && noun.length > 4) return noun.slice(0, -3) + 'y';
  if (noun.endsWith('s') && !noun.endsWith('ss') && noun.length > 3) return noun.slice(0, -1);
  return noun;
}

function getContextFlags(alert: AlertEvent): string[] {
  const raw = alert.signals?.context_shift_flags;
  return Array.isArray(raw) ? raw.map(String) : [];
}

/**
 * Compact distinguishing fact for the Alerts queue rail & Overview table.
 * Strictly derived from structured signals.cited_* / route metrics.
 */
export function deriveQueueFact(alert: AlertEvent, fullPath = false): string {
  const s = alert.signals ?? {};
  const status = typeof s.cited_status_code === 'number' ? s.cited_status_code : null;
  const route = getCitedRoute(alert);
  const respBytes = typeof s.cited_resp_bytes === 'number' ? s.cited_resp_bytes : null;
  const crossHits = typeof s.cross_actor_id_hits === 'number' ? s.cross_actor_id_hits : 0;

  if (status !== null && status >= 400 && route) {
    const target = fullPath ? route : getRouteLeaf(route);
    return `${status} on ${target}`;
  }

  if (respBytes !== null && alert.categories.includes('exfiltration_volume')) {
    const noun = route ? singularizeNoun(getRouteLeaf(route)) : 'data';
    return `${respBytes.toLocaleString()} B ${noun} response`;
  }

  if (crossHits > 0 && route) {
    const noun = singularizeNoun(getRouteLeaf(route));
    return `${crossHits} cross-tenant ${noun} reads`;
  }

  if (respBytes !== null && route) {
    const noun = singularizeNoun(getRouteLeaf(route));
    return `${respBytes.toLocaleString()} B on ${fullPath ? route : noun}`;
  }

  if (route) {
    return `${humanizeCategory(alert.categories[0] ?? 'vector_drift')} on ${fullPath ? route : getRouteLeaf(route)}`;
  }

  return humanizeCategory(alert.categories[0] ?? 'vector_drift');
}

/**
 * Secondary concise difference line for Overview rows.
 */
export function deriveOverviewSubline(alert: AlertEvent): string {
  const flags = getContextFlags(alert);
  const hasNet = flags.some((f) => /ip|subnet|asn/i.test(f));
  const hasClient = flags.some((f) => /ua|user_agent|header|tls|ja4/i.test(f));
  const parts: string[] = [];

  if (hasNet && hasClient) parts.push('New network and client');
  else if (hasNet) parts.push('New network');
  else if (hasClient) parts.push('New client fingerprint');

  if (alert.categories.includes('vector_drift')) parts.push('Request pattern changed');
  if (alert.categories.includes('idor_cross_actor')) parts.push('Cross-tenant access');

  if (parts.length > 0) return parts.join(' · ');
  const route = getCitedRoute(alert);
  return route ?? alert.categories.map(humanizeCategory).slice(0, 2).join(' · ');
}

/**
 * Event-specific main heading for the Alerts detail pane (24–28px).
 * Strictly derived from structured signals; falls back cleanly when fields are absent.
 */
export function deriveEventHeadline(alert: AlertEvent): string {
  const s = alert.signals ?? {};
  const flags = getContextFlags(alert);
  const hasNet = flags.some((f) => /ip|subnet|asn/i.test(f)) || alert.categories.includes('context_shift');
  const status = typeof s.cited_status_code === 'number' ? s.cited_status_code : null;
  const route = getCitedRoute(alert);
  const routeLow = (route ?? '').toLowerCase();
  const respBytes = typeof s.cited_resp_bytes === 'number' ? s.cited_resp_bytes : null;
  const crossHits = typeof s.cross_actor_id_hits === 'number' ? s.cross_actor_id_hits : 0;

  if (hasNet && status === 403 && route) {
    if (routeLow.includes('admin') && routeLow.includes('export')) {
      return 'New network and a denied admin export';
    }
    return `New network and a denied request to ${getRouteLeaf(route)}`;
  }

  if (hasNet && status !== null && status >= 400 && route) {
    return `New network and HTTP ${status} on ${getRouteLeaf(route)}`;
  }

  if (alert.categories.includes('exfiltration_volume') && route) {
    const noun = singularizeNoun(getRouteLeaf(route));
    if (respBytes !== null) {
      return `Unusual ${respBytes.toLocaleString()} B ${noun} response`;
    }
    return `Unusual bulk ${noun} response`;
  }

  if (alert.categories.includes('idor_cross_actor')) {
    if (crossHits > 0 && route) {
      return `Cross-tenant access on ${getRouteLeaf(route)} (${crossHits} foreign records)`;
    }
    return 'Unusual cross-tenant access';
  }

  if (status === 403 && route) {
    return `Denied access on ${getRouteLeaf(route)}`;
  }

  if (hasNet) {
    return 'New network and client context';
  }

  return humanizeCategory(alert.categories[0] ?? 'vector_drift');
}

export interface EvidenceRowItem {
  label: string;
  value: string;
  detail?: string;
}

/**
 * Builds 2–3 aligned Evidence rows from structured signals ONLY.
 * Enforces honest ratio math: route_byte_vs_p90 beside p90, route_byte_vs_p50 beside median.
 */
export function deriveEvidenceRows(alert: AlertEvent): EvidenceRowItem[] {
  const s = alert.signals ?? {};
  const flags = getContextFlags(alert);
  const rows: EvidenceRowItem[] = [];

  // 1. Network
  const newIp = flags.some((f) => /new_ip|unseen_ip|ip_shift/i.test(f));
  const newSub = flags.some((f) => /subnet|asn/i.test(f));
  const citedIp = typeof s.cited_client_ip === 'string' ? s.cited_client_ip : null;
  const baselineIps = Array.isArray(s.baseline_seen_ips) ? (s.baseline_seen_ips as string[]) : [];

  if (newIp || newSub) {
    const netText =
      newIp && newSub
        ? 'New IP address and subnet'
        : newSub
          ? 'New network subnet'
          : 'New IP address';
    const detail = citedIp
      ? baselineIps.length > 0
        ? `Observed ${citedIp} (previously seen: ${baselineIps.slice(0, 3).join(', ')})`
        : `Observed ${citedIp} · Usual range unavailable`
      : undefined;
    rows.push({ label: 'Network', value: netText, detail });
  }

  // 2. Client
  const newUa = flags.some((f) => /ua|user_agent/i.test(f));
  const newHeader = flags.some((f) => /header/i.test(f));
  const newTls = flags.some((f) => /tls|ja4/i.test(f));
  const citedUa = typeof s.cited_user_agent === 'string' ? s.cited_user_agent : null;
  const baselineUas = Array.isArray(s.baseline_seen_uas) ? (s.baseline_seen_uas as string[]) : [];

  if (newUa || newHeader || newTls) {
    const parts: string[] = [];
    if (newUa) parts.push('user agent');
    if (newHeader) parts.push('header fingerprint');
    if (newTls) parts.push('TLS fingerprint');
    const joined =
      parts.length === 3
        ? `New ${parts[0]}, ${parts[1]} and ${parts[2]}`
        : parts.length === 2
          ? `New ${parts[0]} and ${parts[1]}`
          : `New ${parts[0]}`;
    const detail = citedUa
      ? baselineUas.length > 0
        ? `Observed "${citedUa}" (prior: "${baselineUas[0]}")`
        : `Observed "${citedUa}"`
      : undefined;
    rows.push({ label: 'Client', value: joined, detail });
  }

  // 3. Response / Volume / Access
  const status = typeof s.cited_status_code === 'number' ? s.cited_status_code : null;
  const route = getCitedRoute(alert);
  const respBytes = typeof s.cited_resp_bytes === 'number' ? s.cited_resp_bytes : null;
  const p90 = typeof s.route_clean_p90_bytes === 'number' && s.route_clean_p90_bytes > 0 ? s.route_clean_p90_bytes : null;
  const p50 = typeof s.route_clean_p50_bytes === 'number' && s.route_clean_p50_bytes > 0 ? s.route_clean_p50_bytes : null;
  const samples = typeof s.route_clean_samples === 'number' ? s.route_clean_samples : null;
  const winSec = typeof s.route_window_sec === 'number' ? s.route_window_sec : null;

  if (status !== null && status >= 400 && route) {
    const statusName = HTTP_STATUS_TEXT[status] ? ` (${HTTP_STATUS_TEXT[status]})` : '';
    const missingHist =
      respBytes !== null && respBytes > 0 && p90 === null && p50 === null && alert.categories.includes('exfiltration_volume');
    rows.push({
      label: 'Response',
      value: `HTTP ${status}${statusName} on the request to ${getRouteLeaf(route)}${missingHist ? ' · Usual range unavailable' : ''}`,
      detail: `Path ${route}${respBytes !== null ? ` · ${respBytes.toLocaleString()} B` : ''}`,
    });
  } else if (respBytes !== null && respBytes > 0) {
    // Strictly honest ratio calculation — NEVER show mismatched ratio beside p90!
    if (p90 !== null) {
      const ratioP90 =
        typeof s.route_byte_vs_p90 === 'number'
          ? s.route_byte_vs_p90
          : Number((respBytes / p90).toFixed(1));
      const sampleMeta =
        samples !== null
          ? `${samples} comparable baseline samples${winSec ? ` (${Math.round(winSec / 60)}m window)` : ''}`
          : undefined;
      rows.push({
        label: 'Response',
        value: `${respBytes.toLocaleString()} B (${ratioP90.toFixed(1)}× route p90 of ${Math.round(p90).toLocaleString()} B)`,
        detail:
          p50 !== null
            ? `Route median (p50): ${Math.round(p50).toLocaleString()} B${sampleMeta ? ` · ${sampleMeta}` : ''}`
            : sampleMeta,
      });
    } else if (p50 !== null) {
      const ratioP50 =
        typeof s.route_byte_vs_p50 === 'number'
          ? s.route_byte_vs_p50
          : Number((respBytes / p50).toFixed(1));
      rows.push({
        label: 'Response',
        value: `${respBytes.toLocaleString()} B (${ratioP50.toFixed(1)}× route median of ${Math.round(p50).toLocaleString()} B)`,
        detail: samples !== null ? `${samples} comparable baseline samples` : undefined,
      });
    } else {
      rows.push({
        label: 'Response',
        value: `${respBytes.toLocaleString()} B response · Usual range unavailable`,
        detail: route ? `Path ${route}` : undefined,
      });
    }
  } else if (alert.categories.includes('exfiltration_volume') && p90 === null && p50 === null) {
    rows.push({
      label: 'Response',
      value: 'Unusual response volume · Usual range unavailable',
      detail: route ? `Path ${route}` : undefined,
    });
  }

  // 4. Cross-tenant / pattern fallback if fewer than 2 rows
  const crossHits = typeof s.cross_actor_id_hits === 'number' ? s.cross_actor_id_hits : 0;
  if (crossHits > 0 && rows.length < 3) {
    const owners = typeof s.cross_actor_distinct_owners === 'number' ? s.cross_actor_distinct_owners : 0;
    rows.push({
      label: 'Access',
      value:
        owners > 0
          ? `${crossHits} records belonging to ${owners} other account${owners === 1 ? '' : 's'}`
          : `${crossHits} cross-tenant record hits`,
    });
  }

  if (rows.length === 0) {
    rows.push({
      label: 'Pattern',
      value: alert.categories.map(humanizeCategory).join(', ') || 'Behavioral deviation observed',
      detail: 'Usual range unavailable for this event',
    });
  }

  return rows.slice(0, 3);
}

/**
 * Heading for the Related Requests section.
 * Only uses a burst title when reliable_association is true; otherwise "Nearby requests".
 */
export function deriveRelatedHeading(ctx: AlertContextResponse | null): string {
  if (!ctx?.related_requests) return 'Nearby requests';
  if (!ctx.related_requests.reliable_association) return 'Nearby requests';
  const bs = ctx.related_requests.burst_summary;
  if (bs && bs.total_requests > 1) {
    const spanSec = Math.max(1, Math.round((bs.span_ms ?? 0) / 1000));
    const dom = (bs.dominant_route ?? '').toLowerCase();
    if (bs.denied_count > 1 && dom.includes('admin') && dom.includes('export')) {
      return `${bs.denied_count} denied admin exports in ${spanSec}s`;
    }
    if (bs.denied_count > 1 && dom.includes('admin')) {
      return `${bs.denied_count} denied admin requests in ${spanSec}s`;
    }
    if (bs.denied_count > 1) {
      return `${bs.denied_count} denied requests in ${spanSec}s`;
    }
    if (bs.errors_4xx > 1) {
      return `${bs.errors_4xx} error requests in ${spanSec}s`;
    }
    return `${bs.total_requests} related requests in ${spanSec}s`;
  }
  return 'Related requests';
}

export function extractEvidenceChannels(alert: AlertEvent): Array<{ key: string; label: string; bits: number }> {
  const raw = (alert.signals?.evidence_breakdown ?? alert.signals?.channel_bits ?? {}) as Record<string, unknown>;
  return Object.entries(raw)
    .filter(([, v]) => typeof v === 'number' && v > 0)
    .map(([k, v]) => {
      const key = k.startsWith('E_') ? k : `E_${k}`;
      return { key, label: humanizeChannel(key), bits: v as number };
    })
    .sort((a, b) => b.bits - a.bits);
}

export function extractEvidenceBits(alert: AlertEvent): number {
  const b = alert.signals?.evidence_bits;
  if (typeof b === 'number') return b;
  return Number((alert.risk_score / 6.0).toFixed(1));
}

/**
 * Splits a normalized path into prefix + bold final distinguishing segment
 * (e.g. "/api/v1/admin/orgs/" + "resource").
 */
export function splitPathLeaf(path: string): { prefix: string; leaf: string } {
  const clean = path.trim();
  const lastSlash = clean.lastIndexOf('/');
  if (lastSlash < 0 || lastSlash === clean.length - 1) {
    return { prefix: '', leaf: clean };
  }
  return {
    prefix: clean.slice(0, lastSlash + 1),
    leaf: clean.slice(lastSlash + 1),
  };
}

/**
 * Precision short title for the Alerts left rail & Overview Activity column
 * (matches Oddleaf-Activity & Oddleaf-Timing: "Admin export denied", "Large invoice response").
 */
export function deriveShortAlertTitle(alert: AlertEvent): string {
  const s = alert.signals ?? {};
  const status = typeof s.cited_status_code === 'number' ? s.cited_status_code : null;
  const route = getCitedRoute(alert);
  const routeLow = (route ?? '').toLowerCase();

  if (status === 403 && route) {
    if (routeLow.includes('admin') && routeLow.includes('export')) return 'Admin export denied';
    if (routeLow.includes('export')) return 'Export request denied';
    return `${getRouteLeaf(route)} access denied`;
  }
  if (alert.categories.includes('exfiltration_volume') && route) {
    const noun = singularizeNoun(getRouteLeaf(route));
    return `Large ${noun} response`;
  }
  if (alert.categories.includes('idor_cross_actor')) {
    return 'Cross-tenant access';
  }
  if (status !== null && status >= 400 && route) {
    return `HTTP ${status} on ${getRouteLeaf(route)}`;
  }
  return humanizeCategory(alert.categories[0] ?? 'vector_drift');
}

/**
 * Right-aligned compact distinguishing mono value for the Alerts queue row
 * (e.g. final route segment or byte count).
 */
export function deriveQueueMetricValue(alert: AlertEvent): string {
  const s = alert.signals ?? {};
  const status = typeof s.cited_status_code === 'number' ? s.cited_status_code : null;
  const route = getCitedRoute(alert);
  const respBytes = typeof s.cited_resp_bytes === 'number' ? s.cited_resp_bytes : null;

  if (alert.categories.includes('exfiltration_volume') && respBytes !== null) {
    return `${respBytes.toLocaleString()} B`;
  }
  if (status !== null && status >= 400 && route) {
    return getRouteLeaf(route);
  }
  if (respBytes !== null) {
    return `${respBytes.toLocaleString()} B`;
  }
  return route ? getRouteLeaf(route) : '';
}

/**
 * Structured mono request summary line for Overview Activity sub-row
 * (e.g. { method: "GET", path: "/api/v1/resource", suffix: "403" | "bytes" }).
 */
export function deriveOverviewRequestLine(alert: AlertEvent): {
  method: string;
  path: string | null;
  suffix: string;
} {
  const s = alert.signals ?? {};
  const method = typeof s.cited_method === 'string' && s.cited_method ? s.cited_method : 'GET';
  const path = getCitedRoute(alert);
  const status = typeof s.cited_status_code === 'number' ? s.cited_status_code : null;
  const respBytes = typeof s.cited_resp_bytes === 'number' ? s.cited_resp_bytes : null;

  let suffix = '';
  if (status !== null && status >= 400) suffix = String(status);
  else if (respBytes !== null) suffix = `${respBytes.toLocaleString()} B`;
  else if (status !== null) suffix = String(status);

  return { method, path, suffix };
}
