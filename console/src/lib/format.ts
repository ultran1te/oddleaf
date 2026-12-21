/**
 * Safe plain-English formatters — guarantees NO plain JS object is ever rendered as JSX
 * (eliminates React Error #31 completely).
 */

export function safeText(value: unknown, fallback = ''): string {
  if (value === null || value === undefined) return fallback;
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (Array.isArray(value)) return value.map((v) => safeText(v)).filter(Boolean).join(', ');
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== null && v !== undefined && v !== false && v !== '')
      .map(([k, v]) => (v === true ? k.replace(/_/g, ' ') : `${k.replace(/_/g, ' ')}: ${safeText(v)}`));
    return entries.join(' · ') || fallback;
  }
  return fallback;
}

export interface EffectBadge {
  label: string;
  tone: 'ok' | 'high' | 'medium' | 'neutral';
}

export function formatEffectBadges(
  effect: unknown,
  effectSummary?: string | null
): EffectBadge[] {
  const sanitizePassive = (raw: string): string => {
    const trimmed = raw.trim();
    if (/allow\s+cross[- ]tenant/i.test(trimmed)) {
      return 'Treat cross-tenant reads as expected for matching staff. Continue monitoring unusual activity.';
    }
    // Strip numeric statistical prior fragments from user-facing Expected behavior summaries
    return trimmed
      .replace(/\s*·?\s*(?:Adjust|Cross-tenant|Risk)\s+prior\s+[+-]?\d+(?:\.\d+)?b/gi, '')
      .trim();
  };

  if (typeof effectSummary === 'string' && effectSummary.trim()) {
    const cleaned = sanitizePassive(effectSummary);
    return [{ label: cleaned || 'Treat matching activity as expected. Continue monitoring unusual activity.', tone: 'ok' }];
  }
  if (typeof effect === 'string' && effect.trim()) {
    const cleaned = sanitizePassive(effect);
    return [{ label: cleaned || 'Default passive scoring', tone: 'medium' }];
  }
  if (effect && typeof effect === 'object' && !Array.isArray(effect)) {
    const rec = effect as Record<string, unknown>;
    const badges: EffectBadge[] = [];
    if (rec.allow_cross_tenant === true) {
      badges.push({
        label: 'Treat cross-tenant reads as expected for matching staff. Continue monitoring unusual activity.',
        tone: 'ok',
      });
    }
    if (rec.isolate_signup_provenance === true) {
      badges.push({ label: 'Isolate shared-NAT provenance during clustering', tone: 'medium' });
    }
    if (badges.length > 0) return badges;
    if (typeof rec.cross_tenant_read_prior_bits === 'number' || typeof rec.prior_bits === 'number') {
      return [
        {
          label: 'Adjust passive scoring sensitivity for matching activity. Continue monitoring unusual activity.',
          tone: 'ok',
        },
      ];
    }
    const text = safeText(rec);
    return text ? [{ label: sanitizePassive(text), tone: 'neutral' }] : [{ label: 'Default passive scoring', tone: 'neutral' }];
  }
  return [{ label: 'Default passive scoring', tone: 'neutral' }];
}

const CATEGORY_LABELS: Record<string, string> = {
  idor_cross_actor: 'Cross-tenant data access',
  exfiltration_volume: 'Unusual bulk data read',
  context_shift: 'New device or network',
  error_probing: 'Repeated access errors',
  step0_recon_to_api: 'API spec scraping before probing',
  sequence_surprisal: 'Unusual request sequence',
  id_enumeration: 'Sequential ID scanning',
  workflow_transition_anomaly: 'Skipped normal workflow step',
  vector_drift: 'Request pattern changed',
  cadence_anomaly: 'Automated request speed',
};

export function humanizeCategory(cat: string): string {
  return CATEGORY_LABELS[cat] ?? cat.replace(/_/g, ' ');
}

const CHANNEL_LABELS: Record<string, string> = {
  E_idor: 'Cross-tenant access',
  E_payload: 'Bulk response volume',
  E_sequence: 'Unusual request sequence',
  E_context: 'New device or network',
  E_enum: 'Sequential ID scanning',
  E_workflow: 'Skipped workflow step',
  E_recon: 'API spec scraping',
  E_error: 'Repeated access errors',
  E_pyramid: 'Coordinated multi-IP campaign',
};

export function humanizeChannel(channel: string): string {
  return CHANNEL_LABELS[channel] ?? channel.replace(/^E_/, '').replace(/_/g, ' ');
}

export function humanizeAction(action: string): string {
  const map: Record<string, string> = {
    revoke_token: 'Revoke session or API token',
    step_up_auth: 'Require step-up MFA check',
    throttle: 'Rate-limit actor requests',
    shadow_sandbox: 'Route to shadow sandbox',
    observe: 'Monitor only (no action needed)',
  };
  return map[action] ?? action.replace(/_/g, ' ');
}

export function formatUtcTime(tsMs: number): string {
  try {
    return new Date(tsMs).toISOString().slice(11, 19);
  } catch {
    return '--:--:--';
  }
}
