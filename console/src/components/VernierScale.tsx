import React from 'react';
import type { RelatedRequestRow } from '../lib/types';

/**
 * 1. Vernier Readiness Tick Cells (Overview Traffic table: ■■ 2 / 2, ■■■■□ 4 / 5)
 * Renders crisp vertical filled/hollow precision ticks capped at 10 visual ticks for large services.
 */
export const VernierReadinessTicks: React.FC<{ ready: number; total: number }> = ({ ready, total }) => {
  const safeTotal = Math.max(0, total);
  const safeReady = Math.min(safeTotal, Math.max(0, ready));
  const visualCount = Math.min(safeTotal, 10);
  const filledCount = safeTotal > 10 ? Math.round((safeReady / safeTotal) * 10) : safeReady;

  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', justifyContent: 'flex-end' }}>
      {visualCount > 0 ? (
        <span className="vernier-ticks" aria-hidden="true">
          {Array.from({ length: visualCount }).map((_, idx) => (
            <span key={idx} className={`vernier-cell ${idx < filledCount ? '' : 'hollow'}`} />
          ))}
        </span>
      ) : null}
      <span className="mono" style={{ color: safeReady < safeTotal ? 'var(--ink-primary)' : 'var(--ink-secondary)' }}>
        {safeReady} / {safeTotal}
      </span>
    </span>
  );
};

function formatRelOffset(deltaMs: number): string {
  const abs = Math.abs(deltaMs);
  const sign = deltaMs < 0 ? '-' : '+';
  if (abs < 1000) return `${sign}${Math.round(abs)} ms`;
  const sec = abs / 1000;
  return `${sign}${sec >= 10 ? sec.toFixed(0) : sec.toFixed(1)} s`;
}

/**
 * Selects the tight burst cluster around anchorTsMs (±10 s) so an unrelated
 * earlier benign request (-32 s) never squishes a 4-second burst into 10% of the ruler.
 */
export function selectBurstCluster(items: RelatedRequestRow[], anchorTsMs: number): RelatedRequestRow[] {
  if (items.length <= 2) return items;
  const near = items.filter((r) => Math.abs(r.timestamp_ms - anchorTsMs) <= 10_000);
  if (near.length >= 2) {
    const nearErrorsOrAlert = near.filter(
      (r) => r.status_code >= 400 || r.relation === 'this_alert' || r.relation === 'earlier_alert' || r.relation === 'later_alert'
    );
    if (nearErrorsOrAlert.length >= 2) return nearErrorsOrAlert;
    return near;
  }
  return items;
}

/**
 * 2. Vernier Caliper Burst Timeline (AlertsView — matches Oddleaf-Timing-{light,dark}.png)
 * Plots related requests along a calibrated ruler relative to the cited alert timestamp.
 */
export const VernierBurstScale: React.FC<{
  items: RelatedRequestRow[];
  anchorTsMs: number;
  selectedEventId?: string | null;
  onSelectEvent?: (req: RelatedRequestRow) => void;
}> = ({ items, anchorTsMs, selectedEventId, onSelectEvent }) => {
  const cluster = selectBurstCluster(items, anchorTsMs);
  if (cluster.length < 2) return null;

  const sorted = [...cluster].sort((a, b) => a.timestamp_ms - b.timestamp_ms);
  const minTs = sorted[0].timestamp_ms;
  const maxTs = sorted[sorted.length - 1].timestamp_ms;
  const spanMs = Math.max(1, maxTs - minTs);

  const positions = sorted.map((req) => ((req.timestamp_ms - minTs) / spanMs) * 100);
  const citedIdx = sorted.findIndex((r) => r.relation === 'this_alert');
  const citedPct = citedIdx >= 0 ? positions[citedIdx] : -100;

  // Collision-free label selection: always label "This alert", plus ticks >= 13% apart
  let lastLabeledPct = -100;
  const shouldLabel = sorted.map((req, idx) => {
    const pct = positions[idx];
    if (req.relation === 'this_alert') {
      lastLabeledPct = pct;
      return true;
    }
    if (Math.abs(pct - citedPct) < 13) return false;
    if (idx === 0 || idx === sorted.length - 1 || pct - lastLabeledPct >= 14) {
      lastLabeledPct = pct;
      return true;
    }
    return false;
  });

  return (
    <div className="vernier-burst-wrap" aria-label="Request timing burst scale">
      <div className="vernier-ruler">
        {sorted.map((req, idx) => {
          const pct = positions[idx];
          const isCited = req.relation === 'this_alert';
          const isSelected = selectedEventId === req.event_id;
          const deltaMs = req.timestamp_ms - anchorTsMs;

          return (
            <button
              key={req.event_id}
              type="button"
              className={`vernier-tick-btn ${isCited || isSelected ? 'cited' : ''}`}
              style={{ left: `${Math.min(100, Math.max(0, pct))}%` }}
              title={`${req.method} ${req.route_template} · HTTP ${req.status_code} (${isCited ? 'This alert' : formatRelOffset(deltaMs)})`}
              onClick={() => onSelectEvent?.(req)}
            >
              {shouldLabel[idx] ? (
                <span className="vernier-tick-lbl">
                  {isCited ? 'This alert' : formatRelOffset(deltaMs)}
                </span>
              ) : null}
            </button>
          );
        })}
      </div>
    </div>
  );
};

/**
 * 3. Vernier Caliper Response Timing Bar (EventInspector — matches Oddleaf-Event-light.png)
 * ONLY renders when BOTH total (> 0) and first_downstream_byte (>= 0, <= total) are present!
 * NEVER fabricates upstream latency or zero duration!
 */
export const VernierTimingBar: React.FC<{
  totalMs: number | null | undefined;
  firstByteMs: number | null | undefined;
}> = ({ totalMs, firstByteMs }) => {
  if (typeof totalMs !== 'number' || !Number.isFinite(totalMs) || totalMs <= 0) {
    return null;
  }

  const hasTtfb =
    typeof firstByteMs === 'number' &&
    Number.isFinite(firstByteMs) &&
    firstByteMs >= 0 &&
    firstByteMs <= totalMs;

  if (!hasTtfb) {
    // Render honest single total duration line without fabricating TTFB split
    return (
      <div style={{ marginBottom: 18 }}>
        <div className="section-bar" style={{ marginBottom: 6 }}>
          <h3 className="section-h">Response timing</h3>
          <span className="mono" style={{ fontWeight: 500, color: 'var(--ink-primary)' }}>
            {totalMs.toFixed(1)} ms total
          </span>
        </div>
        <div style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
          Time to first byte was not emitted by this source.
        </div>
      </div>
    );
  }

  const ttfb = firstByteMs as number;
  const rem = Math.max(0, totalMs - ttfb);
  const ttfbPct = Math.min(98, Math.max(2, (ttfb / totalMs) * 100));

  // Build 4 clean axis ticks across 0 .. totalMs
  const step = totalMs / 4;
  const ticks = [0, step, step * 2, step * 3, totalMs];

  return (
    <div style={{ marginBottom: 22 }} aria-label="Response timing scale">
      <div className="section-bar" style={{ marginBottom: 8 }}>
        <h3 className="section-h">Response timing</h3>
        <span className="mono" style={{ fontWeight: 500, color: 'var(--ink-primary)' }}>
          {totalMs.toFixed(1)} ms total
        </span>
      </div>

      <div className="vernier-timing-scale">
        <div className="vernier-timing-ttfb" style={{ width: `${ttfbPct}%` }} />
        <div className="vernier-timing-rem" />
      </div>

      <div className="vernier-timing-axis">
        {ticks.map((v, i) => (
          <span key={i}>
            {i === 0 ? '0 ms' : i === ticks.length - 1 ? `${totalMs.toFixed(1)} ms` : `${Math.round(v)} ms`}
          </span>
        ))}
      </div>

      <div style={{ display: 'flex', alignItems: 'center', gap: 22, flexWrap: 'wrap', fontSize: 13 }}>
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
          <span style={{ width: 8, height: 8, borderRadius: 2, background: 'var(--plum-fill)' }} />
          <span style={{ color: 'var(--ink-secondary)' }}>Time to first byte</span>
          <strong className="mono" style={{ color: 'var(--ink-primary)' }}>{ttfb.toFixed(1)} ms</strong>
        </span>
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
          <span style={{ width: 8, height: 8, borderRadius: 2, background: 'var(--plum-light)' }} />
          <span style={{ color: 'var(--ink-secondary)' }}>Remaining response</span>
          <strong className="mono" style={{ color: 'var(--ink-primary)' }}>{rem.toFixed(1)} ms</strong>
        </span>
      </div>
    </div>
  );
};
