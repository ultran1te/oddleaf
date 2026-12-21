import React, { useId, useState } from 'react';

export interface LineSeriesDef {
  key: string;
  label: string;
  color: string;
  values: number[];
  unit?: string;
  dashed?: boolean;
  axis?: 'left' | 'right';
}

export interface AlertMarker {
  index: number;
  count: number;
}

interface LineChartProps {
  labels: string[];
  series: LineSeriesDef[];
  gaps?: boolean[];
  /** Aligned integer alert markers plotted along the primary timeline (no dual axis required) */
  alertMarkers?: AlertMarker[];
  height?: number;
  ariaLabel: string;
}

/**
 * Pure responsive SVG line chart with optional aligned integer alert markers
 * and hatched missing-traffic gap intervals.
 */
export const LineChart: React.FC<LineChartProps> = ({
  labels,
  series,
  gaps,
  alertMarkers,
  height = 196,
  ariaLabel,
}) => {
  const uid = useId().replace(/:/g, '');
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const n = labels.length;
  if (n === 0 || series.length === 0) {
    return (
      <div style={{ padding: '28px 0', color: 'var(--ink-muted)', fontSize: 13.5 }}>
        No data points in this time window.
      </div>
    );
  }

  const hasRightAxis = series.some((s) => s.axis === 'right');
  const W = 720;
  const H = height;
  const padL = 42;
  const padR = hasRightAxis ? 36 : 16;
  const padT = 18;
  const padB = 26;
  const innerW = W - padL - padR;
  const innerH = H - padT - padB;

  const leftValues = series.filter((s) => s.axis !== 'right').flatMap((s) => s.values);
  const rightValues = series.filter((s) => s.axis === 'right').flatMap((s) => s.values);
  const maxLeft = Math.max(1, ...leftValues);
  const maxRight = Math.max(1, ...rightValues);

  const xAt = (i: number) => padL + (n > 1 ? (i / (n - 1)) * innerW : innerW / 2);
  const yAt = (v: number, axis?: 'left' | 'right') => {
    const denom = axis === 'right' ? maxRight : maxLeft;
    return padT + innerH - (Math.max(0, v) / denom) * innerH;
  };

  const fmtTick = (v: number) =>
    v >= 1000 ? `${(v / 1000).toFixed(1)}k` : Number.isInteger(v) ? String(v) : v.toFixed(1);

  const paths = series.map((s) => {
    const pts = s.values.map((v, i) => ({ x: xAt(i), y: yAt(v, s.axis), v }));
    const d = pts.map((p, i) => `${i === 0 ? 'M' : 'L'}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ');
    return { series: s, d, pts };
  });

  const markerMap = new Map<number, number>();
  for (const m of alertMarkers ?? []) {
    if (m.count > 0 && m.index >= 0 && m.index < n) {
      markerMap.set(m.index, Math.round(m.count));
    }
  }

  // Contiguous hatched gap intervals (distinct from true zero!)
  const gapRects: Array<{ x1: number; x2: number }> = [];
  if (gaps && gaps.length === n) {
    const step = n > 1 ? innerW / (n - 1) : innerW;
    let start: number | null = null;
    for (let i = 0; i < n; i++) {
      if (gaps[i] && start === null) start = i;
      if ((!gaps[i] || i === n - 1) && start !== null) {
        const endIdx = gaps[i] ? i : i - 1;
        gapRects.push({
          x1: Math.max(padL, xAt(start) - step * 0.45),
          x2: Math.min(W - padR, xAt(endIdx) + step * 0.45),
        });
        start = null;
      }
    }
  }

  const labelStep = Math.max(1, Math.floor((n - 1) / 5));
  const primaryPts = paths[0]?.pts ?? [];

  return (
    <div style={{ position: 'relative' }} onMouseLeave={() => setHoverIdx(null)}>
      <svg
        viewBox={`0 0 ${W} ${H}`}
        width="100%"
        style={{ display: 'block', height }}
        role="img"
        aria-label={ariaLabel}
      >
        <defs>
          <pattern id={`gap-${uid}`} width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
            <rect width="6" height="6" fill="var(--chart-gap)" />
            <line x1="0" y1="0" x2="0" y2="6" stroke="var(--chart-gap-stroke)" strokeWidth="1.5" />
          </pattern>
        </defs>

        {/* Horizontal Gridlines & Axis Ticks */}
        {[0, 0.5, 1].map((frac) => {
          const y = padT + innerH - frac * innerH;
          return (
            <g key={frac}>
              <line
                x1={padL}
                x2={W - padR}
                y1={y}
                y2={y}
                stroke="var(--chart-grid)"
                strokeWidth="1"
                strokeDasharray={frac === 0 ? undefined : '3 3'}
              />
              <text
                x={padL - 8}
                y={y + 3.5}
                textAnchor="end"
                fill="var(--ink-muted)"
                fontSize="10.5"
                fontFamily="IBM Plex Mono, monospace"
              >
                {fmtTick(frac * maxLeft)}
              </text>
              {hasRightAxis ? (
                <text
                  x={W - padR + 8}
                  y={y + 3.5}
                  textAnchor="start"
                  fill="var(--coral)"
                  fontSize="10.5"
                  fontFamily="IBM Plex Mono, monospace"
                >
                  {fmtTick(frac * maxRight)}
                </text>
              ) : null}
            </g>
          );
        })}

        {/* Hatched Missing-Traffic Gap Intervals */}
        {gapRects.map((g, idx) => (
          <rect
            key={idx}
            x={g.x1}
            y={padT}
            width={Math.max(4, g.x2 - g.x1)}
            height={innerH}
            fill={`url(#gap-${uid})`}
          />
        ))}

        {/* Clean Line Series */}
        {paths.map(({ series: s, d, pts }) => (
          <g key={s.key}>
            <path
              d={d}
              fill="none"
              stroke={s.color}
              strokeWidth="2"
              strokeDasharray={s.dashed ? '4 3' : undefined}
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            {hoverIdx !== null && pts[hoverIdx] ? (
              <circle
                cx={pts[hoverIdx].x}
                cy={pts[hoverIdx].y}
                r="4"
                fill="var(--bg-canvas)"
                stroke={s.color}
                strokeWidth="2"
              />
            ) : null}
          </g>
        ))}

        {/* Aligned Integer Alert Markers */}
        {Array.from(markerMap.entries()).map(([idx, count]) => {
          const x = xAt(idx);
          const ptY = primaryPts[idx]?.y ?? padT + innerH;
          return (
            <g key={`mk-${idx}`}>
              <line
                x1={x}
                x2={x}
                y1={ptY}
                y2={padT + innerH}
                stroke="var(--coral)"
                strokeWidth="1"
                strokeDasharray="2 2"
                opacity="0.65"
              />
              <circle cx={x} cy={ptY} r="4.5" fill="var(--coral)" stroke="var(--bg-canvas)" strokeWidth="1.5" />
              <text
                x={x}
                y={Math.max(11, ptY - 8)}
                textAnchor="middle"
                fill="var(--coral)"
                fontSize="10.5"
                fontWeight="600"
                fontFamily="IBM Plex Mono, monospace"
              >
                {count}
              </text>
            </g>
          );
        })}

        {/* Hover Crosshair */}
        {hoverIdx !== null ? (
          <line
            x1={xAt(hoverIdx)}
            x2={xAt(hoverIdx)}
            y1={padT}
            y2={padT + innerH}
            stroke="var(--border-strong)"
            strokeWidth="1"
            strokeDasharray="2 2"
          />
        ) : null}

        {/* X-Axis Labels */}
        {labels.map((lbl, i) => {
          if (i !== 0 && i !== n - 1 && i % labelStep !== 0) return null;
          return (
            <text
              key={`${lbl}-${i}`}
              x={xAt(i)}
              y={H - 6}
              textAnchor={i === 0 ? 'start' : i === n - 1 ? 'end' : 'middle'}
              fill="var(--ink-muted)"
              fontSize="10.5"
              fontFamily="IBM Plex Mono, monospace"
            >
              {lbl}
            </text>
          );
        })}

        {/* Invisible Hover Hit Slices */}
        {labels.map((_, i) => {
          const step = n > 1 ? innerW / (n - 1) : innerW;
          const x = Math.max(padL, xAt(i) - step / 2);
          const w = Math.min(W - padR - x, step);
          return (
            <rect
              key={i}
              x={x}
              y={padT}
              width={Math.max(8, w)}
              height={innerH}
              fill="transparent"
              onMouseEnter={() => setHoverIdx(i)}
            />
          );
        })}
      </svg>

      {/* Quiet Interactive Hover Tooltip */}
      {hoverIdx !== null ? (
        <div
          style={{
            position: 'absolute',
            top: 6,
            right: 12,
            background: 'var(--bg-canvas)',
            border: '1px solid var(--border-strong)',
            borderRadius: 6,
            padding: '7px 10px',
            boxShadow: 'var(--elev-2)',
            fontSize: 12,
            pointerEvents: 'none',
            minWidth: 156,
          }}
        >
          <div className="mono" style={{ fontSize: 11, color: 'var(--ink-muted)', marginBottom: 4 }}>
            {labels[hoverIdx]} UTC
            {gaps?.[hoverIdx] ? ' · traffic gap' : ''}
          </div>
          {series.map((s) => (
            <div key={s.key} style={{ display: 'flex', justifyContent: 'space-between', gap: 12, padding: '1px 0' }}>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: 'var(--ink-secondary)' }}>
                <span style={{ width: 8, height: 2, background: s.color }} />
                {s.label}
              </span>
              <strong className="mono">
                {Number.isInteger(s.values[hoverIdx])
                  ? s.values[hoverIdx].toLocaleString()
                  : (s.values[hoverIdx] ?? 0).toFixed(1)}
                {s.unit ?? ''}
              </strong>
            </div>
          ))}
          {alertMarkers ? (
            <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12, padding: '1px 0' }}>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: 'var(--ink-secondary)' }}>
                <span style={{ width: 7, height: 7, borderRadius: '50%', background: 'var(--coral)' }} />
                Alerts
              </span>
              <strong className="mono" style={{ color: markerMap.get(hoverIdx) ? 'var(--coral)' : 'var(--ink-secondary)' }}>
                {markerMap.get(hoverIdx) ?? 0}
              </strong>
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
};
