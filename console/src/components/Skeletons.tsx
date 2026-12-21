import React from 'react';
import type { ThemeMode } from '../lib/types';
import { OddleafLoader } from './OddleafLoader';

interface SkeletonProps {
  theme: ThemeMode;
}

export const SkeletonOverview: React.FC<SkeletonProps> = ({ theme }) => (
  <div className="stack-24">
    <div className="decision-head">
      <div>
        <div className="skel" style={{ height: 30, width: 290, marginBottom: 8 }} />
        <div className="skel" style={{ height: 14, width: 420 }} />
      </div>
      <OddleafLoader variant="random" theme={theme} size={28} label="Loading overview…" />
    </div>
    <div className="readout-grid">
      {[1, 2, 3, 4].map((i) => (
        <div key={i} className="readout-card">
          <div className="skel" style={{ height: 12, width: 100, marginBottom: 10 }} />
          <div className="skel" style={{ height: 28, width: 84, marginBottom: 8 }} />
          <div className="skel" style={{ height: 11, width: 130 }} />
        </div>
      ))}
    </div>
    <div className="card">
      <div className="card-head">
        <div className="skel" style={{ height: 15, width: 200 }} />
      </div>
      <div className="card-body">
        <div className="skel" style={{ height: 190, width: '100%', borderRadius: 8 }} />
      </div>
    </div>
  </div>
);

export const SkeletonAlertSplit: React.FC<SkeletonProps> = ({ theme }) => (
  <div className="split-30-70">
    <div className="card">
      <div className="card-head">
        <div className="skel" style={{ height: 14, width: 110 }} />
        <OddleafLoader variant="random" theme={theme} size={20} />
      </div>
      {[1, 2, 3, 4].map((r) => (
        <div key={r} style={{ padding: '14px 16px', borderBottom: '1px solid var(--border-subtle)' }}>
          <div className="skel" style={{ height: 18, width: 64, borderRadius: 9999, marginBottom: 8 }} />
          <div className="skel" style={{ height: 14, width: '80%', marginBottom: 6 }} />
          <div className="skel" style={{ height: 11, width: '56%' }} />
        </div>
      ))}
    </div>
    <div className="card">
      <div className="card-head">
        <div className="skel" style={{ height: 18, width: 240 }} />
      </div>
      <div className="card-body form-stack">
        <div className="skel" style={{ height: 14, width: '92%' }} />
        <div className="skel" style={{ height: 14, width: '72%' }} />
        <div className="skel" style={{ height: 96, width: '100%', borderRadius: 6 }} />
      </div>
    </div>
  </div>
);

export const SkeletonStandardCard: React.FC<SkeletonProps & { label?: string }> = ({
  theme,
  label = 'Loading…',
}) => (
  <div className="card">
    <div className="card-head">
      <div className="skel" style={{ height: 14, width: 190 }} />
      <OddleafLoader variant="random" theme={theme} size={22} label={label} />
    </div>
    {[1, 2, 3, 4].map((r) => (
      <div
        key={r}
        style={{
          height: 48,
          padding: '0 16px',
          borderBottom: '1px solid var(--border-subtle)',
          display: 'grid',
          gridTemplateColumns: '160px 1fr 140px 64px',
          alignItems: 'center',
          gap: 12,
        }}
      >
        <div className="skel" style={{ height: 12, width: 118 }} />
        <div className="skel" style={{ height: 12, width: '74%' }} />
        <div className="skel" style={{ height: 12, width: 100 }} />
        <div className="skel" style={{ height: 18, width: 34, borderRadius: 9999 }} />
      </div>
    ))}
  </div>
);
