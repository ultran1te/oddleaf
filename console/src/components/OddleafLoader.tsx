import React, { useMemo } from 'react';
import counterbeatLight from '../assets/motion/Counterbeat-Light.svg';
import counterbeatDark from '../assets/motion/Counterbeat-Dark.svg';
import windfallLight from '../assets/motion/Windfall-Light.svg';
import windfallDark from '../assets/motion/Windfall-Dark.svg';
import bloomLight from '../assets/motion/Bloom-Light.svg';
import bloomDark from '../assets/motion/Bloom-Dark.svg';
import breakawayLight from '../assets/motion/Breakaway-Light.svg';
import breakawayDark from '../assets/motion/Breakaway-Dark.svg';

export type OutlierMotionName = 'counterbeat' | 'windfall' | 'bloom' | 'breakaway';
export type OutlierLoaderVariant = 'random' | OutlierMotionName;

const VARIANTS: OutlierMotionName[] = ['counterbeat', 'windfall', 'bloom', 'breakaway'];

const MOTION_ASSETS: Record<OutlierMotionName, { light: string; dark: string; title: string }> = {
  counterbeat: { light: counterbeatLight, dark: counterbeatDark, title: 'Counterbeat' },
  windfall: { light: windfallLight, dark: windfallDark, title: 'Windfall' },
  bloom: { light: bloomLight, dark: bloomDark, title: 'Bloom' },
  breakaway: { light: breakawayLight, dark: breakawayDark, title: 'Breakaway' },
};

let lastRandomIndex = -1;

export function pickRandomMotionVariant(): OutlierMotionName {
  let idx = Math.floor(Math.random() * VARIANTS.length);
  if (idx === lastRandomIndex) {
    idx = (idx + 1) % VARIANTS.length;
  }
  lastRandomIndex = idx;
  return VARIANTS[idx];
}

export interface OddleafLoaderProps {
  variant?: OutlierLoaderVariant;
  theme?: 'light' | 'dark';
  size?: number;
  label?: string;
  cycleKey?: number;
}

export const OddleafLoader: React.FC<OddleafLoaderProps> = ({
  variant = 'random',
  theme = 'light',
  size = 28,
  label,
  cycleKey = 0,
}) => {
  const chosen: OutlierMotionName = useMemo(() => {
    if (variant !== 'random') return variant;
    return pickRandomMotionVariant();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [variant, cycleKey]);

  const asset = MOTION_ASSETS[chosen];
  const src = theme === 'dark' ? asset.dark : asset.light;

  return (
    <span
      role="status"
      aria-live="polite"
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 10,
      }}
    >
      <img
        src={src}
        alt={`Oddleaf loading (${asset.title})`}
        width={size}
        height={size}
        style={{
          width: size,
          height: size,
          display: 'block',
          flexShrink: 0,
          borderRadius: 6,
        }}
      />
      {label ? (
        <span
          className="mono"
          style={{
            fontSize: 11.5,
            color: theme === 'dark' ? 'var(--ink-on-dark-muted)' : 'var(--ink-secondary)',
          }}
        >
          {label}
        </span>
      ) : null}
    </span>
  );
};
