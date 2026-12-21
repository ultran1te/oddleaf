import React, { useState } from 'react';
import { CheckIcon, CopyIcon } from './Icons';

interface CopyChipProps {
  value: string;
  display?: string;
  middleTruncate?: boolean;
  title?: string;
}

function formatMiddle(v: string): string {
  if (v.length <= 18) return v;
  return `${v.slice(0, 9)}…${v.slice(-6)}`;
}

export const CopyChip: React.FC<CopyChipProps> = ({
  value,
  display,
  middleTruncate = false,
  title,
}) => {
  const [copied, setCopied] = useState(false);

  const onCopy = (e: React.MouseEvent) => {
    e.stopPropagation();
    if (navigator.clipboard) {
      navigator.clipboard.writeText(value).catch(() => {});
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1200);
  };

  const label = display ?? (middleTruncate ? formatMiddle(value) : value);

  return (
    <button
      type="button"
      className={`copy-chip ${copied ? 'copied' : ''}`}
      onClick={onCopy}
      title={title ?? `Copy ${value}`}
    >
      <span>{label}</span>
      <span className="copy-icon">{copied ? <CheckIcon size={12} /> : <CopyIcon size={12} />}</span>
    </button>
  );
};
