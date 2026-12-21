import React, { useEffect, useMemo, useRef, useState } from 'react';
import { CloseIcon, SearchIcon } from './Icons';

export interface PaletteCommand {
  id: string;
  label: string;
  group: 'Navigation' | 'Action' | 'Alert';
  shortcut?: string;
  keywords?: string;
  onRun: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  commands: PaletteCommand[];
}

export const CommandPalette: React.FC<CommandPaletteProps> = ({ open, onClose, commands }) => {
  const [query, setQuery] = useState('');
  const [activeIdx, setActiveIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const previousFocus = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (open) {
      previousFocus.current = document.activeElement as HTMLElement | null;
      setQuery('');
      setActiveIdx(0);
      window.setTimeout(() => inputRef.current?.focus(), 10);
    } else if (previousFocus.current) {
      previousFocus.current.focus();
      previousFocus.current = null;
    }
  }, [open]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return commands.slice(0, 14);
    return commands
      .filter((c) => `${c.label} ${c.group} ${c.keywords ?? ''}`.toLowerCase().includes(q))
      .slice(0, 14);
  }, [commands, query]);

  useEffect(() => {
    setActiveIdx(0);
  }, [query]);

  if (!open) return null;

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveIdx((i) => Math.min(filtered.length - 1, i + 1));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIdx((i) => Math.max(0, i - 1));
    } else if (e.key === 'Enter' && filtered[activeIdx]) {
      e.preventDefault();
      filtered[activeIdx].onRun();
      onClose();
    }
  };

  return (
    <div
      className="backdrop center"
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
      onClick={onClose}
    >
      <div
        className="modal"
        style={{ width: 'min(540px, 100%)', maxHeight: '72vh', display: 'flex', flexDirection: 'column' }}
        onClick={(e) => e.stopPropagation()}
        onKeyDown={onKeyDown}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            padding: '12px 16px',
            borderBottom: '1px solid var(--border-rule)',
          }}
        >
          <SearchIcon size={15} />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to view, alert, or action…"
            style={{
              flex: 1,
              border: 'none',
              outline: 'none',
              fontSize: 13.5,
              fontFamily: 'var(--font-sans)',
              background: 'transparent',
              color: 'var(--ink-primary)',
            }}
          />
          <button type="button" className="btn" style={{ padding: '4px 8px' }} onClick={onClose} aria-label="Close">
            <CloseIcon size={13} />
          </button>
        </div>

        <div style={{ overflowY: 'auto', padding: '6px' }}>
          {filtered.length === 0 ? (
            <div style={{ padding: '24px 16px', textAlign: 'center', color: 'var(--ink-muted)', fontSize: 12.5 }}>
              No matching commands for “{query}”.
            </div>
          ) : (
            filtered.map((cmd, idx) => (
              <button
                key={cmd.id}
                type="button"
                onClick={() => {
                  cmd.onRun();
                  onClose();
                }}
                onMouseEnter={() => setActiveIdx(idx)}
                style={{
                  width: '100%',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 12,
                  padding: '9px 12px',
                  border: 'none',
                  borderRadius: 6,
                  background: idx === activeIdx ? 'var(--plum-tint)' : 'transparent',
                  color: idx === activeIdx ? 'var(--plum)' : 'var(--ink-primary)',
                  fontFamily: 'var(--font-sans)',
                  fontSize: 13,
                  fontWeight: 500,
                  cursor: 'pointer',
                  textAlign: 'left',
                }}
              >
                <span style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <span className="pill neutral" style={{ fontSize: 9.5, padding: '2px 7px' }}>
                    {cmd.group}
                  </span>
                  <span>{cmd.label}</span>
                </span>
                {cmd.shortcut ? <span className="kbd">{cmd.shortcut}</span> : null}
              </button>
            ))
          )}
        </div>

        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            padding: '8px 14px',
            background: 'var(--bg-stone)',
            borderTop: '1px solid var(--border-rule)',
            fontFamily: 'var(--font-mono)',
            fontSize: 10.5,
            color: 'var(--ink-muted)',
          }}
        >
          <span>↑↓ navigate · ↵ run · esc close</span>
          <span>? shortcut sheet</span>
        </div>
      </div>
    </div>
  );
};

interface ShortcutsModalProps {
  open: boolean;
  onClose: () => void;
}

const SHORTCUT_ROWS: Array<[string, string]> = [
  ['⌘K / Ctrl+K', 'Open command palette'],
  ['/', 'Focus search / filter bar'],
  ['j / k', 'Move down / up in alerts or logs'],
  ['Enter', 'Inspect selected row'],
  ['e / f / c', 'Approve expected / Mark FP / Confirm threat'],
  ['g then a / t / p / l / c', 'Jump to Alerts, Triggers, Policy, Logs, Calibration'],
  ['Esc', 'Close drawer, modal, or palette'],
  ['?', 'Toggle this shortcuts sheet'],
];

export const ShortcutsModal: React.FC<ShortcutsModalProps> = ({ open, onClose }) => {
  if (!open) return null;
  return (
    <div className="backdrop center" role="dialog" aria-modal="true" aria-label="Keyboard shortcuts" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="card-head">
          <span className="card-title">Keyboard shortcuts</span>
          <button type="button" className="btn" style={{ padding: '4px 8px' }} onClick={onClose} aria-label="Close">
            <CloseIcon size={13} />
          </button>
        </div>
        <div className="card-body" style={{ paddingTop: 10, paddingBottom: 14 }}>
          {SHORTCUT_ROWS.map(([keys, desc]) => (
            <div
              key={keys}
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                padding: '8px 0',
                borderBottom: '1px solid var(--border-subtle)',
                fontSize: 12.5,
              }}
            >
              <span style={{ color: 'var(--ink-secondary)' }}>{desc}</span>
              <span className="kbd">{keys}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
