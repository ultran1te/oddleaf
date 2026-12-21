import React from 'react';

export interface ToastItem {
  id: string;
  message: string;
  undoLabel?: string;
  onUndo?: () => void;
}

interface ToastShelfProps {
  toasts: ToastItem[];
  onDismiss: (id: string) => void;
}

export const ToastShelf: React.FC<ToastShelfProps> = ({ toasts, onDismiss }) => {
  if (toasts.length === 0) return null;
  return (
    <div className="toast-container" role="status" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className="toast">
          <span>{t.message}</span>
          {t.onUndo ? (
            <button
              type="button"
              className="toast-undo"
              onClick={() => {
                t.onUndo?.();
                onDismiss(t.id);
              }}
            >
              {t.undoLabel ?? 'Undo'}
            </button>
          ) : null}
        </div>
      ))}
    </div>
  );
};
