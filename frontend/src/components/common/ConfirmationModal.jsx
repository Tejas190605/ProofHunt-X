import React from 'react';
import { AlertTriangle, X } from 'lucide-react';
import { PrimaryAction, SecondaryAction } from './PrimaryAction';

export function ConfirmationModal({
  isOpen,
  onClose,
  onConfirm,
  title = 'Confirm Action',
  message = 'Are you sure you want to proceed with this operation?',
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  isDanger = false,
  loading = false,
  children,
}) {
  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-in fade-in duration-150">
      <div className="w-full max-w-md bg-slate-900 border border-slate-800 rounded-2xl shadow-2xl overflow-hidden animate-in zoom-in-95 duration-150">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800 bg-slate-900/90">
          <div className="flex items-center space-x-2.5">
            <div
              className={`p-1.5 rounded-lg border ${
                isDanger
                  ? 'bg-rose-950/60 border-rose-500/40 text-rose-400'
                  : 'bg-amber-950/60 border-amber-500/40 text-amber-400'
              }`}
            >
              <AlertTriangle className="w-4 h-4" />
            </div>
            <h3 className="text-sm font-semibold text-slate-100">{title}</h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={loading}
            className="p-1 rounded text-slate-400 hover:text-slate-200 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6">
          <p className="text-sm text-slate-300 leading-relaxed">{message}</p>
          {children && <div className="mt-4">{children}</div>}

          <div className="mt-6 flex items-center justify-end space-x-3">
            <SecondaryAction
              label={cancelLabel}
              onClick={onClose}
              disabled={loading}
            />
            {isDanger ? (
              <SecondaryAction
                label={confirmLabel}
                onClick={onConfirm}
                disabled={loading}
                variant="danger"
              />
            ) : (
              <PrimaryAction
                label={confirmLabel}
                onClick={onConfirm}
                loading={loading}
              />
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
