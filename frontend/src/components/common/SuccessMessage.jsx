import React from 'react';
import { CheckCircle2, X } from 'lucide-react';

export function SuccessMessage({
  title = 'Operation Successful',
  message,
  onDismiss,
  className = '',
}) {
  return (
    <div
      className={`rounded-xl border border-emerald-500/40 bg-emerald-950/30 p-4 mb-4 flex items-start justify-between space-x-3 text-xs ${className}`}
    >
      <div className="flex items-start space-x-2.5">
        <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
        <div>
          <div className="font-semibold text-emerald-300">{title}</div>
          {message && (
            <div className="text-slate-300 mt-0.5 leading-relaxed">
              {message}
            </div>
          )}
        </div>
      </div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          className="text-slate-400 hover:text-slate-200 transition-colors p-0.5"
        >
          <X className="w-3.5 h-3.5" />
        </button>
      )}
    </div>
  );
}
