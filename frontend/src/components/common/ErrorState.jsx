import React from 'react';
import { AlertCircle, RefreshCw } from 'lucide-react';
import { SecondaryAction } from './PrimaryAction';

export function ErrorState({
  title = 'Unable to Load Data',
  message = 'An unexpected error occurred while communicating with the local engine.',
  onRetry,
  className = '',
}) {
  return (
    <div
      className={`flex flex-col items-center justify-center p-8 text-center rounded-xl border border-rose-900/40 bg-rose-950/20 ${className}`}
    >
      <div className="p-3 rounded-full bg-rose-900/40 text-rose-400 border border-rose-700/50 mb-3">
        <AlertCircle className="w-6 h-6" />
      </div>
      <h3 className="text-sm font-semibold text-rose-200 uppercase tracking-wide">
        {title}
      </h3>
      <p className="mt-1 text-xs text-slate-400 max-w-md leading-relaxed">
        {message}
      </p>

      {onRetry && (
        <div className="mt-4">
          <SecondaryAction
            label="Try Again"
            icon={RefreshCw}
            onClick={onRetry}
          />
        </div>
      )}
    </div>
  );
}
