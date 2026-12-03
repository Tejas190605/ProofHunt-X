import React from 'react';
import { Check, AlertCircle, Circle } from 'lucide-react';

export function WorkflowStepper({
  steps = [],
  currentStepIndex = 0,
  onStepClick,
  compact = false,
}) {
  if (!steps || steps.length === 0) return null;

  return (
    <div className={`w-full overflow-x-auto pb-2 ${compact ? 'py-1' : 'py-3'}`}>
      <ol className="flex items-center min-w-max space-x-2 md:space-x-4">
        {steps.map((step, idx) => {
          let status = 'upcoming';
          if (step.status) {
            status = step.status;
          } else if (idx < currentStepIndex) {
            status = 'completed';
          } else if (idx === currentStepIndex) {
            status = 'current';
          } else {
            status = 'upcoming';
          }

          const isClickable = onStepClick && (status === 'completed' || status === 'current');

          return (
            <li
              key={idx}
              onClick={() => isClickable && onStepClick(idx, step)}
              className={`flex items-center space-x-2 text-xs transition-colors ${
                isClickable ? 'cursor-pointer hover:opacity-90' : 'cursor-default'
              }`}
            >
              {/* Step indicator bubble */}
              <div
                className={`w-6 h-6 rounded-full flex items-center justify-center font-mono font-medium text-[11px] shrink-0 border transition-all ${
                  status === 'completed'
                    ? 'bg-emerald-950/80 border-emerald-500/50 text-emerald-400'
                    : status === 'current'
                    ? 'bg-cyan-950/90 border-cyan-400 text-cyan-300 ring-2 ring-cyan-500/30 animate-pulse-subtle'
                    : status === 'blocked'
                    ? 'bg-rose-950/80 border-rose-500/60 text-rose-400'
                    : 'bg-slate-900 border-slate-800 text-slate-500'
                }`}
              >
                {status === 'completed' ? (
                  <Check className="w-3.5 h-3.5" />
                ) : status === 'blocked' ? (
                  <AlertCircle className="w-3.5 h-3.5" />
                ) : (
                  <span>{idx + 1}</span>
                )}
              </div>

              {/* Step Title / Label */}
              <div className="flex flex-col">
                <span
                  className={`font-medium tracking-tight whitespace-nowrap ${
                    status === 'current'
                      ? 'text-cyan-300 font-semibold'
                      : status === 'completed'
                      ? 'text-slate-200'
                      : status === 'blocked'
                      ? 'text-rose-400 font-medium'
                      : 'text-slate-400'
                  }`}
                >
                  {step.label || step.title || `Step ${idx + 1}`}
                </span>
                {!compact && step.hint && (
                  <span className="text-[10px] text-slate-400 leading-none mt-0.5">
                    {step.hint}
                  </span>
                )}
              </div>

              {/* Connector line between steps */}
              {idx < steps.length - 1 && (
                <div
                  className={`w-6 md:w-10 h-0.5 shrink-0 ${
                    status === 'completed' ? 'bg-emerald-600/40' : 'bg-slate-800'
                  }`}
                />
              )}
            </li>
          );
        })}
      </ol>
    </div>
  );
}
