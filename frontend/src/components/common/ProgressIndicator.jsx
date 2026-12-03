import React from 'react';

export function ProgressIndicator({
  value = 0,
  max = 100,
  label,
  sublabel,
  color = 'cyan', // 'cyan' | 'emerald' | 'amber' | 'rose'
  size = 'md', // 'sm' | 'md' | 'lg'
  showPercentage = true,
  className = '',
}) {
  const percentage = Math.min(100, Math.max(0, Math.round((value / max) * 100)));

  const colorStyles = {
    cyan: 'bg-cyan-500 shadow-[0_0_8px_rgba(6,182,212,0.4)]',
    emerald: 'bg-emerald-500 shadow-[0_0_8px_rgba(16,185,129,0.4)]',
    amber: 'bg-amber-500 shadow-[0_0_8px_rgba(245,158,11,0.4)]',
    rose: 'bg-rose-500 shadow-[0_0_8px_rgba(244,63,94,0.4)]',
  };

  const heightStyles = {
    sm: 'h-1.5',
    md: 'h-2.5',
    lg: 'h-4',
  };

  return (
    <div className={`w-full ${className}`}>
      {(label || showPercentage) && (
        <div className="flex items-center justify-between text-xs mb-1.5">
          <span className="font-medium text-slate-300 truncate">{label}</span>
          {showPercentage && (
            <span className="font-mono font-medium text-slate-400 shrink-0">
              {percentage}% {sublabel ? `(${sublabel})` : ''}
            </span>
          )}
        </div>
      )}

      <div
        className={`w-full bg-slate-800/80 rounded-full overflow-hidden border border-slate-700/60 p-0.5 ${heightStyles[size] || heightStyles.md}`}
      >
        <div
          className={`h-full rounded-full transition-all duration-300 ${colorStyles[color] || colorStyles.cyan}`}
          style={{ width: `${percentage}%` }}
        />
      </div>
    </div>
  );
}
