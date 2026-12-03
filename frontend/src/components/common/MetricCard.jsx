import React from 'react';

export function MetricCard({ title, value, subtext, icon: Icon, color = 'cyan', trend }) {
  const colorMap = {
    cyan: 'text-cyan-400 bg-cyan-500/10 border-cyan-500/20',
    rose: 'text-rose-400 bg-rose-500/10 border-rose-500/20',
    amber: 'text-amber-400 bg-amber-500/10 border-amber-500/20',
    emerald: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/20',
    violet: 'text-violet-400 bg-violet-500/10 border-violet-500/20',
  };

  const badgeStyle = colorMap[color] || colorMap.cyan;

  return (
    <div className="bg-slate-900/90 dark:bg-slate-900/80 border border-slate-800 rounded-lg p-4 shadow-sm hover:border-slate-700 transition-colors">
      <div className="flex items-center justify-between mb-2">
        <span className="text-xs font-medium text-slate-400 uppercase tracking-wider">{title}</span>
        {Icon && (
          <div className={`p-2 rounded-md border ${badgeStyle}`}>
            <Icon className="w-4 h-4" />
          </div>
        )}
      </div>
      <div className="flex items-baseline space-x-2">
        <div className="text-2xl font-bold font-mono text-slate-100">{value}</div>
        {trend && (
          <span className="text-xs font-mono text-emerald-400">
            {trend}
          </span>
        )}
      </div>
      {subtext && (
        <div className="mt-1 text-xs text-slate-400 truncate">
          {subtext}
        </div>
      )}
    </div>
  );
}

