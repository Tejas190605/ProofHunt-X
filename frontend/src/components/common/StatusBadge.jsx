import React from 'react';

export function StatusBadge({ status, type = 'status' }) {
  if (!status) return null;
  const s = String(status).toUpperCase();

  // Severity styles
  if (type === 'severity' || ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].includes(s)) {
    const severityConfig = {
      CRITICAL: 'bg-rose-500/10 text-rose-400 border-rose-500/30',
      HIGH: 'bg-amber-500/10 text-amber-400 border-amber-500/30',
      MEDIUM: 'bg-yellow-500/10 text-yellow-400 border-yellow-500/30',
      LOW: 'bg-blue-500/10 text-blue-400 border-blue-500/30',
      INFO: 'bg-slate-500/10 text-slate-400 border-slate-500/30',
    };
    return (
      <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-mono font-medium border ${severityConfig[s] || severityConfig.INFO}`}>
        {s}
      </span>
    );
  }

  // Audit Type styles
  if (['SECURITY', 'FUNCTIONAL', 'ACCESSIBILITY', 'SEO', 'PERFORMANCE'].includes(s)) {
    const auditConfig = {
      SECURITY: 'bg-red-500/10 text-red-300 border-red-500/20',
      FUNCTIONAL: 'bg-cyan-500/10 text-cyan-300 border-cyan-500/20',
      ACCESSIBILITY: 'bg-purple-500/10 text-purple-300 border-purple-500/20',
      SEO: 'bg-emerald-500/10 text-emerald-300 border-emerald-500/20',
      PERFORMANCE: 'bg-orange-500/10 text-orange-300 border-orange-500/20',
    };
    return (
      <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-mono font-medium border ${auditConfig[s] || 'bg-slate-800 text-slate-300 border-slate-700'}`}>
        {s}
      </span>
    );
  }

  // General Status styles
  const statusConfig = {
    ACTIVE: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
    RUNNING: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/30 animate-pulse',
    CONFIRMED: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
    VALIDATED: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
    RESOLVED: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
    REPRODUCED: 'bg-rose-500/10 text-rose-400 border-rose-500/30',
    QUALIFIED: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/30',
    DRAFT: 'bg-slate-500/10 text-slate-400 border-slate-500/30',
    PAUSED: 'bg-amber-500/10 text-amber-400 border-amber-500/30',
    ARCHIVED: 'bg-slate-700/20 text-slate-500 border-slate-700',
    COMPLETED: 'bg-slate-500/10 text-slate-300 border-slate-500/30',
    FAILED: 'bg-rose-500/10 text-rose-400 border-rose-500/30',
    SUBMITTED: 'bg-blue-500/10 text-blue-400 border-blue-500/30',
    TRIAGED: 'bg-purple-500/10 text-purple-400 border-purple-500/30',
  };

  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border ${statusConfig[s] || 'bg-slate-800 text-slate-400 border-slate-700'}`}>
      {s}
    </span>
  );
}

