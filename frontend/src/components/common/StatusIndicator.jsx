import React from 'react';
import {
  ShieldAlert,
  AlertTriangle,
  Info,
  CheckCircle2,
  Clock,
  Send,
  FileCheck,
  Pause,
  AlertCircle,
  Activity,
} from 'lucide-react';

export function StatusIndicator({
  status,
  type = 'status', // 'status' | 'severity' | 'authorization'
  size = 'md', // 'sm' | 'md' | 'lg'
}) {
  if (!status) return null;
  const s = String(status).toUpperCase();

  // Severity indicator
  if (type === 'severity' || ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].includes(s)) {
    const config = {
      CRITICAL: {
        bg: 'bg-rose-950/60 border-rose-500/40 text-rose-300',
        dot: 'bg-rose-500',
        icon: ShieldAlert,
      },
      HIGH: {
        bg: 'bg-orange-950/60 border-orange-500/40 text-orange-300',
        dot: 'bg-orange-500',
        icon: AlertTriangle,
      },
      MEDIUM: {
        bg: 'bg-amber-950/60 border-amber-500/40 text-amber-300',
        dot: 'bg-amber-500',
        icon: AlertCircle,
      },
      LOW: {
        bg: 'bg-blue-950/60 border-blue-500/40 text-blue-300',
        dot: 'bg-blue-500',
        icon: Info,
      },
      INFO: {
        bg: 'bg-slate-900 border-slate-700 text-slate-300',
        dot: 'bg-slate-400',
        icon: Info,
      },
    };

    const current = config[s] || config.INFO;
    const Icon = current.icon;

    return (
      <span
        className={`inline-flex items-center space-x-1.5 px-2.5 py-0.5 rounded-full font-mono font-medium border text-xs ${current.bg}`}
      >
        <span className={`w-1.5 h-1.5 rounded-full ${current.dot}`} />
        <span>{s}</span>
      </span>
    );
  }

  // Authorization indicator
  if (type === 'authorization') {
    const authConfig = {
      ACTIVE_TESTING_PERMITTED: {
        bg: 'bg-emerald-950/60 border-emerald-500/40 text-emerald-300',
        label: 'Active Testing Permitted',
        dot: 'bg-emerald-400',
      },
      PASSIVE_ONLY: {
        bg: 'bg-cyan-950/60 border-cyan-500/40 text-cyan-300',
        label: 'Passive Only',
        dot: 'bg-cyan-400',
      },
      SAFE_HARBOR: {
        bg: 'bg-blue-950/60 border-blue-500/40 text-blue-300',
        label: 'Safe Harbor Verified',
        dot: 'bg-blue-400',
      },
      PROHIBITED: {
        bg: 'bg-rose-950/60 border-rose-500/40 text-rose-300',
        label: 'Prohibited / Out of Scope',
        dot: 'bg-rose-500',
      },
      UNKNOWN: {
        bg: 'bg-slate-900 border-slate-700 text-slate-400',
        label: 'Scope Unconfirmed',
        dot: 'bg-slate-500',
      },
    };

    const current = authConfig[s] || authConfig.UNKNOWN;
    return (
      <span
        className={`inline-flex items-center space-x-1.5 px-2.5 py-0.5 rounded-full font-medium border text-xs ${current.bg}`}
      >
        <span className={`w-1.5 h-1.5 rounded-full ${current.dot}`} />
        <span>{current.label}</span>
      </span>
    );
  }

  // General Status indicator
  const statusConfig = {
    VERIFIED: {
      bg: 'bg-emerald-950/60 border-emerald-500/40 text-emerald-300',
      dot: 'bg-emerald-400',
    },
    VALIDATED: {
      bg: 'bg-emerald-950/60 border-emerald-500/40 text-emerald-300',
      dot: 'bg-emerald-400',
    },
    RUNNING: {
      bg: 'bg-cyan-950/60 border-cyan-400/50 text-cyan-300 animate-pulse',
      dot: 'bg-cyan-400 animate-ping',
    },
    ACTIVE: {
      bg: 'bg-emerald-950/60 border-emerald-500/40 text-emerald-300',
      dot: 'bg-emerald-400',
    },
    COMPLETED: {
      bg: 'bg-slate-900 border-slate-700 text-slate-300',
      dot: 'bg-slate-400',
    },
    PAUSED: {
      bg: 'bg-amber-950/60 border-amber-500/40 text-amber-300',
      dot: 'bg-amber-400',
    },
    SUBMITTED: {
      bg: 'bg-blue-950/60 border-blue-500/40 text-blue-300',
      dot: 'bg-blue-400',
    },
    ACKNOWLEDGED: {
      bg: 'bg-indigo-950/60 border-indigo-500/40 text-indigo-300',
      dot: 'bg-indigo-400',
    },
    TRIAGED: {
      bg: 'bg-purple-950/60 border-purple-500/40 text-purple-300',
      dot: 'bg-purple-400',
    },
    RESOLVED: {
      bg: 'bg-emerald-950/60 border-emerald-500/40 text-emerald-300',
      dot: 'bg-emerald-400',
    },
    FAILED: {
      bg: 'bg-rose-950/60 border-rose-500/40 text-rose-300',
      dot: 'bg-rose-500',
    },
    UNVERIFIED: {
      bg: 'bg-amber-950/40 border-amber-600/30 text-amber-400',
      dot: 'bg-amber-500',
    },
  };

  const current = statusConfig[s] || {
    bg: 'bg-slate-900 border-slate-800 text-slate-400',
    dot: 'bg-slate-500',
  };

  return (
    <span
      className={`inline-flex items-center space-x-1.5 px-2.5 py-0.5 rounded-full font-medium border text-xs ${current.bg}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${current.dot}`} />
      <span>{s}</span>
    </span>
  );
}
