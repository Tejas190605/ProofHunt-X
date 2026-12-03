import React from 'react';
import { Lightbulb, Info, AlertTriangle, CheckCircle, ArrowRight } from 'lucide-react';
import { useResearchMode } from '../../context/ResearchModeContext';

export function GuidedInstruction({
  title,
  children,
  actionLabel,
  onAction,
  variant = 'info', // 'info' | 'tip' | 'warning' | 'success'
  alwaysShow = false,
  className = '',
}) {
  const { isGuided } = useResearchMode();

  if (!isGuided && !alwaysShow) {
    return null;
  }

  const variantConfig = {
    tip: {
      border: 'border-cyan-500/30',
      bg: 'bg-cyan-950/30',
      iconColor: 'text-cyan-400',
      titleColor: 'text-cyan-300',
      Icon: Lightbulb,
    },
    info: {
      border: 'border-blue-500/30',
      bg: 'bg-blue-950/30',
      iconColor: 'text-blue-400',
      titleColor: 'text-blue-300',
      Icon: Info,
    },
    warning: {
      border: 'border-amber-500/30',
      bg: 'bg-amber-950/30',
      iconColor: 'text-amber-400',
      titleColor: 'text-amber-300',
      Icon: AlertTriangle,
    },
    success: {
      border: 'border-emerald-500/30',
      bg: 'bg-emerald-950/30',
      iconColor: 'text-emerald-400',
      titleColor: 'text-emerald-300',
      Icon: CheckCircle,
    },
  };

  const current = variantConfig[variant] || variantConfig.info;
  const Icon = current.Icon;

  return (
    <div
      className={`rounded-xl border ${current.border} ${current.bg} p-4 mb-5 transition-all shadow-sm ${className}`}
    >
      <div className="flex items-start space-x-3">
        <div className={`p-1.5 rounded-lg bg-slate-900/60 border border-slate-800 ${current.iconColor} shrink-0 mt-0.5`}>
          <Icon className="w-4 h-4" />
        </div>
        <div className="flex-1 min-w-0">
          {title && (
            <h4 className={`text-sm font-semibold tracking-tight ${current.titleColor} mb-1`}>
              {title}
            </h4>
          )}
          <div className="text-xs text-slate-300 leading-relaxed">
            {children}
          </div>
          {actionLabel && onAction && (
            <div className="mt-2.5">
              <button
                type="button"
                onClick={onAction}
                className="inline-flex items-center space-x-1 text-xs font-semibold text-cyan-400 hover:text-cyan-300 transition-colors"
              >
                <span>{actionLabel}</span>
                <ArrowRight className="w-3 h-3" />
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
