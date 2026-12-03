import React, { useState } from 'react';
import { ChevronDown, ChevronRight, Sliders } from 'lucide-react';
import { useResearchMode } from '../../context/ResearchModeContext';

export function AdvancedSettings({
  title = 'Advanced Configuration',
  subtitle = 'Fine-tune crawler parameters, concurrency, headers, and forensic logs',
  badge,
  defaultOpen = false,
  children,
  className = '',
}) {
  const { isAdvanced } = useResearchMode();
  const [isOpen, setIsOpen] = useState(defaultOpen || isAdvanced);

  return (
    <div className={`border border-slate-800/80 rounded-xl bg-slate-900/40 overflow-hidden transition-all ${className}`}>
      <button
        type="button"
        onClick={() => setIsOpen(!isOpen)}
        className="w-full flex items-center justify-between p-4 bg-slate-900/60 hover:bg-slate-900/90 transition-colors text-left"
      >
        <div className="flex items-center space-x-3">
          <div className="p-1.5 rounded bg-slate-800 text-slate-400">
            <Sliders className="w-4 h-4 text-cyan-400" />
          </div>
          <div>
            <div className="flex items-center space-x-2">
              <span className="text-sm font-semibold text-slate-200">
                {title}
              </span>
              {badge && (
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                  {badge}
                </span>
              )}
            </div>
            {subtitle && (
              <p className="text-xs text-slate-400 mt-0.5">
                {subtitle}
              </p>
            )}
          </div>
        </div>

        <div className="text-slate-400 hover:text-slate-200 p-1">
          {isOpen ? (
            <ChevronDown className="w-4 h-4" />
          ) : (
            <ChevronRight className="w-4 h-4" />
          )}
        </div>
      </button>

      {isOpen && (
        <div className="p-5 border-t border-slate-800/80 bg-slate-950/40 space-y-4 animate-in fade-in duration-150">
          {children}
        </div>
      )}
    </div>
  );
}
