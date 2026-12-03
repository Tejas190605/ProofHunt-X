import React, { useState } from 'react';
import { HelpCircle, X } from 'lucide-react';

export function ContextualHelp({ title, content, children }) {
  const [isOpen, setIsOpen] = useState(false);

  return (
    <span className="relative inline-flex items-center ml-1.5 align-middle">
      <button
        type="button"
        onClick={() => setIsOpen(!isOpen)}
        title={title || 'Learn more'}
        className="text-slate-400 hover:text-cyan-400 transition-colors p-0.5 rounded focus:ring-1 focus:ring-cyan-500"
        aria-label={title || 'Help info'}
      >
        <HelpCircle className="w-3.5 h-3.5" />
      </button>

      {isOpen && (
        <>
          <div
            className="fixed inset-0 z-40"
            onClick={() => setIsOpen(false)}
          />
          <div className="absolute left-1/2 -translate-x-1/2 top-full mt-2 w-72 z-50 p-3.5 bg-slate-900 border border-slate-700/80 rounded-xl shadow-2xl text-left text-xs text-slate-300 animate-in fade-in zoom-in-95 duration-150">
            <div className="flex items-center justify-between pb-2 mb-2 border-b border-slate-800">
              <span className="font-semibold text-slate-100 text-xs">
                {title || 'Security Guidance'}
              </span>
              <button
                type="button"
                onClick={() => setIsOpen(false)}
                className="text-slate-400 hover:text-slate-200"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
            <div className="leading-relaxed">
              {content || children}
            </div>
          </div>
        </>
      )}
    </span>
  );
}
