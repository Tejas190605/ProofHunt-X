import React from 'react';

export function LoadingSpinner({ message = 'Loading intelligence...' }) {
  return (
    <div className="flex flex-col items-center justify-center py-16 px-4">
      <div className="relative w-10 h-10">
        <div className="absolute inset-0 rounded-full border-2 border-cyan-500/20 animate-ping" />
        <div className="w-10 h-10 rounded-full border-2 border-t-cyan-400 border-r-transparent border-b-cyan-500/40 border-l-transparent animate-spin" />
      </div>
      <p className="mt-4 text-xs font-mono text-slate-400 tracking-wide uppercase">{message}</p>
    </div>
  );
}

