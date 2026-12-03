import React from 'react';
import { Breadcrumbs } from './Breadcrumbs';

export function PageHeader({
  title,
  subtitle,
  badge,
  breadcrumbs,
  actions,
  children,
}) {
  return (
    <div className="mb-6 pb-4 border-b border-slate-800/80">
      {breadcrumbs && <Breadcrumbs items={breadcrumbs} />}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-3">
            <h1 className="page-title">{title}</h1>
            {badge && (
              <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-cyan-950/80 text-cyan-400 border border-cyan-500/30 font-mono">
                {badge}
              </span>
            )}
          </div>
          {subtitle && (
            <p className="page-subtitle mt-1.5 max-w-3xl">{subtitle}</p>
          )}
        </div>
        {actions && (
          <div className="flex items-center space-x-3 shrink-0">
            {actions}
          </div>
        )}
      </div>
      {children && <div className="mt-4">{children}</div>}
    </div>
  );
}

export function PageDescription({ children, className = '' }) {
  return (
    <p className={`text-sm text-slate-400 leading-relaxed ${className}`}>
      {children}
    </p>
  );
}
