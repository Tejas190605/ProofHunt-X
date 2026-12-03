import React from 'react';
import { Link } from 'react-router-dom';
import { ChevronRight, Home } from 'lucide-react';

export function Breadcrumbs({ items = [] }) {
  if (!items || items.length === 0) return null;

  return (
    <nav aria-label="Breadcrumb" className="flex items-center space-x-1.5 text-xs text-slate-400 font-medium mb-3">
      <Link
        to="/"
        className="flex items-center space-x-1 hover:text-slate-200 transition-colors"
        title="Go to Dashboard"
      >
        <Home className="w-3.5 h-3.5 text-slate-400" />
        <span className="sr-only">Dashboard</span>
      </Link>

      {items.map((item, index) => {
        const isLast = index === items.length - 1;
        return (
          <React.Fragment key={index}>
            <ChevronRight className="w-3 h-3 text-slate-600 shrink-0" />
            {item.href && !isLast ? (
              <Link
                to={item.href}
                className="hover:text-slate-200 transition-colors truncate max-w-[180px]"
              >
                {item.label}
              </Link>
            ) : (
              <span className={`truncate max-w-[240px] ${isLast ? 'text-slate-200 font-semibold' : 'text-slate-400'}`}>
                {item.label}
              </span>
            )}
          </React.Fragment>
        );
      })}
    </nav>
  );
}
