import React from 'react';
import { Link } from 'react-router-dom';
import { Loader2 } from 'lucide-react';

export function PrimaryAction({
  label,
  onClick,
  to,
  icon: Icon,
  disabled = false,
  loading = false,
  className = '',
  title,
  type = 'button',
}) {
  const baseClasses = `inline-flex items-center justify-center space-x-2 px-4 py-2 rounded-lg font-medium text-sm transition-all shadow-sm ${
    disabled || loading
      ? 'bg-cyan-900/40 text-cyan-400/50 cursor-not-allowed border border-cyan-800/30'
      : 'bg-cyan-600 hover:bg-cyan-500 active:bg-cyan-700 text-slate-950 font-semibold shadow-cyan-950/30 hover:shadow-cyan-900/50'
  } ${className}`;

  const content = (
    <>
      {loading ? (
        <Loader2 className="w-4 h-4 animate-spin shrink-0" />
      ) : Icon ? (
        <Icon className="w-4 h-4 shrink-0" />
      ) : null}
      <span>{loading ? 'Processing...' : label}</span>
    </>
  );

  if (to && !disabled && !loading) {
    return (
      <Link to={to} className={baseClasses} title={title}>
        {content}
      </Link>
    );
  }

  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled || loading}
      className={baseClasses}
      title={title}
    >
      {content}
    </button>
  );
}

export function SecondaryAction({
  label,
  onClick,
  to,
  icon: Icon,
  disabled = false,
  className = '',
  title,
  variant = 'default', // 'default' | 'danger'
}) {
  const variantClasses = {
    default:
      'bg-slate-900 hover:bg-slate-800 text-slate-300 hover:text-slate-100 border border-slate-700/80',
    danger:
      'bg-rose-950/40 hover:bg-rose-900/60 text-rose-300 hover:text-rose-100 border border-rose-800/50',
  };

  const baseClasses = `inline-flex items-center justify-center space-x-2 px-3.5 py-2 rounded-lg font-medium text-sm transition-all ${
    disabled
      ? 'opacity-50 cursor-not-allowed border-slate-800 text-slate-600'
      : variantClasses[variant] || variantClasses.default
  } ${className}`;

  const content = (
    <>
      {Icon && <Icon className="w-4 h-4 shrink-0" />}
      <span>{label}</span>
    </>
  );

  if (to && !disabled) {
    return (
      <Link to={to} className={baseClasses} title={title}>
        {content}
      </Link>
    );
  }

  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      className={baseClasses}
      title={title}
    >
      {content}
    </button>
  );
}
