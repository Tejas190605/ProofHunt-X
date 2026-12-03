import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  LayoutDashboard,
  Target,
  Compass,
  PlaySquare,
  ShieldAlert,
  Database,
  FileText,
  Building2,
  Send,
  BarChart3,
  Settings,
  Terminal,
  Sparkles,
} from 'lucide-react';
import { useResearchMode } from '../../context/ResearchModeContext';

export function Sidebar() {
  const { researchMode, isGuided } = useResearchMode();

  const navSections = [
    {
      group: 'Core Research',
      items: [
        { path: '/', label: 'Dashboard', icon: LayoutDashboard },
        { path: '/targets', label: 'Targets', icon: Target },
        { path: '/opportunities', label: 'Discover Programs', icon: Compass },
        { path: '/investigations', label: 'Investigations Hub', icon: PlaySquare },
        { path: '/findings', label: 'Findings', icon: ShieldAlert },
      ],
    },
    {
      group: 'Evidence & Disclosure',
      items: [
        { path: '/evidence', label: 'Evidence Vault', icon: Database },
        { path: '/outreach', label: 'Company Outreach', icon: Building2 },
        { path: '/reports', label: 'Report Center', icon: FileText },
        { path: '/submissions', label: 'Disclosures', icon: Send },
      ],
    },
    {
      group: 'Intelligence & System',
      items: [
        { path: '/analytics', label: 'Analytics & Portfolio', icon: BarChart3 },
        { path: '/settings', label: 'Settings & Health', icon: Settings },
      ],
    },
  ];

  return (
    <aside className="w-64 bg-slate-950 border-r border-slate-800/80 flex flex-col shrink-0 select-none">
      {/* Brand Header */}
      <div className="h-16 flex items-center px-5 border-b border-slate-800/80 space-x-3 bg-slate-950">
        <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-cyan-950 to-slate-900 border border-cyan-500/40 flex items-center justify-center text-cyan-400 font-mono shadow-[0_0_15px_rgba(6,182,212,0.15)]">
          <Terminal className="w-4 h-4 text-cyan-400" />
        </div>
        <div className="flex-1 min-w-0">
          <div className="flex items-center space-x-1.5">
            <span className="font-bold text-sm tracking-wide text-slate-100 font-mono">
              ProofHunt
            </span>
            <span className="px-1.5 py-0.2 bg-cyan-500/20 text-cyan-300 text-[10px] font-mono rounded font-semibold border border-cyan-500/30">
              X
            </span>
          </div>
          <div className="text-[11px] text-slate-400 tracking-tight flex items-center space-x-1">
            <span>Research Workstation</span>
          </div>
        </div>
      </div>

      {/* Navigation List */}
      <div className="flex-1 overflow-y-auto px-3.5 py-4 space-y-6">
        {navSections.map((section, sIdx) => (
          <div key={sIdx} className="space-y-1">
            <div className="px-3 text-[10px] font-mono font-semibold uppercase tracking-wider text-slate-400">
              {section.group}
            </div>
            {section.items.map((item) => (
              <NavLink
                key={item.path}
                to={item.path}
                end={item.path === '/'}
                className={({ isActive }) =>
                  `flex items-center space-x-3 px-3 py-2 rounded-lg text-xs font-medium transition-all ${
                    isActive
                      ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/30 shadow-sm font-semibold'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900/80 border border-transparent'
                  }`
                }
              >
                <item.icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </NavLink>
            ))}
          </div>
        ))}
      </div>

      {/* Research Mode & System Status Footer */}
      <div className="p-3.5 border-t border-slate-800/80 bg-slate-900/40 space-y-2">
        <div className="flex items-center justify-between px-1">
          <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400">Mode</span>
          <span className="inline-flex items-center space-x-1 text-[11px] font-mono px-2 py-0.5 rounded-full bg-cyan-950/60 text-cyan-400 border border-cyan-500/30">
            <Sparkles className="w-2.5 h-2.5" />
            <span className="capitalize">{researchMode}</span>
          </span>
        </div>
        <div className="flex items-center justify-between text-[11px] font-mono text-slate-400 px-1 pt-1 border-t border-slate-800/40">
          <span className="flex items-center space-x-1.5">
            <span className="w-2 h-2 rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.6)]" />
            <span>127.0.0.1</span>
          </span>
          <span className="text-[10px] text-slate-400">SQLite WAL</span>
        </div>
      </div>
    </aside>
  );
}
