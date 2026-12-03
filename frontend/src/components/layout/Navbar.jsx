import React, { useState, useEffect } from 'react';
import { useLocation, Link } from 'react-router-dom';
import { Moon, Sun, Sparkles, ChevronDown } from 'lucide-react';
import { useTheme } from '../../context/ThemeContext';
import { useResearchMode, RESEARCH_MODES } from '../../context/ResearchModeContext';
import { api } from '../../services/api';

export function Navbar() {
  const location = useLocation();
  const { theme, toggleTheme } = useTheme();
  const { researchMode, setResearchMode } = useResearchMode();
  const [healthStatus, setHealthStatus] = useState('Checking...');
  const [isHealthy, setIsHealthy] = useState(true);
  const [isModeMenuOpen, setIsModeMenuOpen] = useState(false);

  useEffect(() => {
    api.getHealth()
      .then(res => {
        setHealthStatus(res?.status === 'healthy' ? 'Engine Online' : 'Engine Degraded');
        setIsHealthy(res?.status === 'healthy');
      })
      .catch(() => {
        setHealthStatus('Engine Offline');
        setIsHealthy(false);
      });
  }, [location.pathname]);

  const getPageTitle = (path) => {
    if (path === '/') return 'Dashboard';
    if (path.startsWith('/targets/add')) return 'Add New Target';
    if (path.startsWith('/targets/')) return 'Target Dossier';
    if (path.startsWith('/targets')) return 'Targets';
    if (path.startsWith('/opportunities')) return 'Discover Programs';
    if (path.startsWith('/investigations/running')) return 'Active Investigations';
    if (path.startsWith('/investigations/queue')) return 'Investigation Queue';
    if (path.startsWith('/investigations')) return 'Investigations Hub';
    if (path.startsWith('/batch-audit')) return 'Batch Audits';
    if (path.startsWith('/lab')) return 'Controlled Lab Benchmark';
    if (path.startsWith('/findings/')) return 'Finding Assessment';
    if (path.startsWith('/findings')) return 'Findings Explorer';
    if (path.startsWith('/validation')) return 'Validation Workspace';
    if (path.startsWith('/evidence')) return 'Evidence Vault';
    if (path.startsWith('/reports')) return 'Report Center';
    if (path.startsWith('/submissions')) return 'Disclosures';
    if (path.startsWith('/contacts')) return 'Security Contacts';
    if (path.startsWith('/engagements')) return 'External Engagements';
    if (path.startsWith('/portfolio')) return 'Researcher Portfolio';
    if (path.startsWith('/analytics')) return 'Analytics';
    if (path.startsWith('/settings')) return 'Settings & Health';
    return 'ProofHunt X';
  };

  return (
    <header className="h-16 bg-slate-950/95 border-b border-slate-800/80 flex items-center justify-between px-6 shrink-0 z-20 backdrop-blur-md">
      {/* Page Title */}
      <div className="flex items-center space-x-3">
        <span className="text-sm font-semibold tracking-wide text-slate-100 font-mono">
          {getPageTitle(location.pathname)}
        </span>
      </div>

      {/* Right Controls */}
      <div className="flex items-center space-x-3.5">
        {/* Research Mode Dropdown */}
        <div className="relative">
          <button
            type="button"
            onClick={() => setIsModeMenuOpen(!isModeMenuOpen)}
            className="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700/80 text-xs text-slate-300 hover:text-cyan-400 hover:border-slate-600 transition-colors"
            title="Switch Research Experience Mode"
          >
            <Sparkles className="w-3.5 h-3.5 text-cyan-400" />
            <span className="capitalize font-medium">{researchMode} Mode</span>
            <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
          </button>

          {isModeMenuOpen && (
            <>
              <div
                className="fixed inset-0 z-30"
                onClick={() => setIsModeMenuOpen(false)}
              />
              <div className="absolute right-0 top-full mt-2 w-56 z-40 p-2 bg-slate-900 border border-slate-700/80 rounded-xl shadow-2xl animate-in fade-in zoom-in-95 duration-150">
                <div className="px-2 py-1 text-[10px] font-mono uppercase tracking-wider text-slate-400 mb-1">
                  Research Mode
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setResearchMode(RESEARCH_MODES.GUIDED);
                    setIsModeMenuOpen(false);
                  }}
                  className={`w-full text-left px-2.5 py-1.5 rounded-lg text-xs transition-colors ${
                    researchMode === RESEARCH_MODES.GUIDED
                      ? 'bg-cyan-950/80 text-cyan-300 font-semibold'
                      : 'text-slate-300 hover:bg-slate-800'
                  }`}
                >
                  <div className="font-medium">Guided Mode</div>
                  <div className="text-[10px] text-slate-400">Step-by-step guidance & tips</div>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setResearchMode(RESEARCH_MODES.STANDARD);
                    setIsModeMenuOpen(false);
                  }}
                  className={`w-full text-left px-2.5 py-1.5 rounded-lg text-xs transition-colors ${
                    researchMode === RESEARCH_MODES.STANDARD
                      ? 'bg-cyan-950/80 text-cyan-300 font-semibold'
                      : 'text-slate-300 hover:bg-slate-800'
                  }`}
                >
                  <div className="font-medium">Standard Mode</div>
                  <div className="text-[10px] text-slate-400">Streamlined default workflow</div>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setResearchMode(RESEARCH_MODES.ADVANCED);
                    setIsModeMenuOpen(false);
                  }}
                  className={`w-full text-left px-2.5 py-1.5 rounded-lg text-xs transition-colors ${
                    researchMode === RESEARCH_MODES.ADVANCED
                      ? 'bg-cyan-950/80 text-cyan-300 font-semibold'
                      : 'text-slate-300 hover:bg-slate-800'
                  }`}
                >
                  <div className="font-medium">Advanced Mode</div>
                  <div className="text-[10px] text-slate-400">Deep telemetry & raw parameters</div>
                </button>
              </div>
            </>
          )}
        </div>

        {/* Engine Status Indicator -> Links to Settings System Health */}
        <Link
          to="/settings"
          title="Engine & SQLite Health Diagnostics"
          className="flex items-center space-x-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700/80 text-xs font-mono hover:border-slate-600 transition-colors"
        >
          <span
            className={`w-2 h-2 rounded-full ${
              isHealthy ? 'bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.6)]' : 'bg-rose-400 animate-ping'
            }`}
          />
          <span className={isHealthy ? 'text-slate-300' : 'text-rose-400'}>
            {healthStatus}
          </span>
        </Link>

        {/* Theme Toggle */}
        <button
          onClick={toggleTheme}
          title={`Switch to ${theme === 'dark' ? 'Light' : 'Dark'} mode`}
          className="p-2 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-900 border border-slate-800 transition-colors"
        >
          {theme === 'dark' ? <Sun className="w-4 h-4 text-amber-400" /> : <Moon className="w-4 h-4 text-slate-700" />}
        </button>
      </div>
    </header>
  );
}
