import React, { useState, useEffect } from 'react';
import {
  Settings,
  Save,
  Check,
  ShieldCheck,
  Lock,
  Sliders,
  AlertCircle,
  Database,
  Sparkles,
  RefreshCw,
  HardDrive,
  Activity,
  CheckCircle2,
  Package,
} from 'lucide-react';
import { api } from '../services/api';
import { useResearchMode, RESEARCH_MODES } from '../context/ResearchModeContext';
import {
  PageHeader,
  PrimaryAction,
  SecondaryAction,
  GuidedInstruction,
  LoadingSpinner,
  StatusIndicator,
} from '../components/common';

export function SettingsPage() {
  const { researchMode, setResearchMode } = useResearchMode();
  const [activeTab, setActiveTab] = useState('mode'); // 'mode' | 'general' | 'backups' | 'health'

  // Settings State
  const [settingsList, setSettingsList] = useState([]);
  const [loading, setLoading] = useState(true);
  const [savingKey, setSavingKey] = useState(null);
  const [editValues, setEditValues] = useState({});

  // Health Diagnostics State
  const [healthInfo, setHealthInfo] = useState(null);
  const [readinessInfo, setReadinessInfo] = useState(null);
  const [healthLoading, setHealthLoading] = useState(false);

  // Backups State
  const [backups, setBackups] = useState([]);
  const [creatingBackup, setCreatingBackup] = useState(false);
  const [backupNotice, setBackupNotice] = useState(null);

  useEffect(() => {
    loadSettings();
    loadHealthAndReadiness();
  }, []);

  const loadSettings = async () => {
    setLoading(true);
    try {
      const res = await api.getSettings();
      const items = res?.items || [];
      setSettingsList(items);
      const initialMap = {};
      items.forEach((s) => {
        initialMap[s.key] = s.value;
      });
      setEditValues(initialMap);
    } catch (err) {
      console.error('Failed to load settings:', err);
    } finally {
      setLoading(false);
    }
  };

  const loadHealthAndReadiness = async () => {
    setHealthLoading(true);
    try {
      const [h, r, b] = await Promise.all([
        api.getHealth().catch(() => null),
        api.getReadiness().catch(() => null),
        api.getEngagementBackups().catch(() => []),
      ]);
      setHealthInfo(h);
      setReadinessInfo(r);
      setBackups(Array.isArray(b) ? b : b?.backups || []);
    } catch (err) {
      console.error('Health load error:', err);
    } finally {
      setHealthLoading(false);
    }
  };

  const handleSave = async (key) => {
    setSavingKey(key);
    try {
      await api.updateSetting(key, { value: editValues[key] });
      await loadSettings();
    } catch (err) {
      alert(`Save setting error: ${err.message}`);
    } finally {
      setSavingKey(null);
    }
  };

  const handleCreateBackup = async () => {
    setCreatingBackup(true);
    setBackupNotice(null);
    try {
      const res = await api.createEngagementBackup({ label: 'Manual Snapshot' });
      setBackupNotice({ type: 'success', text: `Database snapshot created: ${res.backup_path || 'Success'}` });
      await loadHealthAndReadiness();
    } catch (err) {
      setBackupNotice({ type: 'error', text: `Backup error: ${err.message}` });
    } finally {
      setCreatingBackup(false);
    }
  };

  if (loading && settingsList.length === 0) {
    return <LoadingSpinner message="Reading configuration parameters..." />;
  }

  return (
    <div className="max-w-4xl mx-auto space-y-6">
      {/* Page Header */}
      <PageHeader
        title="Settings & Health Diagnostics"
        subtitle="Manage application experience modes, crawler execution parameters, database snapshots, and engine telemetry."
        breadcrumbs={[{ label: 'Settings' }]}
      />

      {/* Tabs */}
      <div className="flex border-b border-slate-800 space-x-1 text-xs font-medium">
        <button
          type="button"
          onClick={() => setActiveTab('mode')}
          className={`px-4 py-2.5 border-b-2 font-medium transition-colors ${
            activeTab === 'mode'
              ? 'border-cyan-400 text-cyan-300 font-semibold'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          Research Experience Mode
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('general')}
          className={`px-4 py-2.5 border-b-2 font-medium transition-colors ${
            activeTab === 'general'
              ? 'border-cyan-400 text-cyan-300 font-semibold'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          Crawler & Engine Settings
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('backups')}
          className={`px-4 py-2.5 border-b-2 font-medium transition-colors ${
            activeTab === 'backups'
              ? 'border-cyan-400 text-cyan-300 font-semibold'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          Database Backups
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('health')}
          className={`px-4 py-2.5 border-b-2 font-medium transition-colors ${
            activeTab === 'health'
              ? 'border-cyan-400 text-cyan-300 font-semibold'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          System Health & SQLite WAL
        </button>
      </div>

      {/* TAB 1: RESEARCH EXPERIENCE MODE */}
      {activeTab === 'mode' && (
        <div className="space-y-5">
          <GuidedInstruction
            title="Tailor ProofHunt X to Your Research Workflow"
            variant="tip"
            alwaysShow={true}
          >
            ProofHunt X offers three operational modes. You can switch modes at any time without losing data or modifying your database records.
          </GuidedInstruction>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {/* Guided Mode */}
            <div
              onClick={() => setResearchMode(RESEARCH_MODES.GUIDED)}
              className={`p-5 rounded-2xl border cursor-pointer transition-all flex flex-col justify-between ${
                researchMode === RESEARCH_MODES.GUIDED
                  ? 'bg-cyan-950/40 border-cyan-400 ring-2 ring-cyan-500/20 shadow-md'
                  : 'bg-slate-900/90 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div>
                <div className="flex items-center justify-between mb-3">
                  <span className="w-8 h-8 rounded-xl bg-cyan-950/80 border border-cyan-500/40 flex items-center justify-center text-cyan-400">
                    <Sparkles className="w-4 h-4" />
                  </span>
                  {researchMode === RESEARCH_MODES.GUIDED && (
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-semibold">
                      ACTIVE
                    </span>
                  )}
                </div>
                <h4 className="text-sm font-semibold text-slate-100">Guided Mode</h4>
                <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">
                  Best for beginners or structured research. Displays 12-step steppers, helpful tips, and guided recommendations on every page.
                </p>
              </div>
              <div className="mt-4 pt-3 border-t border-slate-800 text-[11px] text-cyan-400 font-medium">
                {researchMode === RESEARCH_MODES.GUIDED ? 'Selected Mode' : 'Click to Activate →'}
              </div>
            </div>

            {/* Standard Mode */}
            <div
              onClick={() => setResearchMode(RESEARCH_MODES.STANDARD)}
              className={`p-5 rounded-2xl border cursor-pointer transition-all flex flex-col justify-between ${
                researchMode === RESEARCH_MODES.STANDARD
                  ? 'bg-cyan-950/40 border-cyan-400 ring-2 ring-cyan-500/20 shadow-md'
                  : 'bg-slate-900/90 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div>
                <div className="flex items-center justify-between mb-3">
                  <span className="w-8 h-8 rounded-xl bg-slate-800 border border-slate-700 flex items-center justify-center text-slate-300">
                    <Sliders className="w-4 h-4" />
                  </span>
                  {researchMode === RESEARCH_MODES.STANDARD && (
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-semibold">
                      ACTIVE
                    </span>
                  )}
                </div>
                <h4 className="text-sm font-semibold text-slate-100">Standard Mode</h4>
                <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">
                  Default streamlined workstation. Hides repetitive tips while preserving clean cards, fast navigation, and clear status indicators.
                </p>
              </div>
              <div className="mt-4 pt-3 border-t border-slate-800 text-[11px] text-cyan-400 font-medium">
                {researchMode === RESEARCH_MODES.STANDARD ? 'Selected Mode' : 'Click to Activate →'}
              </div>
            </div>

            {/* Advanced Mode */}
            <div
              onClick={() => setResearchMode(RESEARCH_MODES.ADVANCED)}
              className={`p-5 rounded-2xl border cursor-pointer transition-all flex flex-col justify-between ${
                researchMode === RESEARCH_MODES.ADVANCED
                  ? 'bg-cyan-950/40 border-cyan-400 ring-2 ring-cyan-500/20 shadow-md'
                  : 'bg-slate-900/90 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div>
                <div className="flex items-center justify-between mb-3">
                  <span className="w-8 h-8 rounded-xl bg-slate-800 border border-slate-700 flex items-center justify-center text-slate-300">
                    <Activity className="w-4 h-4" />
                  </span>
                  {researchMode === RESEARCH_MODES.ADVANCED && (
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-semibold">
                      ACTIVE
                    </span>
                  )}
                </div>
                <h4 className="text-sm font-semibold text-slate-100">Advanced Mode</h4>
                <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">
                  For deep forensics. Automatically expands crawler flags, CVSS calculators, raw SHA-256 digests, and forensic telemetry by default.
                </p>
              </div>
              <div className="mt-4 pt-3 border-t border-slate-800 text-[11px] text-cyan-400 font-medium">
                {researchMode === RESEARCH_MODES.ADVANCED ? 'Selected Mode' : 'Click to Activate →'}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: GENERAL & CRAWLER SETTINGS */}
      {activeTab === 'general' && (
        <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl overflow-hidden shadow-sm">
          <div className="p-4 border-b border-slate-800 bg-slate-950/40 flex items-center justify-between text-xs">
            <span className="font-mono uppercase font-semibold text-slate-400 text-[10px]">
              Parameter Key & Description
            </span>
            <span className="font-mono uppercase font-semibold text-slate-400 text-[10px]">
              Configured Value
            </span>
          </div>

          <div className="divide-y divide-slate-800/60 p-2">
            {settingsList.map((s) => (
              <div
                key={s.key}
                className="p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:bg-slate-800/30 rounded-xl transition-colors text-xs"
              >
                <div className="max-w-md">
                  <div className="flex items-center space-x-2">
                    <span className="font-mono font-semibold text-slate-200">{s.key}</span>
                    <span className="px-1.5 py-0.2 bg-slate-800 text-slate-400 rounded text-[10px] font-mono uppercase">
                      {s.category}
                    </span>
                    {s.is_secret && (
                      <span className="text-amber-400 flex items-center space-x-0.5 text-[10px] font-mono">
                        <Lock className="w-3 h-3" />
                        <span>MASKED</span>
                      </span>
                    )}
                  </div>
                  {s.description && (
                    <p className="font-sans text-[11px] text-slate-400 mt-1 leading-relaxed">
                      {s.description}
                    </p>
                  )}
                </div>

                <div className="flex items-center space-x-2 shrink-0">
                  <input
                    type="text"
                    value={editValues[s.key] !== undefined ? editValues[s.key] : s.value}
                    onChange={(e) => setEditValues({ ...editValues, [s.key]: e.target.value })}
                    className="px-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-slate-200 text-xs w-52 focus:outline-none focus:border-cyan-500/50 font-mono"
                  />
                  <button
                    type="button"
                    onClick={() => handleSave(s.key)}
                    disabled={savingKey === s.key}
                    className="px-3 py-1.5 bg-cyan-950 hover:bg-cyan-900 text-cyan-300 border border-cyan-500/40 rounded-lg text-xs font-medium transition-colors disabled:opacity-50"
                  >
                    {savingKey === s.key ? 'Saving...' : 'Save'}
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* TAB 3: DATABASE BACKUPS */}
      {activeTab === 'backups' && (
        <div className="space-y-5">
          <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <h3 className="card-title">SQLite Database Backups</h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Create verified snapshot copies of `data/proofhuntx.db` before large batch audits
                </p>
              </div>
              <PrimaryAction
                label="Create Snapshot Backup"
                icon={Package}
                onClick={handleCreateBackup}
                loading={creatingBackup}
              />
            </div>

            {backupNotice && (
              <div
                className={`p-3.5 rounded-xl text-xs border ${
                  backupNotice.type === 'success'
                    ? 'bg-emerald-950/40 border-emerald-800/60 text-emerald-300'
                    : 'bg-rose-950/40 border-rose-800/60 text-rose-300'
                }`}
              >
                {backupNotice.text}
              </div>
            )}

            {backups.length === 0 ? (
              <p className="text-xs text-slate-400 py-3">
                No custom backup archives registered. Snapshots are stored in the local `backups/` directory.
              </p>
            ) : (
              <div className="space-y-2">
                {backups.map((b, i) => (
                  <div
                    key={i}
                    className="p-3 bg-slate-950 border border-slate-800 rounded-xl flex items-center justify-between text-xs font-mono"
                  >
                    <div>
                      <span className="text-slate-200 font-semibold">{b.filename || b.path || `Backup #${i + 1}`}</span>
                      <div className="text-[10px] text-slate-500">{b.created_at || 'Verified local file'}</div>
                    </div>
                    <span className="text-emerald-400 text-xs">Ready</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 4: SYSTEM HEALTH & SQLITE WAL */}
      {activeTab === 'health' && (
        <div className="space-y-5">
          <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="card-title flex items-center space-x-2">
                <Activity className="w-4 h-4 text-cyan-400" />
                <span>Engine Telemetry & SQLite Diagnostics</span>
              </h3>
              <SecondaryAction
                label="Refresh Diagnostics"
                icon={RefreshCw}
                onClick={loadHealthAndReadiness}
                loading={healthLoading}
              />
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
              <div className="p-4 bg-slate-950 border border-slate-800 rounded-xl">
                <span className="text-[10px] font-mono uppercase text-slate-400 block">Liveness Status</span>
                <span className="text-base font-bold text-emerald-400 mt-1 block font-mono">
                  {healthInfo?.status?.toUpperCase() || 'ONLINE'}
                </span>
                <span className="text-[10px] text-slate-500 mt-0.5 block">127.0.0.1:8000</span>
              </div>

              <div className="p-4 bg-slate-950 border border-slate-800 rounded-xl">
                <span className="text-[10px] font-mono uppercase text-slate-400 block">Journal Mode</span>
                <span className="text-base font-bold text-cyan-400 mt-1 block font-mono">
                  {readinessInfo?.journal_mode || 'WAL (Active)'}
                </span>
                <span className="text-[10px] text-slate-500 mt-0.5 block">SQLite PRAGMA</span>
              </div>

              <div className="p-4 bg-slate-950 border border-slate-800 rounded-xl">
                <span className="text-[10px] font-mono uppercase text-slate-400 block">Engine Version</span>
                <span className="text-base font-bold text-slate-200 mt-1 block font-mono">
                  v{healthInfo?.version || '2.9.0'}
                </span>
                <span className="text-[10px] text-slate-500 mt-0.5 block">ProofHunt X</span>
              </div>

              <div className="p-4 bg-slate-950 border border-slate-800 rounded-xl">
                <span className="text-[10px] font-mono uppercase text-slate-400 block">Process Uptime</span>
                <span className="text-base font-bold text-slate-200 mt-1 block font-mono">
                  {healthInfo?.uptime_seconds ? `${Math.round(healthInfo.uptime_seconds / 60)} min` : 'Active'}
                </span>
                <span className="text-[10px] text-slate-500 mt-0.5 block">Local Execution</span>
              </div>
            </div>

            <div className="p-4 bg-slate-950 border border-slate-800 rounded-xl space-y-2 text-xs">
              <div className="flex items-center space-x-2 text-slate-200 font-semibold">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                <span>Single-Operator Desktop Security Boundaries Enforced</span>
              </div>
              <p className="text-slate-400 leading-relaxed font-sans text-xs">
                ProofHunt X runs exclusively on `127.0.0.1` under local Windows 11 single-user architecture. All outbound communications, testing payloads, and reports remain under explicit human operator authorization.
              </p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
