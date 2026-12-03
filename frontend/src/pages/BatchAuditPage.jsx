import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import {
  Layers,
  Play,
  Pause,
  RotateCcw,
  Square,
  Shield,
  Search,
  Filter,
  CheckSquare,
  Square as SquareIcon,
  AlertTriangle,
  CheckCircle2,
  Clock,
  FileText,
  Download,
  Activity,
  Server,
  Smartphone,
  Eye,
  FileCheck,
  Building,
  Sparkles,
  Zap,
  Globe,
} from 'lucide-react';
import { api } from '../services/api';
import { PageHeader, PrimaryAction, SecondaryAction, GuidedInstruction } from '../components/common';

const ALL_ENGINES = [
  { id: 'FUNCTIONAL', name: 'Website Functionality', desc: 'Broken links, images, console logs, JS errors, form submission config', icon: Activity, default: true },
  { id: 'SECURITY', name: 'Security Auditor (Public)', desc: 'Non-intrusive TLS/SSL, security headers, cookie flags, security.txt, VDP', icon: Shield, default: true },
  { id: 'SEO', name: 'SEO & Meta Hygiene', desc: 'Title tags, meta descriptions, canonicals, H1 structure, robots.txt, sitemaps', icon: Search, default: true },
  { id: 'PERFORMANCE', name: 'Performance & Speed', desc: 'Asset payloads, Core Web Vitals, render-blocking scripts, caching', icon: Zap, default: true },
  { id: 'ACCESSIBILITY', name: 'Accessibility (WCAG 2.2)', desc: 'Color contrast, alt attributes, form labels, keyboard navigation targets', icon: Eye, default: true },
  { id: 'UI_UX', name: 'UI/UX & Layout Quality', desc: 'Layout overflow, touch target sizing, visual hierarchy, readable typography', icon: Globe, default: true },
  { id: 'CONTENT_QUALITY', name: 'Content & Editorial Integrity', desc: 'Lorem ipsum dummy text, outdated copyright years, duplicate paragraphs', icon: FileCheck, default: true },
  { id: 'MISINFORMATION', name: 'Misinformation & Fact-Check', desc: 'Extracts factual claims; 7-point verification on regulatory/market assertions', icon: Sparkles, default: true },
  { id: 'MOBILE_COMPATIBILITY', name: 'Mobile Compatibility', desc: 'Viewport meta configuration, pinch-to-zoom restrictions, mobile touch spacing', icon: Smartphone, default: true },
  { id: 'TECH_INTELLIGENCE', name: 'Technology Intelligence', desc: 'CMS, web server, frontend frameworks, analytics detection, version disclosure', icon: Server, default: true },
  { id: 'PRIVACY_TRANSPARENCY', name: 'Privacy & Governance', desc: 'Privacy policy, terms of service, cookie consent banner, physical address, grievance officer', icon: FileText, default: true },
  { id: 'BUSINESS_QUALITY', name: 'Business Website Quality', desc: 'Clickable telephone & email, operating hours, support channels, testimonials, trust signals', icon: Building, default: true },
];

export function BatchAuditPage() {
  const [targets, setTargets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selectedTargetIds, setSelectedTargetIds] = useState([]);
  const [selectedEngines, setSelectedEngines] = useState(ALL_ENGINES.map((e) => e.id));
  const [concurrency, setConcurrency] = useState(3);
  const [rateLimitDelay, setRateLimitDelay] = useState(1.0);
  const [searchFilter, setSearchFilter] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [cityFilter, setCityFilter] = useState('ALL');

  // Active Batch Run State
  const [activeJobId, setActiveJobId] = useState(null);
  const [activeJob, setActiveJob] = useState(null);
  const [isLaunching, setIsLaunching] = useState(false);
  const [previewData, setPreviewData] = useState(null);
  const [pastJobs, setPastJobs] = useState([]);
  const [generatingReport, setGeneratingReport] = useState(false);
  const [generatedReportUrl, setGeneratedReportUrl] = useState(null);

  useEffect(() => {
    fetchTargets();
    fetchPastJobs();
  }, []);

  // Poll active batch job
  useEffect(() => {
    let interval = null;
    if (activeJobId) {
      const poll = async () => {
        try {
          const res = await api.getBatchAudit(activeJobId);
          setActiveJob(res);
          if (res.status === 'COMPLETED' || res.status === 'FAILED' || res.status === 'CANCELLED') {
            fetchPastJobs();
          }
        } catch (err) {
          console.error('Failed to poll batch job:', err);
        }
      };
      poll();
      interval = setInterval(poll, 2500);
    }
    return () => {
      if (interval) clearInterval(interval);
    };
  }, [activeJobId]);

  const fetchTargets = async () => {
    setLoading(true);
    try {
      const res = await api.getTargets({ page_size: 100 });
      const items = res?.items || [];
      setTargets(items);
      // Select first 5 by default for convenient testing
      if (items.length > 0 && selectedTargetIds.length === 0) {
        setSelectedTargetIds(items.slice(0, 5).map((t) => t.id));
      }
    } catch (err) {
      console.error('Failed to load targets:', err);
    } finally {
      setLoading(false);
    }
  };

  const fetchPastJobs = async () => {
    try {
      const res = await api.getBatchAudits({ page_size: 10 });
      setPastJobs(res?.items || []);
    } catch (err) {
      console.error('Failed to fetch past jobs:', err);
    }
  };

  // Derive categories and cities
  const categories = ['ALL', ...new Set(targets.map((t) => t.category).filter(Boolean))];
  const cities = [
    'ALL',
    ...new Set(
      targets
        .map((t) => {
          try {
            return JSON.parse(t.metadata_json || '{}').city;
          } catch {
            return null;
          }
        })
        .filter(Boolean)
    ),
  ];

  // Filtered targets
  const filteredTargets = targets.filter((t) => {
    const metaCity = (() => {
      try {
        return JSON.parse(t.metadata_json || '{}').city || '';
      } catch {
        return '';
      }
    })();

    const matchesSearch =
      !searchFilter ||
      t.name.toLowerCase().includes(searchFilter.toLowerCase()) ||
      t.domain.toLowerCase().includes(searchFilter.toLowerCase());

    const matchesCategory = categoryFilter === 'ALL' || t.category === categoryFilter;
    const matchesCity = cityFilter === 'ALL' || metaCity === cityFilter;

    return matchesSearch && matchesCategory && matchesCity;
  });

  const handleSelectAllFiltered = () => {
    const filteredIds = filteredTargets.map((t) => t.id);
    const allSelected = filteredIds.every((id) => selectedTargetIds.includes(id));
    if (allSelected) {
      setSelectedTargetIds(selectedTargetIds.filter((id) => !filteredIds.includes(id)));
    } else {
      setSelectedTargetIds(Array.from(new Set([...selectedTargetIds, ...filteredIds])));
    }
  };

  const toggleTarget = (id) => {
    if (selectedTargetIds.includes(id)) {
      setSelectedTargetIds(selectedTargetIds.filter((tid) => tid !== id));
    } else {
      setSelectedTargetIds([...selectedTargetIds, id]);
    }
  };

  const toggleEngine = (engId) => {
    if (selectedEngines.includes(engId)) {
      setSelectedEngines(selectedEngines.filter((e) => e !== engId));
    } else {
      setSelectedEngines([...selectedEngines, engId]);
    }
  };

  const handlePreview = async () => {
    if (selectedTargetIds.length === 0) return;
    try {
      const res = await api.previewBatchAudit({
        target_ids: selectedTargetIds,
        engine_types: selectedEngines,
      });
      setPreviewData(res);
    } catch (err) {
      alert(`Preview failed: ${err.message}`);
    }
  };

  const handleStartBatch = async () => {
    if (selectedTargetIds.length === 0) {
      alert('Please select at least one target to audit.');
      return;
    }
    if (selectedEngines.length === 0) {
      alert('Please select at least one audit engine.');
      return;
    }

    setIsLaunching(true);
    setGeneratedReportUrl(null);
    try {
      const res = await api.createBatchAudit({
        target_ids: selectedTargetIds,
        engine_types: selectedEngines,
        concurrency: Number(concurrency),
        rate_limit_delay_seconds: Number(rateLimitDelay),
      });
      setActiveJobId(res.id);
      setActiveJob(res);
      setPreviewData(null);
    } catch (err) {
      alert(`Failed to launch batch audit: ${err.message}`);
    } finally {
      setIsLaunching(false);
    }
  };

  const handlePause = async () => {
    if (!activeJobId) return;
    try {
      const res = await api.pauseBatchAudit(activeJobId);
      setActiveJob(res);
    } catch (err) {
      alert(`Pause failed: ${err.message}`);
    }
  };

  const handleResume = async () => {
    if (!activeJobId) return;
    try {
      const res = await api.resumeBatchAudit(activeJobId);
      setActiveJob(res);
    } catch (err) {
      alert(`Resume failed: ${err.message}`);
    }
  };

  const handleCancel = async () => {
    if (!activeJobId) return;
    if (!confirm('Are you sure you want to cancel the remaining batch targets?')) return;
    try {
      const res = await api.cancelBatchAudit(activeJobId);
      setActiveJob(res);
    } catch (err) {
      alert(`Cancel failed: ${err.message}`);
    }
  };

  const handleGenerateBatchReport = async () => {
    if (!activeJobId) return;
    setGeneratingReport(true);
    try {
      const report = await api.generateBatchReport(activeJobId, 'PDF');
      const downloadUrl = `/api/v1/reports/${report.id}/download`;
      setGeneratedReportUrl(downloadUrl);
    } catch (err) {
      alert(`Report compilation failed: ${err.message}`);
    } finally {
      setGeneratingReport(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <PageHeader
        title="Batch Auditing Center"
        subtitle="Orchestrate multi-website audits across all intelligence engines with domain-level concurrency and polite throttling."
        breadcrumbs={[
          { label: 'Investigations', href: '/investigations' },
          { label: 'Batch Audits' },
        ]}
        actions={
          <div className="flex items-center gap-2.5">
            <SecondaryAction
              label={`Pre-Audit Preview (${selectedTargetIds.length})`}
              onClick={handlePreview}
              disabled={selectedTargetIds.length === 0}
            />
            <PrimaryAction
              label={`Launch Batch (${selectedTargetIds.length} Targets)`}
              icon={Play}
              onClick={handleStartBatch}
              loading={isLaunching}
              disabled={selectedTargetIds.length === 0 || selectedEngines.length === 0}
            />
          </div>
        }
      />

      {/* Investigations Sub-Tabs */}
      <div className="flex border-b border-slate-800 space-x-1 text-xs font-medium">
        <Link
          to="/investigations"
          className="px-4 py-2.5 border-b-2 border-transparent text-slate-400 hover:text-slate-200 transition-colors"
        >
          New Investigation
        </Link>
        <Link
          to="/investigations/running"
          className="px-4 py-2.5 border-b-2 border-transparent text-slate-400 hover:text-slate-200 transition-colors"
        >
          Active Runs
        </Link>
        <Link
          to="/investigations/queue"
          className="px-4 py-2.5 border-b-2 border-transparent text-slate-400 hover:text-slate-200 transition-colors"
        >
          Queue
        </Link>
        <Link
          to="/batch-audit"
          className="px-4 py-2.5 border-b-2 border-cyan-400 text-cyan-300 font-semibold transition-colors"
        >
          Batch Audits
        </Link>
        <Link
          to="/lab"
          className="px-4 py-2.5 border-b-2 border-transparent text-slate-400 hover:text-slate-200 transition-colors"
        >
          Controlled Lab
        </Link>
      </div>

      {/* Active Batch Progress Monitor */}
      {activeJob && (
        <div className="bg-slate-900 border border-cyan-500/30 rounded-lg p-5 shadow-lg shadow-cyan-950/20 space-y-4">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-3 border-b border-slate-800">
            <div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-bold text-slate-100 font-mono">{activeJob.name}</span>
                <span
                  className={`px-2 py-0.5 text-xs font-mono rounded font-semibold ${
                    activeJob.status === 'RUNNING'
                      ? 'bg-blue-500/20 text-blue-400 border border-blue-500/30 animate-pulse'
                      : activeJob.status === 'COMPLETED'
                      ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                      : activeJob.status === 'PAUSED'
                      ? 'bg-amber-500/20 text-amber-400 border border-amber-500/30'
                      : 'bg-rose-500/20 text-rose-400 border border-rose-500/30'
                  }`}
                >
                  {activeJob.status}
                </span>
              </div>
              <div className="text-xs text-slate-400 mt-1 font-mono">
                Completed: {activeJob.completed_targets} / {activeJob.total_targets} &bull; Findings Identified:{' '}
                <span className="text-cyan-400 font-bold">{activeJob.total_findings}</span>
              </div>
            </div>

            <div className="flex items-center gap-2">
              {activeJob.status === 'RUNNING' && (
                <button
                  onClick={handlePause}
                  className="px-2.5 py-1 bg-amber-950/50 hover:bg-amber-900/50 text-amber-300 border border-amber-700/50 rounded text-xs font-mono flex items-center gap-1"
                >
                  <Pause className="w-3.5 h-3.5" /> Pause
                </button>
              )}
              {activeJob.status === 'PAUSED' && (
                <button
                  onClick={handleResume}
                  className="px-2.5 py-1 bg-blue-950/50 hover:bg-blue-900/50 text-blue-300 border border-blue-700/50 rounded text-xs font-mono flex items-center gap-1"
                >
                  <Play className="w-3.5 h-3.5 fill-current" /> Resume
                </button>
              )}
              {(activeJob.status === 'RUNNING' || activeJob.status === 'PAUSED') && (
                <button
                  onClick={handleCancel}
                  className="px-2.5 py-1 bg-rose-950/50 hover:bg-rose-900/50 text-rose-300 border border-rose-700/50 rounded text-xs font-mono flex items-center gap-1"
                >
                  <Square className="w-3 h-3 fill-current" /> Cancel
                </button>
              )}
              {activeJob.status === 'COMPLETED' && (
                <button
                  onClick={handleGenerateBatchReport}
                  disabled={generatingReport}
                  className="px-3 py-1 bg-emerald-600 hover:bg-emerald-500 text-white rounded text-xs font-mono font-medium flex items-center gap-1.5 shadow"
                >
                  <FileText className="w-3.5 h-3.5" />
                  {generatingReport ? 'Rendering PDF...' : 'Generate Batch PDF Report'}
                </button>
              )}
              {generatedReportUrl && (
                <a
                  href={generatedReportUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="px-3 py-1 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-xs font-mono font-medium flex items-center gap-1"
                >
                  <Download className="w-3.5 h-3.5" /> Download PDF
                </a>
              )}
            </div>
          </div>

          {/* Progress Bar */}
          <div className="w-full bg-slate-800 h-2.5 rounded-full overflow-hidden">
            <div
              className="bg-cyan-500 h-full transition-all duration-500"
              style={{
                width: `${activeJob.total_targets > 0 ? (activeJob.completed_targets / activeJob.total_targets) * 100 : 0}%`,
              }}
            />
          </div>

          {/* Active Job Item Table */}
          {activeJob.items && activeJob.items.length > 0 && (
            <div className="max-h-60 overflow-y-auto border border-slate-800 rounded">
              <table className="w-full text-left text-xs font-mono">
                <thead className="bg-slate-950 text-slate-400 sticky top-0 border-b border-slate-800">
                  <tr>
                    <th className="p-2">Target & Domain</th>
                    <th className="p-2">Category</th>
                    <th className="p-2">Status</th>
                    <th className="p-2">Current / Finished Engines</th>
                    <th className="p-2 text-right">Findings</th>
                    <th className="p-2 text-right">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {activeJob.items.map((item) => (
                    <tr key={item.id} className="hover:bg-slate-800/40">
                      <td className="p-2">
                        <span className="text-slate-200 font-semibold">{item.target_name}</span>
                        <div className="text-slate-500 text-[11px]">{item.target_domain}</div>
                      </td>
                      <td className="p-2 text-slate-400">{item.target_category || '—'}</td>
                      <td className="p-2">
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] ${
                            item.status === 'COMPLETED'
                              ? 'bg-emerald-500/20 text-emerald-400'
                              : item.status === 'RUNNING'
                              ? 'bg-blue-500/20 text-blue-400 animate-pulse'
                              : item.status === 'FAILED'
                              ? 'bg-rose-500/20 text-rose-400'
                              : 'bg-slate-800 text-slate-400'
                          }`}
                        >
                          {item.status}
                        </span>
                      </td>
                      <td className="p-2 text-slate-300">
                        {item.current_engine ? (
                          <span className="text-cyan-400 font-bold">Running: {item.current_engine}</span>
                        ) : (
                          <span className="text-slate-500">
                            {(() => {
                              try {
                                return JSON.parse(item.engines_completed || '[]').join(', ') || 'Queued';
                              } catch {
                                return 'Queued';
                              }
                            })()}
                          </span>
                        )}
                      </td>
                      <td className="p-2 text-right font-bold text-cyan-400">{item.findings_count}</td>
                      <td className="p-2 text-right text-slate-500">{item.execution_time_seconds}s</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Pre-Audit Preview Dialog */}
      {previewData && (
        <div className="bg-slate-900 border border-amber-500/40 rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-amber-400 flex items-center gap-1.5 font-mono">
              <AlertTriangle className="w-4 h-4" /> Pre-Audit Eligibility Preview
            </h3>
            <button
              onClick={() => setPreviewData(null)}
              className="text-xs text-slate-400 hover:text-slate-200 font-mono"
            >
              Dismiss
            </button>
          </div>
          <p className="text-xs text-slate-300">
            Selected <strong>{previewData.total_selected} targets</strong>. All non-intrusive engines will execute.
            {previewData.unauthorized_security_count > 0 && (
              <span className="text-amber-300 ml-1">
                Notice: {previewData.unauthorized_security_count} targets lack active testing authorization; Security
                Auditor will operate strictly in safe passive/observable mode.
              </span>
            )}
          </p>
          <div className="max-h-36 overflow-y-auto border border-slate-800 rounded text-xs font-mono p-2 bg-slate-950">
            {previewData.preview_items.map((pi) => (
              <div key={pi.target_id} className="py-1 flex items-center justify-between border-b border-slate-800/50">
                <span className="text-slate-200">
                  {pi.name} ({pi.domain})
                </span>
                <span className="text-slate-500">{pi.warning || 'Ready for Public Non-Intrusive Audit'}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Grid: Engines on Left, Execution Settings on Right */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Engine Selection (2 Cols) */}
        <div className="lg:col-span-2 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-bold text-slate-200 font-mono uppercase tracking-wider flex items-center gap-2">
              <Zap className="w-4 h-4 text-cyan-400" />
              12 Intelligence & Audit Engines ({selectedEngines.length}/12 Active)
            </h2>
            <div className="flex items-center gap-2">
              <button
                onClick={() => setSelectedEngines(ALL_ENGINES.map((e) => e.id))}
                className="text-[11px] font-mono text-cyan-400 hover:underline"
              >
                Select All
              </button>
              <span className="text-slate-600">&bull;</span>
              <button
                onClick={() => setSelectedEngines([])}
                className="text-[11px] font-mono text-slate-400 hover:underline"
              >
                Clear
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {ALL_ENGINES.map((engine) => {
              const Icon = engine.icon;
              const isSelected = selectedEngines.includes(engine.id);
              return (
                <div
                  key={engine.id}
                  onClick={() => toggleEngine(engine.id)}
                  className={`p-3 rounded-lg border cursor-pointer select-none transition ${
                    isSelected
                      ? 'bg-cyan-950/20 border-cyan-500/40 shadow-sm'
                      : 'bg-slate-900 border-slate-800 hover:border-slate-700 opacity-60'
                  }`}
                >
                  <div className="flex items-start justify-between">
                    <div className="flex items-center gap-2">
                      <div
                        className={`w-7 h-7 rounded flex items-center justify-center ${
                          isSelected ? 'bg-cyan-500/20 text-cyan-400' : 'bg-slate-800 text-slate-500'
                        }`}
                      >
                        <Icon className="w-4 h-4" />
                      </div>
                      <span className="text-xs font-bold text-slate-200 font-mono">{engine.name}</span>
                    </div>
                    <input
                      type="checkbox"
                      checked={isSelected}
                      onChange={() => {}}
                      className="w-4 h-4 accent-cyan-500 rounded pointer-events-none mt-1"
                    />
                  </div>
                  <p className="text-[11px] text-slate-400 mt-2 leading-relaxed">{engine.desc}</p>
                </div>
              );
            })}
          </div>
        </div>

        {/* Worker Queue Settings (1 Col) */}
        <div className="space-y-4">
          <h2 className="text-sm font-bold text-slate-200 font-mono uppercase tracking-wider flex items-center gap-2">
            <Sliders className="w-4 h-4 text-cyan-400" />
            Worker & Rate-Limit Settings
          </h2>

          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-4 text-xs font-mono">
            <div>
              <div className="flex justify-between text-slate-300 mb-1">
                <span>Worker Concurrency:</span>
                <span className="text-cyan-400 font-bold">{concurrency} Parallel Targets</span>
              </div>
              <input
                type="range"
                min="1"
                max="6"
                value={concurrency}
                onChange={(e) => setConcurrency(e.target.value)}
                className="w-full accent-cyan-500"
              />
              <span className="text-[10px] text-slate-500">
                Number of domains audited concurrently. Recommended 3 to avoid local port exhaustion.
              </span>
            </div>

            <div className="pt-2 border-t border-slate-800">
              <div className="flex justify-between text-slate-300 mb-1">
                <span>Polite Domain Delay:</span>
                <span className="text-cyan-400 font-bold">{rateLimitDelay}s</span>
              </div>
              <input
                type="range"
                min="0.5"
                max="3.0"
                step="0.5"
                value={rateLimitDelay}
                onChange={(e) => setRateLimitDelay(e.target.value)}
                className="w-full accent-cyan-500"
              />
              <span className="text-[10px] text-slate-500">
                Minimum delay between consecutive requests to the same target domain.
              </span>
            </div>

            <div className="pt-2 border-t border-slate-800 text-slate-400 text-[11px] space-y-1">
              <div className="flex items-center gap-1.5 text-emerald-400 font-semibold">
                <CheckCircle2 className="w-3.5 h-3.5" /> Non-Destructive Public Scan Mode
              </div>
              <p className="text-[10px] leading-relaxed">
                Audits use strictly standard HTTP/HTTPS requests and DOM inspection. No exploits, fuzzing, or DoS payloads.
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* Target Selection Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <h2 className="text-sm font-bold text-slate-200 font-mono uppercase tracking-wider">
              Targets for Batch Run ({selectedTargetIds.length} / {filteredTargets.length} selected)
            </h2>
            <button
              onClick={handleSelectAllFiltered}
              className="text-xs font-mono text-cyan-400 hover:underline ml-2"
            >
              Toggle Filtered
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Search */}
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2.5" />
              <input
                type="text"
                placeholder="Search domain or name..."
                value={searchFilter}
                onChange={(e) => setSearchFilter(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded pl-8 pr-2 py-1 text-xs text-slate-200 font-mono w-48 focus:border-cyan-500 outline-none"
              />
            </div>

            {/* Category Filter */}
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              className="bg-slate-950 border border-slate-800 rounded px-2 py-1 text-xs text-slate-300 font-mono focus:border-cyan-500 outline-none max-w-xs"
            >
              {categories.map((c) => (
                <option key={c} value={c}>
                  {c === 'ALL' ? 'All Categories' : c}
                </option>
              ))}
            </select>

            {/* City Filter */}
            <select
              value={cityFilter}
              onChange={(e) => setCityFilter(e.target.value)}
              className="bg-slate-950 border border-slate-800 rounded px-2 py-1 text-xs text-slate-300 font-mono focus:border-cyan-500 outline-none"
            >
              {cities.map((city) => (
                <option key={city} value={city}>
                  {city === 'ALL' ? 'All Cities' : city}
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* Table */}
        <div className="max-h-96 overflow-y-auto border border-slate-800 rounded">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950 text-slate-400 sticky top-0 border-b border-slate-800">
              <tr>
                <th className="p-2.5 w-10 text-center">
                  <input
                    type="checkbox"
                    checked={
                      filteredTargets.length > 0 &&
                      filteredTargets.every((t) => selectedTargetIds.includes(t.id))
                    }
                    onChange={handleSelectAllFiltered}
                    className="accent-cyan-500 rounded"
                  />
                </th>
                <th className="p-2.5">Organization / Website</th>
                <th className="p-2.5">Domain</th>
                <th className="p-2.5">Category</th>
                <th className="p-2.5">City</th>
                <th className="p-2.5">Priority</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {loading ? (
                <tr>
                  <td colSpan="6" className="p-6 text-center text-slate-500">
                    Loading targets...
                  </td>
                </tr>
              ) : filteredTargets.length === 0 ? (
                <tr>
                  <td colSpan="6" className="p-6 text-center text-slate-500">
                    No matching targets found.
                  </td>
                </tr>
              ) : (
                filteredTargets.map((target) => {
                  const isSelected = selectedTargetIds.includes(target.id);
                  const meta = (() => {
                    try {
                      return JSON.parse(target.metadata_json || '{}');
                    } catch {
                      return {};
                    }
                  })();

                  return (
                    <tr
                      key={target.id}
                      onClick={() => toggleTarget(target.id)}
                      className={`cursor-pointer transition ${
                        isSelected ? 'bg-cyan-950/20' : 'hover:bg-slate-800/40'
                      }`}
                    >
                      <td className="p-2.5 text-center" onClick={(e) => e.stopPropagation()}>
                        <input
                          type="checkbox"
                          checked={isSelected}
                          onChange={() => toggleTarget(target.id)}
                          className="accent-cyan-500 rounded cursor-pointer"
                        />
                      </td>
                      <td className="p-2.5 font-semibold text-slate-200">{target.name}</td>
                      <td className="p-2.5 text-cyan-400">{target.domain}</td>
                      <td className="p-2.5 text-slate-400">{target.category || 'General'}</td>
                      <td className="p-2.5 text-slate-400">{meta.city || '—'}</td>
                      <td className="p-2.5">
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] ${
                            target.priority === 'CRITICAL'
                              ? 'bg-rose-500/20 text-rose-400'
                              : target.priority === 'HIGH'
                              ? 'bg-amber-500/20 text-amber-400'
                              : 'bg-slate-800 text-slate-400'
                          }`}
                        >
                          {target.priority}
                        </span>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

function Sliders(props) {
  return (
    <svg
      {...props}
      xmlns="http://www.w3.org/2000/svg"
      width="24"
      height="24"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <line x1="4" x2="4" y1="21" y2="14" />
      <line x1="4" x2="4" y1="10" y2="3" />
      <line x1="12" x2="12" y1="21" y2="12" />
      <line x1="12" x2="12" y1="8" y2="3" />
      <line x1="20" x2="20" y1="21" y2="16" />
      <line x1="20" x2="20" y1="12" y2="3" />
      <line x1="1" x2="7" y1="14" y2="14" />
      <line x1="9" x2="15" y1="8" y2="8" />
      <line x1="17" x2="23" y1="16" y2="16" />
    </svg>
  );
}

export default BatchAuditPage;

