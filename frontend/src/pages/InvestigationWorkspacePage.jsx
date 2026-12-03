import React, { useState, useEffect } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import {
  PlaySquare,
  Target,
  Play,
  Sliders,
  CheckSquare,
  Square,
  AlertCircle,
  Activity,
  Compass,
  Layers,
  FlaskConical,
  Clock,
  Sparkles,
} from 'lucide-react';
import { api } from '../services/api';
import {
  PageHeader,
  PrimaryAction,
  SecondaryAction,
  StatusIndicator,
  GuidedInstruction,
  AdvancedSettings,
  LoadingSpinner,
  EmptyState,
} from '../components/common';

export function InvestigationWorkspacePage() {
  const navigate = useNavigate();
  const [targets, setTargets] = useState([]);
  const [recentInvestigations, setRecentInvestigations] = useState([]);
  const [selectedTarget, setSelectedTarget] = useState('');
  const [campaignName, setCampaignName] = useState('');
  const [scopeUrls, setScopeUrls] = useState('');
  const [selectedAudits, setSelectedAudits] = useState(['SECURITY', 'ACCESSIBILITY']);
  const [maxPages, setMaxPages] = useState(25);
  const [crawlDepth, setCrawlDepth] = useState(2);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    Promise.all([
      api.getTargets({ page: 1, page_size: 100 }),
      api.getInvestigations({ page: 1, page_size: 5, sort_by: 'created_at', sort_order: 'desc' }),
    ])
      .then(([tRes, invRes]) => {
        const items = tRes?.items || [];
        setTargets(items);
        if (items.length > 0) {
          setSelectedTarget(items[0].id);
          setCampaignName(`${items[0].name} Security Assessment`);
          setScopeUrls(`https://${items[0].domain}/`);
        }
        setRecentInvestigations(invRes?.items || []);
      })
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }, []);

  const handleTargetChange = (e) => {
    const tId = e.target.value;
    setSelectedTarget(tId);
    const found = targets.find((t) => t.id === tId);
    if (found) {
      setCampaignName(`${found.name} Security Assessment`);
      setScopeUrls(`https://${found.domain}/`);
    }
  };

  const toggleAudit = (auditType) => {
    setSelectedAudits((prev) =>
      prev.includes(auditType) ? prev.filter((a) => a !== auditType) : [...prev, auditType]
    );
  };

  const handleLaunch = async (e) => {
    e.preventDefault();
    if (!selectedTarget) {
      setError('Please select a target.');
      return;
    }
    if (selectedAudits.length === 0) {
      setError('Please select at least one audit module.');
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const urlsArray = scopeUrls.split('\n').map((u) => u.trim()).filter(Boolean);
      await api.createInvestigation({
        target_id: selectedTarget,
        name: campaignName,
        audit_types: selectedAudits,
        scope_urls: urlsArray,
        max_pages: maxPages,
        crawl_depth: crawlDepth,
      });
      navigate('/investigations/running');
    } catch (err) {
      setError(err.message || 'Failed to initialize investigation.');
    } finally {
      setSubmitting(false);
    }
  };

  if (loading) return <LoadingSpinner message="Preparing investigation workspace..." />;

  const auditModules = [
    { type: 'SECURITY', name: 'Security Audit', desc: 'OWASP Top 10, security headers, CORS, TLS, cookie flags, exposed files' },
    { type: 'ACCESSIBILITY', name: 'Accessibility Audit', desc: 'WCAG 2.1 A/AA compliance, color contrast, keyboard tab order, ARIA attributes' },
    { type: 'PERFORMANCE', name: 'Performance Audit', desc: 'Core Web Vitals (LCP, CLS), DOM rendering overhead, asset bottlenecks' },
    { type: 'FUNCTIONAL', name: 'Functional Audit', desc: 'Form validation boundary testing, state transitions, broken links' },
    { type: 'SEO', name: 'SEO Integrity Audit', desc: 'Canonical tags, robots.txt crawl directives, sitemaps, OpenGraph metadata' },
  ];

  return (
    <div className="max-w-4xl mx-auto space-y-6">
      {/* Page Header with Breadcrumbs */}
      <PageHeader
        title="Investigations Hub"
        subtitle="Configure, launch, and monitor automated website security audits and heuristic vulnerability scans."
        breadcrumbs={[{ label: 'Investigations' }]}
      />

      {/* Investigations Sub-Tabs */}
      <div className="flex border-b border-slate-800 space-x-1 text-xs font-medium">
        <Link
          to="/investigations"
          className="px-4 py-2.5 border-b-2 border-cyan-400 text-cyan-300 font-semibold transition-colors"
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
          className="px-4 py-2.5 border-b-2 border-transparent text-slate-400 hover:text-slate-200 transition-colors"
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

      {/* Guided Instruction */}
      <GuidedInstruction
        title="Step 4 of Research Journey: Investigation Setup"
        variant="tip"
      >
        Select your authorized target and choose the active inspection modules. For standard bug bounty reconnaissance, enable "Security Audit" and "Accessibility Audit". For local practice without external traffic, test against the local Controlled Lab (http://127.0.0.1:8765/compliant).
      </GuidedInstruction>

      {error && (
        <div className="p-4 bg-rose-950/40 border border-rose-800/60 rounded-xl text-xs text-rose-300 flex items-center space-x-2.5">
          <AlertCircle className="w-4 h-4 text-rose-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {targets.length === 0 ? (
        <EmptyState
          title="No targets registered yet"
          description="Register your first authorized target scope before launching automated security and quality audits."
          actionLabel="Add Target"
          actionLink="/targets/add"
          icon={Target}
        />
      ) : (
        <form onSubmit={handleLaunch} className="space-y-6">
          {/* Step 1: Target Scope */}
          <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-4">
            <h3 className="card-title border-b border-slate-800 pb-3 flex items-center space-x-2">
              <span className="w-5 h-5 rounded-full bg-cyan-950 text-cyan-400 border border-cyan-500/40 flex items-center justify-center text-[11px] font-mono font-bold">
                1
              </span>
              <span>Target Scope & Campaign</span>
            </h3>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-slate-300 text-xs font-medium mb-1.5">
                  Select Target
                </label>
                <select
                  value={selectedTarget}
                  onChange={handleTargetChange}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 focus:outline-none focus:border-cyan-500/50 text-xs"
                >
                  {targets.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name} ({t.domain})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-slate-300 text-xs font-medium mb-1.5">
                  Campaign Title
                </label>
                <input
                  type="text"
                  value={campaignName}
                  onChange={(e) => setCampaignName(e.target.value)}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 focus:outline-none focus:border-cyan-500/50 text-xs"
                />
              </div>
            </div>

            <div>
              <label className="block text-slate-300 text-xs font-medium mb-1.5">
                Investigation Scope Seed URLs (one per line)
              </label>
              <textarea
                rows="3"
                value={scopeUrls}
                onChange={(e) => setScopeUrls(e.target.value)}
                placeholder="https://target.local/&#10;https://target.local/login&#10;https://target.local/api/v1/"
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 focus:outline-none focus:border-cyan-500/50 font-mono text-xs"
              />
            </div>
          </div>

          {/* Step 2: Select Audit Modules */}
          <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-4">
            <h3 className="card-title border-b border-slate-800 pb-3 flex items-center space-x-2">
              <span className="w-5 h-5 rounded-full bg-cyan-950 text-cyan-400 border border-cyan-500/40 flex items-center justify-center text-[11px] font-mono font-bold">
                2
              </span>
              <span>Select Active Audit Modules</span>
            </h3>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {auditModules.map((m) => {
                const checked = selectedAudits.includes(m.type);
                return (
                  <div
                    key={m.type}
                    onClick={() => toggleAudit(m.type)}
                    className={`p-4 rounded-xl border cursor-pointer transition-all ${
                      checked
                        ? 'bg-cyan-950/30 border-cyan-500/50 text-slate-100 shadow-sm'
                        : 'bg-slate-950/40 border-slate-800 text-slate-400 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center space-x-2.5 mb-1">
                      {checked ? (
                        <CheckSquare className="w-4 h-4 text-cyan-400 shrink-0" />
                      ) : (
                        <Square className="w-4 h-4 text-slate-600 shrink-0" />
                      )}
                      <span className="font-semibold text-xs text-slate-200">{m.name}</span>
                    </div>
                    <p className="text-[11px] text-slate-400 pl-6 leading-relaxed">{m.desc}</p>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Step 3: Collapsible Advanced Settings */}
          <AdvancedSettings
            title="Crawler & Concurrency Settings"
            subtitle="Configure maximum crawl depth, page budget, and rate limit overrides"
          >
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-slate-300 text-xs font-medium mb-1.5">
                  Max Crawl Depth (Levels)
                </label>
                <input
                  type="number"
                  min="1"
                  max="10"
                  value={crawlDepth}
                  onChange={(e) => setCrawlDepth(parseInt(e.target.value) || 2)}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 text-xs"
                />
              </div>
              <div>
                <label className="block text-slate-300 text-xs font-medium mb-1.5">
                  Page Budget Limit
                </label>
                <input
                  type="number"
                  min="5"
                  max="500"
                  value={maxPages}
                  onChange={(e) => setMaxPages(parseInt(e.target.value) || 25)}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 text-xs"
                />
              </div>
            </div>
          </AdvancedSettings>

          {/* Launch Button */}
          <div className="flex items-center justify-end space-x-3 pt-2">
            <SecondaryAction
              label="Cancel"
              to="/"
            />
            <PrimaryAction
              label="Launch Investigation"
              icon={Play}
              type="submit"
              loading={submitting}
            />
          </div>
        </form>
      )}

      {/* Recent Investigations List */}
      {recentInvestigations.length > 0 && (
        <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-4">
          <h3 className="card-title border-b border-slate-800 pb-3">Recent Investigation Jobs</h3>
          <div className="space-y-2">
            {recentInvestigations.map((inv) => (
              <div
                key={inv.id}
                className="p-3.5 bg-slate-950/80 border border-slate-800 rounded-xl flex items-center justify-between text-xs"
              >
                <div>
                  <div className="font-semibold text-slate-200">{inv.name || inv.title || `Job #${inv.id}`}</div>
                  <div className="text-[11px] text-slate-400 font-mono mt-0.5">{inv.target_url || inv.target?.domain}</div>
                </div>
                <div className="flex items-center space-x-3">
                  <StatusIndicator status={inv.status} />
                  <Link
                    to="/investigations/running"
                    className="text-xs text-cyan-400 hover:text-cyan-300 font-medium"
                  >
                    Inspect →
                  </Link>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
