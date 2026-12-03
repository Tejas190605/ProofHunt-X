import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import {
  BarChart3,
  ShieldAlert,
  Award,
  PieChart,
  TrendingUp,
  DollarSign,
  Download,
  Calendar,
  Filter,
  CheckCircle2,
  XCircle,
  Copy,
  Layers,
  Globe,
  Clock,
  ArrowRightLeft,
  Send,
  FileText,
  AlertTriangle,
} from 'lucide-react';
import { api } from '../services/api';
import {
  PageHeader,
  SecondaryAction,
  MetricCard,
  LoadingSpinner,
  EmptyState,
} from '../components/common';

export function AnalyticsPage() {
  const [analyticsData, setAnalyticsData] = useState(null);
  const [targets, setTargets] = useState([]);
  const [loading, setLoading] = useState(true);

  // Filters
  const [timeRange, setTimeRange] = useState('all');
  const [selectedTargetId, setSelectedTargetId] = useState('');
  const [selectedAuditType, setSelectedAuditType] = useState('');
  const [activeTab, setActiveTab] = useState('OUTCOMES_INTELLIGENCE'); // OUTCOMES_INTELLIGENCE, TARGETS, FINDINGS, OPPORTUNITIES, SUBMISSIONS, REWARDS, COMPARISON
  const [outcomesData, setOutcomesData] = useState(null);
  const [loadingOutcomes, setLoadingOutcomes] = useState(false);

  // Target comparison state
  const [compareTargetA, setCompareTargetA] = useState('');
  const [compareTargetB, setCompareTargetB] = useState('');
  const [comparisonResult, setComparisonResult] = useState(null);
  const [comparing, setComparing] = useState(false);

  useEffect(() => {
    loadTargets();
  }, []);

  useEffect(() => {
    loadAnalytics();
  }, [timeRange, selectedTargetId, selectedAuditType]);

  useEffect(() => {
    if (activeTab === 'OUTCOMES_INTELLIGENCE') {
      loadOutcomesData();
    }
  }, [activeTab]);

  const loadOutcomesData = async () => {
    setLoadingOutcomes(true);
    try {
      const res = await api.getIntelligenceAnalytics();
      setOutcomesData(res);
    } catch (err) {
      console.error('Failed to load investigation outcomes:', err);
    } finally {
      setLoadingOutcomes(false);
    }
  };

  const loadTargets = async () => {
    try {
      const res = await api.getTargets({ page: 1, page_size: 100 });
      const items = res?.items || [];
      setTargets(items);
      if (items.length >= 2) {
        setCompareTargetA(items[0].id);
        setCompareTargetB(items[1].id);
      }
    } catch (err) {
      console.error('Failed to load targets:', err);
    }
  };

  const loadAnalytics = async () => {
    setLoading(true);
    try {
      const params = {};
      if (timeRange !== 'all') params.time_range = timeRange;
      if (selectedTargetId) params.target_id = selectedTargetId;
      if (selectedAuditType) params.audit_type = selectedAuditType;

      const res = await api.getAnalytics(params);
      setAnalyticsData(res?.data ? res.data : (res?.target_analytics ? res : (res || null)));
    } catch (err) {
      console.error('Failed to load analytics:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleRunComparison = async () => {
    if (!compareTargetA || !compareTargetB || compareTargetA === compareTargetB) {
      alert('Please select two distinct targets for comparison.');
      return;
    }
    setComparing(true);
    try {
      const res = await api.getAnalyticsComparison(compareTargetA, compareTargetB);
      setComparisonResult(res?.data ? res.data : (res || null));
    } catch (err) {
      alert(`Comparison error: ${err.message}`);
    } finally {
      setComparing(false);
    }
  };

  const handleExportCsv = () => {
    const url = api.getAnalyticsExportUrl(selectedTargetId);
    window.open(url, '_blank');
  };

  const handleExportJson = () => {
    if (!analyticsData) return;
    const blob = new Blob([JSON.stringify(analyticsData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `proofhuntx_analytics_${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (loading && !analyticsData) {
    return <LoadingSpinner message="Aggregating empirical research analytics from database..." />;
  }

  const targetA = analyticsData?.target_analytics;
  const findingA = analyticsData?.finding_analytics;
  const oppA = analyticsData?.opportunity_analytics;
  const subA = analyticsData?.submission_analytics;
  const rewA = analyticsData?.reward_analytics;

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <PageHeader
        title="Research Analytics & Intelligence"
        subtitle="Empirical performance metrics and vulnerability trends computed strictly from verified SQLite records. Zero fabricated metrics."
        breadcrumbs={[{ label: 'Analytics' }]}
        action={
          <div className="flex items-center space-x-2">
            <SecondaryAction
              label="Export CSV"
              icon={Download}
              onClick={handleExportCsv}
            />
            <SecondaryAction
              label="Export JSON"
              icon={FileText}
              onClick={handleExportJson}
            />
          </div>
        }
      />

      {/* Analytics Sub-Tabs */}
      <div className="flex border-b border-slate-800 space-x-1 text-xs font-medium">
        <Link
          to="/analytics"
          className="px-4 py-2.5 border-b-2 border-cyan-400 text-cyan-300 font-semibold transition-colors"
        >
          Performance Trends & Analytics
        </Link>
        <Link
          to="/portfolio"
          className="px-4 py-2.5 border-b-2 border-transparent text-slate-400 hover:text-slate-200 transition-colors"
        >
          Researcher Portfolio
        </Link>
      </div>

      {/* Filter Controls Toolbar */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3 flex flex-wrap items-center justify-between gap-3 font-mono text-xs">
        <div className="flex flex-wrap items-center gap-2">
          {/* Time Horizon Filter */}
          <div className="flex items-center space-x-1 bg-slate-950 p-1 rounded border border-slate-800">
            <Calendar className="w-3.5 h-3.5 text-slate-400 ml-1.5" />
            {['all', '7d', '30d', '90d'].map((range) => (
              <button
                key={range}
                onClick={() => setTimeRange(range)}
                className={`px-2 py-0.5 rounded text-[11px] font-semibold transition-colors ${
                  timeRange === range
                    ? 'bg-cyan-600 text-slate-950'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {range === 'all' ? 'All Time' : `Last ${range.toUpperCase()}`}
              </button>
            ))}
          </div>

          {/* Target Filter */}
          <select
            value={selectedTargetId}
            onChange={(e) => setSelectedTargetId(e.target.value)}
            className="bg-slate-950 border border-slate-800 text-slate-300 rounded px-2.5 py-1 text-xs focus:outline-none"
          >
            <option value="">All Targets</option>
            {targets.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name} ({t.domain})
              </option>
            ))}
          </select>

          {/* Audit Type Filter */}
          <select
            value={selectedAuditType}
            onChange={(e) => setSelectedAuditType(e.target.value)}
            className="bg-slate-950 border border-slate-800 text-slate-300 rounded px-2.5 py-1 text-xs focus:outline-none"
          >
            <option value="">All Audit Domains</option>
            <option value="SECURITY">SECURITY</option>
            <option value="FUNCTIONAL">FUNCTIONAL</option>
            <option value="ACCESSIBILITY">ACCESSIBILITY</option>
            <option value="PERFORMANCE">PERFORMANCE</option>
            <option value="SEO">SEO</option>
          </select>
        </div>

        {/* Section Navigation Tabs */}
        <div className="flex flex-wrap items-center gap-1 bg-slate-950 p-1 rounded border border-slate-800">
          {[
            { id: 'OUTCOMES_INTELLIGENCE', label: 'Investigation Outcomes' },
            { id: 'TARGETS', label: 'Targets' },
            { id: 'FINDINGS', label: 'Findings' },
            { id: 'OPPORTUNITIES', label: 'Opportunities' },
            { id: 'SUBMISSIONS', label: 'Submissions' },
            { id: 'REWARDS', label: 'Rewards' },
            { id: 'COMPARISON', label: 'Compare Targets' },
          ].map((tab) => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`px-2.5 py-1 rounded text-[11px] font-semibold transition-colors ${
                activeTab === tab.id
                  ? 'bg-slate-800 text-cyan-400 border border-cyan-800/60'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Main Content Area based on Tab */}
      {activeTab === 'OUTCOMES_INTELLIGENCE' && (
        <div className="space-y-6">
          {loadingOutcomes ? (
            <LoadingSpinner message="Calculating empirical investigation outcomes & evidence metrics..." />
          ) : outcomesData ? (
            <>
              {/* Outcomes Top Bar */}
              <div className="flex flex-wrap items-center justify-between gap-3 bg-slate-900/60 p-4 rounded-lg border border-slate-800">
                <div>
                  <h3 className="text-sm font-bold text-slate-100 font-mono flex items-center space-x-2">
                    <TrendingUp className="w-4 h-4 text-cyan-400" />
                    <span>Empirical Investigation & Remediation Outcomes</span>
                  </h3>
                  <p className="text-xs text-slate-400 mt-0.5 font-mono">
                    Zero-fabrication metrics calculated directly from active SQLite database records.
                  </p>
                </div>
                <a
                  href={api.getExportAnalyticsUrl()}
                  className="inline-flex items-center space-x-1.5 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold font-mono text-xs rounded transition-colors"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Download Outcomes CSV</span>
                </a>
              </div>

              {/* KPI Cards */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 font-mono">
                <MetricCard
                  title="Targets Investigated"
                  value={`${outcomesData.investigated_targets} / ${outcomesData.total_targets}`}
                  subtext="Authentic external domains"
                  icon={Globe}
                  color="cyan"
                />
                <MetricCard
                  title="Cataloged Findings"
                  value={outcomesData.total_findings}
                  subtext={`${outcomesData.verified_findings} verified, ${outcomesData.stale_findings} stale`}
                  icon={ShieldAlert}
                  color="purple"
                />
                <MetricCard
                  title="Evidence Integrity"
                  value={`${outcomesData.evidence_completeness_pct}%`}
                  subtext={`${outcomesData.total_evidence_records} SHA-256 sealed proofs`}
                  icon={CheckCircle2}
                  color="emerald"
                />
                <MetricCard
                  title="Avg Duration"
                  value={`${outcomesData.average_investigation_duration_sec}s`}
                  subtext="Automated audit execution"
                  icon={Clock}
                  color="amber"
                />
              </div>

              {/* Two Column Breakdown */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 font-mono text-xs">
                {/* Left: Finding Quality & Integrity */}
                <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
                  <h4 className="text-sm font-bold text-slate-200 font-sans flex items-center space-x-2">
                    <CheckCircle2 className="w-4 h-4 text-cyan-400" />
                    <span>Finding Verification & Quality Profile</span>
                  </h4>

                  <div className="grid grid-cols-2 gap-2">
                    <div className="p-3 bg-slate-950 rounded border border-slate-800">
                      <div className="text-[10px] text-slate-400">Verified Findings</div>
                      <div className="text-lg font-bold text-emerald-400 mt-0.5">
                        {outcomesData.verified_findings}
                      </div>
                    </div>
                    <div className="p-3 bg-slate-950 rounded border border-slate-800">
                      <div className="text-[10px] text-slate-400">Inconclusive (WAF/Anti-Bot)</div>
                      <div className="text-lg font-bold text-amber-400 mt-0.5">
                        {outcomesData.inconclusive_findings}
                      </div>
                    </div>
                    <div className="p-3 bg-slate-950 rounded border border-slate-800">
                      <div className="text-[10px] text-slate-400">Stale Observations</div>
                      <div className="text-lg font-bold text-slate-400 mt-0.5">
                        {outcomesData.stale_findings}
                      </div>
                    </div>
                    <div className="p-3 bg-slate-950 rounded border border-slate-800">
                      <div className="text-[10px] text-slate-400">Suppressed False Positives</div>
                      <div className="text-lg font-bold text-rose-400 mt-0.5">
                        {outcomesData.false_positives}
                      </div>
                    </div>
                  </div>

                  <div className="pt-2 border-t border-slate-800 space-y-2">
                    <span className="text-[10px] text-slate-400 font-semibold block">
                      Findings by Severity Distribution:
                    </span>
                    <div className="flex flex-wrap gap-2">
                      {Object.entries(outcomesData.findings_by_severity || {}).map(([sev, cnt]) => (
                        <div
                          key={sev}
                          className="px-2.5 py-1 bg-slate-950 border border-slate-800 rounded flex items-center space-x-1.5"
                        >
                          <span className="font-semibold text-slate-300">{sev}:</span>
                          <span className="text-cyan-400 font-bold">{cnt}</span>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="pt-2 border-t border-slate-800 space-y-2">
                    <span className="text-[10px] text-slate-400 font-semibold block">
                      Findings by Audit Engine:
                    </span>
                    <div className="flex flex-wrap gap-2">
                      {Object.entries(outcomesData.findings_by_audit_type || {}).map(([eng, cnt]) => (
                        <div
                          key={eng}
                          className="px-2 py-0.5 bg-slate-950 border border-slate-800 rounded text-[11px]"
                        >
                          <span className="text-slate-400">{eng}: </span>
                          <span className="text-slate-200 font-bold">{cnt}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>

                {/* Right: Coordinated Vulnerability Disclosure (CVD) Outcomes */}
                <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
                  <h4 className="text-sm font-bold text-slate-200 font-sans flex items-center space-x-2">
                    <Send className="w-4 h-4 text-purple-400" />
                    <span>Responsible Disclosure & Remediation Outcomes</span>
                  </h4>

                  <div className="grid grid-cols-2 gap-2">
                    <div className="p-3 bg-slate-950 rounded border border-slate-800">
                      <div className="text-[10px] text-slate-400">Total Disclosures</div>
                      <div className="text-lg font-bold text-purple-400 mt-0.5">
                        {outcomesData.outcomes.total_disclosures}
                      </div>
                    </div>
                    <div className="p-3 bg-slate-950 rounded border border-slate-800">
                      <div className="text-[10px] text-slate-400">Acknowledgement Rate</div>
                      <div className="text-lg font-bold text-cyan-400 mt-0.5">
                        {outcomesData.outcomes.acknowledgement_rate_pct}%
                      </div>
                    </div>
                    <div className="p-3 bg-slate-950 rounded border border-slate-800">
                      <div className="text-[10px] text-slate-400">Confirmed Remediation Rate</div>
                      <div className="text-lg font-bold text-emerald-400 mt-0.5">
                        {outcomesData.outcomes.confirmed_remediation_rate_pct}%
                      </div>
                    </div>
                    <div className="p-3 bg-slate-950 rounded border border-slate-800">
                      <div className="text-[10px] text-slate-400">Avg Days to Acknowledgement</div>
                      <div className="text-lg font-bold text-slate-200 mt-0.5">
                        {outcomesData.outcomes.average_days_to_acknowledgement}d
                      </div>
                    </div>
                  </div>

                  <div className="pt-2 border-t border-slate-800 space-y-2">
                    <span className="text-[10px] text-slate-400 font-semibold block">
                      12-State CVD Lifecycle Stages:
                    </span>
                    <div className="grid grid-cols-3 gap-2 text-[11px]">
                      <div className="p-2 bg-slate-950 rounded border border-slate-800 text-center">
                        <span className="text-slate-500 block text-[10px]">Drafting</span>
                        <span className="font-bold text-slate-300">
                          {outcomesData.outcomes.draft_count}
                        </span>
                      </div>
                      <div className="p-2 bg-slate-950 rounded border border-slate-800 text-center">
                        <span className="text-slate-500 block text-[10px]">Submitted</span>
                        <span className="font-bold text-cyan-400">
                          {outcomesData.outcomes.submitted_count}
                        </span>
                      </div>
                      <div className="p-2 bg-slate-950 rounded border border-slate-800 text-center">
                        <span className="text-slate-500 block text-[10px]">Acknowledged</span>
                        <span className="font-bold text-amber-400">
                          {outcomesData.outcomes.acknowledged_count}
                        </span>
                      </div>
                      <div className="p-2 bg-slate-950 rounded border border-slate-800 text-center">
                        <span className="text-slate-500 block text-[10px]">In Remediation</span>
                        <span className="font-bold text-purple-400">
                          {outcomesData.outcomes.in_remediation_count}
                        </span>
                      </div>
                      <div className="p-2 bg-slate-950 rounded border border-slate-800 text-center">
                        <span className="text-slate-500 block text-[10px]">Fixed</span>
                        <span className="font-bold text-emerald-400">
                          {outcomesData.outcomes.fixed_count}
                        </span>
                      </div>
                      <div className="p-2 bg-slate-950 rounded border border-slate-800 text-center">
                        <span className="text-slate-500 block text-[10px]">Closed</span>
                        <span className="font-bold text-slate-400">
                          {outcomesData.outcomes.closed_count}
                        </span>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </>
          ) : (
            <EmptyState message="No outcomes data available for the selected filters." />
          )}
        </div>
      )}

      {/* Main Content Area based on Tab */}
      {activeTab === 'TARGETS' && targetA && (
        <div className="space-y-6">
          {/* Target KPI Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 font-mono">
            <MetricCard
              title="Websites Investigated"
              value={targetA.websites_investigated_count}
              subtext={`Out of ${targetA.total_targets_count} registered targets`}
              icon={Globe}
              color="cyan"
            />
            <MetricCard
              title="Active Investigation Rate"
              value={
                targetA.total_targets_count > 0
                  ? `${((targetA.websites_investigated_count / targetA.total_targets_count) * 100).toFixed(0)}%`
                  : '0%'
              }
              subtext="Probed targets percentage"
              icon={TrendingUp}
              color="emerald"
            />
            <MetricCard
              title="Audit Coverage"
              value={targetA.findings_per_website.length}
              subtext="Distinct target portfolios"
              icon={Layers}
              color="violet"
            />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 font-mono text-xs">
            {/* Most Investigated Domains */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
              <h3 className="text-sm font-bold text-slate-100 font-sans flex items-center space-x-2">
                <Globe className="w-4 h-4 text-cyan-400" />
                <span>Most Investigated Domains</span>
              </h3>

              {targetA.most_investigated_domains.length === 0 ? (
                <p className="text-slate-500 italic">No investigation history recorded in this period.</p>
              ) : (
                <div className="space-y-2.5">
                  {targetA.most_investigated_domains.map((dom, i) => (
                    <div
                      key={dom.target_id || i}
                      className="p-2.5 bg-slate-950 rounded border border-slate-800 flex items-center justify-between"
                    >
                      <div>
                        <span className="font-bold text-slate-200">{dom.domain}</span>
                        <span className="text-[10px] text-slate-400 block">{dom.name}</span>
                      </div>
                      <div className="text-right">
                        <span className="text-cyan-400 font-bold">{dom.investigation_count} Runs</span>
                        <span className="text-[10px] text-slate-400 block">{dom.findings_count} findings</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Investigation Frequency Timeline */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
              <h3 className="text-sm font-bold text-slate-100 font-sans flex items-center space-x-2">
                <Clock className="w-4 h-4 text-purple-400" />
                <span>Investigation Frequency Timeline</span>
              </h3>

              {targetA.investigation_frequency.length === 0 ? (
                <p className="text-slate-500 italic">No frequency timeline data in this period.</p>
              ) : (
                <div className="space-y-3 pt-2">
                  {targetA.investigation_frequency.map((freq) => {
                    const maxCount = Math.max(...targetA.investigation_frequency.map((f) => f.count), 1);
                    const pct = ((freq.count / maxCount) * 100).toFixed(0);

                    return (
                      <div key={freq.period} className="space-y-1">
                        <div className="flex justify-between text-[11px]">
                          <span className="text-slate-300">{freq.period}</span>
                          <span className="text-cyan-400 font-bold">{freq.count} audits</span>
                        </div>
                        <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden border border-slate-800">
                          <div
                            className="h-full bg-purple-500 transition-all duration-300"
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>

          {/* Findings Per Website Breakdown Table */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3 font-mono text-xs">
            <h3 className="text-sm font-bold text-slate-100 font-sans">Findings per Website Breakdown</h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 text-[10px] uppercase font-bold">
                    <th className="py-2 px-3">Target Domain</th>
                    <th className="py-2 px-3">Investigations</th>
                    <th className="py-2 px-3">Total Findings</th>
                    <th className="py-2 px-3 text-rose-400">Critical</th>
                    <th className="py-2 px-3 text-amber-400">High</th>
                    <th className="py-2 px-3 text-yellow-400">Medium</th>
                    <th className="py-2 px-3 text-blue-400">Low</th>
                    <th className="py-2 px-3 text-slate-400">Info</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {targetA.findings_per_website.length === 0 ? (
                    <tr>
                      <td colSpan="8" className="py-4 text-center text-slate-500 italic">
                        No targets investigated yet.
                      </td>
                    </tr>
                  ) : (
                    targetA.findings_per_website.map((item) => (
                      <tr key={item.target_id} className="hover:bg-slate-950/40">
                        <td className="py-2.5 px-3 font-semibold text-slate-200">
                          {item.target_domain}
                          <span className="text-[10px] text-slate-400 block">{item.target_name}</span>
                        </td>
                        <td className="py-2.5 px-3 text-slate-300">{item.investigation_count}</td>
                        <td className="py-2.5 px-3 font-bold text-cyan-400">{item.total_findings}</td>
                        <td className="py-2.5 px-3 font-semibold text-rose-400">{item.critical_count}</td>
                        <td className="py-2.5 px-3 font-semibold text-amber-400">{item.high_count}</td>
                        <td className="py-2.5 px-3 text-yellow-400">{item.medium_count}</td>
                        <td className="py-2.5 px-3 text-blue-400">{item.low_count}</td>
                        <td className="py-2.5 px-3 text-slate-500">{item.info_count}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Tab: FINDINGS */}
      {activeTab === 'FINDINGS' && findingA && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-4 font-mono">
            <MetricCard
              title="Total Findings Tracked"
              value={findingA.total_findings}
              subtext="Empirically discovered"
              icon={ShieldAlert}
              color="violet"
            />
            <MetricCard
              title="Validated Findings"
              value={findingA.validated_count}
              subtext={`${findingA.validation_rate_pct}% validation rate`}
              icon={CheckCircle2}
              color="emerald"
            />
            <MetricCard
              title="False Positives"
              value={findingA.false_positive_count}
              subtext="Ruled out by validation"
              icon={XCircle}
              color="rose"
            />
            <MetricCard
              title="Duplicate Rate"
              value={`${findingA.duplicate_rate_pct}%`}
              subtext={`${findingA.duplicate_count} duplicates tracked`}
              icon={Copy}
              color="cyan"
            />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 font-mono text-xs">
            {/* Findings by Severity */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
              <h3 className="text-sm font-bold text-slate-100 font-sans flex items-center space-x-2">
                <ShieldAlert className="w-4 h-4 text-rose-400" />
                <span>Findings by Severity Band</span>
              </h3>

              <div className="space-y-3">
                {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map((sev) => {
                  const count = findingA.findings_by_severity[sev] || 0;
                  const pct =
                    findingA.total_findings > 0
                      ? ((count / findingA.total_findings) * 100).toFixed(0)
                      : 0;
                  const barColors = {
                    CRITICAL: 'bg-rose-500',
                    HIGH: 'bg-amber-500',
                    MEDIUM: 'bg-yellow-500',
                    LOW: 'bg-blue-500',
                    INFO: 'bg-slate-500',
                  };

                  return (
                    <div key={sev} className="space-y-1">
                      <div className="flex justify-between text-[11px]">
                        <span className="text-slate-300 font-bold">{sev}</span>
                        <span className="text-slate-400">
                          {count} ({pct}%)
                        </span>
                      </div>
                      <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden border border-slate-800">
                        <div
                          className={`h-full ${barColors[sev]} transition-all duration-300`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Confidence Distribution */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
              <h3 className="text-sm font-bold text-slate-100 font-sans flex items-center space-x-2">
                <PieChart className="w-4 h-4 text-cyan-400" />
                <span>Confidence Distribution</span>
              </h3>

              <div className="space-y-3">
                {[
                  { tier: 'HIGH', label: 'High Confidence (CVSS >= 7.0)', color: 'bg-emerald-500' },
                  { tier: 'MEDIUM', label: 'Medium Confidence (4.0 - 6.9)', color: 'bg-amber-500' },
                  { tier: 'LOW', label: 'Low Confidence (< 4.0)', color: 'bg-slate-500' },
                ].map(({ tier, label, color }) => {
                  const count = findingA.confidence_distribution[tier] || 0;
                  const pct =
                    findingA.total_findings > 0
                      ? ((count / findingA.total_findings) * 100).toFixed(0)
                      : 0;

                  return (
                    <div key={tier} className="space-y-1">
                      <div className="flex justify-between text-[11px]">
                        <span className="text-slate-300">{label}</span>
                        <span className="text-slate-400 font-bold">
                          {count} ({pct}%)
                        </span>
                      </div>
                      <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden border border-slate-800">
                        <div
                          className={`h-full ${color} transition-all duration-300`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Findings by Category Leaderboard */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3 font-mono text-xs">
            <h3 className="text-sm font-bold text-slate-100 font-sans">Findings by Vulnerability Category</h3>
            {Object.keys(findingA.findings_by_category).length === 0 ? (
              <p className="text-slate-500 italic">No categorized findings recorded.</p>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                {Object.entries(findingA.findings_by_category)
                  .sort(([, a], [, b]) => b - a)
                  .map(([cat, count]) => (
                    <div
                      key={cat}
                      className="p-3 bg-slate-950 rounded border border-slate-800 flex items-center justify-between"
                    >
                      <span className="text-slate-300 font-semibold truncate mr-2">{cat}</span>
                      <span className="text-cyan-400 font-bold">{count}</span>
                    </div>
                  ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Tab: OPPORTUNITIES */}
      {activeTab === 'OPPORTUNITIES' && oppA && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-4 font-mono">
            <MetricCard
              title="Bounty Programmes"
              value={oppA.websites_with_bounties}
              subtext="Targets with cash rewards"
              icon={DollarSign}
              color="emerald"
            />
            <MetricCard
              title="Recognition Programmes"
              value={oppA.websites_with_recognition}
              subtext="Hall of Fame & Contributor badges"
              icon={Award}
              color="purple"
            />
            <MetricCard
              title="General Reporting Channels"
              value={oppA.websites_with_general_reporting}
              subtext="VDP / security.txt channels"
              icon={Globe}
              color="cyan"
            />
            <MetricCard
              title="Verification Rate"
              value={`${oppA.verification_rate_pct}%`}
              subtext={`${oppA.verified_opportunities_count} verified entries`}
              icon={CheckCircle2}
              color="violet"
            />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 font-mono text-xs">
            {/* Opportunities by Category */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3">
              <h3 className="text-sm font-bold text-slate-100 font-sans">Opportunities by Category</h3>
              {Object.keys(oppA.opportunities_by_category).length === 0 ? (
                <p className="text-slate-500 italic">No opportunities researched yet.</p>
              ) : (
                <div className="space-y-2">
                  {Object.entries(oppA.opportunities_by_category).map(([cat, cnt]) => (
                    <div key={cat} className="flex justify-between p-2 bg-slate-950 rounded border border-slate-800">
                      <span className="text-slate-300">{cat}</span>
                      <span className="text-cyan-400 font-bold">{cnt}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Opportunities by Operator */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3">
              <h3 className="text-sm font-bold text-slate-100 font-sans">Distribution by Operator</h3>
              {Object.keys(oppA.opportunities_by_operator).length === 0 ? (
                <p className="text-slate-500 italic">No operator breakdown available.</p>
              ) : (
                <div className="space-y-2">
                  {Object.entries(oppA.opportunities_by_operator).map(([op, cnt]) => (
                    <div key={op} className="flex justify-between p-2 bg-slate-950 rounded border border-slate-800">
                      <span className="text-slate-300">{op}</span>
                      <span className="text-purple-400 font-bold">{cnt}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Tab: SUBMISSIONS */}
      {activeTab === 'SUBMISSIONS' && subA && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-4 font-mono">
            <MetricCard
              title="Reports Submitted"
              value={subA.reports_submitted}
              subtext={`Out of ${subA.total_submissions} total tracked`}
              icon={Send}
              color="cyan"
            />
            <MetricCard
              title="Acceptance Rate"
              value={`${subA.acceptance_rate_pct}%`}
              subtext={`${subA.accepted_count} accepted reports`}
              icon={CheckCircle2}
              color="emerald"
            />
            <MetricCard
              title="Rejection Rate"
              value={`${subA.rejection_rate_pct}%`}
              subtext={`${subA.rejected_count} rejected / duplicate`}
              icon={XCircle}
              color="rose"
            />
            <MetricCard
              title="Average Response Time"
              value={subA.average_response_time_hours ? `${subA.average_response_time_hours}h` : 'N/A'}
              subtext={`${subA.response_rate_pct}% response rate`}
              icon={Clock}
              color="violet"
            />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 font-mono text-xs">
            {/* Status Breakdown */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3">
              <h3 className="text-sm font-bold text-slate-100 font-sans">Submissions by Lifecycle Status</h3>
              {Object.keys(subA.submissions_by_status).length === 0 ? (
                <p className="text-slate-500 italic">No disclosure submissions logged.</p>
              ) : (
                <div className="space-y-2">
                  {Object.entries(subA.submissions_by_status).map(([st, cnt]) => (
                    <div key={st} className="flex justify-between p-2 bg-slate-950 rounded border border-slate-800">
                      <span className="text-slate-300 font-semibold">{st}</span>
                      <span className="text-cyan-400 font-bold">{cnt}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Method Breakdown */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3">
              <h3 className="text-sm font-bold text-slate-100 font-sans">Submissions by Dispatch Method</h3>
              {Object.keys(subA.submissions_by_method).length === 0 ? (
                <p className="text-slate-500 italic">No dispatch methods recorded.</p>
              ) : (
                <div className="space-y-2">
                  {Object.entries(subA.submissions_by_method).map(([m, cnt]) => (
                    <div key={m} className="flex justify-between p-2 bg-slate-950 rounded border border-slate-800">
                      <span className="text-slate-300 font-semibold">{m}</span>
                      <span className="text-purple-400 font-bold">{cnt}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Tab: REWARDS */}
      {activeTab === 'REWARDS' && rewA && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 font-mono">
            <MetricCard
              title="Confirmed Rewards"
              value={`$${rewA.confirmed_rewards_total_usd.toLocaleString()}`}
              subtext={`${rewA.confirmed_rewards_count} confirmed payouts`}
              icon={DollarSign}
              color="emerald"
            />
            <MetricCard
              title="Pending Rewards (Unconfirmed)"
              value={`$${rewA.pending_rewards_total_usd.toLocaleString()}`}
              subtext={`${rewA.pending_rewards_count} pending confirmation`}
              icon={AlertTriangle}
              color="amber"
            />
            <MetricCard
              title="Recognition Received"
              value={rewA.recognition_received_count}
              subtext="Hall of Fame, Swag, Certificates"
              icon={Award}
              color="purple"
            />
          </div>

          {/* Reward Distribution by Program */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3 font-mono text-xs">
            <h3 className="text-sm font-bold text-slate-100 font-sans">Reward Distribution by Programme</h3>
            {rewA.reward_distribution_by_program.length === 0 ? (
              <p className="text-slate-500 italic">No reward disbursements recorded in this period.</p>
            ) : (
              <div className="space-y-2">
                {rewA.reward_distribution_by_program.map((p, i) => (
                  <div
                    key={p.program || i}
                    className="p-3 bg-slate-950 rounded border border-slate-800 flex items-center justify-between"
                  >
                    <div>
                      <span className="text-slate-200 font-bold text-xs">{p.program}</span>
                      <span className="text-[10px] text-slate-400 block">{p.count} award(s)</span>
                    </div>
                    <span className="text-emerald-400 font-bold text-sm">
                      ${p.total_amount.toLocaleString()} USD
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Tab: COMPARISON */}
      {activeTab === 'COMPARISON' && (
        <div className="space-y-6 font-mono text-xs">
          <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <h3 className="text-sm font-bold text-slate-100 font-sans flex items-center space-x-2">
                  <ArrowRightLeft className="w-4 h-4 text-cyan-400" />
                  <span>Target Side-by-Side Comparison</span>
                </h3>
                <p className="text-xs text-slate-400 mt-1">
                  Compare posture, investigation volume, and findings between two targets.
                </p>
              </div>

              <button
                onClick={handleRunComparison}
                disabled={comparing || targets.length < 2}
                className="px-3.5 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold rounded text-xs transition-colors disabled:opacity-50"
              >
                {comparing ? 'Comparing...' : 'Run Comparison'}
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2">
              <div>
                <label className="block text-slate-400 text-[11px] mb-1">Target A</label>
                <select
                  value={compareTargetA}
                  onChange={(e) => setCompareTargetA(e.target.value)}
                  className="w-full px-3 py-1.5 bg-slate-950 border border-slate-800 rounded text-slate-200 focus:outline-none focus:border-cyan-500"
                >
                  {targets.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name} ({t.domain})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-slate-400 text-[11px] mb-1">Target B</label>
                <select
                  value={compareTargetB}
                  onChange={(e) => setCompareTargetB(e.target.value)}
                  className="w-full px-3 py-1.5 bg-slate-950 border border-slate-800 rounded text-slate-200 focus:outline-none focus:border-cyan-500"
                >
                  {targets.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name} ({t.domain})
                    </option>
                  ))}
                </select>
              </div>
            </div>
          </div>

          {comparisonResult && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {/* Target A Card */}
                <div className="bg-slate-900/80 border border-cyan-800/60 rounded-lg p-5 space-y-3">
                  <div className="flex justify-between items-start pb-2 border-b border-slate-800">
                    <div>
                      <h4 className="text-sm font-bold text-cyan-400 font-sans">
                        {comparisonResult.target_a.name}
                      </h4>
                      <span className="text-[11px] text-slate-400">{comparisonResult.target_a.domain}</span>
                    </div>
                    <span className="px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 font-bold text-[10px]">
                      TARGET A
                    </span>
                  </div>

                  <div className="space-y-2 pt-1">
                    <div className="flex justify-between">
                      <span className="text-slate-400">Investigations:</span>
                      <span className="text-slate-200 font-bold">{comparisonResult.target_a.investigations}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Total Findings:</span>
                      <span className="text-cyan-400 font-bold">{comparisonResult.target_a.total_findings}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Critical Findings:</span>
                      <span className="text-rose-400 font-bold">{comparisonResult.target_a.critical_findings}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Confirmed Bounties:</span>
                      <span className="text-emerald-400 font-bold">
                        ${comparisonResult.target_a.confirmed_bounties_usd}
                      </span>
                    </div>
                  </div>
                </div>

                {/* Target B Card */}
                <div className="bg-slate-900/80 border border-purple-800/60 rounded-lg p-5 space-y-3">
                  <div className="flex justify-between items-start pb-2 border-b border-slate-800">
                    <div>
                      <h4 className="text-sm font-bold text-purple-400 font-sans">
                        {comparisonResult.target_b.name}
                      </h4>
                      <span className="text-[11px] text-slate-400">{comparisonResult.target_b.domain}</span>
                    </div>
                    <span className="px-2 py-0.5 rounded bg-purple-950 text-purple-400 font-bold text-[10px]">
                      TARGET B
                    </span>
                  </div>

                  <div className="space-y-2 pt-1">
                    <div className="flex justify-between">
                      <span className="text-slate-400">Investigations:</span>
                      <span className="text-slate-200 font-bold">{comparisonResult.target_b.investigations}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Total Findings:</span>
                      <span className="text-purple-400 font-bold">{comparisonResult.target_b.total_findings}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Critical Findings:</span>
                      <span className="text-rose-400 font-bold">{comparisonResult.target_b.critical_findings}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Confirmed Bounties:</span>
                      <span className="text-emerald-400 font-bold">
                        ${comparisonResult.target_b.confirmed_bounties_usd}
                      </span>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
