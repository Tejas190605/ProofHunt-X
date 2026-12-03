import React, { useState, useEffect } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Play,
  PlusCircle,
  Compass,
  Target,
  ShieldAlert,
  CheckCircle2,
  Send,
  ArrowRight,
  Clock,
  Sparkles,
  FileText,
  Activity,
  ShieldCheck,
  AlertTriangle,
  Zap,
  Calendar,
  Layers,
  HelpCircle,
} from 'lucide-react';
import { api } from '../services/api';
import { useResearchMode } from '../context/ResearchModeContext';
import {
  PageHeader,
  MetricCard,
  PrimaryAction,
  SecondaryAction,
  StatusIndicator,
  GuidedInstruction,
  LoadingSpinner,
  EmptyState,
} from '../components/common';

export function DashboardPage() {
  const navigate = useNavigate();
  const { isGuided } = useResearchMode();
  const [summary, setSummary] = useState(null);
  const [dailySummary, setDailySummary] = useState(null);
  const [recentFindings, setRecentFindings] = useState([]);
  const [activeInvestigations, setActiveInvestigations] = useState([]);
  const [externalMetrics, setExternalMetrics] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [timelineTab, setTimelineTab] = useState('unified'); // 'unified' | 'operator'

  useEffect(() => {
    loadDashboardData();
  }, []);

  const loadDashboardData = async () => {
    setLoading(true);
    setError(null);
    try {
      const [sumData, findingsData, invData, extData, dailyData] = await Promise.all([
        api.getDashboardSummary(),
        api.getFindings({ page: 1, page_size: 5, sort_by: 'created_at', sort_order: 'desc' }),
        api.getInvestigations({ page: 1, page_size: 5, sort_by: 'created_at', sort_order: 'desc' }),
        api.getExternalAnalytics().catch(() => null),
        api.getDailyWorkspaceSummary().catch(() => null),
      ]);
      setSummary(sumData);
      setDailySummary(dailyData);
      setRecentFindings(findingsData?.items || []);
      setActiveInvestigations(invData?.items || []);
      setExternalMetrics(extData?.external_operational_metrics || null);
    } catch (err) {
      setError(err.message || 'Failed to communicate with local engine.');
    } finally {
      setLoading(false);
    }
  };

  if (loading) return <LoadingSpinner message="Loading research cockpit..." />;

  if (error) {
    return (
      <div className="p-6 border border-rose-900/40 bg-rose-950/20 rounded-xl text-rose-300">
        <h3 className="text-sm font-semibold mb-1 flex items-center space-x-2">
          <AlertTriangle className="w-4 h-4 text-rose-400" />
          <span>Local Engine Disconnected</span>
        </h3>
        <p className="text-xs">{error}</p>
        <button
          onClick={loadDashboardData}
          className="mt-4 px-3.5 py-2 bg-rose-900/60 hover:bg-rose-800 rounded-lg text-xs font-mono transition-colors"
        >
          Retry Connection
        </button>
      </div>
    );
  }

  // High-level Metrics
  const targetsTotal = summary?.targets?.total || 0;
  const targetsActive = summary?.targets?.active || 0;
  const findingsTotal = summary?.findings?.total || 0;
  const verifiedFindings = summary?.findings?.verified || 0;
  const manualReviewFindings = summary?.findings?.needs_manual_review || 0;
  const pendingDisclosures = summary?.disclosures?.pending_approval || 0;
  const submittedDisclosures = summary?.disclosures?.submitted || 0;
  const activeRuns = summary?.investigations?.active_runs || 0;
  const recentActivities = summary?.recent_activities || [];

  // Active / Most recent investigation for "Continue Working"
  const currentInvestigation = activeInvestigations.length > 0 ? activeInvestigations[0] : null;

  return (
    <div className="space-y-6">
      {/* Page Header with Greeting */}
      <PageHeader
        title="Researcher Cockpit"
        subtitle="Empirical proof-of-concept verification, ethical vulnerability intelligence, and coordinated disclosure."
        badge="Single Operator • Local Engine"
        actions={
          <div className="flex items-center space-x-2.5">
            <SecondaryAction
              label="Add Target"
              icon={PlusCircle}
              to="/targets/add"
            />
            <PrimaryAction
              label="Start New Investigation"
              icon={Play}
              to="/investigations"
            />
          </div>
        }
      />

      {/* Guided Instruction for Research Mode */}
      <GuidedInstruction
        title="Guided Research Workflow Active"
        variant="tip"
      >
        Follow the 12-step guided research cycle: Discover legitimate programs, verify authorization, register target scope boundaries, run polite automated audits, and confirm findings before drafting disclosure reports.
      </GuidedInstruction>

      {/* Start Here Roadmap for First-Time / Guided Researchers */}
      {isGuided && (
        <div className="bg-gradient-to-r from-cyan-950/40 via-slate-900 to-slate-900/90 border border-cyan-500/30 rounded-2xl p-5 shadow-sm space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-3">
            <div className="flex items-center space-x-2.5">
              <div className="w-8 h-8 rounded-xl bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 flex items-center justify-center font-bold font-mono text-sm">
                ⚡
              </div>
              <div>
                <h3 className="text-sm font-semibold text-slate-100 flex items-center space-x-2">
                  <span>Start Here: 4-Step Research Roadmap</span>
                  <span className="text-[10px] uppercase font-mono px-2 py-0.5 rounded-full bg-cyan-900/60 text-cyan-300 border border-cyan-700">
                    Beginner Guide
                  </span>
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Follow this standardized sequence to conduct ethical website vulnerability research without guessing.
                </p>
              </div>
            </div>
            <Link
              to="/opportunities"
              className="text-xs text-cyan-400 hover:text-cyan-300 font-medium flex items-center space-x-1 shrink-0"
            >
              <span>Begin at Step 1</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            {/* Step 1 */}
            <Link
              to="/opportunities"
              className="p-3.5 rounded-xl border border-slate-800/80 bg-slate-950/70 hover:border-cyan-500/40 hover:bg-slate-900 transition-all flex flex-col justify-between group"
            >
              <div>
                <div className="flex items-center justify-between mb-2">
                  <span className="w-5 h-5 rounded-full bg-cyan-950 text-cyan-400 border border-cyan-500/40 flex items-center justify-center text-[10px] font-bold font-mono">
                    1
                  </span>
                  <span className="text-[10px] text-slate-500 font-mono">Discovery</span>
                </div>
                <h4 className="font-semibold text-slate-200 group-hover:text-cyan-300 transition-colors">
                  1. Discover Programs
                </h4>
                <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">
                  Browse 20 verified public bug bounties and RFC 9116 security.txt policies with safe harbor protections.
                </p>
              </div>
              <div className="mt-3 text-[11px] text-cyan-400 flex items-center space-x-1 font-medium">
                <span>Explore Programs →</span>
              </div>
            </Link>

            {/* Step 2 */}
            <Link
              to="/targets"
              className="p-3.5 rounded-xl border border-slate-800/80 bg-slate-950/70 hover:border-cyan-500/40 hover:bg-slate-900 transition-all flex flex-col justify-between group"
            >
              <div>
                <div className="flex items-center justify-between mb-2">
                  <span className="w-5 h-5 rounded-full bg-cyan-950 text-cyan-400 border border-cyan-500/40 flex items-center justify-center text-[10px] font-bold font-mono">
                    2
                  </span>
                  <span className="text-[10px] text-slate-500 font-mono">Governance</span>
                </div>
                <h4 className="font-semibold text-slate-200 group-hover:text-cyan-300 transition-colors">
                  2. Define Scope & Target
                </h4>
                <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">
                  Verify authorization boundaries and register eligible website URLs before performing any testing.
                </p>
              </div>
              <div className="mt-3 text-[11px] text-cyan-400 flex items-center space-x-1 font-medium">
                <span>View Targets (96) →</span>
              </div>
            </Link>

            {/* Step 3 */}
            <Link
              to="/investigations"
              className="p-3.5 rounded-xl border border-slate-800/80 bg-slate-950/70 hover:border-cyan-500/40 hover:bg-slate-900 transition-all flex flex-col justify-between group"
            >
              <div>
                <div className="flex items-center justify-between mb-2">
                  <span className="w-5 h-5 rounded-full bg-cyan-950 text-cyan-400 border border-cyan-500/40 flex items-center justify-center text-[10px] font-bold font-mono">
                    3
                  </span>
                  <span className="text-[10px] text-slate-500 font-mono">Testing</span>
                </div>
                <h4 className="font-semibold text-slate-200 group-hover:text-cyan-300 transition-colors">
                  3. Run Safe Audit
                </h4>
                <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">
                  Launch polite automated passive inspections or test local benchmark fixtures in the Controlled Lab.
                </p>
              </div>
              <div className="mt-3 text-[11px] text-cyan-400 flex items-center space-x-1 font-medium">
                <span>Audit Workspace →</span>
              </div>
            </Link>

            {/* Step 4 */}
            <Link
              to="/findings"
              className="p-3.5 rounded-xl border border-slate-800/80 bg-slate-950/70 hover:border-cyan-500/40 hover:bg-slate-900 transition-all flex flex-col justify-between group"
            >
              <div>
                <div className="flex items-center justify-between mb-2">
                  <span className="w-5 h-5 rounded-full bg-cyan-950 text-cyan-400 border border-cyan-500/40 flex items-center justify-center text-[10px] font-bold font-mono">
                    4
                  </span>
                  <span className="text-[10px] text-slate-500 font-mono">Triage & Report</span>
                </div>
                <h4 className="font-semibold text-slate-200 group-hover:text-cyan-300 transition-colors">
                  4. Triage & Disclose
                </h4>
                <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">
                  Validate proof-of-concept steps, review cryptographic evidence, and compile ISO 29147 disclosure reports.
                </p>
              </div>
              <div className="mt-3 text-[11px] text-cyan-400 flex items-center space-x-1 font-medium">
                <span>Triage Findings →</span>
              </div>
            </Link>
          </div>
        </div>
      )}

      {/* Recommended Next Action Banner (Phase 6 Cockpit) */}
      {dailySummary?.recommended_next_action && (
        <div className="relative overflow-hidden rounded-2xl border border-cyan-500/40 bg-gradient-to-r from-cyan-950/70 via-slate-900 to-indigo-950/60 p-5 shadow-lg">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div className="space-y-1.5">
              <div className="flex items-center space-x-2">
                <span className="inline-flex items-center space-x-1 px-2.5 py-0.5 rounded-full text-[10px] font-mono font-bold tracking-wider uppercase bg-cyan-500/20 text-cyan-300 border border-cyan-400/40">
                  <Sparkles className="w-3 h-3 mr-1 text-cyan-400 animate-pulse" />
                  Recommended Next Action • Priority {dailySummary.recommended_next_action.priority || 'NORMAL'}
                </span>
                <span className="text-xs text-slate-400 font-mono">
                  {dailySummary.recommended_next_action.category || dailySummary.recommended_next_action.action_type || 'RESEARCH_TASK'}
                </span>
              </div>
              <h3 className="text-base font-bold text-slate-100 flex items-center space-x-2">
                <span>{dailySummary.recommended_next_action.action_title || dailySummary.recommended_next_action.headline}</span>
              </h3>
              <p className="text-xs text-slate-300 leading-relaxed max-w-3xl">
                {dailySummary.recommended_next_action.description || dailySummary.recommended_next_action.rationale}
              </p>
            </div>
            <Link
              to={dailySummary.recommended_next_action.target_url || dailySummary.recommended_next_action.route || '/investigations'}
              className="shrink-0 inline-flex items-center justify-center space-x-2 px-4 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition-all shadow-md hover:shadow-cyan-500/25"
            >
              <span>{dailySummary.recommended_next_action.cta_label || 'Execute Action'}</span>
              <ArrowRight className="w-4 h-4" />
            </Link>
          </div>
        </div>
      )}

      {/* Daily Research Operations Cockpit (Answers to 6 Daily Questions) */}
      {dailySummary?.answering_daily_questions && (
        <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-5 shadow-sm space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <div>
              <h3 className="card-title flex items-center space-x-2">
                <Compass className="w-4 h-4 text-cyan-400" />
                <span>Daily Research Operations Cockpit</span>
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Answers to the 6 core operational questions guiding today's research session
              </p>
            </div>
            <span className="text-[10px] font-mono text-slate-400 bg-slate-950 px-2.5 py-1 rounded-lg border border-slate-800">
              Session Updated
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3.5 text-xs">
            {/* Q1: What research is active? */}
            <div className="p-3.5 rounded-xl border border-slate-800 bg-slate-950/70 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-mono uppercase tracking-wider text-cyan-400 flex items-center space-x-1">
                  <Play className="w-3 h-3" />
                  <span>1. Active Research</span>
                </span>
                <span className="text-[10px] font-mono text-slate-500">
                  {dailySummary.answering_daily_questions.what_research_is_active?.count || 0} Runs
                </span>
              </div>
              <h4 className="font-semibold text-slate-200">
                {dailySummary.answering_daily_questions.what_research_is_active?.items?.[0]?.title || 'Standard Passive Research Workstation'}
              </h4>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                {dailySummary.answering_daily_questions.what_research_is_active?.message}
              </p>
            </div>

            {/* Q2: What was completed? */}
            <div className="p-3.5 rounded-xl border border-slate-800 bg-slate-950/70 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-mono uppercase tracking-wider text-emerald-400 flex items-center space-x-1">
                  <CheckCircle2 className="w-3 h-3" />
                  <span>2. Completed Activity</span>
                </span>
                <span className="text-[10px] font-mono text-emerald-400">
                  {dailySummary.answering_daily_questions.what_was_completed?.count || 0} Recent
                </span>
              </div>
              <h4 className="font-semibold text-slate-200">
                Verified Findings & Evidence Logged
              </h4>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                {dailySummary.answering_daily_questions.what_was_completed?.message}
              </p>
            </div>

            {/* Q3: Which findings require attention? */}
            <div className="p-3.5 rounded-xl border border-slate-800 bg-slate-950/70 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-mono uppercase tracking-wider text-amber-400 flex items-center space-x-1">
                  <ShieldAlert className="w-3 h-3" />
                  <span>3. Findings Attention</span>
                </span>
                <span className="text-[10px] font-mono text-amber-400">
                  {dailySummary.answering_daily_questions.which_findings_need_attention?.count || 0} Pending
                </span>
              </div>
              <h4 className="font-semibold text-slate-200">
                Candidate Findings & Evidence Reviews
              </h4>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                {dailySummary.answering_daily_questions.which_findings_need_attention?.message}
              </p>
            </div>

            {/* Q4: Which authorizations need rechecking? */}
            <div className="p-3.5 rounded-xl border border-slate-800 bg-slate-950/70 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-mono uppercase tracking-wider text-indigo-400 flex items-center space-x-1">
                  <ShieldCheck className="w-3 h-3" />
                  <span>4. Scope & Safe Harbor</span>
                </span>
                <span className="text-[10px] font-mono text-indigo-400">
                  {dailySummary.answering_daily_questions.which_authorizations_need_rechecking?.count || 0} Review
                </span>
              </div>
              <h4 className="font-semibold text-slate-200">
                Policy & Safe Harbor Verification
              </h4>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                {dailySummary.answering_daily_questions.which_authorizations_need_rechecking?.message}
              </p>
            </div>

            {/* Q5: What should be done next? */}
            <div className="p-3.5 rounded-xl border border-slate-800 bg-slate-950/70 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-mono uppercase tracking-wider text-rose-400 flex items-center space-x-1">
                  <Zap className="w-3 h-3" />
                  <span>5. Priority Next Action</span>
                </span>
                <span className="text-[10px] font-mono text-rose-400">
                  {dailySummary.recommended_next_action?.priority || 'HIGH'}
                </span>
              </div>
              <h4 className="font-semibold text-slate-200">
                {dailySummary.recommended_next_action?.action_title || dailySummary.recommended_next_action?.headline}
              </h4>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                {dailySummary.recommended_next_action?.description || dailySummary.recommended_next_action?.rationale}
              </p>
            </div>

            {/* Q6: Which reports are awaiting response? */}
            <div className="p-3.5 rounded-xl border border-slate-800 bg-slate-950/70 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-mono uppercase tracking-wider text-purple-400 flex items-center space-x-1">
                  <Send className="w-3 h-3" />
                  <span>6. Disclosures & SLAs</span>
                </span>
                <span className="text-[10px] font-mono text-purple-400">
                  {dailySummary.answering_daily_questions.which_reports_awaiting_responses?.count || 0} Tracked
                </span>
              </div>
              <h4 className="font-semibold text-slate-200">
                Vendor Inquiries & CVD Tracking
              </h4>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                {dailySummary.answering_daily_questions.which_reports_awaiting_responses?.message}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Primary 4 Metric Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Targets in Scope"
          value={targetsTotal}
          subtext={`${targetsActive} active research targets`}
          icon={Target}
          color="cyan"
        />
        <MetricCard
          title="Active Investigations"
          value={activeRuns > 0 ? activeRuns : (activeInvestigations.length > 0 ? activeInvestigations.length : '0')}
          subtext="Audits in progress or queued"
          icon={Activity}
          color="cyan"
        />
        <MetricCard
          title="Verified Findings"
          value={verifiedFindings}
          subtext={`${manualReviewFindings} pending human verification`}
          icon={CheckCircle2}
          color="emerald"
        />
        <MetricCard
          title="Pending Disclosures"
          value={pendingDisclosures}
          subtext={`${submittedDisclosures} submitted to vendors`}
          icon={Send}
          color="indigo"
        />
      </div>

      {/* Hero "Continue Working" & Recommended Actions Section */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Continue Working Card (1 col) */}
        <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-5 flex flex-col justify-between shadow-sm">
          <div>
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <span className="text-xs font-semibold uppercase tracking-wider text-slate-400 font-mono">
                Continue Working
              </span>
              <span className="w-2 h-2 rounded-full bg-cyan-400 animate-ping" />
            </div>

            {currentInvestigation ? (
              <div className="mt-4 space-y-3">
                <div className="text-xs text-slate-400">Recent Investigation</div>
                <h4 className="text-base font-semibold text-slate-100 truncate">
                  {currentInvestigation.title || `Investigation #${currentInvestigation.id}`}
                </h4>
                <div className="flex items-center space-x-2 text-xs text-slate-400">
                  <Clock className="w-3.5 h-3.5 text-slate-400" />
                  <span>
                    Status:{' '}
                    <span className="text-cyan-300 font-medium">
                      {currentInvestigation.status || 'Active'}
                    </span>
                  </span>
                </div>
                {currentInvestigation.target_url && (
                  <div className="text-xs font-mono text-slate-400 truncate bg-slate-950 p-2 rounded border border-slate-800">
                    {currentInvestigation.target_url}
                  </div>
                )}
              </div>
            ) : recentFindings.length > 0 ? (
              <div className="mt-4 space-y-3">
                <div className="text-xs text-slate-400">Candidate Finding to Review</div>
                <h4 className="text-base font-semibold text-slate-100 truncate">
                  {recentFindings[0].title}
                </h4>
                <div className="flex items-center space-x-2 text-xs text-slate-400">
                  <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
                  <span>
                    Severity:{' '}
                    <span className="text-amber-300 font-medium font-mono">
                      {recentFindings[0].severity}
                    </span>
                  </span>
                </div>
                {recentFindings[0].affected_url && (
                  <div className="text-xs font-mono text-slate-400 truncate bg-slate-950 p-2 rounded border border-slate-800">
                    {recentFindings[0].affected_url}
                  </div>
                )}
              </div>
            ) : (
              <div className="mt-4 py-4 text-center">
                <p className="text-xs text-slate-400">
                  Welcome to ProofHunt X.
                </p>
                <p className="text-xs text-slate-400 mt-1">
                  Ready to discover your first research program?
                </p>
              </div>
            )}
          </div>

          <div className="mt-5 pt-3 border-t border-slate-800">
            {currentInvestigation ? (
              <PrimaryAction
                label="Resume Investigation"
                icon={Play}
                to="/investigations"
                className="w-full"
              />
            ) : recentFindings.length > 0 ? (
              <PrimaryAction
                label={`Review Finding #${recentFindings[0].id}`}
                icon={ShieldAlert}
                to={`/findings/${recentFindings[0].id}`}
                className="w-full"
              />
            ) : (
              <PrimaryAction
                label="Discover Programs"
                icon={Compass}
                to="/opportunities"
                className="w-full"
              />
            )}
          </div>
        </div>

        {/* 3 Recommended Next Actions (2 cols) */}
        <div className="lg:col-span-2 bg-slate-900/90 border border-slate-800/90 rounded-2xl p-5 shadow-sm space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <div>
              <h3 className="card-title flex items-center space-x-2">
                <Sparkles className="w-4 h-4 text-cyan-400" />
                <span>Recommended Research Actions</span>
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Priority tasks based on your current findings and scope state
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            {/* Action 1 */}
            <Link
              to="/findings"
              className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 hover:border-cyan-500/40 hover:bg-slate-900/80 transition-all flex flex-col justify-between group"
            >
              <div>
                <div className="w-7 h-7 rounded-lg bg-amber-950/60 border border-amber-500/30 text-amber-400 flex items-center justify-center mb-3">
                  <ShieldAlert className="w-4 h-4" />
                </div>
                <h4 className="text-xs font-semibold text-slate-200 group-hover:text-cyan-300 transition-colors">
                  Verify Findings
                </h4>
                <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">
                  {manualReviewFindings > 0
                    ? `${manualReviewFindings} candidate findings require human reproduction & review.`
                    : 'Review findings to validate root causes and proof-of-concept steps.'}
                </p>
              </div>
              <div className="mt-4 flex items-center text-[11px] text-cyan-400 font-medium space-x-1">
                <span>Open Findings</span>
                <ArrowRight className="w-3 h-3 group-hover:translate-x-0.5 transition-transform" />
              </div>
            </Link>

            {/* Action 2 */}
            <Link
              to="/reports"
              className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 hover:border-cyan-500/40 hover:bg-slate-900/80 transition-all flex flex-col justify-between group"
            >
              <div>
                <div className="w-7 h-7 rounded-lg bg-indigo-950/60 border border-indigo-500/30 text-indigo-400 flex items-center justify-center mb-3">
                  <FileText className="w-4 h-4" />
                </div>
                <h4 className="text-xs font-semibold text-slate-200 group-hover:text-cyan-300 transition-colors">
                  Prepare Report
                </h4>
                <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">
                  Draft an ISO/IEC 29147 coordinated disclosure report with completeness score.
                </p>
              </div>
              <div className="mt-4 flex items-center text-[11px] text-cyan-400 font-medium space-x-1">
                <span>Draft Report</span>
                <ArrowRight className="w-3 h-3 group-hover:translate-x-0.5 transition-transform" />
              </div>
            </Link>

            {/* Action 3 */}
            <Link
              to="/opportunities"
              className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 hover:border-cyan-500/40 hover:bg-slate-900/80 transition-all flex flex-col justify-between group"
            >
              <div>
                <div className="w-7 h-7 rounded-lg bg-emerald-950/60 border border-emerald-500/30 text-emerald-400 flex items-center justify-center mb-3">
                  <Compass className="w-4 h-4" />
                </div>
                <h4 className="text-xs font-semibold text-slate-200 group-hover:text-cyan-300 transition-colors">
                  Discover Programs
                </h4>
                <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">
                  Review 20 public programs, safe harbor terms, and eligible research assets.
                </p>
              </div>
              <div className="mt-4 flex items-center text-[11px] text-cyan-400 font-medium space-x-1">
                <span>View Programs</span>
                <ArrowRight className="w-3 h-3 group-hover:translate-x-0.5 transition-transform" />
              </div>
            </Link>
          </div>
        </div>
      </div>

      {/* Recent Findings Table & Operator Audit Trail */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Column: Recent Audited Findings (2 cols) */}
        <div className="lg:col-span-2 bg-slate-900/90 border border-slate-800/90 rounded-2xl p-5 shadow-sm space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <div>
              <h3 className="card-title">Recent Audited Findings</h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Authentic vulnerability candidates and verified defects
              </p>
            </div>
            <Link
              to="/findings"
              className="text-xs text-cyan-400 hover:text-cyan-300 flex items-center space-x-1 font-medium"
            >
              <span>View all ({findingsTotal})</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>

          {recentFindings.length === 0 ? (
            <EmptyState
              title="No findings recorded yet"
              description="Execute an investigation audit or inspect an authorized target."
              actionLabel="Launch Investigation"
              actionLink="/investigations"
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 font-mono uppercase text-[10px]">
                    <th className="py-2.5 px-3">Severity</th>
                    <th className="py-2.5 px-3">Title & Category</th>
                    <th className="py-2.5 px-3">Verification</th>
                    <th className="py-2.5 px-3 text-right">Confidence</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-sans">
                  {recentFindings.map((f) => (
                    <tr
                      key={f.id}
                      onClick={() => navigate(`/findings/${f.id}`)}
                      className="hover:bg-slate-800/40 transition-colors cursor-pointer"
                    >
                      <td className="py-2.5 px-3">
                        <StatusIndicator status={f.severity} type="severity" />
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="font-medium text-slate-200 hover:text-cyan-300 truncate max-w-sm">
                          {f.title}
                        </div>
                        <div className="text-[10px] text-slate-400 font-mono mt-0.5">
                          {f.category}
                        </div>
                      </td>
                      <td className="py-2.5 px-3">
                        <StatusIndicator status={f.verification_status || 'UNVERIFIED'} />
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono font-semibold text-slate-200">
                        {f.confidence_score ? `${Math.round(f.confidence_score * 100)}%` : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Right Column: Unified Timeline & Operator Audit Trail */}
        <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-5 shadow-sm space-y-4 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center space-x-2">
                <button
                  type="button"
                  onClick={() => setTimelineTab('unified')}
                  className={`text-xs font-semibold pb-0.5 border-b-2 transition-colors ${
                    timelineTab === 'unified'
                      ? 'text-cyan-400 border-cyan-400'
                      : 'text-slate-400 border-transparent hover:text-slate-300'
                  }`}
                >
                  Unified Timeline
                </button>
                <span className="text-slate-600 text-xs">|</span>
                <button
                  type="button"
                  onClick={() => setTimelineTab('operator')}
                  className={`text-xs font-semibold pb-0.5 border-b-2 transition-colors ${
                    timelineTab === 'operator'
                      ? 'text-cyan-400 border-cyan-400'
                      : 'text-slate-400 border-transparent hover:text-slate-300'
                  }`}
                >
                  Operator Trail
                </button>
              </div>
              <span className="text-[10px] text-emerald-400 font-mono bg-emerald-950/60 border border-emerald-500/30 px-2 py-0.5 rounded-full">
                {timelineTab === 'unified' ? 'Live Stream' : 'Immutable'}
              </span>
            </div>

            {timelineTab === 'unified' ? (
              (!dailySummary?.unified_timeline || dailySummary.unified_timeline.length === 0) ? (
                <p className="text-slate-500 text-xs py-4 text-center">
                  No research events recorded in unified timeline yet.
                </p>
              ) : (
                <div className="space-y-2.5 mt-3">
                  {dailySummary.unified_timeline.slice(0, 5).map((evt, idx) => (
                    <div
                      key={idx}
                      className="p-3 rounded-xl border border-slate-800 bg-slate-950/60 space-y-1 hover:border-slate-700 transition-colors"
                    >
                      <div className="flex items-center justify-between text-xs">
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono font-semibold bg-indigo-950/80 text-indigo-300 border border-indigo-800/50">
                          {evt.event_type}
                        </span>
                        <span className="text-[10px] text-slate-500 font-mono">
                          {evt.timestamp ? new Date(evt.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : ''}
                        </span>
                      </div>
                      <h5 className="text-slate-200 text-xs font-medium truncate">
                        {evt.title}
                      </h5>
                      <p className="text-slate-400 text-[11px] line-clamp-2 leading-relaxed">
                        {evt.description}
                      </p>
                    </div>
                  ))}
                </div>
              )
            ) : (
              recentActivities.length === 0 ? (
                <p className="text-slate-500 text-xs py-4 text-center">
                  No recent operator activity recorded.
                </p>
              ) : (
                <div className="space-y-2.5 mt-3">
                  {recentActivities.slice(0, 4).map((act) => (
                    <div
                      key={act.id}
                      className="p-3 rounded-xl border border-slate-800 bg-slate-950/60 space-y-1"
                    >
                      <div className="flex items-center justify-between text-xs">
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono font-semibold bg-cyan-950/80 text-cyan-400 border border-cyan-800/50">
                          {act.action}
                        </span>
                        <span className="text-[10px] text-slate-500 font-mono">
                          {act.created_at ? new Date(act.created_at).toLocaleTimeString() : ''}
                        </span>
                      </div>
                      <p className="text-slate-300 text-xs line-clamp-2 leading-relaxed">
                        {act.details}
                      </p>
                    </div>
                  ))}
                </div>
              )
            )}
          </div>

          <div className="pt-3 border-t border-slate-800 flex items-center justify-between text-xs text-slate-400">
            <span>Database: SQLite WAL</span>
            <Link
              to="/settings"
              className="text-cyan-400 hover:text-cyan-300 font-medium"
            >
              Diagnostics →
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}
