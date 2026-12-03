import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import {
  FlaskConical,
  Play,
  RefreshCw,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Download,
  BarChart3,
  ShieldCheck,
  Database,
  Clock,
  Layers,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';
import { api } from '../services/api';
import { LoadingSpinner, PageHeader } from '../components/common';

export function LaboratoryPage() {
  const [status, setStatus] = useState(null);
  const [fixtures, setFixtures] = useState([]);
  const [experiments, setExperiments] = useState([]);
  const [benchmarkData, setBenchmarkData] = useState(null);
  const [labReadiness, setLabReadiness] = useState(null);
  const [loading, setLoading] = useState(true);
  const [runningExp, setRunningExp] = useState(false);
  const [runningBmk, setRunningBmk] = useState(false);
  const [errorMsg, setErrorMsg] = useState(null);

  const [selectedFixture, setSelectedFixture] = useState('/exposed-files');
  const [enableActiveSec, setEnableActiveSec] = useState(true);
  const [expNotes, setExpNotes] = useState('');
  const [lastExperiment, setLastExperiment] = useState(null);
  const [expandedFixture, setExpandedFixture] = useState(null);

  useEffect(() => {
    loadAll();
  }, []);

  const loadAll = async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const [st, fx, exps, bmk, ready] = await Promise.all([
        api.getLabStatus().catch(() => ({ online: false })),
        api.getLabFixtures().catch(() => []),
        api.getLabExperiments(25).catch(() => []),
        api.getLabBenchmarks().catch(() => null),
        api.getLabEngagementReadiness().catch(() => null),
      ]);
      setStatus(st);
      setFixtures(fx || []);
      setExperiments(exps || []);
      setBenchmarkData(bmk);
      setLabReadiness(ready);
    } catch (err) {
      setErrorMsg(err.message || 'Failed to load Controlled Laboratory state.');
    } finally {
      setLoading(false);
    }
  };

  const handleRunExperiment = async () => {
    setRunningExp(true);
    setErrorMsg(null);
    try {
      const res = await api.runLabExperiment({
        fixture_path: selectedFixture,
        enable_active_security: enableActiveSec,
        notes: expNotes || undefined,
      });
      setLastExperiment(res);
      const [exps, st] = await Promise.all([
        api.getLabExperiments(25),
        api.getLabStatus(),
      ]);
      setExperiments(exps || []);
      setStatus(st);
    } catch (err) {
      setErrorMsg(err.message || 'Lab experiment execution failed.');
    } finally {
      setRunningExp(false);
    }
  };

  const handleRunBenchmark = async () => {
    setRunningBmk(true);
    setErrorMsg(null);
    try {
      await api.runLabBenchmark({ enable_active_security: true });
      const bmk = await api.getLabBenchmarks();
      setBenchmarkData(bmk);
    } catch (err) {
      setErrorMsg(err.message || 'Full 12-engine benchmark failed.');
    } finally {
      setRunningBmk(false);
    }
  };

  if (loading) {
    return <LoadingSpinner message="Connecting to Controlled Laboratory (127.0.0.1:8765)..." />;
  }

  const latestRun = benchmarkData?.latest_run;

  return (
    <div className="space-y-6">
      {/* Page Header with Breadcrumbs */}
      <PageHeader
        title="Controlled Demonstration Laboratory"
        subtitle="Authorized local benchmark environment (127.0.0.1:8765) with independently authored ground-truth expectations. Zero pollution to production records."
        breadcrumbs={[{ label: 'Investigations', href: '/investigations' }, { label: 'Controlled Lab' }]}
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
          className="px-4 py-2.5 border-b-2 border-transparent text-slate-400 hover:text-slate-200 transition-colors"
        >
          Batch Audits
        </Link>
        <Link
          to="/lab"
          className="px-4 py-2.5 border-b-2 border-cyan-400 text-cyan-300 font-semibold transition-colors"
        >
          Controlled Lab
        </Link>
      </div>

      {/* Header Banner */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2.5">
            <FlaskConical className="w-6 h-6 text-cyan-400" />
            <h1 className="text-xl font-bold text-slate-100 font-mono">Controlled Demonstration Laboratory</h1>
            <span className="px-2 py-0.5 rounded bg-emerald-950/70 text-emerald-300 border border-emerald-700/50 text-[11px] font-mono">
              ISOLATED DB: proofhuntx_lab.db
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Authorized local benchmark environment (<code className="text-cyan-300">127.0.0.1:8765</code>) with independently authored
            ground-truth expectations. Zero pollution to authentic production targets in <code className="text-slate-300">proofhuntx.db</code>.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 font-mono text-xs">
          <div className={`px-3 py-1.5 rounded border flex items-center space-x-2 ${
            status?.online
              ? 'bg-emerald-950/60 border-emerald-700/50 text-emerald-300'
              : 'bg-rose-950/60 border-rose-700/50 text-rose-300'
          }`}>
            {status?.online ? <CheckCircle2 className="w-4 h-4" /> : <XCircle className="w-4 h-4" />}
            <span>{status?.online ? `ONLINE (${status.latency_ms ?? 0}ms)` : 'OFFLINE — Start controlled_lab_server.py'}</span>
          </div>
          <button
            onClick={loadAll}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded text-slate-200 flex items-center space-x-1.5"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {errorMsg && (
        <div className="p-3 bg-rose-950/50 border border-rose-700/60 rounded-lg text-xs font-mono text-rose-300 flex items-center space-x-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Controlled Lab Engagement Readiness + Quick Runner */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Experiment Runner */}
        <div className="xl:col-span-2 bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h2 className="text-sm font-bold font-mono text-cyan-300 flex items-center space-x-2">
              <Play className="w-4 h-4" />
              <span>Run Isolated Laboratory Experiment (EXP-...)</span>
            </h2>
            <span className="text-[11px] font-mono text-slate-400">
              {fixtures.length} Configured Fixtures
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
            <div>
              <label className="block text-slate-400 mb-1">Target Lab Fixture Route</label>
              <select
                value={selectedFixture}
                onChange={(e) => setSelectedFixture(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-2 text-slate-100"
              >
                {fixtures.map((f) => (
                  <option key={f.path} value={f.path}>
                    {f.path} — {f.name} ({f.control_type})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-slate-400 mb-1">Experiment Operator Notes</label>
              <input
                type="text"
                value={expNotes}
                onChange={(e) => setExpNotes(e.target.value)}
                placeholder="Optional hypothesis or verification note..."
                className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-2 text-slate-100"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <label className="flex items-center space-x-2 text-xs font-mono text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={enableActiveSec}
                onChange={(e) => setEnableActiveSec(e.target.checked)}
                className="rounded border-slate-700 bg-slate-950 text-cyan-500"
              />
              <span>Enable Authorized Active Security Signature Probes (.env, .git, phpinfo, dir indexing)</span>
            </label>

            <button
              onClick={handleRunExperiment}
              disabled={runningExp || !status?.online}
              className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-slate-950 font-bold text-xs font-mono rounded flex items-center space-x-2"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{runningExp ? 'Executing Engines...' : 'Run Fixture Experiment'}</span>
            </button>
          </div>

          {lastExperiment && (
            <div className="mt-4 p-4 bg-slate-950 border border-cyan-800/50 rounded-lg space-y-2 text-xs font-mono">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-cyan-300 font-bold">{lastExperiment.tracking_id} — {lastExperiment.fixture_path}</span>
                <span className="text-slate-400">
                  Canonical Unique: <strong className="text-emerald-400">{lastExperiment.canonical_defects_count}</strong> | Raw: {lastExperiment.raw_findings_count} | {lastExperiment.duration_ms} ms
                </span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 max-h-48 overflow-y-auto pt-2">
                {(lastExperiment.findings || []).map((f) => (
                  <div key={f.id} className="p-2 bg-slate-900 border border-slate-800 rounded">
                    <div className="flex items-center justify-between">
                      <span className="text-[10px] text-cyan-400">{f.audit_type}</span>
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-amber-300">{f.severity}</span>
                    </div>
                    <div className="text-slate-200 mt-1 truncate" title={f.title}>{f.title}</div>
                  </div>
                ))}
                {(lastExperiment.findings || []).length === 0 && (
                  <div className="text-emerald-400">Zero defects emitted (clean pass).</div>
                )}
              </div>
            </div>
          )}
        </div>

        {/* Lab Engagement Readiness Profile */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h2 className="text-sm font-bold font-mono text-emerald-300 flex items-center space-x-2">
              <ShieldCheck className="w-4 h-4" />
              <span>Lab Engagement Gate</span>
            </h2>
            {labReadiness && (
              <span className={`px-2 py-0.5 rounded text-[11px] font-mono ${
                labReadiness.ready_for_active_engagement
                  ? 'bg-emerald-950/70 text-emerald-300 border border-emerald-700/50'
                  : 'bg-rose-950/70 text-rose-300 border border-rose-700/50'
              }`}>
                {labReadiness.passed_criteria_count}/{labReadiness.total_criteria_count} PASSED
              </span>
            )}
          </div>

          <div className="space-y-2 text-xs font-mono">
            {(labReadiness?.criteria || []).map((c) => (
              <div key={c.criterion_id} className="flex items-start space-x-2 p-2 bg-slate-950/60 border border-slate-800 rounded">
                {c.passed ? (
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                ) : (
                  <XCircle className="w-3.5 h-3.5 text-rose-400 shrink-0 mt-0.5" />
                )}
                <div>
                  <div className="text-slate-200 font-semibold">{c.title}</div>
                  <div className="text-[10px] text-slate-400 mt-0.5">{c.detail}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* 12-Engine Automated Ground Truth Benchmark Matrix */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-3">
          <div>
            <h2 className="text-sm font-bold font-mono text-cyan-300 flex items-center space-x-2">
              <BarChart3 className="w-4 h-4" />
              <span>Multi-Engine Ground Truth Benchmark & Wilson 95% Confidence Intervals</span>
            </h2>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Deduplicates per-(fixture, engine) findings prior to scoring against independent expected defects. Zero-denominator ratios display N/A cleanly.
            </p>
          </div>
          <div className="flex items-center space-x-2 font-mono text-xs">
            {latestRun && (
              <a
                href={api.exportLabBenchmarkCsvUrl(latestRun.id)}
                className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded text-amber-300 flex items-center space-x-1.5"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Export CSV</span>
              </a>
            )}
            <button
              onClick={handleRunBenchmark}
              disabled={runningBmk || !status?.online}
              className="px-4 py-1.5 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-slate-950 font-bold rounded flex items-center space-x-1.5"
            >
              <Layers className="w-3.5 h-3.5" />
              <span>{runningBmk ? 'Running 12 Engines...' : 'Run Full 12-Engine Benchmark'}</span>
            </button>
          </div>
        </div>

        {latestRun ? (
          <div className="space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-3 font-mono text-xs">
              <div className="p-3 bg-slate-950 border border-slate-800 rounded">
                <div className="text-[10px] text-slate-400">RUN TRACKING ID</div>
                <div className="text-cyan-300 font-bold truncate mt-1">{latestRun.tracking_id}</div>
              </div>
              <div className="p-3 bg-slate-950 border border-slate-800 rounded">
                <div className="text-[10px] text-slate-400">OVERALL PRECISION</div>
                <div className="text-emerald-300 font-bold mt-1">{latestRun.summary?.overall_precision}</div>
                <div className="text-[10px] text-slate-500">CI95: {latestRun.summary?.overall_precision_ci95}</div>
              </div>
              <div className="p-3 bg-slate-950 border border-slate-800 rounded">
                <div className="text-[10px] text-slate-400">OVERALL RECALL</div>
                <div className="text-cyan-300 font-bold mt-1">{latestRun.summary?.overall_recall}</div>
                <div className="text-[10px] text-slate-500">CI95: {latestRun.summary?.overall_recall_ci95}</div>
              </div>
              <div className="p-3 bg-slate-950 border border-slate-800 rounded">
                <div className="text-[10px] text-slate-400">F1 SCORE / FPR</div>
                <div className="text-slate-100 font-bold mt-1">{latestRun.summary?.overall_f1}</div>
                <div className="text-[10px] text-slate-500">FPR: {latestRun.summary?.overall_fpr}</div>
              </div>
              <div className="p-3 bg-slate-950 border border-slate-800 rounded">
                <div className="text-[10px] text-slate-400">COUNTS (TP / FP / FN / TN)</div>
                <div className="text-slate-100 font-bold mt-1">
                  {latestRun.overall_tp} / {latestRun.overall_fp} / {latestRun.overall_fn} / {latestRun.summary?.overall_tn ?? 0}
                </div>
              </div>
              <div className="p-3 bg-slate-950 border border-slate-800 rounded">
                <div className="text-[10px] text-slate-400">TOTAL RUNTIME</div>
                <div className="text-slate-100 font-bold mt-1">{latestRun.total_duration_ms} ms</div>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse font-mono text-xs">
                <thead>
                  <tr className="bg-slate-950 text-slate-400 border-b border-slate-800 text-[11px]">
                    <th className="py-2 px-3">Engine</th>
                    <th className="py-2 px-2 text-right">Dedup Obs</th>
                    <th className="py-2 px-2 text-right">TP</th>
                    <th className="py-2 px-2 text-right">FP</th>
                    <th className="py-2 px-2 text-right">FN</th>
                    <th className="py-2 px-2 text-right">TN</th>
                    <th className="py-2 px-3">Precision (95% CI)</th>
                    <th className="py-2 px-3">Recall (95% CI)</th>
                    <th className="py-2 px-2">F1</th>
                    <th className="py-2 px-2 text-right">ms</th>
                  </tr>
                </thead>
                <tbody>
                  {(latestRun.engine_aggregates || []).map((row) => (
                    <tr key={row.id} className="border-b border-slate-800/70 hover:bg-slate-800/40">
                      <td className="py-2 px-3 text-cyan-300 font-semibold">{row.engine_name}</td>
                      <td className="py-2 px-2 text-right text-slate-300">{row.deduped_findings_count}</td>
                      <td className="py-2 px-2 text-right text-emerald-400">{row.tp}</td>
                      <td className="py-2 px-2 text-right text-amber-400">{row.fp}</td>
                      <td className="py-2 px-2 text-right text-rose-400">{row.fn}</td>
                      <td className="py-2 px-2 text-right text-slate-300">{row.tn}</td>
                      <td className="py-2 px-3">
                        <div className="text-slate-100">{row.precision}</div>
                        <div className="text-[10px] text-slate-500">{row.precision_ci95}</div>
                      </td>
                      <td className="py-2 px-3">
                        <div className="text-slate-100">{row.recall}</div>
                        <div className="text-[10px] text-slate-500">{row.recall_ci95}</div>
                      </td>
                      <td className="py-2 px-2 text-slate-200">{row.f1_score}</td>
                      <td className="py-2 px-2 text-right text-slate-400">{row.duration_ms}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ) : (
          <div className="p-6 text-center text-xs font-mono text-slate-400 bg-slate-950/60 border border-slate-800 rounded">
            No benchmark runs recorded in proofhuntx_lab.db yet. Click &ldquo;Run Full 12-Engine Benchmark&rdquo; while lab server is online.
          </div>
        )}
      </div>

      {/* Controlled Fixture Descriptions & Ground Truth Catalog */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3">
        <h2 className="text-sm font-bold font-mono text-slate-100 flex items-center space-x-2 border-b border-slate-800 pb-3">
          <Database className="w-4 h-4 text-cyan-400" />
          <span>Fixture Suites & Independently Labelled Ground Truth Expectations</span>
        </h2>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {fixtures.map((fx) => {
            const isExpanded = expandedFixture === fx.path;
            return (
              <div key={fx.path} className="p-3.5 bg-slate-950/70 border border-slate-800 rounded-lg space-y-2">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center space-x-2 font-mono">
                      <span className="text-cyan-400 font-bold text-xs">{fx.path}</span>
                      <span className={`px-1.5 py-0.5 rounded text-[10px] ${
                        fx.negative_control
                          ? 'bg-emerald-950 text-emerald-300 border border-emerald-700/50'
                          : 'bg-amber-950 text-amber-300 border border-amber-700/50'
                      }`}>
                        {fx.control_type}
                      </span>
                    </div>
                    <div className="text-xs font-semibold text-slate-100 mt-1">{fx.name}</div>
                  </div>
                  <button
                    onClick={() => setExpandedFixture(isExpanded ? null : fx.path)}
                    className="text-[11px] font-mono text-cyan-400 hover:text-cyan-300 flex items-center space-x-1"
                  >
                    <span>{(fx.expected_defects || []).length} Expected</span>
                    {isExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                  </button>
                </div>

                <p className="text-[11px] text-slate-400 leading-relaxed">{fx.description}</p>

                <div className="flex flex-wrap gap-1">
                  {(fx.applicable_engines || []).map((eng) => (
                    <span key={eng} className="px-1.5 py-0.5 bg-slate-900 border border-slate-800 rounded text-[9px] font-mono text-slate-300">
                      {eng}
                    </span>
                  ))}
                </div>

                {isExpanded && (
                  <div className="pt-2 border-t border-slate-800 space-y-1.5 max-h-48 overflow-y-auto">
                    {(fx.expected_defects || []).length === 0 ? (
                      <div className="text-[11px] font-mono text-emerald-400">Negative Control: Expected zero vulnerabilities / zero compliance defects.</div>
                    ) : (
                      (fx.expected_defects || []).map((ed) => (
                        <div key={ed.defect_id} className="text-[11px] font-mono bg-slate-900 p-1.5 rounded border border-slate-800">
                          <span className="text-cyan-400">[{ed.defect_id}]</span>{' '}
                          <span className="text-slate-300">{ed.engine}:</span>{' '}
                          <span className="text-slate-100">{ed.defect_name}</span>
                        </div>
                      ))
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Historical Experiments Log */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3">
        <h2 className="text-sm font-bold font-mono text-slate-100 flex items-center space-x-2 border-b border-slate-800 pb-3">
          <Clock className="w-4 h-4 text-cyan-400" />
          <span>Controlled Laboratory Experiment History ({experiments.length})</span>
        </h2>

        {experiments.length === 0 ? (
          <div className="text-xs font-mono text-slate-500">No experiments executed yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="bg-slate-950 text-slate-400 border-b border-slate-800 text-[11px]">
                  <th className="py-2 px-3">Tracking ID</th>
                  <th className="py-2 px-3">Fixture</th>
                  <th className="py-2 px-3">Engines</th>
                  <th className="py-2 px-2 text-right">Canonical / Raw</th>
                  <th className="py-2 px-2 text-right">Duration</th>
                  <th className="py-2 px-3">Executed At</th>
                </tr>
              </thead>
              <tbody>
                {experiments.map((exp) => (
                  <tr key={exp.id} className="border-b border-slate-800/70">
                    <td className="py-2 px-3 text-cyan-300 font-bold">{exp.tracking_id}</td>
                    <td className="py-2 px-3 text-slate-200">{exp.fixture_path}</td>
                    <td className="py-2 px-3 text-slate-400">{(exp.engines_executed || []).join(', ')}</td>
                    <td className="py-2 px-2 text-right text-emerald-300">
                      {exp.canonical_defects_count} / {exp.raw_findings_count}
                    </td>
                    <td className="py-2 px-2 text-right text-slate-400">{exp.duration_ms} ms</td>
                    <td className="py-2 px-3 text-slate-400">{exp.created_at?.slice(0, 19).replace('T', ' ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

