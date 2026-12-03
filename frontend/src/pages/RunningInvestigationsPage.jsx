import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import { Activity, Play, CheckCircle2, Clock, AlertTriangle, RefreshCw } from 'lucide-react';
import { api } from '../services/api';
import {
  PageHeader,
  PrimaryAction,
  SecondaryAction,
  StatusIndicator,
  ProgressIndicator,
  LoadingSpinner,
  EmptyState,
} from '../components/common';

export function RunningInvestigationsPage() {
  const [investigations, setInvestigations] = useState([]);
  const [loading, setLoading] = useState(true);
  const [executingJobId, setExecutingJobId] = useState(null);

  useEffect(() => {
    loadRunning();
  }, []);

  const loadRunning = async () => {
    setLoading(true);
    try {
      const res = await api.getInvestigations({ page: 1, page_size: 50 });
      setInvestigations(res?.items || []);
    } catch (err) {
      console.error('Failed to load investigations:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleExecuteJob = async (jobId) => {
    setExecutingJobId(jobId);
    try {
      await api.executeAuditJob(jobId);
      await loadRunning();
    } catch (err) {
      alert(`Job execution error: ${err.message}`);
    } finally {
      setExecutingJobId(null);
    }
  };

  if (loading) return <LoadingSpinner message="Checking active investigation monitors..." />;

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <PageHeader
        title="Active Investigations & Audit Monitor"
        subtitle="Real-time execution status of running crawler sessions, heuristic scanners, and automated audit jobs."
        breadcrumbs={[
          { label: 'Investigations', href: '/investigations' },
          { label: 'Active Runs' },
        ]}
        actions={
          <SecondaryAction
            label="Refresh"
            icon={RefreshCw}
            onClick={loadRunning}
          />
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
          className="px-4 py-2.5 border-b-2 border-cyan-400 text-cyan-300 font-semibold transition-colors"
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

      {investigations.length === 0 ? (
        <EmptyState
          title="No investigations found"
          description="Create a new audit campaign in the Investigation Workspace."
          actionLabel="Launch Investigation"
          actionLink="/investigations"
          icon={Activity}
        />
      ) : (
        <div className="space-y-4">
          {investigations.map((inv) => (
            <div
              key={inv.id}
              className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 space-y-4 shadow-sm"
            >
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-slate-800">
                <div className="flex items-center space-x-3">
                  <StatusIndicator status={inv.status} />
                  <span className="font-semibold text-slate-100 text-sm font-sans">{inv.name}</span>
                  <span className="text-xs text-slate-400 font-mono">
                    Created: {new Date(inv.created_at).toLocaleDateString()}
                  </span>
                </div>
                <div className="text-xs text-slate-400 font-mono">
                  Target: <span className="text-slate-200">{inv.scope_urls || 'Entire target'}</span>
                </div>
              </div>

              {/* Audit Jobs inside this investigation */}
              <div className="space-y-2">
                <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider font-mono">
                  Associated Audit Modules
                </span>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                  {inv.audit_jobs &&
                    inv.audit_jobs.map((job) => (
                      <div
                        key={job.id}
                        className="p-4 bg-slate-950/80 border border-slate-800 rounded-xl space-y-2.5 text-xs"
                      >
                        <div className="flex items-center justify-between">
                          <span className="font-mono font-semibold text-slate-200">{job.audit_type}</span>
                          <StatusIndicator status={job.status} />
                        </div>

                        {/* Progress Bar */}
                        <ProgressIndicator value={job.progress_percent} max={100} size="sm" />

                        {job.status !== 'COMPLETED' ? (
                          <button
                            type="button"
                            onClick={() => handleExecuteJob(job.id)}
                            disabled={executingJobId === job.id}
                            className="w-full mt-2 py-1.5 bg-cyan-950/60 hover:bg-cyan-900/60 border border-cyan-500/30 text-cyan-300 rounded-lg text-xs font-mono font-medium flex items-center justify-center space-x-1.5 transition-colors disabled:opacity-50"
                          >
                            <Play className="w-3.5 h-3.5 fill-current" />
                            <span>{executingJobId === job.id ? 'Running Engine...' : 'Trigger Run'}</span>
                          </button>
                        ) : (
                          <div className="flex items-center justify-between text-[11px] text-emerald-400 mt-2 font-mono">
                            <span className="flex items-center space-x-1">
                              <CheckCircle2 className="w-3.5 h-3.5" />
                              <span>Completed</span>
                            </span>
                            <Link to="/findings" className="text-cyan-400 hover:underline">
                              Findings →
                            </Link>
                          </div>
                        )}
                      </div>
                    ))}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
