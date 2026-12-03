import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import { CheckCircle2, Play, RefreshCw, AlertCircle, FileSearch, Check } from 'lucide-react';
import { api } from '../services/api';
import {
  PageHeader,
  SecondaryAction,
  StatusIndicator,
  LoadingSpinner,
  EmptyState,
} from '../components/common';

export function ValidationWorkspacePage() {
  const [findings, setFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [validatingId, setValidatingId] = useState(null);
  const [lastOutput, setLastOutput] = useState(null);

  useEffect(() => {
    loadFindings();
  }, []);

  const loadFindings = async () => {
    setLoading(true);
    try {
      const res = await api.getFindings({ page: 1, page_size: 50 });
      setFindings(res?.items || []);
    } catch (err) {
      console.error('Failed to load findings for validation:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleRunValidation = async (finding) => {
    setValidatingId(finding.id);
    try {
      const result = await api.validateFinding(finding.id);
      setLastOutput({
        findingTitle: finding.title,
        output: result?.reproduction_output || 'Automated verification completed.',
        status: result?.status,
        duration: result?.duration_ms,
      });
      await loadFindings();
    } catch (err) {
      alert(`Validation failed: ${err.message}`);
    } finally {
      setValidatingId(null);
    }
  };

  if (loading) return <LoadingSpinner message="Preparing PoC validation workspace..." />;

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <PageHeader
        title="Finding Validation Workspace"
        subtitle="Reproduce and verify proof-of-concept steps automatedly to eliminate false positives and confirm exploitability."
        breadcrumbs={[{ label: 'Findings', href: '/findings' }, { label: 'Validation Workspace' }]}
        action={
          <SecondaryAction
            label="Refresh State"
            icon={RefreshCw}
            onClick={loadFindings}
          />
        }
      />

      {/* Live Replay Output Panel (if recently executed) */}
      {lastOutput && (
        <div className="p-4 bg-slate-900/90 border border-cyan-500/40 rounded-lg space-y-2 font-mono text-xs animate-in fade-in">
          <div className="flex items-center justify-between text-cyan-400">
            <span className="font-bold flex items-center space-x-1.5">
              <Check className="w-4 h-4 text-emerald-400" />
              <span>Validation Output: {lastOutput.findingTitle}</span>
            </span>
            <span className="text-[11px] text-slate-400">{lastOutput.duration}ms duration</span>
          </div>
          <pre className="p-3 bg-slate-950 border border-slate-800 rounded text-[11px] text-slate-200 whitespace-pre-wrap">
            {lastOutput.output}
          </pre>
        </div>
      )}

      {/* Findings Table */}
      {findings.length === 0 ? (
        <EmptyState
          title="No findings available to validate"
          description="Execute an investigation to produce findings before running validation."
          actionLabel="Launch Investigation"
          actionLink="/investigations"
          icon={CheckCircle2}
        />
      ) : (
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
          <table className="w-full text-left text-xs font-mono">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 uppercase text-[10px] bg-slate-950/40">
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Audit Type</th>
                <th className="py-3 px-4">Finding Title</th>
                <th className="py-3 px-4">Target Resource</th>
                <th className="py-3 px-4">Current Status</th>
                <th className="py-3 px-4 text-right">Verification Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {findings.map(f => (
                <tr key={f.id} className="hover:bg-slate-800/30 transition-colors">
                  <td className="py-3 px-4">
                    <StatusIndicator status={f.severity} />
                  </td>
                  <td className="py-3 px-4">
                    <span className="px-2 py-0.5 rounded text-[10px] bg-slate-800 text-slate-300 font-mono">
                      {f.audit_type}
                    </span>
                  </td>
                  <td className="py-3 px-4">
                    <Link to={`/findings/${f.id}`} className="font-sans font-semibold text-slate-200 hover:text-cyan-300 block truncate max-w-sm">
                      {f.title}
                    </Link>
                  </td>
                  <td className="py-3 px-4 text-slate-400 truncate max-w-[200px]">
                    {f.affected_url}
                  </td>
                  <td className="py-3 px-4">
                    <StatusIndicator status={f.status} />
                  </td>
                  <td className="py-3 px-4 text-right">
                    <button
                      onClick={() => handleRunValidation(f)}
                      disabled={validatingId === f.id}
                      className="inline-flex items-center space-x-1.5 px-3 py-1 bg-cyan-950/60 hover:bg-cyan-900 border border-cyan-500/30 text-cyan-300 rounded text-[11px] transition-colors disabled:opacity-50"
                    >
                      <Play className={`w-3 h-3 fill-current ${validatingId === f.id ? 'animate-spin' : ''}`} />
                      <span>{validatingId === f.id ? 'Verifying...' : 'Validate PoC'}</span>
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

