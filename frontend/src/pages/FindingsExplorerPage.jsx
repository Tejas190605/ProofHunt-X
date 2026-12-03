import React, { useState, useEffect } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ShieldAlert,
  Search,
  Trash2,
  Eye,
  Layers,
  GitMerge,
  Split,
  RefreshCw,
  ArrowRight,
  Filter,
} from 'lucide-react';
import { api } from '../services/api';
import {
  PageHeader,
  PrimaryAction,
  SecondaryAction,
  StatusIndicator,
  GuidedInstruction,
  LoadingSpinner,
  EmptyState,
  ConfirmationModal,
} from '../components/common';

const SCOPE_STYLES = {
  SITE_WIDE_CONFIG: 'bg-indigo-950/70 text-indigo-300 border-indigo-700/60',
  TEMPLATE_SHARED: 'bg-amber-950/70 text-amber-300 border-amber-700/60',
  PAGE_SPECIFIC: 'bg-cyan-950/70 text-cyan-300 border-cyan-700/60',
  MULTI_ENGINE_SYMPTOM: 'bg-emerald-950/70 text-emerald-300 border-emerald-700/60',
};

export function FindingsExplorerPage() {
  const navigate = useNavigate();
  const [viewMode, setViewMode] = useState('CANONICAL'); // 'CANONICAL' | 'RAW'
  const [findings, setFindings] = useState([]);
  const [canonicalDefects, setCanonicalDefects] = useState([]);
  const [canonicalSummary, setCanonicalSummary] = useState(null);
  const [totalRaw, setTotalRaw] = useState(0);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [auditType, setAuditType] = useState('');
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [scopeFilter, setScopeFilter] = useState('');

  // Merge / Split state
  const [selectedForMerge, setSelectedForMerge] = useState([]);
  const [mergeReason, setMergeReason] = useState('');
  const [actionNotice, setActionNotice] = useState(null);
  const [expandedCluster, setExpandedCluster] = useState(null);
  const [clusterDetail, setClusterDetail] = useState(null);
  const [splitFindingIds, setSplitFindingIds] = useState([]);
  const [splitTitle, setSplitTitle] = useState('');
  const [splitReason, setSplitReason] = useState('');

  // Delete state
  const [deleteModalOpen, setDeleteModalOpen] = useState(false);
  const [findingToDelete, setFindingToDelete] = useState(null);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    loadData();
  }, [viewMode, search, auditType, severity, status, scopeFilter]);

  const loadData = async () => {
    setLoading(true);
    try {
      const rawParams = { page: 1, page_size: 50 };
      if (search) rawParams.search = search;
      if (auditType) rawParams.audit_type = auditType;
      if (severity) rawParams.severity = severity;
      if (status) rawParams.status = status;

      const canonParams = { page: 1, page_size: 100 };
      if (search) canonParams.search = search;
      if (auditType) canonParams.audit_type = auditType;
      if (severity) canonParams.severity = severity;
      if (scopeFilter) canonParams.defect_scope = scopeFilter;

      const [rawRes, canonRes] = await Promise.all([
        api.getFindings(rawParams),
        api.getCanonicalDefects(canonParams).catch(() => null),
      ]);
      setFindings(rawRes?.items || []);
      setTotalRaw(rawRes?.total || 0);
      if (canonRes) {
        setCanonicalDefects(canonRes.items || []);
        setCanonicalSummary(canonRes.summary || null);
      }
    } catch (err) {
      console.error('Failed to load findings:', err);
    } finally {
      setLoading(false);
    }
  };

  const confirmDelete = (finding, e) => {
    e.preventDefault();
    e.stopPropagation();
    setFindingToDelete(finding);
    setDeleteModalOpen(true);
  };

  const executeDelete = async () => {
    if (!findingToDelete) return;
    setDeleting(true);
    try {
      await api.deleteFinding(findingToDelete.id);
      setFindings((prev) => prev.filter((f) => f.id !== findingToDelete.id));
      setTotalRaw((prev) => Math.max(0, prev - 1));
      setDeleteModalOpen(false);
      setFindingToDelete(null);
    } catch (err) {
      alert(`Delete error: ${err.message}`);
    } finally {
      setDeleting(false);
    }
  };

  const handleRecluster = async () => {
    try {
      const res = await api.clusterCanonicalDefects();
      setActionNotice({
        type: 'success',
        text: `Clustered ${res.raw_observations_count} raw observations into ${res.canonical_defects_count} canonical unique defects.`,
      });
      await loadData();
    } catch (err) {
      setActionNotice({ type: 'error', text: `Clustering failed: ${err.message}` });
    }
  };

  const toggleMergeSelection = (defectId) => {
    setSelectedForMerge((prev) =>
      prev.includes(defectId) ? prev.filter((id) => id !== defectId) : [...prev, defectId]
    );
  };

  const handleMergeSelected = async (e) => {
    e.preventDefault();
    if (selectedForMerge.length < 2) {
      alert('Select at least 2 canonical clusters to merge.');
      return;
    }
    if (mergeReason.trim().length < 3) {
      alert('Enter a clear reason for merging.');
      return;
    }
    const [targetId, ...sourceIds] = selectedForMerge;
    try {
      await api.mergeCanonicalDefects({
        source_defect_ids: sourceIds,
        target_defect_id: targetId,
        reason: mergeReason.trim(),
      });
      setSelectedForMerge([]);
      setMergeReason('');
      setActionNotice({ type: 'success', text: 'Canonical defect clusters merged with audit log.' });
      await loadData();
    } catch (err) {
      setActionNotice({ type: 'error', text: `Merge failed: ${err.message}` });
    }
  };

  const handleInspectCluster = async (defectId) => {
    if (expandedCluster === defectId) {
      setExpandedCluster(null);
      setClusterDetail(null);
      setSplitFindingIds([]);
      return;
    }
    setExpandedCluster(defectId);
    setSplitFindingIds([]);
    try {
      const detail = await api.getCanonicalDefect(defectId);
      setClusterDetail(detail);
    } catch (err) {
      console.error('Failed loading canonical cluster detail:', err);
    }
  };

  const canonicalCount = canonicalSummary?.canonical_defects_count ?? canonicalDefects.length;
  const rawObsCount = canonicalSummary?.raw_observations_count ?? totalRaw;
  const collapsedCount = canonicalSummary?.duplicate_observations_collapsed ?? Math.max(0, rawObsCount - canonicalCount);

  return (
    <div className="space-y-6">
      {/* Page Header with Breadcrumbs */}
      <PageHeader
        title="Findings Explorer"
        subtitle="Catalog and verify security vulnerabilities, missing controls, and misconfigurations."
        badge={`${canonicalCount} Canonical Defects • ${rawObsCount} Raw`}
        breadcrumbs={[{ label: 'Findings' }]}
        actions={
          <div className="flex items-center space-x-2.5">
            {/* View Mode Toggle Pill */}
            <div className="flex bg-slate-900 border border-slate-800 rounded-xl p-1 text-xs">
              <button
                type="button"
                onClick={() => setViewMode('CANONICAL')}
                className={`px-3 py-1.5 rounded-lg font-medium transition-colors ${
                  viewMode === 'CANONICAL'
                    ? 'bg-cyan-600 text-slate-950 font-bold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Canonical ({canonicalCount})
              </button>
              <button
                type="button"
                onClick={() => setViewMode('RAW')}
                className={`px-3 py-1.5 rounded-lg font-medium transition-colors ${
                  viewMode === 'RAW'
                    ? 'bg-cyan-600 text-slate-950 font-bold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Raw Findings ({rawObsCount})
              </button>
            </div>

            <SecondaryAction
              label="Re-Cluster"
              icon={RefreshCw}
              onClick={handleRecluster}
            />
          </div>
        }
      />

      {/* Guided Instruction */}
      <GuidedInstruction
        title="Step 6 of Research Journey: Finding Review"
        variant="tip"
      >
        In Canonical view, identical vulnerability symptoms across multiple URLs are clustered into a single root defect. Click any finding to access its 5-tab assessment and 8-step review stepper.
      </GuidedInstruction>

      {/* Domain Quick-Filter Bar (Security vs Quality) */}
      <div className="flex flex-wrap items-center gap-2 text-xs">
        {[
          { key: '', label: 'All Findings', icon: Layers },
          { key: 'SECURITY', label: 'Security Vulnerabilities', icon: ShieldAlert },
          { key: 'ACCESSIBILITY', label: 'Accessibility (WCAG)', icon: Eye },
          { key: 'PERFORMANCE', label: 'Performance', icon: RefreshCw },
          { key: 'FUNCTIONAL', label: 'Functional Defects', icon: Filter },
          { key: 'SEO', label: 'SEO & Metadata', icon: Search },
        ].map((tab) => {
          const isActive = auditType === tab.key;
          const Icon = tab.icon;
          return (
            <button
              key={tab.key}
              type="button"
              onClick={() => setAuditType(tab.key)}
              className={`px-3 py-1.5 rounded-xl border flex items-center space-x-1.5 transition-all text-xs font-medium ${
                isActive
                  ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/50 shadow-sm font-semibold'
                  : 'bg-slate-900/80 text-slate-400 hover:text-slate-200 border-slate-800 hover:border-slate-700'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {actionNotice && (
        <div
          className={`p-4 rounded-xl text-xs border flex justify-between items-center ${
            actionNotice.type === 'success'
              ? 'bg-emerald-950/40 border-emerald-800/60 text-emerald-300'
              : 'bg-rose-950/40 border-rose-800/60 text-rose-300'
          }`}
        >
          <span>{actionNotice.text}</span>
          <button
            type="button"
            onClick={() => setActionNotice(null)}
            className="text-slate-400 hover:text-white"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Search & Filter Bar */}
      <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-4 shadow-sm">
        <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3 text-xs">
          {/* Search */}
          <div className="relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              placeholder="Search title, category, URL..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full pl-9 pr-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500/50 text-xs"
            />
          </div>

          {/* Audit Type */}
          <select
            value={auditType}
            onChange={(e) => setAuditType(e.target.value)}
            className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-slate-300 focus:outline-none focus:border-cyan-500/50 text-xs"
          >
            <option value="">All Domains</option>
            <option value="SECURITY">Security</option>
            <option value="ACCESSIBILITY">Accessibility</option>
            <option value="PERFORMANCE">Performance</option>
            <option value="FUNCTIONAL">Functional</option>
            <option value="SEO">SEO</option>
          </select>

          {/* Severity */}
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-slate-300 focus:outline-none focus:border-cyan-500/50 text-xs"
          >
            <option value="">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
            <option value="INFO">INFO</option>
          </select>

          {/* Canonical Scope or Status */}
          {viewMode === 'CANONICAL' ? (
            <select
              value={scopeFilter}
              onChange={(e) => setScopeFilter(e.target.value)}
              className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-slate-300 focus:outline-none focus:border-cyan-500/50 text-xs"
            >
              <option value="">All Scope Scopes</option>
              <option value="SITE_WIDE_CONFIG">SITE_WIDE_CONFIG</option>
              <option value="TEMPLATE_SHARED">TEMPLATE_SHARED</option>
              <option value="PAGE_SPECIFIC">PAGE_SPECIFIC</option>
              <option value="MULTI_ENGINE_SYMPTOM">MULTI_ENGINE_SYMPTOM</option>
            </select>
          ) : (
            <select
              value={status}
              onChange={(e) => setStatus(e.target.value)}
              className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-slate-300 focus:outline-none focus:border-cyan-500/50 text-xs"
            >
              <option value="">All Statuses</option>
              <option value="DRAFT">DRAFT</option>
              <option value="CONFIRMED">CONFIRMED</option>
              <option value="VALIDATING">VALIDATING</option>
              <option value="REPORTED">REPORTED</option>
              <option value="RESOLVED">RESOLVED</option>
            </select>
          )}
        </div>
      </div>

      {/* Merge Toolbar (when canonical clusters are selected) */}
      {viewMode === 'CANONICAL' && selectedForMerge.length > 0 && (
        <form
          onSubmit={handleMergeSelected}
          className="bg-slate-900 border border-cyan-700/60 rounded-xl p-4 flex flex-wrap items-center gap-3 text-xs"
        >
          <span className="text-cyan-300 font-bold flex items-center space-x-1.5">
            <GitMerge className="w-4 h-4" />
            <span>{selectedForMerge.length} clusters selected</span>
          </span>
          <input
            type="text"
            placeholder="Reason for merging into primary selected cluster..."
            value={mergeReason}
            onChange={(e) => setMergeReason(e.target.value)}
            className="flex-1 min-w-[220px] px-3 py-1.5 bg-slate-950 border border-slate-700 rounded-lg text-slate-200 text-xs"
          />
          <button
            type="submit"
            className="px-3.5 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold rounded-lg text-xs"
          >
            Merge Selected Clusters
          </button>
          <button
            type="button"
            onClick={() => setSelectedForMerge([])}
            className="px-2.5 py-1.5 text-slate-400 hover:text-white text-xs"
          >
            Clear
          </button>
        </form>
      )}

      {/* Main Table Content */}
      {loading ? (
        <LoadingSpinner message="Querying findings database..." />
      ) : viewMode === 'CANONICAL' ? (
        canonicalDefects.length === 0 ? (
          <EmptyState
            title="No canonical defects match filter"
            description="Run Re-Cluster or broaden your search criteria."
            icon={Layers}
          />
        ) : (
          <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl overflow-hidden shadow-sm">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 uppercase text-[10px] font-mono bg-slate-950/40">
                    <th className="py-3 px-3 w-8">Sel</th>
                    <th className="py-3 px-3">Severity</th>
                    <th className="py-3 px-3">Canonical Defect & Category</th>
                    <th className="py-3 px-3">Scope Scope</th>
                    <th className="py-3 px-3">Target</th>
                    <th className="py-3 px-3 text-right">Duplicates</th>
                    <th className="py-3 px-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-sans">
                  {canonicalDefects.map((d) => (
                    <React.Fragment key={d.id}>
                      <tr className="hover:bg-slate-800/30 transition-colors">
                        <td className="py-3 px-3">
                          <input
                            type="checkbox"
                            checked={selectedForMerge.includes(d.id)}
                            onChange={() => toggleMergeSelection(d.id)}
                            className="accent-cyan-500 rounded"
                          />
                        </td>
                        <td className="py-3 px-3">
                          <StatusIndicator status={d.severity} type="severity" />
                        </td>
                        <td className="py-3 px-3">
                          <div className="flex items-center space-x-2">
                            <span className={`px-1.5 py-0.5 rounded text-[9px] font-mono uppercase font-bold border ${
                              (d.audit_type || '').toUpperCase() === 'SECURITY'
                                ? 'bg-rose-950/70 text-rose-300 border-rose-800'
                                : (d.audit_type || '').toUpperCase() === 'ACCESSIBILITY'
                                ? 'bg-violet-950/70 text-violet-300 border-violet-800'
                                : (d.audit_type || '').toUpperCase() === 'PERFORMANCE'
                                ? 'bg-amber-950/70 text-amber-300 border-amber-800'
                                : 'bg-slate-800 text-slate-300 border-slate-700'
                            }`}>
                              {d.audit_type || 'SECURITY'}
                            </span>
                            <span className="font-semibold text-slate-200 max-w-md truncate">{d.title}</span>
                          </div>
                          <div className="text-[11px] text-slate-400 mt-0.5 font-mono">
                            {d.category}
                          </div>
                        </td>
                        <td className="py-3 px-3">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-mono border ${
                              SCOPE_STYLES[d.defect_scope] || 'bg-slate-800 text-slate-300 border-slate-700'
                            }`}
                          >
                            {d.defect_scope}
                          </span>
                        </td>
                        <td className="py-3 px-3 text-slate-300 font-mono">
                          {d.target_domain || d.target_id?.slice(0, 8)}
                        </td>
                        <td className="py-3 px-3 text-right">
                          <span className="px-2 py-0.5 rounded bg-slate-800 text-cyan-300 font-mono font-bold text-xs">
                            {d.raw_observation_count}x
                          </span>
                        </td>
                        <td className="py-3 px-3 text-right">
                          <div className="flex items-center justify-end space-x-2">
                            <button
                              type="button"
                              onClick={() => handleInspectCluster(d.id)}
                              className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 text-xs font-medium"
                            >
                              {expandedCluster === d.id ? 'Hide' : 'Inspect'}
                            </button>
                            {d.representative_finding_id && (
                              <Link
                                to={`/findings/${d.representative_finding_id}`}
                                className="p-1.5 rounded-lg text-slate-400 hover:text-cyan-300 hover:bg-slate-800 transition-colors"
                                title="Open Finding Review"
                              >
                                <ArrowRight className="w-4 h-4" />
                              </Link>
                            )}
                          </div>
                        </td>
                      </tr>

                      {/* Cluster Details Expansion Row */}
                      {expandedCluster === d.id && clusterDetail && (
                        <tr>
                          <td colSpan="7" className="p-4 bg-slate-950/80 border-t border-b border-cyan-800/40">
                            <div className="space-y-3">
                              <div className="flex items-center justify-between text-xs">
                                <span className="font-semibold text-cyan-300">
                                  Raw Observations inside Cluster ({clusterDetail.raw_observations?.length || 0})
                                </span>
                                <span className="text-slate-400 font-mono text-[11px]">
                                  Fingerprint: {clusterDetail.fingerprint}
                                </span>
                              </div>
                              <div className="space-y-1.5 max-h-48 overflow-y-auto">
                                {(clusterDetail.raw_observations || []).map((raw) => (
                                  <div
                                    key={raw.id}
                                    className="p-2 bg-slate-900 border border-slate-800 rounded-lg flex items-center justify-between text-xs"
                                  >
                                    <span className="text-slate-300 truncate max-w-md font-mono text-[11px]">
                                      {raw.affected_url || raw.url || raw.title}
                                    </span>
                                    <Link
                                      to={`/findings/${raw.id}`}
                                      className="text-cyan-400 hover:text-cyan-300 font-medium"
                                    >
                                      Review →
                                    </Link>
                                  </div>
                                ))}
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )
      ) : (
        /* RAW FINDINGS TABLE */
        findings.length === 0 ? (
          <EmptyState
            title="No raw findings match filter"
            description="Broaden your search or execute an investigation."
            icon={ShieldAlert}
          />
        ) : (
          <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl overflow-hidden shadow-sm">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 uppercase text-[10px] font-mono bg-slate-950/40">
                    <th className="py-3 px-4">Severity</th>
                    <th className="py-3 px-4">Title & Category</th>
                    <th className="py-3 px-4">Verification</th>
                    <th className="py-3 px-4">Confidence</th>
                    <th className="py-3 px-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-sans">
                  {findings.map((f) => (
                    <tr
                      key={f.id}
                      onClick={() => navigate(`/findings/${f.id}`)}
                      className="hover:bg-slate-800/30 transition-colors cursor-pointer group"
                    >
                      <td className="py-3 px-4">
                        <StatusIndicator status={f.severity} type="severity" />
                      </td>
                      <td className="py-3 px-4">
                        <div className="flex items-center space-x-2">
                          <span className={`px-1.5 py-0.5 rounded text-[9px] font-mono uppercase font-bold border ${
                            (f.audit_type || '').toUpperCase() === 'SECURITY'
                              ? 'bg-rose-950/70 text-rose-300 border-rose-800'
                              : (f.audit_type || '').toUpperCase() === 'ACCESSIBILITY'
                              ? 'bg-violet-950/70 text-violet-300 border-violet-800'
                              : (f.audit_type || '').toUpperCase() === 'PERFORMANCE'
                              ? 'bg-amber-950/70 text-amber-300 border-amber-800'
                              : 'bg-slate-800 text-slate-300 border-slate-700'
                          }`}>
                            {f.audit_type || 'SECURITY'}
                          </span>
                          <span className="font-semibold text-slate-100 group-hover:text-cyan-300 transition-colors truncate max-w-md">
                            {f.title}
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-400 font-mono mt-0.5">
                          {f.category}
                        </div>
                      </td>
                      <td className="py-3 px-4">
                        <StatusIndicator status={f.verification_status || 'UNVERIFIED'} />
                      </td>
                      <td className="py-3 px-4 font-mono font-bold text-slate-200">
                        {f.confidence_score ? `${Math.round(f.confidence_score * 100)}%` : '—'}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <div className="flex items-center justify-end space-x-2">
                          <Link
                            to={`/findings/${f.id}`}
                            onClick={(e) => e.stopPropagation()}
                            className="p-1.5 rounded-lg text-slate-400 hover:text-cyan-300 hover:bg-slate-800 transition-colors"
                          >
                            <ArrowRight className="w-4 h-4" />
                          </Link>
                          <button
                            type="button"
                            onClick={(e) => confirmDelete(f, e)}
                            className="p-1.5 rounded-lg text-slate-500 hover:text-rose-400 hover:bg-rose-500/10 transition-colors"
                          >
                            <Trash2 className="w-4 h-4" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )
      )}

      {/* Delete Confirmation Modal */}
      <ConfirmationModal
        isOpen={deleteModalOpen}
        onClose={() => setDeleteModalOpen(false)}
        onConfirm={executeDelete}
        title="Delete Security Finding"
        message={`Are you sure you want to delete finding "${findingToDelete?.title}"? All attached proof-of-concept evidence records will be permanently removed.`}
        confirmLabel="Delete Finding"
        isDanger={true}
        loading={deleting}
      />
    </div>
  );
}
