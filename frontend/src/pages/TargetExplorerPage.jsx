import React, { useState, useEffect } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Target,
  Search,
  Plus,
  Globe,
  Trash2,
  ArrowUpRight,
  RefreshCw,
  Layers,
  ShieldCheck,
  ExternalLink,
} from 'lucide-react';
import { api } from '../services/api';
import {
  PageHeader,
  PrimaryAction,
  SecondaryAction,
  StatusIndicator,
  LoadingSpinner,
  EmptyState,
  ConfirmationModal,
  GuidedInstruction,
} from '../components/common';

export function TargetExplorerPage() {
  const navigate = useNavigate();
  const [targets, setTargets] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [priorityFilter, setPriorityFilter] = useState('');
  const [sortBy, setSortBy] = useState('created_at');
  const [sortOrder, setSortOrder] = useState('desc');
  const [probingId, setProbingId] = useState(null);

  // Confirmation modal state for deletion
  const [deleteModalOpen, setDeleteModalOpen] = useState(false);
  const [targetToDelete, setTargetToDelete] = useState(null);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    loadTargets();
  }, [search, statusFilter, priorityFilter, sortBy, sortOrder]);

  const loadTargets = async () => {
    setLoading(true);
    try {
      const params = { page: 1, page_size: 50, sort_by: sortBy, sort_order: sortOrder };
      if (search) params.search = search;
      if (statusFilter) params.status = statusFilter;
      if (priorityFilter) params.priority = priorityFilter;

      const data = await api.getTargets(params);
      setTargets(data?.items || []);
      setTotal(data?.total || 0);
    } catch (err) {
      console.error('Failed to load targets:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleProbe = async (id, e) => {
    e.preventDefault();
    e.stopPropagation();
    setProbingId(id);
    try {
      await api.probeTarget(id);
      await loadTargets();
    } catch (err) {
      alert(`Probe failed: ${err.message}`);
    } finally {
      setProbingId(null);
    }
  };

  const confirmDelete = (target, e) => {
    e.preventDefault();
    e.stopPropagation();
    setTargetToDelete(target);
    setDeleteModalOpen(true);
  };

  const executeDelete = async () => {
    if (!targetToDelete) return;
    setDeleting(true);
    try {
      await api.deleteTarget(targetToDelete.id);
      setTargets(prev => prev.filter(t => t.id !== targetToDelete.id));
      setTotal(prev => prev - 1);
      setDeleteModalOpen(false);
      setTargetToDelete(null);
    } catch (err) {
      alert(`Delete error: ${err.message}`);
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <PageHeader
        title="Targets in Scope"
        subtitle="Manage authorized application assets, URL normalizations, and research boundaries."
        badge={`${total} Registered`}
        breadcrumbs={[{ label: 'Targets' }]}
        actions={
          <div className="flex items-center space-x-2.5">
            <SecondaryAction
              label="Batch Audits"
              icon={Layers}
              to="/batch-audit"
            />
            <PrimaryAction
              label="Add Target"
              icon={Plus}
              to="/targets/add"
            />
          </div>
        }
      />

      {/* Guided Instruction */}
      <GuidedInstruction
        title="Target Scope Boundaries"
        variant="info"
      >
        Every investigation requires an authorized target. Ensure your target URL and wildcards match the organization's published policy or bug bounty brief before initiating active heuristic audits.
      </GuidedInstruction>

      {/* Filter and Search Bar */}
      <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-4 shadow-sm">
        <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3 text-xs font-sans">
          {/* Search Input */}
          <div className="relative md:col-span-2">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              placeholder="Search target name, domain, URL, or organization..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full pl-9 pr-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500/50 text-xs"
            />
          </div>

          {/* Status Filter */}
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-slate-300 focus:outline-none focus:border-cyan-500/50 text-xs"
          >
            <option value="">All Statuses</option>
            <option value="ACTIVE">ACTIVE</option>
            <option value="PAUSED">PAUSED</option>
            <option value="ARCHIVED">ARCHIVED</option>
          </select>

          {/* Sort By */}
          <select
            value={`${sortBy}:${sortOrder}`}
            onChange={(e) => {
              const [field, order] = e.target.value.split(':');
              setSortBy(field);
              setSortOrder(order);
            }}
            className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-slate-300 focus:outline-none focus:border-cyan-500/50 text-xs font-mono"
          >
            <option value="created_at:desc">Newest First</option>
            <option value="created_at:asc">Oldest First</option>
            <option value="name:asc">Name (A-Z)</option>
            <option value="domain:asc">Domain (A-Z)</option>
          </select>
        </div>
      </div>

      {/* Targets Table / List */}
      {loading ? (
        <LoadingSpinner message="Querying registered targets..." />
      ) : targets.length === 0 ? (
        <EmptyState
          title="No target scopes found"
          description="Register your first authorized security research target to begin reconnaissance."
          actionLabel="Add Target"
          actionLink="/targets/add"
          icon={Target}
        />
      ) : (
        <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl overflow-hidden shadow-sm">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 uppercase text-[10px] font-mono bg-slate-950/40">
                  <th className="py-3.5 px-4">Target Name & Organization</th>
                  <th className="py-3.5 px-4">Primary URL / Domain</th>
                  <th className="py-3.5 px-4">Technologies</th>
                  <th className="py-3.5 px-4">Status</th>
                  <th className="py-3.5 px-4 text-center">Findings</th>
                  <th className="py-3.5 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-sans">
                {targets.map((t) => (
                  <tr
                    key={t.id}
                    onClick={() => navigate(`/targets/${t.id}`)}
                    className="hover:bg-slate-800/30 transition-colors cursor-pointer group"
                  >
                    <td className="py-3.5 px-4">
                      <div className="font-semibold text-slate-100 group-hover:text-cyan-300 transition-colors">
                        {t.name}
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5">
                        {t.organization || 'Independent'}
                      </div>
                    </td>
                    <td className="py-3.5 px-4">
                      <div className="flex items-center space-x-1.5 text-cyan-400 font-mono">
                        <Globe className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                        <span className="truncate max-w-[220px]" title={t.url || t.domain}>
                          {t.domain}
                        </span>
                      </div>
                    </td>
                    <td className="py-3.5 px-4">
                      <div className="flex flex-wrap gap-1 max-w-xs">
                        {t.cms && (
                          <span className="px-2 py-0.5 bg-slate-800 text-slate-300 rounded text-[10px] border border-slate-700">
                            {t.cms}
                          </span>
                        )}
                        {t.technologies && t.technologies.slice(0, 2).map((tech) => (
                          <span
                            key={tech.id}
                            className="px-2 py-0.5 bg-slate-950 text-slate-400 rounded text-[10px] border border-slate-800 font-mono"
                          >
                            {tech.name}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="py-3.5 px-4">
                      <StatusIndicator status={t.status || 'ACTIVE'} />
                    </td>
                    <td className="py-3.5 px-4 text-center font-mono font-bold text-slate-200">
                      {t.finding_count || 0}
                    </td>
                    <td className="py-3.5 px-4 text-right">
                      <div className="flex items-center justify-end space-x-1.5">
                        <button
                          type="button"
                          onClick={(e) => handleProbe(t.id, e)}
                          disabled={probingId === t.id}
                          title="Probe and refresh metadata"
                          className="p-1.5 rounded-lg text-cyan-400 hover:bg-cyan-500/10 border border-cyan-500/30 transition-colors disabled:opacity-50"
                        >
                          <RefreshCw className={`w-3.5 h-3.5 ${probingId === t.id ? 'animate-spin' : ''}`} />
                        </button>
                        <Link
                          to={`/targets/${t.id}`}
                          title="Open target details"
                          onClick={(e) => e.stopPropagation()}
                          className="p-1.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors"
                        >
                          <ArrowUpRight className="w-3.5 h-3.5" />
                        </Link>
                        <button
                          type="button"
                          onClick={(e) => confirmDelete(t, e)}
                          title="Delete target"
                          className="p-1.5 rounded-lg text-slate-500 hover:text-rose-400 hover:bg-rose-500/10 transition-colors"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Delete Confirmation Modal */}
      <ConfirmationModal
        isOpen={deleteModalOpen}
        onClose={() => setDeleteModalOpen(false)}
        onConfirm={executeDelete}
        title="Delete Target Scope"
        message={`Are you sure you want to delete ${targetToDelete?.name || 'this target'} (${targetToDelete?.domain})? All associated findings and evidence records will be removed.`}
        confirmLabel="Delete Target"
        isDanger={true}
        loading={deleting}
      />
    </div>
  );
}
