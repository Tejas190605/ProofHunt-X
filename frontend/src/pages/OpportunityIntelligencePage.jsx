import React, { useState, useEffect } from 'react';
import {
  Compass,
  Award,
  DollarSign,
  Shield,
  CheckCircle2,
  Search,
  ExternalLink,
  HelpCircle,
  RefreshCw,
  Eye,
  Sparkles,
  ArrowRight,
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
  Modal,
  MetricCard,
} from '../components/common';

export function OpportunityIntelligencePage() {
  const [opportunities, setOpportunities] = useState([]);
  const [targets, setTargets] = useState([]);
  const [selectedTarget, setSelectedTarget] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('');
  const [rewardFilter, setRewardFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [researching, setResearching] = useState(false);
  const [selectedOpportunity, setSelectedOpportunity] = useState(null);

  useEffect(() => {
    loadTargetsAndOpportunities();
  }, [categoryFilter, rewardFilter]);

  const loadTargetsAndOpportunities = async () => {
    setLoading(true);
    try {
      const [tRes, oppRes] = await Promise.all([
        api.getTargets({ page: 1, page_size: 100 }),
        api.getOpportunities({
          category: categoryFilter || undefined,
          reward_type: rewardFilter || undefined,
          sort_by: 'score',
          sort_order: 'desc',
          page_size: 100,
        }),
      ]);
      const targetItems = tRes?.items || [];
      setTargets(targetItems);
      if (targetItems.length > 0 && !selectedTarget) {
        setSelectedTarget(targetItems[0].id);
      }
      setOpportunities(oppRes?.items || []);
    } catch (err) {
      console.error('Failed to load opportunities:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleResearch = async () => {
    if (!selectedTarget) {
      alert('Please select a target to research.');
      return;
    }
    setResearching(true);
    try {
      const res = await api.researchOpportunities({ target_id: selectedTarget });
      alert(`Research complete: ${res.opportunities_count} channels identified.`);
      await loadTargetsAndOpportunities();
    } catch (err) {
      alert(`Opportunity research failed: ${err.message}`);
    } finally {
      setResearching(false);
    }
  };

  const monetaryCount = opportunities.filter((o) => o.reward_type === 'MONETARY').length;
  const recognitionCount = opportunities.filter(
    (o) => o.reward_type === 'RECOGNITION_ONLY' || o.recognition_availability
  ).length;
  const vdpCount = opportunities.filter((o) => o.reward_type === 'UNPAID_DISCLOSURE').length;
  const verifiedCount = opportunities.filter((o) => o.is_verified).length;

  const filteredOpportunities = opportunities.filter((opp) => {
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    const name = (opp.target?.name || opp.program_name || '').toLowerCase();
    const domain = (opp.target?.domain || opp.domain || '').toLowerCase();
    const desc = (opp.description || '').toLowerCase();
    return name.includes(q) || domain.includes(q) || desc.includes(q);
  });

  const categories = [
    { value: 'BUG_BOUNTY', label: 'Bug Bounty' },
    { value: 'VDP', label: 'Vulnerability Disclosure Policy' },
    { value: 'RESPONSIBLE_DISCLOSURE', label: 'Responsible Disclosure' },
    { value: 'SECURITY_TXT', label: 'security.txt (RFC 9116)' },
    { value: 'HALL_OF_FAME', label: 'Hall of Fame' },
    { value: 'OPEN_SOURCE', label: 'Open-Source Guidelines' },
  ];

  if (loading && opportunities.length === 0) {
    return <LoadingSpinner message="Aggregating program opportunities..." />;
  }

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <PageHeader
        title="Discover Programs"
        subtitle="Catalog of verified public bug bounty programs, coordinated disclosure policies (VDP), and RFC 9116 security.txt policies."
        badge={`${opportunities.length} Programs`}
        breadcrumbs={[{ label: 'Discover Programs' }]}
      />

      {/* Guided Instruction */}
      <GuidedInstruction
        title="Step 1 of Research Journey: Program Selection"
        variant="tip"
      >
        Always begin by verifying whether a program has official Safe Harbor terms or bug bounty guidelines. Never perform intrusive tests without confirming policy boundaries.
      </GuidedInstruction>

      {/* 4 Metric Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Monetary Programs"
          value={monetaryCount}
          subtext="Cash bounty opportunities"
          icon={DollarSign}
          color="emerald"
        />
        <MetricCard
          title="Hall of Fame Programs"
          value={recognitionCount}
          subtext="Public researcher credit"
          icon={Award}
          color="violet"
        />
        <MetricCard
          title="VDP Safe Harbors"
          value={vdpCount}
          subtext="Responsible disclosure policies"
          icon={Shield}
          color="cyan"
        />
        <MetricCard
          title="Verified Policies"
          value={verifiedCount}
          subtext="Independently confirmed"
          icon={CheckCircle2}
          color="cyan"
        />
      </div>

      {/* Target Policy Discovery Tool */}
      <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-5 shadow-sm space-y-3">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <h3 className="card-title flex items-center space-x-2">
              <Sparkles className="w-4 h-4 text-cyan-400" />
              <span>Analyze Target for Disclosure Programs</span>
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Probe target domain for RFC 9116 security.txt, bug bounty listings, or security contact pages
            </p>
          </div>

          <div className="flex items-center space-x-2.5">
            <select
              value={selectedTarget}
              onChange={(e) => setSelectedTarget(e.target.value)}
              className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-xs text-slate-200 focus:outline-none focus:border-cyan-500/50"
            >
              {targets.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name} ({t.domain})
                </option>
              ))}
            </select>
            <PrimaryAction
              label="Run Program Discovery"
              icon={Compass}
              onClick={handleResearch}
              loading={researching}
              disabled={!selectedTarget}
            />
          </div>
        </div>
      </div>

      {/* Filter Bar with Live Search */}
      <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-4 shadow-sm flex flex-wrap items-center gap-3 text-xs">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            type="text"
            placeholder="Search programs by name or domain (e.g. Zomato, PhonePe)..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full pl-9 pr-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500/50 text-xs"
          />
        </div>

        <select
          value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value)}
          className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-slate-300 focus:outline-none focus:border-cyan-500/50"
        >
          <option value="">All Program Types</option>
          {categories.map((c) => (
            <option key={c.value} value={c.value}>
              {c.label}
            </option>
          ))}
        </select>

        <select
          value={rewardFilter}
          onChange={(e) => setRewardFilter(e.target.value)}
          className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-slate-300 focus:outline-none focus:border-cyan-500/50"
        >
          <option value="">All Reward Structures</option>
          <option value="MONETARY">Monetary Bounties ($/₹)</option>
          <option value="RECOGNITION_ONLY">Hall of Fame / Swag</option>
          <option value="UNPAID_DISCLOSURE">Coordinated VDP</option>
        </select>

        {(searchQuery || categoryFilter || rewardFilter) && (
          <button
            type="button"
            onClick={() => {
              setSearchQuery('');
              setCategoryFilter('');
              setRewardFilter('');
            }}
            className="px-3 py-2 text-xs text-slate-400 hover:text-cyan-300 transition-colors"
          >
            Clear Filters
          </button>
        )}
      </div>

      {/* Programs Grid / Table */}
      {filteredOpportunities.length === 0 ? (
        <EmptyState
          title="No programs match the selected filters"
          description="Clear filters or search terms to view all 20 cataloged programs."
          actionLabel="Clear Filters"
          onAction={() => {
            setSearchQuery('');
            setCategoryFilter('');
            setRewardFilter('');
          }}
          icon={Compass}
        />
      ) : (
        <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl overflow-hidden shadow-sm">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 uppercase text-[10px] font-mono bg-slate-950/40">
                  <th className="py-3 px-4">Program / Organization</th>
                  <th className="py-3 px-4">Category</th>
                  <th className="py-3 px-4">Reward Model</th>
                  <th className="py-3 px-4">Safe Harbor Status</th>
                  <th className="py-3 px-4 text-center">Score</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-sans">
                {filteredOpportunities.map((opp) => (
                  <tr
                    key={opp.id}
                    onClick={() => setSelectedOpportunity(opp)}
                    className="hover:bg-slate-800/30 transition-colors cursor-pointer group"
                  >
                    <td className="py-3 px-4">
                      <div className="font-semibold text-slate-100 group-hover:text-cyan-300 transition-colors">
                        {opp.target?.name || opp.program_name || 'Public Program'}
                      </div>
                      <div className="text-[11px] text-slate-400 font-mono mt-0.5">
                        {opp.target?.domain || opp.domain || 'External Scope'}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px] font-mono border border-slate-700">
                        {opp.category}
                      </span>
                    </td>
                    <td className="py-3 px-4">
                      <span
                        className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-mono font-medium border ${
                          opp.reward_type === 'MONETARY'
                            ? 'bg-emerald-950/60 text-emerald-400 border-emerald-500/30'
                            : 'bg-slate-900 text-slate-300 border-slate-700'
                        }`}
                      >
                        {opp.reward_type || 'RECOGNITION'}
                      </span>
                    </td>
                    <td className="py-3 px-4">
                      <span className="inline-flex items-center space-x-1.5 text-xs">
                        <span
                          className={`w-1.5 h-1.5 rounded-full ${
                            opp.is_verified ? 'bg-emerald-400' : 'bg-slate-500'
                          }`}
                        />
                        <span className={opp.is_verified ? 'text-emerald-300' : 'text-slate-400'}>
                          {opp.is_verified ? 'Safe Harbor Verified' : 'Standard Policy'}
                        </span>
                      </span>
                    </td>
                    <td className="py-3 px-4 text-center font-mono font-bold text-slate-200">
                      {Math.round(opp.score * 100)}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedOpportunity(opp);
                        }}
                        className="p-1.5 rounded-lg text-slate-400 hover:text-cyan-300 hover:bg-slate-800 transition-colors"
                        title="View Program Details"
                      >
                        <Eye className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Program Details Modal */}
      <Modal
        isOpen={!!selectedOpportunity}
        onClose={() => setSelectedOpportunity(null)}
        title={selectedOpportunity?.program_name || 'Program Opportunity Details'}
      >
        {selectedOpportunity && (
          <div className="space-y-4 text-xs font-sans">
            <div>
              <span className="text-slate-400 block mb-1">Policy / Brief Summary</span>
              <p className="text-slate-200 leading-relaxed bg-slate-950 p-3 rounded-xl border border-slate-800">
                {selectedOpportunity.description || 'No detailed policy description provided.'}
              </p>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="p-3 bg-slate-950 rounded-xl border border-slate-800">
                <span className="text-slate-400 text-[10px] uppercase font-mono block">Program Type</span>
                <span className="text-slate-200 font-semibold mt-1 block">{selectedOpportunity.category}</span>
              </div>
              <div className="p-3 bg-slate-950 rounded-xl border border-slate-800">
                <span className="text-slate-400 text-[10px] uppercase font-mono block">Reward Model</span>
                <span className="text-emerald-400 font-semibold mt-1 block">{selectedOpportunity.reward_type}</span>
              </div>
            </div>

            {selectedOpportunity.url && (
              <div>
                <span className="text-slate-400 block mb-1">Official Policy URL:</span>
                <a
                  href={selectedOpportunity.url}
                  target="_blank"
                  rel="noreferrer"
                  className="text-cyan-400 hover:underline flex items-center space-x-1 font-mono text-[11px]"
                >
                  <span className="truncate">{selectedOpportunity.url}</span>
                  <ExternalLink className="w-3.5 h-3.5 shrink-0" />
                </a>
              </div>
            )}

            <div className="flex justify-end space-x-3 pt-3 border-t border-slate-800">
              <SecondaryAction
                label="Close"
                onClick={() => setSelectedOpportunity(null)}
              />
              <PrimaryAction
                label={selectedOpportunity.target_id ? "Inspect Target Scope" : "Add as Scope Target"}
                to={selectedOpportunity.target_id ? `/targets/${selectedOpportunity.target_id}` : `/targets/add`}
              />
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
