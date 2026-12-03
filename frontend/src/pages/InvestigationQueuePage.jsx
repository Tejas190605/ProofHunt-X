import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import {
  Compass,
  AlertTriangle,
  Layers,
  Shield,
  ShieldAlert,
  CheckCircle2,
  Clock,
  ExternalLink,
  ChevronRight,
  Filter,
  RefreshCw,
  Search,
  FileCheck,
  Send,
  Sparkles,
  X,
  FileText,
} from 'lucide-react';
import { api } from '../services/api';
import { LoadingSpinner } from '../components/common/LoadingSpinner';
import { PageHeader, PrimaryAction, SecondaryAction } from '../components/common';

export function InvestigationQueuePage() {
  const [activeTab, setActiveTab] = useState('QUEUE'); // 'QUEUE', 'ROOT_CAUSES', 'DISCLOSURES'
  const [queueData, setQueueData] = useState(null);
  const [rootCauses, setRootCauses] = useState(null);
  const [disclosures, setDisclosures] = useState(null);
  const [selectedLane, setSelectedLane] = useState('ALL');
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState(null);

  // Related findings modal state
  const [relatedModalOpen, setRelatedModalOpen] = useState(false);
  const [relatedData, setRelatedData] = useState(null);
  const [loadingRelated, setLoadingRelated] = useState(false);

  // Suppress FP modal state
  const [fpModalOpen, setFpModalOpen] = useState(false);
  const [selectedFindingForFp, setSelectedFindingForFp] = useState(null);
  const [fpReason, setFpReason] = useState('WAF or bot protection artifact');
  const [fpNotes, setFpNotes] = useState('');
  const [suppressing, setSuppressing] = useState(false);

  // Disclosure stage update modal
  const [stageModalOpen, setStageModalOpen] = useState(false);
  const [selectedSubmission, setSelectedSubmission] = useState(null);
  const [targetStage, setTargetStage] = useState('ACKNOWLEDGED');
  const [stageNotes, setStageNotes] = useState('');
  const [manualApproval, setManualApproval] = useState(false);
  const [updatingStage, setUpdatingStage] = useState(false);

  useEffect(() => {
    loadAllData();
  }, []);

  const loadAllData = async () => {
    setLoading(true);
    setError(null);
    try {
      const [qRes, rcRes, discRes] = await Promise.all([
        api.getIntelligenceQueue(50),
        api.getRootCauseClusters(),
        api.getDisclosuresDashboard(),
      ]);
      setQueueData(qRes);
      setRootCauses(rcRes?.clusters || []);
      setDisclosures(discRes);
    } catch (err) {
      console.error('Failed to load investigation intelligence:', err);
      setError(err.message || 'Error loading intelligence data');
    } finally {
      setLoading(false);
    }
  };

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      const [qRes, rcRes, discRes] = await Promise.all([
        api.getIntelligenceQueue(50),
        api.getRootCauseClusters(),
        api.getDisclosuresDashboard(),
      ]);
      setQueueData(qRes);
      setRootCauses(rcRes?.clusters || []);
      setDisclosures(discRes);
    } catch (err) {
      setError(err.message);
    } finally {
      setRefreshing(false);
    }
  };

  const handleViewRelated = async (findingId) => {
    setLoadingRelated(true);
    setRelatedModalOpen(true);
    try {
      const res = await api.getRelatedFindings(findingId);
      setRelatedData(res);
    } catch (err) {
      alert(`Error fetching related findings: ${err.message}`);
      setRelatedModalOpen(false);
    } finally {
      setLoadingRelated(false);
    }
  };

  const openSuppressModal = (finding) => {
    setSelectedFindingForFp(finding);
    setFpReason('WAF or bot protection artifact');
    setFpNotes('');
    setFpModalOpen(true);
  };

  const handleConfirmSuppress = async () => {
    if (!selectedFindingForFp) return;
    setSuppressing(true);
    try {
      await api.suppressFindingFalsePositive(selectedFindingForFp.finding_id, fpReason, fpNotes);
      setFpModalOpen(false);
      await handleRefresh();
    } catch (err) {
      alert(`Suppression failed: ${err.message}`);
    } finally {
      setSuppressing(false);
    }
  };

  const openStageModal = (sub) => {
    setSelectedSubmission(sub);
    setTargetStage(sub.status === 'SUBMITTED_MANUAL' ? 'ACKNOWLEDGED' : 'IN_REMEDIATION');
    setStageNotes('');
    setManualApproval(false);
    setStageModalOpen(true);
  };

  const handleConfirmStageUpdate = async () => {
    if (!selectedSubmission) return;
    setUpdatingStage(true);
    try {
      await api.advanceDisclosureStage(selectedSubmission.id, {
        target_stage: targetStage,
        notes: stageNotes,
        manual_operator_approval: manualApproval,
      });
      setStageModalOpen(false);
      await handleRefresh();
    } catch (err) {
      alert(`Stage transition failed: ${err.message}`);
    } finally {
      setUpdatingStage(false);
    }
  };

  if (loading) return <LoadingSpinner message="Synthesizing investigation queue & intelligence..." />;

  const lanes = queueData?.lanes || {};
  const laneKeys = Object.keys(lanes);

  // Flatten items for ALL view or filter by lane
  let displayedItems = [];
  if (selectedLane === 'ALL') {
    laneKeys.forEach((key) => {
      displayedItems.push(...(lanes[key]?.items || []));
    });
    // Sort descending by priority score
    displayedItems.sort((a, b) => b.priority_score - a.priority_score);
  } else if (lanes[selectedLane]) {
    displayedItems = lanes[selectedLane].items || [];
  }

  const getLaneBadgeColor = (laneId) => {
    switch (laneId) {
      case 'CRITICAL_REVIEW':
        return 'bg-red-500/20 text-red-400 border-red-500/40';
      case 'HIGH_PRIORITY':
        return 'bg-orange-500/20 text-orange-400 border-orange-500/40';
      case 'AWAITING_VERIFICATION':
        return 'bg-amber-500/20 text-amber-400 border-amber-500/40';
      case 'AWAITING_EVIDENCE':
        return 'bg-blue-500/20 text-blue-400 border-blue-500/40';
      case 'DISCLOSED_ACTIVE':
        return 'bg-purple-500/20 text-purple-400 border-purple-500/40';
      case 'AWAITING_RESPONSE':
        return 'bg-cyan-500/20 text-cyan-400 border-cyan-500/40';
      default:
        return 'bg-slate-700/40 text-slate-400 border-slate-700';
    }
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <PageHeader
        title="Investigation Intelligence & Prioritized Queue"
        subtitle="Algorithmic priority triage across 7 operational lanes, systemic root-cause clustering, and disclosure progression."
        breadcrumbs={[
          { label: 'Investigations', href: '/investigations' },
          { label: 'Queue' },
        ]}
        actions={
          <div className="flex items-center space-x-2">
            <SecondaryAction
              label="Refresh Queue"
              icon={RefreshCw}
              onClick={handleRefresh}
              loading={refreshing}
            />
            <a
              href={api.getExportAnalyticsUrl()}
              className="inline-flex items-center space-x-1.5 px-3.5 py-2 bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700/80 rounded-lg text-xs font-medium transition-colors"
            >
              <FileText className="w-3.5 h-3.5 text-cyan-400" />
              <span>Export CSV</span>
            </a>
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
          className="px-4 py-2.5 border-b-2 border-cyan-400 text-cyan-300 font-semibold transition-colors"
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

      {error && (
        <div className="p-3 bg-red-950/60 border border-red-800 rounded text-xs text-red-300 flex items-center space-x-2">
          <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Navigation Tabs */}
      <div className="flex items-center space-x-2 border-b border-slate-800 font-mono text-xs pb-1">
        <button
          onClick={() => setActiveTab('QUEUE')}
          className={`flex items-center space-x-2 px-4 py-2 rounded-t font-semibold transition-colors ${
            activeTab === 'QUEUE'
              ? 'bg-slate-900 text-cyan-400 border-t-2 border-cyan-500 border-x border-slate-800'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <ShieldAlert className="w-4 h-4" />
          <span>7-Lane Priority Queue ({queueData?.total_queue_items || 0})</span>
        </button>

        <button
          onClick={() => setActiveTab('ROOT_CAUSES')}
          className={`flex items-center space-x-2 px-4 py-2 rounded-t font-semibold transition-colors ${
            activeTab === 'ROOT_CAUSES'
              ? 'bg-slate-900 text-cyan-400 border-t-2 border-cyan-500 border-x border-slate-800'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <Layers className="w-4 h-4" />
          <span>Systemic Root Causes ({rootCauses.length})</span>
        </button>

        <button
          onClick={() => setActiveTab('DISCLOSURES')}
          className={`flex items-center space-x-2 px-4 py-2 rounded-t font-semibold transition-colors ${
            activeTab === 'DISCLOSURES'
              ? 'bg-slate-900 text-cyan-400 border-t-2 border-cyan-500 border-x border-slate-800'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <Send className="w-4 h-4" />
          <span>CVD Disclosures ({disclosures?.total_submissions || 0})</span>
          {disclosures?.overdue_reminders > 0 && (
            <span className="px-1.5 py-0.2 bg-red-500/20 text-red-400 rounded-full text-[10px] border border-red-500/40">
              {disclosures.overdue_reminders} overdue
            </span>
          )}
        </button>
      </div>

      {/* TAB 1: 7-LANE PRIORITY QUEUE */}
      {activeTab === 'QUEUE' && (
        <div className="space-y-4">
          {/* Lane Filter Pill Buttons */}
          <div className="flex flex-wrap items-center gap-1.5 font-mono text-xs">
            <button
              onClick={() => setSelectedLane('ALL')}
              className={`px-3 py-1 rounded text-[11px] font-semibold transition-all ${
                selectedLane === 'ALL'
                  ? 'bg-cyan-600 text-slate-950'
                  : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800'
              }`}
            >
              All Priority Lanes ({queueData?.total_queue_items || 0})
            </button>
            {laneKeys.map((key) => {
              const lane = lanes[key];
              return (
                <button
                  key={key}
                  onClick={() => setSelectedLane(key)}
                  className={`px-2.5 py-1 rounded text-[11px] font-semibold border transition-all flex items-center space-x-1.5 ${
                    selectedLane === key
                      ? `${getLaneBadgeColor(key)} ring-1 ring-cyan-500`
                      : 'bg-slate-900/60 text-slate-400 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <span>{lane.title}</span>
                  <span className="px-1.5 py-0.2 bg-slate-950/60 rounded text-[10px]">
                    {lane.count}
                  </span>
                </button>
              );
            })}
          </div>

          {/* Finding Cards List */}
          {displayedItems.length === 0 ? (
            <div className="p-8 text-center bg-slate-900/40 border border-slate-800 rounded-lg text-slate-400 font-mono text-xs">
              No findings currently pending in this queue lane.
            </div>
          ) : (
            <div className="space-y-2.5 font-mono">
              {displayedItems.map((item) => (
                <div
                  key={item.finding_id}
                  className="p-4 bg-slate-900/80 border border-slate-800 hover:border-slate-700 rounded-lg transition-all space-y-2 text-xs"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="space-y-1">
                      <div className="flex items-center space-x-2">
                        <span className="px-2 py-0.5 rounded font-bold text-[11px] bg-slate-800 text-cyan-300 border border-slate-700">
                          Score: {item.priority_score.toFixed(1)}
                        </span>
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                            item.severity === 'CRITICAL'
                              ? 'bg-red-500/20 text-red-400 border border-red-500/30'
                              : item.severity === 'HIGH'
                              ? 'bg-orange-500/20 text-orange-400 border border-orange-500/30'
                              : item.severity === 'MEDIUM'
                              ? 'bg-amber-500/20 text-amber-400 border border-amber-500/30'
                              : 'bg-blue-500/20 text-blue-400 border border-blue-500/30'
                          }`}
                        >
                          {item.severity}
                        </span>
                        <span className="px-2 py-0.5 rounded text-[10px] bg-slate-800 text-slate-400 border border-slate-700">
                          {item.audit_type}
                        </span>
                        {item.root_cause_tag && (
                          <span className="px-2 py-0.5 rounded text-[10px] bg-purple-950/60 text-purple-300 border border-purple-800/40">
                            {item.root_cause_tag}
                          </span>
                        )}
                        {item.has_reproducible_evidence && (
                          <span className="px-2 py-0.5 rounded text-[10px] bg-emerald-950/60 text-emerald-300 border border-emerald-800/40 flex items-center space-x-1">
                            <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                            <span>SHA-256 Evidence ({item.evidence_count})</span>
                          </span>
                        )}
                      </div>

                      <h3 className="font-semibold text-slate-100 text-sm font-sans">
                        {item.title}
                      </h3>
                      <div className="flex items-center space-x-2 text-[11px] text-slate-400">
                        <Link
                          to={`/targets/${item.target_id}`}
                          className="text-cyan-400 hover:underline font-semibold"
                        >
                          {item.target_domain}
                        </Link>
                        <span>&bull;</span>
                        <span className="truncate max-w-md">{item.affected_url}</span>
                        <span>&bull;</span>
                        <span className="text-slate-500">
                          Observed {item.days_since_detected}d ago
                        </span>
                      </div>
                    </div>

                    <div className="flex items-center space-x-1.5 shrink-0">
                      <button
                        onClick={() => handleViewRelated(item.finding_id)}
                        className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 rounded text-[11px] transition-colors"
                        title="Find correlated findings across other audit engines"
                      >
                        Correlated
                      </button>
                      <button
                        onClick={() => openSuppressModal(item)}
                        className="px-2.5 py-1 bg-red-950/40 hover:bg-red-900/60 text-red-300 border border-red-800/40 rounded text-[11px] transition-colors"
                        title="Mark as false positive with audit reason"
                      >
                        Suppress FP
                      </button>
                      <Link
                        to={`/findings/${item.finding_id}`}
                        className="p-1 text-slate-400 hover:text-slate-200"
                      >
                        <ChevronRight className="w-4 h-4" />
                      </Link>
                    </div>
                  </div>

                  <div className="pt-2 border-t border-slate-800/60 text-slate-400 text-[11px]">
                    <span className="text-slate-500 font-semibold">Remediation: </span>
                    <span>{item.recommendation}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* TAB 2: SYSTEMIC ROOT-CAUSE CLUSTERING */}
      {activeTab === 'ROOT_CAUSES' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {rootCauses.map((rc) => (
              <div
                key={rc.cluster_id}
                className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3 font-mono text-xs"
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <span className="text-[10px] text-cyan-400 uppercase font-semibold">
                      Systemic Root Cause
                    </span>
                    <h3 className="text-sm font-bold text-slate-100 font-sans mt-0.5">
                      {rc.cluster_name}
                    </h3>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                      rc.aggregate_severity === 'CRITICAL'
                        ? 'bg-red-500/20 text-red-400 border border-red-500/30'
                        : rc.aggregate_severity === 'HIGH'
                        ? 'bg-orange-500/20 text-orange-400 border border-orange-500/30'
                        : 'bg-amber-500/20 text-amber-400 border border-amber-500/30'
                    }`}
                  >
                    {rc.aggregate_severity}
                  </span>
                </div>

                <div className="grid grid-cols-2 gap-2 pt-2 border-t border-slate-800/60">
                  <div className="p-2 bg-slate-950 rounded border border-slate-800">
                    <div className="text-[10px] text-slate-500">Affected Targets</div>
                    <div className="text-lg font-bold text-cyan-300 mt-0.5">{rc.target_count}</div>
                  </div>
                  <div className="p-2 bg-slate-950 rounded border border-slate-800">
                    <div className="text-[10px] text-slate-500">Total Findings</div>
                    <div className="text-lg font-bold text-slate-200 mt-0.5">{rc.finding_count}</div>
                  </div>
                </div>

                <div>
                  <div className="text-[10px] text-slate-400 font-semibold mb-1">
                    Representative Domains:
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {rc.sample_targets.map((domain, idx) => (
                      <span
                        key={idx}
                        className="px-2 py-0.5 rounded bg-slate-800/80 text-slate-300 text-[10px]"
                      >
                        {domain}
                      </span>
                    ))}
                  </div>
                </div>

                <div className="pt-2 border-t border-slate-800/60">
                  <div className="text-[10px] text-slate-400 font-semibold mb-1">
                    Systemic Engineering Remediation:
                  </div>
                  <p className="p-2.5 bg-slate-950 rounded border border-slate-800 text-slate-300 font-sans text-xs leading-relaxed">
                    {rc.systemic_remediation}
                  </p>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* TAB 3: CVD DISCLOSURE DASHBOARD */}
      {activeTab === 'DISCLOSURES' && (
        <div className="space-y-4">
          {/* CVD Summary Metrics */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 font-mono text-xs">
            <div className="p-3.5 bg-slate-900/80 border border-slate-800 rounded-lg">
              <div className="text-[10px] text-slate-400 uppercase font-semibold">Total Disclosures</div>
              <div className="text-xl font-bold text-slate-100 mt-1">{disclosures?.total_submissions || 0}</div>
              <div className="text-[10px] text-slate-500 mt-0.5">12-state CVD records</div>
            </div>
            <div className="p-3.5 bg-slate-900/80 border border-slate-800 rounded-lg">
              <div className="text-[10px] text-slate-400 uppercase font-semibold">Acknowledgement Rate</div>
              <div className="text-xl font-bold text-cyan-400 mt-1">{disclosures?.acknowledgement_rate_pct || 0}%</div>
              <div className="text-[10px] text-slate-500 mt-0.5">Confirmed reception</div>
            </div>
            <div className="p-3.5 bg-slate-900/80 border border-slate-800 rounded-lg">
              <div className="text-[10px] text-slate-400 uppercase font-semibold">Resolution Rate</div>
              <div className="text-xl font-bold text-emerald-400 mt-1">{disclosures?.resolution_rate_pct || 0}%</div>
              <div className="text-[10px] text-slate-500 mt-0.5">Remediation verified</div>
            </div>
            <div className="p-3.5 bg-slate-900/80 border border-slate-800 rounded-lg">
              <div className="text-[10px] text-slate-400 uppercase font-semibold">Overdue Responses</div>
              <div className="text-xl font-bold text-red-400 mt-1">{disclosures?.overdue_reminders || 0}</div>
              <div className="text-[10px] text-slate-500 mt-0.5">SLA follow-up elapsed</div>
            </div>
          </div>

          {/* Submissions List */}
          {disclosures?.submissions?.length === 0 ? (
            <div className="p-8 text-center bg-slate-900/40 border border-slate-800 rounded-lg text-slate-400 font-mono text-xs">
              No vulnerability disclosures currently recorded.
            </div>
          ) : (
            <div className="space-y-2.5 font-mono text-xs">
              {disclosures?.submissions?.map((sub) => (
                <div
                  key={sub.id}
                  className="p-4 bg-slate-900/80 border border-slate-800 rounded-lg flex flex-wrap items-center justify-between gap-3"
                >
                  <div className="space-y-1">
                    <div className="flex items-center space-x-2">
                      <span className="font-bold text-cyan-300">{sub.reference_code}</span>
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-800 text-slate-200 border border-slate-700">
                        {sub.status}
                      </span>
                      {sub.is_overdue && (
                        <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-red-500/20 text-red-400 border border-red-500/40">
                          {sub.days_overdue}d Overdue
                        </span>
                      )}
                    </div>
                    <div className="text-slate-400 flex items-center space-x-2">
                      <span className="font-semibold text-slate-200">{sub.target_domain}</span>
                      <span>&bull;</span>
                      <span>To: {sub.destination}</span>
                    </div>
                  </div>

                  <div className="flex items-center space-x-2">
                    <button
                      onClick={() => openStageModal(sub)}
                      className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold rounded transition-colors text-xs"
                    >
                      Update CVD Stage
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* MODAL: RELATED & CORRELATED FINDINGS */}
      {relatedModalOpen && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-lg max-w-2xl w-full p-5 space-y-4 font-mono text-xs max-h-[85vh] overflow-y-auto">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="font-bold text-slate-100 text-sm flex items-center space-x-2">
                <Layers className="w-4 h-4 text-cyan-400" />
                <span>Correlated Findings Discovery</span>
              </h3>
              <button
                onClick={() => setRelatedModalOpen(false)}
                className="text-slate-400 hover:text-slate-200"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {loadingRelated ? (
              <LoadingSpinner message="Querying cross-engine finding correlations..." />
            ) : relatedData ? (
              <div className="space-y-4">
                <div>
                  <div className="text-[10px] text-slate-400 uppercase font-semibold mb-1">
                    Same-Host Findings ({relatedData.same_host_findings?.length || 0})
                  </div>
                  <div className="space-y-1.5">
                    {relatedData.same_host_findings?.map((f) => (
                      <div
                        key={f.id}
                        className="p-2.5 bg-slate-950 rounded border border-slate-800 flex justify-between items-center"
                      >
                        <div>
                          <div className="font-semibold text-slate-200 font-sans">{f.title}</div>
                          <div className="text-[10px] text-slate-500">
                            {f.audit_type} &bull; {f.severity}
                          </div>
                        </div>
                        <span className="text-[10px] text-cyan-400">{f.status}</span>
                      </div>
                    ))}
                  </div>
                </div>

                <div>
                  <div className="text-[10px] text-slate-400 uppercase font-semibold mb-1">
                    Systemic Cross-Engine Clusters ({relatedData.systemic_clusters?.length || 0})
                  </div>
                  <div className="space-y-1.5">
                    {relatedData.systemic_clusters?.map((sc, i) => (
                      <div
                        key={i}
                        className="p-2.5 bg-slate-950 rounded border border-slate-800 flex justify-between items-center"
                      >
                        <div>
                          <div className="font-semibold text-purple-300 font-sans">{sc.title}</div>
                          <div className="text-[10px] text-slate-400">{sc.target_domain}</div>
                        </div>
                        <span className="text-[10px] text-slate-400">{sc.root_cause}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            ) : null}
          </div>
        </div>
      )}

      {/* MODAL: SUPPRESS FALSE POSITIVE */}
      {fpModalOpen && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-lg max-w-md w-full p-5 space-y-4 font-mono text-xs">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="font-bold text-slate-100 text-sm flex items-center space-x-2 text-red-400">
                <AlertTriangle className="w-4 h-4" />
                <span>Suppress False Positive</span>
              </h3>
              <button
                onClick={() => setFpModalOpen(false)}
                className="text-slate-400 hover:text-slate-200"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-3">
              <div>
                <span className="text-slate-400 block mb-1">Finding:</span>
                <p className="p-2 bg-slate-950 rounded border border-slate-800 text-slate-200 font-sans">
                  {selectedFindingForFp?.title}
                </p>
              </div>

              <div>
                <label className="text-slate-400 block mb-1">Suppression Reason:</label>
                <select
                  value={fpReason}
                  onChange={(e) => setFpReason(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 text-slate-200 rounded p-2 text-xs"
                >
                  <option value="WAF or bot protection artifact">WAF or bot protection artifact</option>
                  <option value="CDN default header reflection">CDN default header reflection</option>
                  <option value="Third-party embedded widget iframe">Third-party embedded widget iframe</option>
                  <option value="Intentional public endpoint behavior">Intentional public endpoint behavior</option>
                  <option value="Manually verified benign behavior">Manually verified benign behavior</option>
                </select>
              </div>

              <div>
                <label className="text-slate-400 block mb-1">Audit Notes / Evidence:</label>
                <textarea
                  value={fpNotes}
                  onChange={(e) => setFpNotes(e.target.value)}
                  placeholder="Explain why this finding is non-exploitable or expected..."
                  rows={3}
                  className="w-full bg-slate-950 border border-slate-800 text-slate-200 rounded p-2 text-xs"
                />
              </div>
            </div>

            <div className="flex justify-end space-x-2 pt-2 border-t border-slate-800">
              <button
                onClick={() => setFpModalOpen(false)}
                className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded"
              >
                Cancel
              </button>
              <button
                onClick={handleConfirmSuppress}
                disabled={suppressing}
                className="px-3 py-1.5 bg-red-600 hover:bg-red-500 text-slate-950 font-bold rounded disabled:opacity-50"
              >
                {suppressing ? 'Suppressing...' : 'Confirm Suppression'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL: ADVANCE CVD DISCLOSURE STAGE */}
      {stageModalOpen && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-lg max-w-md w-full p-5 space-y-4 font-mono text-xs">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="font-bold text-slate-100 text-sm flex items-center space-x-2 text-cyan-400">
                <Send className="w-4 h-4" />
                <span>Advance CVD Disclosure Stage</span>
              </h3>
              <button
                onClick={() => setStageModalOpen(false)}
                className="text-slate-400 hover:text-slate-200"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-3">
              <div>
                <span className="text-slate-400 block mb-1">Current State:</span>
                <span className="font-bold text-slate-200">{selectedSubmission?.status}</span>
              </div>

              <div>
                <label className="text-slate-400 block mb-1">Target CVD Stage:</label>
                <select
                  value={targetStage}
                  onChange={(e) => setTargetStage(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 text-slate-200 rounded p-2 text-xs"
                >
                  <option value="AWAITING_APPROVAL">AWAITING_APPROVAL</option>
                  <option value="APPROVED">APPROVED (Ready for dispatch)</option>
                  <option value="SUBMITTED_MANUAL">SUBMITTED_MANUAL (Dispatched)</option>
                  <option value="ACKNOWLEDGED">ACKNOWLEDGED (Security team replied)</option>
                  <option value="UNDER_INVESTIGATION">UNDER_INVESTIGATION (Triaged)</option>
                  <option value="ACCEPTED">ACCEPTED (Confirmed valid)</option>
                  <option value="IN_REMEDIATION">IN_REMEDIATION (Patch in progress)</option>
                  <option value="FIXED">FIXED (Remediation deployed)</option>
                  <option value="RETESTED">RETESTED (Re-audit passing)</option>
                  <option value="CLOSED">CLOSED (Resolved)</option>
                  <option value="REJECTED">REJECTED (Declined)</option>
                </select>
              </div>

              <div>
                <label className="text-slate-400 block mb-1">Transition Notes:</label>
                <textarea
                  value={stageNotes}
                  onChange={(e) => setStageNotes(e.target.value)}
                  placeholder="Record response tickets, operator observations, or patch confirmation..."
                  rows={2}
                  className="w-full bg-slate-950 border border-slate-800 text-slate-200 rounded p-2 text-xs"
                />
              </div>

              {['APPROVED', 'SUBMITTED_MANUAL'].includes(targetStage) && (
                <div className="p-2.5 bg-amber-950/40 border border-amber-800/60 rounded space-y-2">
                  <div className="text-[11px] text-amber-300 font-semibold flex items-center space-x-1.5">
                    <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                    <span>Mandatory Human Operator Approval</span>
                  </div>
                  <label className="flex items-center space-x-2 text-[11px] text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={manualApproval}
                      onChange={(e) => setManualApproval(e.target.checked)}
                      className="rounded border-slate-700 bg-slate-950 text-cyan-500"
                    />
                    <span>I confirm manual authorization and ethical review of this disclosure.</span>
                  </label>
                </div>
              )}
            </div>

            <div className="flex justify-end space-x-2 pt-2 border-t border-slate-800">
              <button
                onClick={() => setStageModalOpen(false)}
                className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded"
              >
                Cancel
              </button>
              <button
                onClick={handleConfirmStageUpdate}
                disabled={updatingStage}
                className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold rounded disabled:opacity-50"
              >
                {updatingStage ? 'Saving...' : 'Update Stage'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
