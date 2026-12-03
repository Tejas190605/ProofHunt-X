import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import {
  Send,
  Award,
  MessageSquare,
  Plus,
  DollarSign,
  Clock,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  ExternalLink,
  Calendar,
  Filter,
  Search,
  Check,
  Copy,
  ChevronDown,
  ChevronUp,
  FileText,
  Shield,
  Trash2,
  Mail,
  Contact2,
  Layers,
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
  ConfirmationModal,
  MetricCard,
} from '../components/common';

export function SubmissionTrackerPage() {
  const [submissions, setSubmissions] = useState([]);
  const [targets, setTargets] = useState([]);
  const [metrics, setMetrics] = useState(null);
  const [loading, setLoading] = useState(true);

  // Filters
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [searchQuery, setSearchQuery] = useState('');

  // Modals state
  const [isCreateModalOpen, setIsCreateModalOpen] = useState(false);
  const [isResponseModalOpen, setIsResponseModalOpen] = useState(false);
  const [isRewardModalOpen, setIsRewardModalOpen] = useState(false);
  const [activeSubmissionId, setActiveSubmissionId] = useState(null);
  const [copiedId, setCopiedId] = useState(null);
  const [expandedResponses, setExpandedResponses] = useState({});

  // Delete modal state
  const [deleteModalOpen, setDeleteModalOpen] = useState(false);
  const [submissionToDelete, setSubmissionToDelete] = useState(null);

  // New Submission Form
  const [newSub, setNewSub] = useState({
    target_id: '',
    finding_id: '',
    report_id: '',
    reference_code: '',
    destination: '',
    submission_method: 'EMAIL',
    program_reference: '',
    status: 'DRAFT',
    proposal_type: 'SECURITY_DISCLOSURE',
    manual_approval_by: 'Local Operator',
    proposed_amount: 0,
    currency: 'INR',
    notes: '',
  });

  // Response Form
  const [newResponse, setNewResponse] = useState({
    responder_name: 'Security Team / Triage',
    response_date: new Date().toISOString().slice(0, 16),
    message: '',
    status_update: 'ACKNOWLEDGED',
  });

  // Reward Form
  const [newReward, setNewReward] = useState({
    reward_type: 'BOUNTY_CASH',
    monetary_amount: 0,
    currency: 'USD',
    payment_status: 'CONFIRMED',
    is_confirmed: true,
    swag_details: '',
    hall_of_fame_url: '',
    recognition_details: '',
  });

  useEffect(() => {
    loadData();
  }, [statusFilter, searchQuery]);

  const loadData = async () => {
    setLoading(true);
    try {
      const params = { page: 1, page_size: 50 };
      if (statusFilter !== 'ALL') params.status = statusFilter;
      if (searchQuery) params.search = searchQuery;

      const [subData, tData, metData] = await Promise.all([
        api.getSubmissions(params),
        api.getTargets({ page: 1, page_size: 100 }),
        api.getSubmissionDashboard().catch(() => null),
      ]);
      setSubmissions(subData?.items || []);
      const tItems = tData?.items || [];
      setTargets(tItems);
      setMetrics(metData);
      if (tItems.length > 0 && !newSub.target_id) {
        setNewSub((prev) => ({ ...prev, target_id: tItems[0].id }));
      }
    } catch (err) {
      console.error('Failed to load submissions:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleCreateSubmission = async (e) => {
    e.preventDefault();
    try {
      await api.createSubmission(newSub);
      setIsCreateModalOpen(false);
      await loadData();
    } catch (err) {
      alert(`Submission error: ${err.message}`);
    }
  };

  const handleLogResponse = async (e) => {
    e.preventDefault();
    if (!activeSubmissionId) return;
    try {
      await api.addSubmissionResponse(activeSubmissionId, newResponse);
      setIsResponseModalOpen(false);
      await loadData();
    } catch (err) {
      alert(`Response logging error: ${err.message}`);
    }
  };

  const handleRecordReward = async (e) => {
    e.preventDefault();
    if (!activeSubmissionId) return;
    try {
      await api.recordReward(activeSubmissionId, {
        reward_type: newReward.reward_type,
        monetary_amount: parseFloat(newReward.monetary_amount) || 0.0,
        currency: newReward.currency.trim().toUpperCase(),
        payment_status: newReward.payment_status,
        is_confirmed: newReward.is_confirmed,
        swag_details: newReward.swag_details.trim() || null,
        hall_of_fame_url: newReward.hall_of_fame_url.trim() || null,
        recognition_details: newReward.recognition_details.trim() || null,
      });
      setIsRewardModalOpen(false);
      await loadData();
    } catch (err) {
      alert(`Reward recording error: ${err.message}`);
    }
  };

  const confirmDelete = (sub, e) => {
    e.stopPropagation();
    setSubmissionToDelete(sub);
    setDeleteModalOpen(true);
  };

  const executeDelete = async () => {
    if (!submissionToDelete) return;
    try {
      await api.deleteSubmission(submissionToDelete.id);
      setSubmissions((prev) => prev.filter((s) => s.id !== submissionToDelete.id));
      setDeleteModalOpen(false);
      setSubmissionToDelete(null);
    } catch (err) {
      alert(`Delete error: ${err.message}`);
    }
  };

  const toggleResponses = (id) => {
    setExpandedResponses((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  if (loading && submissions.length === 0) {
    return <LoadingSpinner message="Querying disclosure tracking ledger..." />;
  }

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <PageHeader
        title="Disclosures & Submissions"
        subtitle="Track ISO/IEC 29147 coordinated disclosure lifecycle, vendor responses, triage status, and confirmed rewards."
        badge={`${submissions.length} Tracked`}
        breadcrumbs={[{ label: 'Disclosures' }]}
        actions={
          <PrimaryAction
            label="Record Submission"
            icon={Plus}
            onClick={() => setIsCreateModalOpen(true)}
            disabled={targets.length === 0}
          />
        }
      />

      {/* Disclosures Sub-Tabs */}
      <div className="flex border-b border-slate-800 space-x-1 text-xs font-medium">
        <Link
          to="/submissions"
          className="px-4 py-2.5 border-b-2 border-cyan-400 text-cyan-300 font-semibold transition-colors"
        >
          Submissions Tracker
        </Link>
        <Link
          to="/contacts"
          className="px-4 py-2.5 border-b-2 border-transparent text-slate-400 hover:text-slate-200 transition-colors"
        >
          Security Contacts
        </Link>
        <Link
          to="/engagements"
          className="px-4 py-2.5 border-b-2 border-transparent text-slate-400 hover:text-slate-200 transition-colors"
        >
          External Engagements
        </Link>
      </div>

      {/* Guided Instruction */}
      <GuidedInstruction
        title="Responsible Disclosure Principles (Where, How & When)"
        variant="tip"
      >
        ProofHunt X enforces human-controlled disclosure: (1) WHERE: Deliver reports strictly to official security contacts or portals cataloged in Security Contacts. (2) HOW: Provide your compiled ISO/IEC 29147 dossier with SHA-256 evidence. (3) WHEN: Only submit after findings are human-verified, granting a standard 90-day safe harbor window for remediation.
      </GuidedInstruction>

      {/* 4 Metric Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Total Disclosures"
          value={metrics?.total_submitted || submissions.length}
          subtext="Tracked submissions"
          icon={Send}
          color="cyan"
        />
        <MetricCard
          title="Vendor Responses"
          value={metrics?.total_responses || 0}
          subtext="Communications logged"
          icon={MessageSquare}
          color="indigo"
        />
        <MetricCard
          title="Resolved Vulnerabilities"
          value={metrics?.resolved_count || 0}
          subtext="Patched by organizations"
          icon={CheckCircle2}
          color="emerald"
        />
        <MetricCard
          title="Verified Financial Ledger"
          value={`$${metrics?.total_bounty_usd || 0}`}
          subtext={`₹${metrics?.total_bounty_inr || 0} INR confirmed`}
          icon={DollarSign}
          color="emerald"
        />
      </div>

      {/* Filter Bar */}
      <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-4 shadow-sm flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex items-center space-x-2">
          {['ALL', 'DRAFT', 'SUBMITTED', 'ACKNOWLEDGED', 'RESOLVED'].map((st) => (
            <button
              key={st}
              type="button"
              onClick={() => setStatusFilter(st)}
              className={`px-3 py-1.5 rounded-lg font-medium transition-colors ${
                statusFilter === st
                  ? 'bg-cyan-600 text-slate-950 font-bold'
                  : 'bg-slate-950 text-slate-400 hover:text-slate-200 border border-slate-800'
              }`}
            >
              {st}
            </button>
          ))}
        </div>

        <div className="relative">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            type="text"
            placeholder="Search destination, notes, ref..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="pl-9 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500/50 text-xs"
          />
        </div>
      </div>

      {/* Submissions List */}
      {submissions.length === 0 ? (
        <EmptyState
          title="No disclosures tracked yet"
          description="Log an ethical disclosure submission to begin tracking response timelines and resolutions."
          actionLabel="Record Submission"
          onAction={() => setIsCreateModalOpen(true)}
          icon={Send}
        />
      ) : (
        <div className="space-y-4">
          {submissions.map((sub) => (
            <div
              key={sub.id}
              className="p-5 bg-slate-900/90 border border-slate-800/90 rounded-2xl space-y-4 shadow-sm"
            >
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-3">
                <div className="flex items-center space-x-3">
                  <StatusIndicator status={sub.status} />
                  <span className="font-semibold text-slate-100 text-sm">
                    {sub.target?.name || 'Target Scope'}
                  </span>
                  <span className="text-xs text-slate-400 font-mono">
                    Ref: {sub.reference_code || `SUB-${sub.id.slice(0, 8)}`}
                  </span>
                </div>

                <div className="flex items-center space-x-2">
                  <button
                    type="button"
                    onClick={() => {
                      setActiveSubmissionId(sub.id);
                      setIsResponseModalOpen(true);
                    }}
                    className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 text-xs font-medium transition-colors"
                  >
                    Log Response
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setActiveSubmissionId(sub.id);
                      setIsRewardModalOpen(true);
                    }}
                    className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-amber-300 border border-slate-700 text-xs font-medium transition-colors"
                  >
                    Record Reward
                  </button>
                  <button
                    type="button"
                    onClick={(e) => confirmDelete(sub, e)}
                    className="p-1.5 text-slate-500 hover:text-rose-400 transition-colors"
                    title="Delete record"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                <div>
                  <span className="text-slate-400 block mb-0.5">Destination & Method:</span>
                  <span className="text-slate-200 font-mono font-medium">
                    {sub.submission_method} • {sub.destination || 'Direct VDP'}
                  </span>
                </div>
                <div>
                  <span className="text-slate-400 block mb-0.5">Submitted By:</span>
                  <span className="text-slate-200">{sub.manual_approval_by || 'Local Operator'}</span>
                </div>
                <div>
                  <span className="text-slate-400 block mb-0.5">Submission Date:</span>
                  <span className="text-slate-200 font-mono">
                    {sub.created_at ? new Date(sub.created_at).toLocaleDateString() : 'Recent'}
                  </span>
                </div>
              </div>

              {sub.notes && (
                <p className="text-xs text-slate-300 bg-slate-950 p-3 rounded-xl border border-slate-800 leading-relaxed font-sans">
                  {sub.notes}
                </p>
              )}

              {/* Vendor Communication History Accordion */}
              {sub.responses && sub.responses.length > 0 && (
                <div className="pt-2 border-t border-slate-800/80">
                  <button
                    type="button"
                    onClick={() => toggleResponses(sub.id)}
                    className="flex items-center space-x-1.5 text-xs text-cyan-400 hover:text-cyan-300 font-medium"
                  >
                    <MessageSquare className="w-3.5 h-3.5" />
                    <span>Vendor Communication History ({sub.responses.length})</span>
                    {expandedResponses[sub.id] ? (
                      <ChevronUp className="w-3.5 h-3.5" />
                    ) : (
                      <ChevronDown className="w-3.5 h-3.5" />
                    )}
                  </button>

                  {expandedResponses[sub.id] && (
                    <div className="space-y-2 mt-3 pl-2 border-l-2 border-slate-800">
                      {sub.responses.map((resp) => (
                        <div
                          key={resp.id}
                          className="p-3 bg-slate-950 border border-slate-800 rounded-xl space-y-1 text-xs"
                        >
                          <div className="flex items-center justify-between">
                            <span className="font-semibold text-slate-200">{resp.responder_name}</span>
                            <span className="text-[11px] text-slate-400 font-mono">
                              {resp.response_date ? new Date(resp.response_date).toLocaleDateString() : ''}
                            </span>
                          </div>
                          <p className="text-slate-300 leading-relaxed font-sans">{resp.message}</p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {/* Record Submission Modal */}
      <Modal
        isOpen={isCreateModalOpen}
        onClose={() => setIsCreateModalOpen(false)}
        title="Record Coordinated Vulnerability Disclosure"
      >
        <form onSubmit={handleCreateSubmission} className="space-y-4 text-xs font-sans">
          <div>
            <label className="block text-slate-300 mb-1 font-medium">Target Scope</label>
            <select
              value={newSub.target_id}
              onChange={(e) => setNewSub({ ...newSub, target_id: e.target.value })}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
            >
              {targets.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name} ({t.domain})
                </option>
              ))}
            </select>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-slate-300 mb-1 font-medium">Submission Method</label>
              <select
                value={newSub.submission_method}
                onChange={(e) => setNewSub({ ...newSub, submission_method: e.target.value })}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
              >
                <option value="EMAIL">Email (security@)</option>
                <option value="HACKERONE">HackerOne Portal</option>
                <option value="BUGCROWD">Bugcrowd Portal</option>
                <option value="DIRECT_PORTAL">Direct Vendor Form</option>
              </select>
            </div>
            <div>
              <label className="block text-slate-300 mb-1 font-medium">Destination Address / URL</label>
              <input
                type="text"
                placeholder="security@target.com"
                value={newSub.destination}
                onChange={(e) => setNewSub({ ...newSub, destination: e.target.value })}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
              />
            </div>
          </div>

          <div>
            <label className="block text-slate-300 mb-1 font-medium">Operator Sign-Off</label>
            <input
              type="text"
              value={newSub.manual_approval_by}
              onChange={(e) => setNewSub({ ...newSub, manual_approval_by: e.target.value })}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
            />
          </div>

          <div>
            <label className="block text-slate-300 mb-1 font-medium">Submission Notes & References</label>
            <textarea
              rows="3"
              value={newSub.notes}
              onChange={(e) => setNewSub({ ...newSub, notes: e.target.value })}
              placeholder="Portal ticket number, PGP key footprint, or acknowledgment SLA..."
              className="w-full p-3 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
            />
          </div>

          <div className="flex justify-end space-x-3 pt-3 border-t border-slate-800">
            <SecondaryAction
              label="Cancel"
              onClick={() => setIsCreateModalOpen(false)}
            />
            <PrimaryAction
              label="Record Submission"
              type="submit"
            />
          </div>
        </form>
      </Modal>

      {/* Log Response Modal */}
      <Modal
        isOpen={isResponseModalOpen}
        onClose={() => setIsResponseModalOpen(false)}
        title="Log Vendor / Triage Response"
      >
        <form onSubmit={handleLogResponse} className="space-y-4 text-xs font-sans">
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-slate-300 mb-1 font-medium">Responder Name / Team</label>
              <input
                type="text"
                value={newResponse.responder_name}
                onChange={(e) => setNewResponse({ ...newResponse, responder_name: e.target.value })}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
              />
            </div>
            <div>
              <label className="block text-slate-300 mb-1 font-medium">Updated Status</label>
              <select
                value={newResponse.status_update}
                onChange={(e) => setNewResponse({ ...newResponse, status_update: e.target.value })}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
              >
                <option value="ACKNOWLEDGED">ACKNOWLEDGED</option>
                <option value="UNDER_REVIEW">UNDER_REVIEW</option>
                <option value="ACCEPTED">ACCEPTED (Triaged)</option>
                <option value="RESOLVED">RESOLVED (Patched)</option>
                <option value="REJECTED">REJECTED</option>
                <option value="DUPLICATE">DUPLICATE</option>
              </select>
            </div>
          </div>

          <div>
            <label className="block text-slate-300 mb-1 font-medium">Response Message / Notes</label>
            <textarea
              rows="3"
              required
              value={newResponse.message}
              onChange={(e) => setNewResponse({ ...newResponse, message: e.target.value })}
              placeholder="Summary of vendor acknowledgment, fix timeline, or bounty offer..."
              className="w-full p-3 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
            />
          </div>

          <div className="flex justify-end space-x-3 pt-3 border-t border-slate-800">
            <SecondaryAction
              label="Cancel"
              onClick={() => setIsResponseModalOpen(false)}
            />
            <PrimaryAction
              label="Log Response"
              type="submit"
            />
          </div>
        </form>
      </Modal>

      {/* Record Reward Modal */}
      <Modal
        isOpen={isRewardModalOpen}
        onClose={() => setIsRewardModalOpen(false)}
        title="Record Legitimate Bounty / Recognition"
      >
        <form onSubmit={handleRecordReward} className="space-y-4 text-xs font-sans">
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-slate-300 mb-1 font-medium">Reward Type</label>
              <select
                value={newReward.reward_type}
                onChange={(e) => setNewReward({ ...newReward, reward_type: e.target.value })}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
              >
                <option value="BOUNTY_CASH">Monetary Bounty ($ / ₹)</option>
                <option value="SWAG">Swag / Merchandise</option>
                <option value="HALL_OF_FAME">Public Hall of Fame</option>
                <option value="ACKNOWLEDGEMENT">Written Letter of Appreciation</option>
              </select>
            </div>
            <div>
              <label className="block text-slate-300 mb-1 font-medium">Amount & Currency</label>
              <div className="flex space-x-2">
                <input
                  type="number"
                  min="0"
                  step="0.01"
                  value={newReward.monetary_amount}
                  onChange={(e) => setNewReward({ ...newReward, monetary_amount: e.target.value })}
                  className="w-2/3 px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
                />
                <select
                  value={newReward.currency}
                  onChange={(e) => setNewReward({ ...newReward, currency: e.target.value })}
                  className="w-1/3 px-2 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 font-mono"
                >
                  <option value="USD">USD ($)</option>
                  <option value="INR">INR (₹)</option>
                  <option value="EUR">EUR (€)</option>
                </select>
              </div>
            </div>
          </div>

          <div>
            <label className="block text-slate-300 mb-1 font-medium">Hall of Fame URL or Swag Details</label>
            <input
              type="text"
              placeholder="https://company.com/security/hall-of-fame or T-shirt"
              value={newReward.hall_of_fame_url || newReward.swag_details}
              onChange={(e) =>
                setNewReward({
                  ...newReward,
                  hall_of_fame_url: e.target.value,
                  swag_details: e.target.value,
                })
              }
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
            />
          </div>

          <div className="flex justify-end space-x-3 pt-3 border-t border-slate-800">
            <SecondaryAction
              label="Cancel"
              onClick={() => setIsRewardModalOpen(false)}
            />
            <PrimaryAction
              label="Record Reward"
              type="submit"
            />
          </div>
        </form>
      </Modal>

      {/* Delete Confirmation Modal */}
      <ConfirmationModal
        isOpen={deleteModalOpen}
        onClose={() => setDeleteModalOpen(false)}
        onConfirm={executeDelete}
        title="Delete Tracked Submission"
        message="Are you sure you want to delete this tracked submission record? Communication logs will be archived."
        confirmLabel="Delete Submission"
        isDanger={true}
      />
    </div>
  );
}
