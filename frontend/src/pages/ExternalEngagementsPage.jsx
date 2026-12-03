import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ShieldCheck,
  Globe,
  Database,
  CheckCircle2,
  AlertTriangle,
  HardDriveDownload,
  RefreshCw,
  Lock,
  Play,
  FileText,
  DollarSign,
  Clock,
  ExternalLink,
  ChevronRight,
  X,
  FileCheck2,
  Briefcase,
} from 'lucide-react';
import { api } from '../services/api';
import { PageHeader, PrimaryAction, SecondaryAction, GuidedInstruction } from '../components/common';

export function ExternalEngagementsPage() {
  const [analytics, setAnalytics] = useState(null);
  const [programs, setPrograms] = useState([]);
  const [pilots, setPilots] = useState([]);
  const [retests, setRetests] = useState([]);
  const [backupsData, setBackupsData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [statusMsg, setStatusMsg] = useState('');

  // Activation modal state
  const [selectedDossier, setSelectedDossier] = useState(null);
  const [checklistMeta, setChecklistMeta] = useState(null);
  const [checklistState, setChecklistState] = useState({});
  const [operatorName, setOperatorName] = useState('Lead Security Auditor');
  const [targetAsset, setTargetAsset] = useState('');
  const [activationNotes, setActivationNotes] = useState('');
  const [submittingActivation, setSubmittingActivation] = useState(false);

  // Commercial Proposal generator state
  const [showProposalModal, setShowProposalModal] = useState(false);
  const [proposalTargetId, setProposalTargetId] = useState('');
  const [proposalCurrency, setProposalCurrency] = useState('INR');
  const [proposalRate, setProposalRate] = useState('');
  const [proposalResult, setProposalResult] = useState(null);
  const [generatingProposal, setGeneratingProposal] = useState(false);

  const loadData = async () => {
    setLoading(true);
    try {
      const [aRes, pRes, eRes, bRes, rRes] = await Promise.all([
        api.getExternalAnalytics(),
        api.getProgramDossiers(),
        api.getExternalPilots(),
        api.getEngagementBackups(),
        api.getRetestRecords().catch(() => ({ data: [] })),
      ]);
      setAnalytics(aRes?.data || null);
      setPrograms(pRes?.data || []);
      setPilots(eRes?.data || []);
      setBackupsData(bRes?.data || null);
      setRetests(rRes?.data || []);
    } catch (err) {
      setStatusMsg(`Load error: ${err.message}`);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleOpenActivationModal = async (dossier) => {
    setSelectedDossier(dossier);
    setTargetAsset(dossier.activated_asset || dossier.official_domain || '');
    try {
      const res = await api.getActivationChecklist(dossier.dossier_id);
      const meta = res?.data || {};
      setChecklistMeta(meta);
      const initial = {};
      (meta.activation_criteria || []).forEach((c) => {
        initial[c.key] = meta.existing_activation ? !!meta.existing_activation[c.key] : false;
      });
      setChecklistState(initial);
    } catch (err) {
      setStatusMsg(`Failed to load activation checklist: ${err.message}`);
    }
  };

  const handleToggleCheck = (key) => {
    setChecklistState((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const handleActivateSubmit = async () => {
    if (!selectedDossier) return;
    setSubmittingActivation(true);
    try {
      await api.activateProgram(selectedDossier.dossier_id, {
        operator_name: operatorName,
        target_asset: targetAsset,
        checklist_data: checklistState,
        notes: activationNotes,
      });
      setStatusMsg(`Program ${selectedDossier.organization_name} activated for asset ${targetAsset}!`);
      setSelectedDossier(null);
      await loadData();
    } catch (err) {
      setStatusMsg(`Activation error: ${err.message}`);
    } finally {
      setSubmittingActivation(false);
    }
  };

  const handleVerifyRestore = async (backupId) => {
    try {
      const res = await api.verifyBackupRestore(backupId);
      setStatusMsg(
        res?.data?.restore_verified
          ? `Backup ${backupId.slice(0, 8)} restore verified (SHA-256 & integrity OK)`
          : `Backup verification check completed with warnings`
      );
      await loadData();
    } catch (err) {
      setStatusMsg(`Verify error: ${err.message}`);
    }
  };

  const handleRevalidatePolicy = async (dossierId, domain) => {
    try {
      const res = await api.revalidateProgramPolicy(dossierId, { operator_actor: operatorName });
      const changed = res?.data?.policy_change_detected;
      setStatusMsg(
        changed
          ? `Policy altered for ${domain}! Permissions downgraded to ${res?.data?.new_status}.`
          : `Policy revalidated for ${domain}: SHA-256 matches stored baseline.`
      );
      await loadData();
    } catch (err) {
      setStatusMsg(`Policy revalidation error: ${err.message}`);
    }
  };

  const handleExportDossier = async (findingId = null) => {
    try {
      const res = await api.generateDossierPackage({ finding_id: findingId, operator_actor: operatorName });
      setStatusMsg(`Evidence Dossier created: ${res?.data?.filename} (${res?.data?.file_size_bytes} bytes, SHA-256: ${res?.data?.dossier_sha256?.slice(0, 16)}...)`);
    } catch (err) {
      setStatusMsg(`Dossier export error: ${err.message}`);
    }
  };

  const handleGenerateProposal = async () => {
    if (!proposalTargetId) return;
    setGeneratingProposal(true);
    try {
      const res = await api.generateCommercialProposal(
        proposalTargetId,
        proposalCurrency,
        proposalRate ? parseFloat(proposalRate) : null
      );
      setProposalResult(res?.data || null);
    } catch (err) {
      setStatusMsg(`Proposal generation error: ${err.message}`);
    } finally {
      setGeneratingProposal(false);
    }
  };

  const m = analytics?.external_operational_metrics || {};
  const privAudit = backupsData?.security_privacy_audit || {};

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <PageHeader
        title="External Engagements & Research Activation"
        subtitle="10-point authorization gates, authorized research pilot activations, and empirical remediation retests."
        breadcrumbs={[
          { label: 'Disclosures', href: '/submissions' },
          { label: 'External Engagements' },
        ]}
        actions={
          <div className="flex items-center space-x-2">
            <SecondaryAction
              label="Quality Proposal"
              icon={Briefcase}
              onClick={() => setShowProposalModal(true)}
            />
            <SecondaryAction
              label="Refresh"
              icon={RefreshCw}
              onClick={loadData}
              loading={loading}
            />
          </div>
        }
      />

      {/* Disclosures Sub-Tabs */}
      <div className="flex border-b border-slate-800 space-x-1 text-xs font-medium">
        <Link
          to="/submissions"
          className="px-4 py-2.5 border-b-2 border-transparent text-slate-400 hover:text-slate-200 transition-colors"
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
          className="px-4 py-2.5 border-b-2 border-cyan-400 text-cyan-300 font-semibold transition-colors"
        >
          External Engagements
        </Link>
      </div>

      {statusMsg && (
        <div className="px-4 py-2 rounded border border-cyan-500/30 bg-cyan-950/30 text-xs font-mono text-cyan-300 flex items-center justify-between">
          <span>{statusMsg}</span>
          <button onClick={() => setStatusMsg('')} className="text-slate-400 hover:text-white">
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Engagement Lifecycle Progress Bar */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3 font-mono">
        <div className="text-[11px] uppercase tracking-wider text-slate-400 mb-2 flex items-center space-x-1.5">
          <Clock className="w-3.5 h-3.5 text-cyan-400" />
          <span>Ethical Research & Disclosure Pipeline</span>
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-5 lg:grid-cols-10 gap-1.5 text-center text-[10px]">
          {[
            { label: '1. Discovery', done: true },
            { label: '2. Policy Verified', done: m.policies_verified > 0 },
            { label: '3. Scope Confirmed', done: m.assets_confirmed_in_scope > 0 },
            { label: '4. Active Auth Gate', done: m.authorized_active_engagements > 0 },
            { label: '5. Assessment Run', done: pilots.length > 0 },
            { label: '6. Cryptographic Proof', done: pilots.some((p) => p.evidence_sha256) },
            { label: '7. Report Compiled', done: (m.draft_reports_count || 0) > 0 },
            { label: '8. Manual Submission', done: (m.reports_submitted || 0) > 0 },
            { label: '9. Vendor Response', done: (m.reports_acknowledged || 0) > 0 },
            { label: '10. Recognition/Credit', done: (m.recognition_received || 0) > 0 },
          ].map((step, idx) => (
            <div
              key={idx}
              className={`p-1.5 rounded border ${
                step.done
                  ? 'bg-cyan-950/40 border-cyan-500/40 text-cyan-300 font-semibold'
                  : 'bg-slate-950/60 border-slate-800 text-slate-500'
              }`}
            >
              <div className="truncate">{step.label}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Operational Indicators */}
      <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-3 font-mono">
        <div className="bg-slate-900/80 border border-slate-800 rounded p-3">
          <span className="text-[10px] text-slate-400 uppercase block">Programs Researched</span>
          <span className="text-lg font-bold text-slate-100">{m.programs_researched ?? 0}</span>
        </div>
        <div className="bg-slate-900/80 border border-slate-800 rounded p-3">
          <span className="text-[10px] text-slate-400 uppercase block">Policies Verified</span>
          <span className="text-lg font-bold text-cyan-400">{m.policies_verified ?? 0}</span>
        </div>
        <div className="bg-slate-900/80 border border-slate-800 rounded p-3">
          <span className="text-[10px] text-slate-400 uppercase block">Active Authorized</span>
          <span className="text-lg font-bold text-emerald-400">{m.authorized_active_engagements ?? 0}</span>
        </div>
        <div className="bg-slate-900/80 border border-slate-800 rounded p-3">
          <span className="text-[10px] text-slate-400 uppercase block">Assessments Done</span>
          <span className="text-lg font-bold text-indigo-400">{m.completed_assessments ?? pilots.length}</span>
        </div>
        <div className="bg-slate-900/80 border border-slate-800 rounded p-3">
          <span className="text-[10px] text-slate-400 uppercase block">Submitted / Ack</span>
          <span className="text-lg font-bold text-slate-100">
            {m.reports_submitted ?? 0} / {m.reports_acknowledged ?? 0}
          </span>
        </div>
        <div className="bg-slate-900/80 border border-slate-800 rounded p-3">
          <span className="text-[10px] text-slate-400 uppercase block">Verified Rewards</span>
          <span className="text-lg font-bold text-amber-400">
            INR {m.confirmed_rewards_inr ?? 0} / ${m.confirmed_rewards_usd ?? 0}
          </span>
        </div>
        <div className="bg-slate-900/80 border border-slate-800 rounded p-3">
          <span className="text-[10px] text-slate-400 uppercase block">Verified Backups</span>
          <span className="text-lg font-bold text-emerald-400">
            {privAudit.restore_verified_backups ?? 0} / {privAudit.backup_records_count ?? 0}
          </span>
        </div>
      </div>

      {/* Program Authorization Dossiers & Activation Panel */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
          <span className="text-xs font-bold font-mono uppercase text-slate-200 flex items-center space-x-2">
            <ShieldCheck className="w-4 h-4 text-cyan-400" />
            <span>10-Point Program Authorization Dossiers ({programs.length})</span>
          </span>
          <span className="text-[11px] font-mono text-slate-400">Controlled Lab Excluded: Yes</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950/70 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="px-4 py-2">Organization</th>
                <th className="px-4 py-2">Platform</th>
                <th className="px-4 py-2">Auth Status</th>
                <th className="px-4 py-2">10-Pt Score</th>
                <th className="px-4 py-2">Active Testing</th>
                <th className="px-4 py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {programs.map((p) => (
                <tr key={p.dossier_id} className="hover:bg-slate-800/30">
                  <td className="px-4 py-2.5 text-slate-100 font-semibold">
                    <div>{p.organization_name}</div>
                    <div className="text-[10px] text-slate-500">{p.official_domain}</div>
                    {p.activated_asset && (
                      <span className="inline-block mt-0.5 px-1.5 py-0.2 rounded bg-cyan-950/60 border border-cyan-500/30 text-[9px] text-cyan-300">
                        Asset: {p.activated_asset}
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 text-slate-300">{p.platform}</td>
                  <td className="px-4 py-2.5">
                    <span
                      className={`px-2 py-0.5 rounded border text-[10px] ${
                        p.effective_status === 'ACTIVE_TESTING_PERMITTED'
                          ? 'bg-emerald-950/50 border-emerald-500/40 text-emerald-300'
                          : 'bg-slate-950 border-slate-700 text-cyan-300'
                      }`}
                    >
                      {p.effective_status}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 text-slate-200">{p.completed_points} / 10</td>
                  <td className="px-4 py-2.5">
                    {p.active_testing_permitted ? (
                      <span className="text-emerald-400 inline-flex items-center space-x-1">
                        <CheckCircle2 className="w-3.5 h-3.5" /> <span>Permitted</span>
                      </span>
                    ) : (
                      <span className="text-amber-400 inline-flex items-center space-x-1">
                        <AlertTriangle className="w-3.5 h-3.5" /> <span>Blocked (Gate 10)</span>
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 flex items-center space-x-2">
                    <button
                      onClick={() => handleRevalidatePolicy(p.dossier_id || p.id, p.official_domain)}
                      title="Revalidate policy hash and expiration"
                      className="px-2 py-1 rounded text-[10px] font-mono bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 flex items-center space-x-1"
                    >
                      <RefreshCw className="w-2.5 h-2.5" />
                      <span>Revalidate</span>
                    </button>
                    <button
                      onClick={() => handleOpenActivationModal(p)}
                      className={`px-2.5 py-1 rounded text-[11px] font-mono flex items-center space-x-1 ${
                        p.effective_status === 'ACTIVE_TESTING_PERMITTED'
                          ? 'bg-emerald-900/40 border border-emerald-500/40 text-emerald-300 hover:bg-emerald-800/40'
                          : 'bg-cyan-950/40 border border-cyan-500/40 text-cyan-300 hover:bg-cyan-900/40'
                      }`}
                    >
                      <Lock className="w-3 h-3" />
                      <span>{p.effective_status === 'ACTIVE_TESTING_PERMITTED' ? 'Review Gates' : 'Activate (10-Pt)'}</span>
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Recorded Pilot & Authorized Engagements */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
          <span className="text-xs font-bold font-mono uppercase text-slate-200 flex items-center space-x-2">
            <Database className="w-4 h-4 text-indigo-400" />
            <span>Authorized External Engagements ({pilots.length})</span>
          </span>
        </div>
        <div className="p-4 space-y-3">
          {pilots.map((pil) => (
            <div key={pil.id} className="p-3.5 rounded border border-slate-800 bg-slate-950/60 font-mono text-xs space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center space-x-2">
                  <span className="font-bold text-slate-100">{pil.engagement_code}</span>
                  <span className="text-slate-400">({pil.official_domain})</span>
                  {pil.authorized_asset && (
                    <span className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-[10px] text-cyan-300">
                      Target: {pil.authorized_asset}
                    </span>
                  )}
                </div>
                <div className="flex items-center space-x-2">
                  <span className="px-2 py-0.5 rounded bg-indigo-950/60 border border-indigo-500/30 text-indigo-300 text-[10px]">
                    {pil.engagement_mode}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-500/30 text-emerald-300 text-[10px]">
                    {pil.pilot_outcome}
                  </span>
                </div>
              </div>
              <p className="text-[11px] text-slate-300 leading-relaxed">{pil.summary}</p>
              {pil.closure_reason && (
                <div className="text-[10px] text-emerald-400">
                  <span className="text-slate-500">Closure Reason:</span> {pil.closure_reason}
                </div>
              )}
              <div className="text-[10px] text-slate-500 flex flex-wrap gap-4 pt-1 border-t border-slate-800/60">
                <span>Rate Limit: {pil.rate_limit_observed || '<= 1 req/sec'}</span>
                <span>Inspected: {pil.assets_inspected_count}</span>
                <span>Raw Obs: {pil.raw_observations_count}</span>
                <span>Reportable Vulns: {pil.reportable_vulnerabilities_count}</span>
                {pil.evidence_sha256 && (
                  <span className="text-cyan-400">
                    Evidence SHA-256: {pil.evidence_sha256.slice(0, 16)}...
                  </span>
                )}
              </div>
            </div>
          ))}
          {pilots.length === 0 && (
            <p className="text-xs font-mono text-slate-500">No external pilot assessments logged yet.</p>
          )}
        </div>
      </div>

      {/* Remediation Retesting & Verification Ledger (Workstream G) */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
          <span className="text-xs font-bold font-mono uppercase text-slate-200 flex items-center space-x-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
            <span>Remediation Retest Records ({retests.length})</span>
          </span>
          <span className="text-[11px] font-mono text-slate-400">
            Empirical before/after verification (Fixed / Partial / Unchanged / Regressed)
          </span>
        </div>
        <div className="p-4 space-y-3">
          {retests.map((r) => (
            <div key={r.id} className="p-3.5 rounded border border-slate-800 bg-slate-950/60 font-mono text-xs space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center space-x-2">
                  <span className="font-bold text-slate-100">{r.retest_code}</span>
                  <span className="text-slate-400">({r.target_domain})</span>
                  <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                    r.retest_outcome === 'FIXED'
                      ? 'bg-emerald-950 text-emerald-300 border border-emerald-500/40'
                      : r.retest_outcome === 'PARTIALLY_FIXED'
                      ? 'bg-amber-950 text-amber-300 border border-amber-500/40'
                      : 'bg-rose-950 text-rose-300 border border-rose-500/40'
                  }`}>
                    {r.retest_outcome}
                  </span>
                </div>
                <div className="flex items-center space-x-2">
                  <span className="text-[10px] text-slate-400">
                    HTTP: {r.http_status_before ?? 200} → {r.http_status_after ?? 200}
                  </span>
                  {r.human_signoff ? (
                    <span className="px-1.5 py-0.5 rounded bg-emerald-950/60 text-emerald-400 border border-emerald-500/30 text-[10px]">
                      ✓ Signed off by {r.signed_off_by}
                    </span>
                  ) : (
                    <span className="px-1.5 py-0.5 rounded bg-amber-950/60 text-amber-400 border border-amber-500/30 text-[10px]">
                      Pending Sign-off
                    </span>
                  )}
                </div>
              </div>
              <p className="text-[11px] text-slate-300">{r.response_diff_summary}</p>
              <div className="text-[10px] text-slate-500 flex justify-between items-center pt-1 border-t border-slate-800/60">
                <span>URL: {r.affected_url}</span>
                <button
                  onClick={() => handleExportDossier(r.finding_id)}
                  className="text-cyan-400 hover:text-cyan-300 underline"
                >
                  Export ZIP Dossier
                </button>
              </div>
            </div>
          ))}
          {retests.length === 0 && (
            <p className="text-xs font-mono text-slate-500">
              No remediation retests logged yet. Retest records are generated via authorized before/after probes.
            </p>
          )}
        </div>
      </div>

      {/* Database Backups & Restore Verification Ledger */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
          <span className="text-xs font-bold font-mono uppercase text-slate-200 flex items-center space-x-2">
            <HardDriveDownload className="w-4 h-4 text-emerald-400" />
            <span>Cryptographic Database Backups & Restore Ledger ({backupsData?.backups?.length || 0})</span>
          </span>
          <span className="text-[11px] font-mono text-slate-400">
            Reports with secret hits: {privAudit.reports_with_secret_hits ?? 0}
          </span>
        </div>
        <div className="p-4 space-y-2">
          {(backupsData?.backups || []).map((b) => (
            <div key={b.id} className="flex flex-wrap items-center justify-between gap-3 p-2.5 rounded border border-slate-800 bg-slate-950/50 text-xs font-mono">
              <div>
                <div className="text-slate-200 font-semibold">{b.backup_phase} — {b.file_path}</div>
                <div className="text-[10px] text-slate-500">
                  SHA-256: {b.file_sha256.slice(0, 20)}... | Integrity: {b.integrity_check_result} | {(b.file_size_bytes / 1024 / 1024).toFixed(2)} MB
                </div>
              </div>
              {b.restore_verified ? (
                <span className="px-2 py-1 rounded bg-emerald-950/50 border border-emerald-500/30 text-emerald-400 text-[10px]">
                  RESTORE VERIFIED
                </span>
              ) : (
                <button
                  onClick={() => handleVerifyRestore(b.id)}
                  className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-600 text-[10px] text-cyan-300"
                >
                  Verify Restore
                </button>
              )}
            </div>
          ))}
        </div>
      </div>

      {/* 10-Point Activation Checklist Modal */}
      {selectedDossier && checklistMeta && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="bg-slate-900 border border-slate-700 rounded-lg max-w-2xl w-full max-h-[90vh] overflow-y-auto p-5 font-mono text-xs space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <h3 className="text-sm font-bold text-slate-100 flex items-center space-x-2">
                  <ShieldCheck className="w-4 h-4 text-cyan-400" />
                  <span>10-Point Activation Gate: {selectedDossier.organization_name}</span>
                </h3>
                <p className="text-[11px] text-slate-400">
                  Promoting to ACTIVE_TESTING_PERMITTED requires explicit confirmation of all 10 criteria.
                </p>
              </div>
              <button onClick={() => setSelectedDossier(null)} className="text-slate-400 hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-2">
              <label className="text-[11px] text-slate-300 block font-semibold">Authorized Asset</label>
              <input
                type="text"
                value={targetAsset}
                onChange={(e) => setTargetAsset(e.target.value)}
                placeholder="e.g. phonepe.com"
                className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-1.5 text-slate-100 text-xs focus:outline-none focus:border-cyan-500"
              />
              <span className="text-[10px] text-slate-500">Must strictly match in-scope assets: {checklistMeta.in_scope_assets}</span>
            </div>

            <div className="space-y-2">
              <label className="text-[11px] text-slate-300 block font-semibold">Human Operator Name</label>
              <input
                type="text"
                value={operatorName}
                onChange={(e) => setOperatorName(e.target.value)}
                placeholder="Lead Security Auditor"
                className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-1.5 text-slate-100 text-xs focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div className="space-y-2">
              <label className="text-[11px] text-slate-300 block font-semibold">10 Authorization Criteria (All Required)</label>
              <div className="space-y-1.5 bg-slate-950/70 p-3 rounded border border-slate-800">
                {(checklistMeta.activation_criteria || []).map((crit) => (
                  <label key={crit.key} className="flex items-start space-x-2 cursor-pointer hover:bg-slate-900/60 p-1.5 rounded">
                    <input
                      type="checkbox"
                      checked={!!checklistState[crit.key]}
                      onChange={() => handleToggleCheck(crit.key)}
                      className="mt-0.5 rounded border-slate-700 bg-slate-900 text-cyan-500 focus:ring-0"
                    />
                    <div>
                      <div className="text-slate-200 font-semibold text-[11px]">{crit.label}</div>
                      <div className="text-[10px] text-slate-400">{crit.description}</div>
                    </div>
                  </label>
                ))}
              </div>
            </div>

            <div className="space-y-2">
              <label className="text-[11px] text-slate-300 block font-semibold">Activation Notes</label>
              <textarea
                value={activationNotes}
                onChange={(e) => setActivationNotes(e.target.value)}
                placeholder="Document verified policy endpoints, safe harbor details, and testing scope limitations..."
                rows={3}
                className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-1.5 text-slate-100 text-xs focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div className="flex items-center justify-end space-x-2 pt-3 border-t border-slate-800">
              <button
                onClick={() => setSelectedDossier(null)}
                className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs"
              >
                Cancel
              </button>
              <button
                onClick={handleActivateSubmit}
                disabled={submittingActivation || !targetAsset || !operatorName}
                className="px-4 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs disabled:opacity-50"
              >
                {submittingActivation ? 'Submitting...' : 'Sign & Activate Program'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Commercial Proposal Generator Modal */}
      {showProposalModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="bg-slate-900 border border-slate-700 rounded-lg max-w-2xl w-full max-h-[90vh] overflow-y-auto p-5 font-mono text-xs space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <h3 className="text-sm font-bold text-slate-100 flex items-center space-x-2">
                  <Briefcase className="w-4 h-4 text-emerald-400" />
                  <span>Category B Commercial Quality Proposal Generator</span>
                </h3>
                <p className="text-[11px] text-slate-400">
                  Strictly website quality, accessibility & speed audits. Never conflates with security vulnerabilities.
                </p>
              </div>
              <button onClick={() => { setShowProposalModal(false); setProposalResult(null); }} className="text-slate-400 hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>

            {!proposalResult ? (
              <div className="space-y-3">
                <div>
                  <label className="text-[11px] text-slate-300 block font-semibold mb-1">Target ID or UUID</label>
                  <input
                    type="text"
                    value={proposalTargetId}
                    onChange={(e) => setProposalTargetId(e.target.value)}
                    placeholder="Enter target UUID (e.g. from target list)"
                    className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-1.5 text-slate-100 text-xs focus:outline-none focus:border-emerald-500"
                  />
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="text-[11px] text-slate-300 block font-semibold mb-1">Currency</label>
                    <select
                      value={proposalCurrency}
                      onChange={(e) => setProposalCurrency(e.target.value)}
                      className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-1.5 text-slate-100 text-xs focus:outline-none focus:border-emerald-500"
                    >
                      <option value="INR">INR (₹)</option>
                      <option value="USD">USD ($)</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-[11px] text-slate-300 block font-semibold mb-1">Custom Hourly Rate (Optional)</label>
                    <input
                      type="number"
                      value={proposalRate}
                      onChange={(e) => setProposalRate(e.target.value)}
                      placeholder="e.g. 4000 or 75"
                      className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-1.5 text-slate-100 text-xs focus:outline-none focus:border-emerald-500"
                    />
                  </div>
                </div>

                <div className="p-3 bg-emerald-950/20 border border-emerald-500/30 rounded text-[10px] text-emerald-300 space-y-1">
                  <div>• Scope: WCAG 2.2 AA Accessibility, Core Web Vitals, Mobile UX, SEO, Link Integrity, Privacy Notice.</div>
                  <div>• Fixed transparent pricing & milestone schedule. Zero penetration testing.</div>
                  <div>• Requires explicit human review before any outreach.</div>
                </div>

                <div className="flex justify-end pt-2">
                  <button
                    onClick={handleGenerateProposal}
                    disabled={generatingProposal || !proposalTargetId}
                    className="px-4 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white font-semibold text-xs disabled:opacity-50"
                  >
                    {generatingProposal ? 'Generating...' : 'Generate Proposal'}
                  </button>
                </div>
              </div>
            ) : (
              <div className="space-y-3">
                <div className="p-3 bg-slate-950 rounded border border-slate-800 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-slate-100">{proposalResult.proposal_title}</span>
                    <span className="text-emerald-400 font-bold">
                      {proposalResult.currency} {proposalResult.total_proposed_cost?.toLocaleString()} ({proposalResult.total_estimated_hours} hrs)
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400">
                    Observations Analyzed: {proposalResult.total_quality_observations_analyzed}
                  </div>
                </div>
                <div className="space-y-1">
                  <span className="text-[11px] text-slate-300 font-semibold">Included Service Modules:</span>
                  {(proposalResult.services || []).map((s, idx) => (
                    <div key={idx} className="p-2 bg-slate-950/60 rounded border border-slate-800 text-[10px] flex justify-between">
                      <div>
                        <div className="text-slate-200 font-semibold">{s.title}</div>
                        <div className="text-slate-400">{s.description}</div>
                      </div>
                      <div className="text-right text-slate-300 whitespace-nowrap pl-3">
                        {s.estimated_hours}h @ {proposalResult.currency} {s.hourly_rate}
                        <div className="text-emerald-400 font-semibold">{proposalResult.currency} {s.subtotal}</div>
                      </div>
                    </div>
                  ))}
                </div>
                <div className="flex justify-between items-center pt-2 border-t border-slate-800">
                  <button
                    onClick={() => setProposalResult(null)}
                    className="text-xs text-slate-400 hover:text-white"
                  >
                    ← Configure Another
                  </button>
                  <button
                    onClick={() => { setShowProposalModal(false); setProposalResult(null); }}
                    className="px-3 py-1 rounded bg-slate-800 text-slate-200 text-xs"
                  >
                    Close
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export default ExternalEngagementsPage;
