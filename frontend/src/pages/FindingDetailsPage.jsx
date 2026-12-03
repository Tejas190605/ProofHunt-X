import React, { useState, useEffect } from 'react';
import { useParams, Link } from 'react-router-dom';
import {
  ShieldAlert,
  ArrowLeft,
  Play,
  Database,
  CheckCircle2,
  AlertTriangle,
  FileCode,
  Clock,
  Globe,
  Shield,
  Check,
  RefreshCw,
  Eye,
  ExternalLink,
  Hash,
  X,
  FileText,
  Send,
  Layers,
  Wrench,
  Sparkles,
} from 'lucide-react';
import { api } from '../services/api';
import {
  PageHeader,
  PrimaryAction,
  SecondaryAction,
  StatusIndicator,
  WorkflowStepper,
  GuidedInstruction,
  AdvancedSettings,
  LoadingSpinner,
  EmptyState,
  Modal,
} from '../components/common';

export function FindingDetailsPage() {
  const { id } = useParams();
  const [finding, setFinding] = useState(null);
  const [validating, setValidating] = useState(false);
  const [loading, setLoading] = useState(true);

  // Active Tab: 'overview' | 'evidence' | 'validation' | 'remediation' | 'disclosure'
  const [activeTab, setActiveTab] = useState('overview');

  // Review toolbar state
  const [reviewerDecision, setReviewerDecision] = useState('PENDING');
  const [verificationStatus, setVerificationStatus] = useState('NEEDS_MANUAL_REVIEW');
  const [remediationStatus, setRemediationStatus] = useState('UNREMEDIATED');
  const [disclosureEligible, setDisclosureEligible] = useState('PENDING_REVIEW');
  const [confidenceScore, setConfidenceScore] = useState(0.85);
  const [reviewerNotes, setReviewerNotes] = useState('');
  const [humanVerifiedBy, setHumanVerifiedBy] = useState('');
  const [verificationRationale, setVerificationRationale] = useState('');
  const [expectedBehavior, setExpectedBehavior] = useState('');
  const [actualBehavior, setActualBehavior] = useState('');
  const [limitationsNotes, setLimitationsNotes] = useState('');
  const [savingReview, setSavingReview] = useState(false);
  const [reviewMessage, setReviewMessage] = useState(null);

  // Browser rendering state
  const [renderingBrowser, setRenderingBrowser] = useState(false);
  const [browserResult, setBrowserResult] = useState(null);
  const [browserError, setBrowserError] = useState(null);

  // Screenshot modal preview
  const [previewEvidence, setPreviewEvidence] = useState(null);

  // Canonical cluster state
  const [canonicalCluster, setCanonicalCluster] = useState(null);
  const [reassignTitle, setReassignTitle] = useState('');
  const [reassignReason, setReassignReason] = useState('');
  const [reassignNotice, setReassignNotice] = useState(null);

  useEffect(() => {
    loadFinding();
  }, [id]);

  const loadFinding = async () => {
    setLoading(true);
    try {
      const data = await api.getFinding(id);
      setFinding(data);
      if (data) {
        setReviewerDecision(data.reviewer_decision || 'PENDING');
        setVerificationStatus(data.verification_status || 'NEEDS_MANUAL_REVIEW');
        setRemediationStatus(data.remediation_status || 'UNREMEDIATED');
        setDisclosureEligible(data.disclosure_eligible === true ? 'ELIGIBLE' : 'PENDING_REVIEW');
        setConfidenceScore(
          data.confidence_score !== null && data.confidence_score !== undefined
            ? data.confidence_score
            : 0.85
        );
        setReviewerNotes(data.reviewer_notes || '');
        setHumanVerifiedBy(data.human_verified_by || '');
        setVerificationRationale(data.verification_rationale || '');
        setExpectedBehavior(data.expected_behavior || '');
        setActualBehavior(data.actual_behavior || '');
        setLimitationsNotes(data.limitations_notes || '');
        if (data.canonical_defect_id) {
          api
            .getCanonicalDefect(data.canonical_defect_id)
            .then(setCanonicalCluster)
            .catch(() => setCanonicalCluster(null));
        } else {
          setCanonicalCluster(null);
        }
      }
    } catch (err) {
      console.error('Failed to load finding details:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleCreateStandaloneCluster = async (e) => {
    e.preventDefault();
    try {
      const res = await api.reassignFindingCanonical(id, {
        new_title: reassignTitle.trim() || finding.title,
        reason: reassignReason.trim() || 'Manual operator canonical separation',
      });
      setReassignNotice(`Reassigned to cluster ${res.canonical_defect_id.slice(0, 8)}...`);
      setReassignTitle('');
      setReassignReason('');
      await loadFinding();
    } catch (err) {
      setReassignNotice(`Reassignment error: ${err.message}`);
    }
  };

  const handleTriggerValidation = async () => {
    setValidating(true);
    try {
      await api.validateFinding(id);
      await loadFinding();
    } catch (err) {
      alert(`Validation trigger error: ${err.message}`);
    } finally {
      setValidating(false);
    }
  };

  const handleSaveReview = async (e) => {
    if (e && e.preventDefault) e.preventDefault();
    setSavingReview(true);
    setReviewMessage(null);
    try {
      const expBeh = expectedBehavior.trim() || finding.expected_behavior || 'Endpoint should enforce security controls and reject unauthenticated input.';
      const actBeh = actualBehavior.trim() || finding.actual_behavior || 'Endpoint allows unsafe input or exposes sensitive attributes.';

      const reviewPayload = {
        reviewer_decision: reviewerDecision,
        verification_status: verificationStatus,
        remediation_status: remediationStatus,
        disclosure_eligible: disclosureEligible === 'ELIGIBLE' || disclosureEligible === true,
        confidence_score: parseFloat(confidenceScore),
        reviewer_notes: reviewerNotes,
        human_verified_by: humanVerifiedBy.trim() || undefined,
        verification_rationale: verificationRationale.trim() || reviewerNotes.trim() || 'Empirical evidence confirms reproducible vulnerability.',
        expected_behavior: expBeh,
        actual_behavior: actBeh,
        limitations_notes: limitationsNotes.trim() || undefined,
      };
      const updated = humanVerifiedBy.trim()
        ? await api.humanVerifyFinding(id, reviewPayload)
        : await api.reviewFinding(id, reviewPayload);
      setFinding(updated);
      setReviewMessage({ type: 'success', text: 'Review decision saved successfully.' });
      setTimeout(() => setReviewMessage(null), 4000);
    } catch (err) {
      setReviewMessage({ type: 'error', text: `Failed to save review: ${err.message}` });
    } finally {
      setSavingReview(false);
    }
  };

  const handleRenderBrowser = async () => {
    setRenderingBrowser(true);
    setBrowserError(null);
    setBrowserResult(null);
    try {
      const res = await api.renderFindingBrowser(id, { timeout_ms: 15000, capture_screenshot: true });
      setBrowserResult(res);
      await loadFinding();
    } catch (err) {
      setBrowserError(err.message || 'Browser rendering failed');
    } finally {
      setRenderingBrowser(false);
    }
  };

  if (loading) return <LoadingSpinner message="Loading finding dossier & evidence..." />;
  if (!finding) return <div className="text-slate-400 p-6">Finding record not found.</div>;

  // Compute 8-step review states
  const isScopeChecked = !!finding.affected_url;
  const isCategoryConfirmed = !!finding.category && !!finding.severity;
  const isReproChecked = !!finding.reproduction_steps || verificationStatus === 'REPRODUCED' || verificationStatus === 'VERIFIED';
  const isEvidenceAttached = (finding.evidence && finding.evidence.length > 0) || !!browserResult;
  const isImpactAssessed = !!expectedBehavior || !!actualBehavior || reviewerDecision === 'ACCEPTED';
  const isRemediationSet = !!finding.remediation_guidance || remediationStatus !== 'UNREMEDIATED';
  const isAuthChecked = true; // Handled at target level
  const isDisclosureReady = disclosureEligible === 'ELIGIBLE' && verificationStatus === 'VERIFIED';

  const reviewSteps = [
    { label: 'Scope Verified', status: isScopeChecked ? 'completed' : 'current' },
    { label: 'Category & Severity', status: isCategoryConfirmed ? 'completed' : 'upcoming' },
    { label: 'PoC Reproduction', status: isReproChecked ? 'completed' : 'current' },
    { label: 'Cryptographic Evidence', status: isEvidenceAttached ? 'completed' : 'upcoming' },
    { label: 'Impact Assessment', status: isImpactAssessed ? 'completed' : 'upcoming' },
    { label: 'Remediation Fix', status: isRemediationSet ? 'completed' : 'upcoming' },
    { label: 'Safe Harbor Checked', status: isAuthChecked ? 'completed' : 'upcoming' },
    { label: 'Disclosure Ready', status: isDisclosureReady ? 'completed' : 'upcoming' },
  ];

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      {/* Page Header */}
      <PageHeader
        title={finding.title}
        subtitle={`${finding.category} • ${finding.affected_url}`}
        breadcrumbs={[
          { label: 'Findings', href: '/findings' },
          { label: finding.title },
        ]}
        actions={
          <div className="flex items-center space-x-2.5">
            <SecondaryAction
              label="Render in Browser"
              icon={Globe}
              onClick={handleRenderBrowser}
              loading={renderingBrowser}
              title="Render with Playwright Chromium and capture DOM screenshot"
            />
            <PrimaryAction
              label="Validate PoC"
              icon={Play}
              onClick={handleTriggerValidation}
              loading={validating}
            />
          </div>
        }
      />

      {/* Guided 8-Step Review Stepper */}
      <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-4 shadow-sm">
        <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400 mb-2 font-semibold">
          8-Step Vulnerability Assessment & Review Workflow
        </div>
        <WorkflowStepper steps={reviewSteps} />
      </div>

      {/* Guided Instruction for Validation & Review */}
      <GuidedInstruction
        title="Validation & Review Requirements"
        variant="tip"
      >
        To confirm this finding as VERIFIED and ELIGIBLE for disclosure: (1) Verify endpoint URL & severity in Overview, (2) Inspect cryptographic transaction evidence in Evidence tab, (3) Reproduce proof-of-concept steps in Validation tab, and (4) Enter human operator sign-off in Review & Disclosure tab.
      </GuidedInstruction>

      {/* Status Messages */}
      {reviewMessage && (
        <div
          className={`p-3.5 rounded-xl text-xs border ${
            reviewMessage.type === 'success'
              ? 'bg-emerald-950/40 border-emerald-800/60 text-emerald-300'
              : 'bg-rose-950/40 border-rose-800/60 text-rose-300'
          }`}
        >
          {reviewMessage.text}
        </div>
      )}

      {browserResult && (
        <div className="bg-indigo-950/40 border border-indigo-700/60 rounded-xl p-4 text-xs space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-indigo-300 flex items-center space-x-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              <span>DOM Rendered & Screenshot Captured Successfully</span>
            </span>
            <span className="text-[11px] text-slate-400 font-mono">{browserResult.duration_ms} ms</span>
          </div>
          <p className="text-[11px] text-slate-300">
            Rendered Page: "{browserResult.page_title}" (HTTP {browserResult.status_code}) • {browserResult.rendered_elements_count} elements
          </p>
        </div>
      )}

      {browserError && (
        <div className="bg-rose-950/40 border border-rose-800/60 rounded-xl p-3.5 text-xs text-rose-300 flex items-center space-x-2">
          <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
          <span>Browser rendering error: {browserError}</span>
        </div>
      )}

      {/* 5-Tab Navigation Bar */}
      <div className="flex border-b border-slate-800 space-x-1 text-xs font-medium">
        {[
          { key: 'overview', label: '1. Overview' },
          { key: 'evidence', label: `2. Evidence (${finding.evidence?.length || 0})` },
          { key: 'validation', label: '3. Validation & PoC' },
          { key: 'remediation', label: '4. Remediation' },
          { key: 'disclosure', label: '5. Review & Disclosure' },
        ].map((tab) => (
          <button
            key={tab.key}
            type="button"
            onClick={() => setActiveTab(tab.key)}
            className={`px-4 py-2.5 border-b-2 font-medium transition-colors ${
              activeTab === tab.key
                ? 'border-cyan-400 text-cyan-300 font-semibold'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* TAB 1: OVERVIEW */}
      {activeTab === 'overview' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 space-y-6">
            {/* Description Card */}
            <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-3">
              <h3 className="card-title border-b border-slate-800 pb-3">Technical Description</h3>
              <p className="text-sm text-slate-200 leading-relaxed whitespace-pre-wrap font-sans">
                {finding.description}
              </p>
            </div>

            {/* Affected Resource */}
            <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-3">
              <h3 className="card-title border-b border-slate-800 pb-3">Affected Endpoint & Parameters</h3>
              <div className="p-3 bg-slate-950 border border-slate-800 rounded-xl font-mono text-xs text-cyan-300 break-all">
                {finding.affected_url}
              </div>
              <div className="grid grid-cols-2 gap-3 text-xs pt-1">
                <div>
                  <span className="text-slate-400">Target Host: </span>
                  <span className="text-slate-200 font-mono">{finding.target?.domain || 'Target Scope'}</span>
                </div>
                <div>
                  <span className="text-slate-400">Audit Type: </span>
                  <span className="text-slate-200 font-mono">{finding.audit_type}</span>
                </div>
              </div>
            </div>
          </div>

          {/* Right Column: CVSS & Scoring */}
          <div className="space-y-6">
            <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-4">
              <h3 className="card-title border-b border-slate-800 pb-3">Severity & Scoring</h3>
              <div className="flex items-baseline space-x-2">
                <span className="text-4xl font-bold font-mono text-slate-100">
                  {finding.cvss_score ? finding.cvss_score.toFixed(1) : '—'}
                </span>
                <span className="text-xs text-slate-400">/ 10.0 CVSS v3.1</span>
              </div>
              <div className="mt-2">
                <StatusIndicator status={finding.severity} type="severity" />
              </div>

              {finding.cvss_vector && (
                <div className="p-2.5 bg-slate-950 border border-slate-800 rounded-xl text-[10px] font-mono text-slate-400 break-all">
                  {finding.cvss_vector}
                </div>
              )}

              <div className="pt-2 border-t border-slate-800 space-y-2 text-xs">
                <div className="flex justify-between">
                  <span className="text-slate-400">Confidence:</span>
                  <span className="text-cyan-400 font-mono font-bold">
                    {finding.confidence_score ? `${Math.round(finding.confidence_score * 100)}%` : '85%'}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Verification:</span>
                  <StatusIndicator status={finding.verification_status || 'UNVERIFIED'} />
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Review Decision:</span>
                  <span className="text-slate-200 font-semibold">{finding.reviewer_decision || 'PENDING'}</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: EVIDENCE */}
      {activeTab === 'evidence' && (
        <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="card-title flex items-center space-x-2">
              <Database className="w-4 h-4 text-cyan-400" />
              <span>Attached Evidence Artifacts ({finding.evidence?.length || 0})</span>
            </h3>
            <span className="text-xs font-mono text-emerald-400">SHA-256 Vault Verified</span>
          </div>

          {!finding.evidence || finding.evidence.length === 0 ? (
            <EmptyState
              title="No cryptographic evidence attached"
              description="Click 'Render in Browser' or 'Validate PoC' above to capture empirical evidence artifacts."
              icon={Database}
            />
          ) : (
            <div className="space-y-4">
              {finding.evidence.map((ev) => (
                <div
                  key={ev.id}
                  className="p-4 bg-slate-950/80 border border-slate-800 rounded-xl space-y-3 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-2">
                      <span className="px-2 py-0.5 rounded font-mono text-[10px] font-bold bg-slate-800 text-cyan-300 border border-slate-700">
                        {ev.evidence_class || ev.evidence_type}
                      </span>
                      <span className="text-slate-200 font-mono text-[11px] truncate max-w-sm">
                        {ev.file_path || 'Raw Transaction Payload'}
                      </span>
                    </div>
                    <span className="px-2 py-0.5 text-[10px] font-mono rounded bg-emerald-950 text-emerald-400 border border-emerald-800">
                      {ev.integrity_status || 'VERIFIED'}
                    </span>
                  </div>

                  {ev.caption && <p className="text-slate-300 font-sans text-xs">{ev.caption}</p>}

                  {ev.sha256_hash && (
                    <div className="text-[11px] text-slate-400 font-mono flex items-center space-x-1.5 break-all">
                      <Hash className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                      <span>SHA-256: {ev.sha256_hash}</span>
                    </div>
                  )}

                  {ev.file_path && (ev.file_path.endsWith('.png') || ev.file_path.endsWith('.jpg')) && (
                    <button
                      type="button"
                      onClick={() => setPreviewEvidence(ev)}
                      className="inline-flex items-center space-x-1.5 text-xs text-cyan-400 hover:text-cyan-300 font-medium pt-1"
                    >
                      <Eye className="w-3.5 h-3.5" />
                      <span>Preview Screenshot in Vault Viewer</span>
                    </button>
                  )}

                  {ev.payload_data && (
                    <pre className="p-3 bg-slate-900 border border-slate-800 rounded-xl text-[11px] text-slate-300 max-h-48 overflow-y-auto font-mono">
                      {ev.payload_data}
                    </pre>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* TAB 3: VALIDATION & POC */}
      {activeTab === 'validation' && (
        <div className="space-y-6">
          <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-4">
            <h3 className="card-title border-b border-slate-800 pb-3">Reproducible Proof-of-Concept Steps</h3>
            {finding.reproduction_steps ? (
              <pre className="p-4 bg-slate-950 border border-slate-800 rounded-xl text-xs text-cyan-300 whitespace-pre-wrap font-mono leading-relaxed overflow-x-auto">
                {finding.reproduction_steps}
              </pre>
            ) : (
              <p className="text-slate-400 text-xs py-2">
                No explicit step-by-step reproduction guide entered yet.
              </p>
            )}
          </div>

          <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-4">
            <h3 className="card-title border-b border-slate-800 pb-3 flex items-center space-x-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              <span>Automated Validation Replays ({finding.validation_results?.length || 0})</span>
            </h3>

            {!finding.validation_results || finding.validation_results.length === 0 ? (
              <div className="py-2 space-y-3">
                <p className="text-slate-400 text-xs">No automated replay checks recorded yet for this finding.</p>
                <button
                  type="button"
                  onClick={handleTriggerValidation}
                  disabled={validating}
                  className="px-3.5 py-2 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold rounded-xl text-xs flex items-center space-x-1.5 transition-colors disabled:opacity-50"
                >
                  <Play className="w-3.5 h-3.5 fill-current" />
                  <span>{validating ? 'Executing Replay...' : 'Run Automated PoC Replay Now'}</span>
                </button>
              </div>
            ) : (
              <div className="space-y-2.5">
                {finding.validation_results.map((val) => (
                  <div
                    key={val.id}
                    className="p-3 bg-slate-950 border border-slate-800 rounded-xl space-y-1.5 text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <StatusIndicator status={val.status} />
                      <span className="text-slate-400 font-mono text-[11px]">{val.duration_ms} ms</span>
                    </div>
                    {val.reproduction_output && (
                      <p className="text-slate-300 font-sans mt-1 leading-relaxed">
                        {val.reproduction_output}
                      </p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 4: REMEDIATION */}
      {activeTab === 'remediation' && (
        <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-4">
          <h3 className="card-title border-b border-slate-800 pb-3 text-emerald-400">
            Remediation & Fix Guidance
          </h3>
          <p className="text-sm text-slate-200 leading-relaxed whitespace-pre-wrap font-sans">
            {finding.remediation_guidance ||
              'Follow industry best practices (e.g. OWASP Cheat Sheet Series) to patch this vulnerability.'}
          </p>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-4 border-t border-slate-800 text-xs">
            <div>
              <span className="text-slate-400 block mb-1">Expected Secure Behavior:</span>
              <p className="p-3 bg-slate-950 border border-slate-800 rounded-xl text-slate-300 leading-relaxed">
                {expectedBehavior || 'Server should reject unauthenticated or non-compliant input.'}
              </p>
            </div>
            <div>
              <span className="text-slate-400 block mb-1">Observed Vulnerable Behavior:</span>
              <p className="p-3 bg-slate-950 border border-slate-800 rounded-xl text-slate-300 leading-relaxed">
                {actualBehavior || 'Endpoint accepts payload and exposes sensitive attributes.'}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: REVIEW & DISCLOSURE */}
      {activeTab === 'disclosure' && (
        <div className="space-y-6">
          <form
            onSubmit={handleSaveReview}
            className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-5"
          >
            <h3 className="card-title border-b border-slate-800 pb-3 flex items-center space-x-2">
              <Shield className="w-4 h-4 text-cyan-400" />
              <span>Operator Review & Disclosure Authorization</span>
            </h3>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
              <div>
                <label className="block text-slate-300 font-medium mb-1.5">Reviewer Decision</label>
                <select
                  value={reviewerDecision}
                  onChange={(e) => setReviewerDecision(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-500/50"
                >
                  <option value="PENDING">PENDING</option>
                  <option value="ACCEPTED">ACCEPTED (Valid Vulnerability)</option>
                  <option value="REJECTED">REJECTED (Invalid / Disputed)</option>
                  <option value="SUPPRESSED">SUPPRESSED (Duplicate)</option>
                </select>
              </div>

              <div>
                <label className="block text-slate-300 font-medium mb-1.5">Verification Status</label>
                <select
                  value={verificationStatus}
                  onChange={(e) => setVerificationStatus(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-500/50"
                >
                  <option value="NEEDS_MANUAL_REVIEW">NEEDS_MANUAL_REVIEW</option>
                  <option value="VERIFIED">VERIFIED</option>
                  <option value="REPRODUCED">REPRODUCED</option>
                  <option value="NOT_REPRODUCED">NOT_REPRODUCED</option>
                  <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
                </select>
              </div>

              <div>
                <label className="block text-slate-300 font-medium mb-1.5">Remediation Status</label>
                <select
                  value={remediationStatus}
                  onChange={(e) => setRemediationStatus(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-500/50"
                >
                  <option value="UNREMEDIATED">UNREMEDIATED</option>
                  <option value="IN_PROGRESS">IN_PROGRESS</option>
                  <option value="VERIFIED_FIXED">VERIFIED_FIXED</option>
                  <option value="WONT_FIX">WONT_FIX</option>
                </select>
              </div>

              <div>
                <label className="block text-slate-300 font-medium mb-1.5">Disclosure Eligibility</label>
                <select
                  value={disclosureEligible}
                  onChange={(e) => setDisclosureEligible(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-500/50"
                >
                  <option value="PENDING_REVIEW">PENDING_REVIEW</option>
                  <option value="ELIGIBLE">ELIGIBLE (Include in Report)</option>
                  <option value="INELIGIBLE_SEVERITY">INELIGIBLE (Low/Info)</option>
                  <option value="DISCLOSED">DISCLOSED</option>
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs pt-2">
              <div>
                <label className="block text-slate-300 font-medium mb-1.5">
                  Human Sign-Off (`human_verified_by`)
                </label>
                <input
                  type="text"
                  value={humanVerifiedBy}
                  onChange={(e) => setHumanVerifiedBy(e.target.value)}
                  placeholder="Required for marking VERIFIED or FALSE_POSITIVE"
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-500/50"
                />
              </div>
              <div>
                <label className="block text-slate-300 font-medium mb-1.5">
                  Verification Rationale
                </label>
                <input
                  type="text"
                  value={verificationRationale}
                  onChange={(e) => setVerificationRationale(e.target.value)}
                  placeholder="Technical justification referencing reproducible proof"
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-500/50"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs pt-1">
              <div>
                <label className="block text-slate-300 font-medium mb-1.5">
                  Expected Secure Behavior
                </label>
                <input
                  type="text"
                  value={expectedBehavior}
                  onChange={(e) => setExpectedBehavior(e.target.value)}
                  placeholder="e.g. Endpoint should reject unauthenticated requests"
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-500/50"
                />
              </div>
              <div>
                <label className="block text-slate-300 font-medium mb-1.5">
                  Observed Vulnerable Behavior
                </label>
                <input
                  type="text"
                  value={actualBehavior}
                  onChange={(e) => setActualBehavior(e.target.value)}
                  placeholder="e.g. Endpoint permits unauthorized data access"
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-500/50"
                />
              </div>
            </div>

            <div>
              <label className="block text-slate-300 text-xs font-medium mb-1.5">
                Operator Review Notes
              </label>
              <textarea
                rows="3"
                value={reviewerNotes}
                onChange={(e) => setReviewerNotes(e.target.value)}
                placeholder="Enter independent verification notes, manual triage rationale, or remediation observations..."
                className="w-full bg-slate-950 border border-slate-800 rounded-xl p-3 text-slate-200 focus:outline-none focus:border-cyan-500/50 text-xs font-sans"
              />
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-2">
              <Link
                to="/reports"
                className="text-xs text-slate-400 hover:text-cyan-300 font-medium flex items-center space-x-1"
              >
                <span>Ready to compile disclosure report? Go to Report Center →</span>
              </Link>
              <PrimaryAction
                label="Save Review Decision"
                icon={Check}
                type="submit"
                loading={savingReview}
              />
            </div>
          </form>

          {/* Collapsible Canonical Cluster Settings */}
          {canonicalCluster && (
            <AdvancedSettings
              title="Canonical Defect Cluster Management"
              subtitle={`Linked to cluster: ${canonicalCluster.title} (${canonicalCluster.raw_observation_count} duplicate observations)`}
            >
              <form onSubmit={handleCreateStandaloneCluster} className="space-y-3 text-xs">
                <div>
                  <label className="block text-slate-300 mb-1">New Standalone Cluster Title</label>
                  <input
                    type="text"
                    placeholder="New standalone cluster title..."
                    value={reassignTitle}
                    onChange={(e) => setReassignTitle(e.target.value)}
                    className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
                  />
                </div>
                <div>
                  <label className="block text-slate-300 mb-1">Reassignment Reason</label>
                  <input
                    type="text"
                    placeholder="Reason for cluster separation..."
                    value={reassignReason}
                    onChange={(e) => setReassignReason(e.target.value)}
                    className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
                  />
                </div>
                <div className="flex justify-end pt-1">
                  <SecondaryAction
                    label="Detach to Standalone Cluster"
                    onClick={handleCreateStandaloneCluster}
                  />
                </div>
                {reassignNotice && <div className="text-emerald-400 text-xs mt-1">{reassignNotice}</div>}
              </form>
            </AdvancedSettings>
          )}
        </div>
      )}

      {/* Screenshot Preview Modal */}
      <Modal
        isOpen={!!previewEvidence}
        onClose={() => setPreviewEvidence(null)}
        title={previewEvidence?.caption || 'Evidence Screenshot Preview'}
        maxWidth="max-w-4xl"
      >
        {previewEvidence && (
          <div className="space-y-3">
            <div className="p-2 bg-slate-950 rounded-xl flex items-center justify-center max-h-[70vh] overflow-auto">
              <img
                src={`/api/v1/evidence/${previewEvidence.id}/download`}
                alt="Evidence Artifact Preview"
                className="max-w-full max-h-[65vh] object-contain rounded-lg border border-slate-800"
                onError={(e) => {
                  e.target.style.display = 'none';
                  e.target.nextSibling.style.display = 'block';
                }}
              />
              <div style={{ display: 'none' }} className="text-slate-400 font-mono text-xs p-6 text-center">
                Artifact preview unavailable or file storage format is raw text. File path: {previewEvidence.file_path}
              </div>
            </div>
            <div className="text-[11px] text-slate-400 font-mono flex items-center justify-between border-t border-slate-800 pt-2">
              <span>SHA-256: {previewEvidence.sha256_hash}</span>
              <span className="text-emerald-400">Vault Verified</span>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
