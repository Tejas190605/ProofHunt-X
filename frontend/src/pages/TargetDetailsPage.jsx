import React, { useState, useEffect } from 'react';
import { useParams, Link } from 'react-router-dom';
import {
  Target,
  ArrowLeft,
  Globe,
  Shield,
  Lock,
  Mail,
  Cpu,
  AlertTriangle,
  ExternalLink,
  RefreshCw,
  Clock,
  Tag,
  FileText,
  CheckCircle2,
  Calendar,
  Layers,
  Sparkles,
  Archive,
  ShieldCheck,
  ShieldAlert,
  Edit3,
  X,
  Save,
  Play,
} from 'lucide-react';
import { api } from '../services/api';
import {
  PageHeader,
  PrimaryAction,
  SecondaryAction,
  StatusIndicator,
  GuidedInstruction,
  LoadingSpinner,
  Modal,
  EmptyState,
} from '../components/common';

export function TargetDetailsPage() {
  const { id } = useParams();
  const [target, setTarget] = useState(null);
  const [contacts, setContacts] = useState([]);
  const [findings, setFindings] = useState([]);
  const [investigations, setInvestigations] = useState([]);
  const [workflow, setWorkflow] = useState(null);
  const [readiness, setReadiness] = useState(null);
  const [vdpCandidates, setVdpCandidates] = useState([]);

  // Active Tab: 'overview' | 'scope' | 'findings' | 'workflow'
  const [activeTab, setActiveTab] = useState('overview');

  // Checklist Form State
  const [checklistSaving, setChecklistSaving] = useState(false);
  const [checklistMsg, setChecklistMsg] = useState(null);
  const [checklistForm, setChecklistForm] = useState({
    approved_by: '',
    written_authorization_ref: '',
    emergency_stop_contact: '',
    engagement_class: 'SECURITY_RESEARCH',
    authorization_status: 'AUTHORIZED_VDP_POLICY',
    scope_verified: false,
    vdp_safe_harbor_checked: false,
    rate_limit_confirmed: false,
    excluded_paths_reviewed: false,
    non_destructive_pledge: false,
    reporting_channel_verified: false,
    emergency_stop_defined: false,
  });

  const [wfNotes, setWfNotes] = useState('');
  const [wfSignoff, setWfSignoff] = useState(false);
  const [wfError, setWfError] = useState(null);
  const [wfBusy, setWfBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [probing, setProbing] = useState(false);
  const [probeMessage, setProbeMessage] = useState(null);

  // Scope Modal State
  const [isAuthModalOpen, setIsAuthModalOpen] = useState(false);
  const [authSaving, setAuthSaving] = useState(false);
  const [authError, setAuthError] = useState(null);
  const [authForm, setAuthForm] = useState({
    authorization_status: 'UNAUTHORIZED_PASSIVE_ONLY',
    operator_approval_status: 'PENDING_REVIEW',
    authorized_by: '',
    authorized_until: '',
    in_scope_paths: '["/"]',
    out_of_scope_paths: '["/admin", "/login"]',
    allowed_ports: '80, 443',
    permitted_methods: 'GET, HEAD, OPTIONS',
    prohibited_actions: 'No DoS, No aggressive fuzzing, No data alteration',
  });

  useEffect(() => {
    loadTargetDetails();
  }, [id]);

  const loadTargetDetails = async () => {
    setLoading(true);
    try {
      const [tData, cData, fData, invData, wfData, readyData, vdpData] = await Promise.all([
        api.getTarget(id),
        api.getTargetContacts(id).catch(() => []),
        api.getFindings({ target_id: id, page: 1, page_size: 50 }).catch(() => ({ items: [] })),
        api.getInvestigations({ target_id: id, page: 1, page_size: 20 }).catch(() => ({ items: [] })),
        api.getTargetWorkflow(id).catch(() => null),
        api.getTargetEngagementReadiness(id).catch(() => null),
        api.getAuthorizedVdpCandidates().catch(() => ({ data: [] })),
      ]);
      setTarget(tData);
      setContacts(cData || []);
      setFindings(fData?.items || []);
      setInvestigations(invData?.items || []);
      setWorkflow(wfData);
      setReadiness(readyData);
      setVdpCandidates(Array.isArray(vdpData?.data) ? vdpData.data : (Array.isArray(vdpData) ? vdpData : []));
    } catch (err) {
      console.error('Failed to load target details:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleProbe = async () => {
    setProbing(true);
    setProbeMessage(null);
    try {
      await api.probeTarget(id);
      setProbeMessage('Metadata and detected technologies updated from live host.');
      await loadTargetDetails();
    } catch (err) {
      setProbeMessage(`Probe failed: ${err.message}`);
    } finally {
      setProbing(false);
    }
  };

  const openAuthModal = () => {
    if (!target) return;
    setAuthForm({
      authorization_status: target.authorization_status || 'UNAUTHORIZED_PASSIVE_ONLY',
      operator_approval_status: target.operator_approval_status || 'PENDING_REVIEW',
      authorized_by: target.authorized_by || '',
      authorized_until: target.authorized_until ? target.authorized_until.substring(0, 16) : '',
      in_scope_paths: typeof target.in_scope_paths === 'object' ? JSON.stringify(target.in_scope_paths) : (target.in_scope_paths || '["/"]'),
      out_of_scope_paths: typeof target.out_of_scope_paths === 'object' ? JSON.stringify(target.out_of_scope_paths) : (target.out_of_scope_paths || '["/admin", "/login"]'),
      allowed_ports: target.allowed_ports || '80, 443',
      permitted_methods: target.permitted_methods || 'GET, HEAD, OPTIONS',
      prohibited_actions: target.prohibited_actions || 'No DoS, No aggressive fuzzing, No data alteration',
    });
    setAuthError(null);
    setIsAuthModalOpen(true);
  };

  const handleAuthSubmit = async (e) => {
    e.preventDefault();
    setAuthSaving(true);
    setAuthError(null);
    try {
      let parsedInScope = authForm.in_scope_paths;
      let parsedOutScope = authForm.out_of_scope_paths;
      try {
        if (typeof parsedInScope === 'string' && (parsedInScope.startsWith('[') || parsedInScope.startsWith('{'))) {
          parsedInScope = JSON.parse(parsedInScope);
        }
      } catch (_) {}
      try {
        if (typeof parsedOutScope === 'string' && (parsedOutScope.startsWith('[') || parsedOutScope.startsWith('{'))) {
          parsedOutScope = JSON.parse(parsedOutScope);
        }
      } catch (_) {}

      await api.updateTargetAuthorization(id, {
        authorization_status: authForm.authorization_status,
        operator_approval_status: authForm.operator_approval_status,
        authorized_by: authForm.authorized_by || null,
        authorized_until: authForm.authorized_until ? new Date(authForm.authorized_until).toISOString() : null,
        in_scope_paths: parsedInScope,
        out_of_scope_paths: parsedOutScope,
        allowed_ports: authForm.allowed_ports,
        permitted_methods: authForm.permitted_methods,
        prohibited_actions: authForm.prohibited_actions,
      });
      setIsAuthModalOpen(false);
      await loadTargetDetails();
    } catch (err) {
      setAuthError(err.message || 'Failed to update authorization governance');
    } finally {
      setAuthSaving(false);
    }
  };

  const handleCompleteWorkflowStep = async (step) => {
    setWfBusy(true);
    setWfError(null);
    try {
      const updated = await api.updateTargetWorkflowStep(id, step.step_number, {
        operator_name: 'Local Operator',
        notes: wfNotes || undefined,
        manual_signoff: step.requires_manual_signoff ? wfSignoff : true,
        enforce_sequential: true,
      });
      setWorkflow(updated);
      setWfNotes('');
      setWfSignoff(false);
    } catch (err) {
      setWfError(err.message || 'Could not complete workflow step.');
    } finally {
      setWfBusy(false);
    }
  };

  const handleResetWorkflow = async () => {
    setWfBusy(true);
    setWfError(null);
    try {
      const updated = await api.resetTargetWorkflow(id);
      setWorkflow(updated);
    } catch (err) {
      setWfError(err.message || 'Failed to reset workflow.');
    } finally {
      setWfBusy(false);
    }
  };

  const handleChecklistSubmit = async (e) => {
    e.preventDefault();
    setChecklistSaving(true);
    setChecklistMsg(null);
    try {
      await api.submitTargetApprovalChecklist(id, checklistForm);
      setChecklistMsg({ type: 'success', text: '7-item human approval checklist recorded successfully.' });
      await loadTargetDetails();
    } catch (err) {
      setChecklistMsg({ type: 'error', text: err.message || 'Checklist validation failed' });
    } finally {
      setChecklistSaving(false);
    }
  };

  if (loading) return <LoadingSpinner message="Loading target security dossier..." />;
  if (!target) return <div className="text-slate-400 p-6">Target scope not found.</div>;

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <PageHeader
        title={target.name}
        subtitle={`${target.organization || 'Independent'} • ${target.domain}`}
        breadcrumbs={[
          { label: 'Targets', href: '/targets' },
          { label: target.name },
        ]}
        actions={
          <div className="flex items-center space-x-2.5">
            <SecondaryAction
              label="Scope Governance"
              icon={ShieldCheck}
              onClick={openAuthModal}
            />
            <a
              href={api.exportTargetEvidenceUrl(id)}
              download={`evidence_${target.domain}_vault.zip`}
              className="inline-flex items-center space-x-2 px-3.5 py-2 rounded-lg font-medium text-sm transition-all bg-slate-900 hover:bg-slate-800 text-amber-300 border border-slate-700/80 shadow-sm"
              title="Download SHA-256 sealed ZIP evidence package"
            >
              <Archive className="w-4 h-4 text-amber-400" />
              <span>Export ZIP</span>
            </a>
            <SecondaryAction
              label="Refresh Probe"
              icon={RefreshCw}
              onClick={handleProbe}
              loading={probing}
            />
            <PrimaryAction
              label="Launch Investigation"
              icon={Play}
              to="/investigations"
            />
          </div>
        }
      />

      {probeMessage && (
        <div className="p-3 bg-cyan-950/40 border border-cyan-800/60 rounded-xl text-xs text-cyan-300 flex items-center space-x-2">
          <CheckCircle2 className="w-4 h-4 text-cyan-400 shrink-0" />
          <span>{probeMessage}</span>
        </div>
      )}

      {/* Target Key Info Bar */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        <div className="p-4 bg-slate-900/90 border border-slate-800/80 rounded-xl">
          <div className="text-[11px] text-slate-400 uppercase font-mono font-medium">Total Findings</div>
          <div className="text-2xl font-bold font-mono text-slate-100 mt-1">{target.finding_count || findings.length}</div>
          <div className="text-[11px] text-slate-400 mt-0.5">Vulnerabilities cataloged</div>
        </div>
        <div className="p-4 bg-slate-900/90 border border-slate-800/80 rounded-xl">
          <div className="text-[11px] text-slate-400 uppercase font-mono font-medium">Investigations</div>
          <div className="text-2xl font-bold font-mono text-cyan-400 mt-1">{target.investigation_count || investigations.length}</div>
          <div className="text-[11px] text-slate-400 mt-0.5">Audit jobs executed</div>
        </div>
        <div className="p-4 bg-slate-900/90 border border-slate-800/80 rounded-xl">
          <div className="text-[11px] text-slate-400 uppercase font-mono font-medium">Rate Limit Cap</div>
          <div className="text-2xl font-bold font-mono text-slate-100 mt-1">{target.rate_limit_per_min || 60} <span className="text-xs font-normal text-slate-400">rpm</span></div>
          <div className="text-[11px] text-slate-400 mt-0.5">Polite crawler ceiling</div>
        </div>
        <div className="p-4 bg-slate-900/90 border border-slate-800/80 rounded-xl">
          <div className="text-[11px] text-slate-400 uppercase font-mono font-medium">Scope Status</div>
          <div className="mt-2">
            <StatusIndicator status={target.status || 'ACTIVE'} />
          </div>
        </div>
      </div>

      {/* Structured Tab Navigation */}
      <div className="flex border-b border-slate-800 space-x-1 text-xs font-medium">
        {[
          { key: 'overview', label: 'Overview & Profile' },
          { key: 'scope', label: 'Scope & Authorization' },
          { key: 'findings', label: `Findings (${findings.length})` },
          { key: 'workflow', label: 'Workflow & Readiness' },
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

      {/* TAB 1: OVERVIEW & PROFILE */}
      {activeTab === 'overview' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 space-y-6">
            {/* Metadata Card */}
            <div className="bg-slate-900/90 border border-slate-800/80 rounded-2xl p-6 shadow-sm space-y-4">
              <h3 className="card-title border-b border-slate-800 pb-3 flex items-center space-x-2">
                <FileText className="w-4 h-4 text-cyan-400" />
                <span>Target Profile & Website Metadata</span>
              </h3>

              <div className="space-y-3 text-xs">
                {target.website_title && (
                  <div>
                    <span className="text-slate-400">Website Title: </span>
                    <span className="text-slate-100 font-semibold">{target.website_title}</span>
                  </div>
                )}
                {target.description && (
                  <div>
                    <span className="text-slate-400">Description: </span>
                    <p className="text-slate-300 mt-1 leading-relaxed">{target.description}</p>
                  </div>
                )}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2 border-t border-slate-800/80">
                  <div>
                    <span className="text-slate-400">Category: </span>
                    <span className="text-slate-200">{target.category || 'General Technology'}</span>
                  </div>
                  <div>
                    <span className="text-slate-400">Platform / CMS: </span>
                    <span className="text-cyan-300 font-bold">{target.cms || 'Generic Web Application'}</span>
                  </div>
                </div>

                {target.notes && (
                  <div className="pt-2 border-t border-slate-800/80">
                    <span className="text-slate-400 block mb-1">Researcher Notes:</span>
                    <p className="p-3 bg-slate-950 border border-slate-800 rounded-xl text-slate-300 leading-relaxed">
                      {target.notes}
                    </p>
                  </div>
                )}
              </div>
            </div>

            {/* Detected Technologies */}
            <div className="bg-slate-900/90 border border-slate-800/80 rounded-2xl p-6 shadow-sm space-y-4">
              <h3 className="card-title border-b border-slate-800 pb-3 flex items-center space-x-2">
                <Cpu className="w-4 h-4 text-cyan-400" />
                <span>Detected Technology Stack</span>
              </h3>
              {target.technologies && target.technologies.length > 0 ? (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  {target.technologies.map((tech) => (
                    <div
                      key={tech.id}
                      className="p-3.5 bg-slate-950/80 border border-slate-800 rounded-xl flex justify-between items-center text-xs"
                    >
                      <div>
                        <span className="font-semibold text-slate-200">{tech.name}</span>
                        <div className="text-[11px] text-slate-400 mt-0.5">{tech.category || 'Framework'}</div>
                      </div>
                      <div className="text-right">
                        {tech.version && (
                          <span className="px-2 py-0.5 bg-slate-800 text-slate-300 rounded font-mono text-[10px] block mb-1">
                            v{tech.version}
                          </span>
                        )}
                        <span className="text-[10px] text-emerald-400 font-mono font-bold">
                          {Math.round((tech.confidence_score || 1.0) * 100)}% conf
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-slate-400 py-3">
                  No technologies fingerprinted yet. Click "Refresh Probe" to scan response headers.
                </p>
              )}
            </div>
          </div>

          {/* Right Column: Security Contacts & Quick Links */}
          <div className="space-y-6">
            <div className="bg-slate-900/90 border border-slate-800/80 rounded-2xl p-6 shadow-sm space-y-4">
              <h3 className="card-title border-b border-slate-800 pb-3 flex items-center space-x-2">
                <Mail className="w-4 h-4 text-cyan-400" />
                <span>Security Contacts & VDP</span>
              </h3>

              {contacts.length === 0 ? (
                <p className="text-xs text-slate-400">
                  No explicit security contacts cataloged for this target domain. Check `security.txt` or the Discover Programs directory.
                </p>
              ) : (
                <div className="space-y-2">
                  {contacts.map((c) => (
                    <div key={c.id} className="p-3 bg-slate-950/80 border border-slate-800 rounded-xl text-xs space-y-1">
                      <div className="font-semibold text-slate-200">{c.name || 'Security Team'}</div>
                      <div className="text-cyan-400 font-mono text-[11px]">{c.email || c.contact_value}</div>
                      <div className="text-[10px] text-slate-500">{c.role || 'Vulnerability Disclosure'}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: SCOPE & AUTHORIZATION */}
      {activeTab === 'scope' && (
        <div className="space-y-6">
          <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-5">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="card-title flex items-center space-x-2">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                <span>Scope Boundaries & Permitted Testing Posture</span>
              </h3>
              <PrimaryAction
                label="Edit Scope Governance"
                icon={Edit3}
                onClick={openAuthModal}
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs font-mono">
              <div className="p-4 bg-slate-950 rounded-xl border border-slate-800">
                <span className="text-slate-400 text-[10px] uppercase font-semibold block">Authorization Status</span>
                <span className="text-sm font-bold text-emerald-400 mt-1 block">
                  {target.authorization_status || 'UNAUTHORIZED_PASSIVE_ONLY'}
                </span>
                <span className="text-[11px] text-slate-400 mt-1 block">
                  {target.authorization_status?.startsWith('AUTHORIZED')
                    ? 'Active crawling & heuristic tests permitted'
                    : 'Restricted strictly to non-intrusive passive reconnaissance'}
                </span>
              </div>

              <div className="p-4 bg-slate-950 rounded-xl border border-slate-800">
                <span className="text-slate-400 text-[10px] uppercase font-semibold block">Operator Approval</span>
                <span className="text-sm font-bold text-cyan-400 mt-1 block">
                  {target.operator_approval_status || 'PENDING_REVIEW'}
                </span>
                <span className="text-[11px] text-slate-400 mt-1 block">
                  {target.authorized_by ? `Signed off by: ${target.authorized_by}` : 'Pending human verification'}
                </span>
              </div>
            </div>

            <div className="space-y-3 text-xs">
              <div>
                <span className="text-slate-400 block mb-1 font-semibold">In-Scope Hosts & Paths:</span>
                <div className="p-3 bg-slate-950 rounded-xl border border-slate-800 text-emerald-400 font-mono text-[11px]">
                  {Array.isArray(target.in_scope_paths) ? target.in_scope_paths.join(', ') : (target.in_scope_paths || '["/"]')}
                </div>
              </div>

              <div>
                <span className="text-slate-400 block mb-1 font-semibold">Out-of-Scope Paths (Strict Crawler Exclusion):</span>
                <div className="p-3 bg-slate-950 rounded-xl border border-slate-800 text-rose-400 font-mono text-[11px]">
                  {Array.isArray(target.out_of_scope_paths) ? target.out_of_scope_paths.join(', ') : (target.out_of_scope_paths || '["/admin", "/login"]')}
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2">
                <div>
                  <span className="text-slate-400 block mb-1">Allowed Ports:</span>
                  <span className="font-mono text-cyan-400">{target.allowed_ports || '80, 443'}</span>
                </div>
                <div>
                  <span className="text-slate-400 block mb-1">Permitted Methods:</span>
                  <span className="font-mono text-slate-200">{target.permitted_methods || 'GET, HEAD, OPTIONS'}</span>
                </div>
              </div>

              <div className="pt-2">
                <span className="text-slate-400 block mb-1">Prohibited Actions:</span>
                <p className="p-3 bg-slate-950 border border-slate-800 rounded-xl text-amber-300 font-mono text-[11px]">
                  {target.prohibited_actions || 'No DoS, No aggressive fuzzing, No data alteration'}
                </p>
              </div>
            </div>
          </div>

          {/* 7-Item Human Engagement Approval Checklist */}
          <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="card-title flex items-center space-x-2">
                <ShieldCheck className="w-4 h-4 text-cyan-400" />
                <span>7-Item Human Engagement Approval Checklist</span>
              </h3>
              {target.human_approved_by && (
                <span className="px-2.5 py-0.5 rounded-full text-[10px] bg-emerald-950/80 text-emerald-300 border border-emerald-800 font-mono">
                  Signed by {target.human_approved_by}
                </span>
              )}
            </div>

            {checklistMsg && (
              <div className={`p-3 rounded-xl border text-xs ${
                checklistMsg.type === 'success'
                  ? 'bg-emerald-950/50 border-emerald-800 text-emerald-300'
                  : 'bg-rose-950/50 border-rose-800 text-rose-300'
              }`}>
                {checklistMsg.text}
              </div>
            )}

            <form onSubmit={handleChecklistSubmit} className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <input
                  type="text"
                  required
                  placeholder="Operator Name (approved_by)"
                  value={checklistForm.approved_by}
                  onChange={(e) => setChecklistForm({ ...checklistForm, approved_by: e.target.value })}
                  className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 text-xs"
                />
                <input
                  type="text"
                  required
                  placeholder="Consent / Policy URL Ref"
                  value={checklistForm.written_authorization_ref}
                  onChange={(e) => setChecklistForm({ ...checklistForm, written_authorization_ref: e.target.value })}
                  className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 text-xs"
                />
                <input
                  type="text"
                  placeholder="Emergency Stop Contact"
                  value={checklistForm.emergency_stop_contact}
                  onChange={(e) => setChecklistForm({ ...checklistForm, emergency_stop_contact: e.target.value })}
                  className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 text-xs"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 text-xs">
                {[
                  ['scope_verified', '1. Exact in-scope host/paths verified'],
                  ['vdp_safe_harbor_checked', '2. VDP Safe Harbor terms confirmed'],
                  ['rate_limit_confirmed', '3. Conservative rate limit confirmed'],
                  ['excluded_paths_reviewed', '4. Out-of-scope paths excluded'],
                  ['non_destructive_pledge', '5. Strictly non-destructive testing pledge'],
                  ['reporting_channel_verified', '6. Verified security contact/portal'],
                  ['emergency_stop_defined', '7. Immediate abort contact recorded'],
                ].map(([key, label]) => (
                  <label key={key} className="flex items-center space-x-2.5 p-3 bg-slate-950/80 border border-slate-800 rounded-xl cursor-pointer hover:border-slate-700 transition-colors">
                    <input
                      type="checkbox"
                      checked={checklistForm[key]}
                      onChange={(e) => setChecklistForm({ ...checklistForm, [key]: e.target.checked })}
                      className="rounded bg-slate-900 border-slate-700 text-cyan-500 focus:ring-0"
                    />
                    <span className="text-slate-300 text-[11px]">{label}</span>
                  </label>
                ))}
              </div>

              <div className="flex justify-end pt-2">
                <PrimaryAction
                  label="Record Human Approval Checklist"
                  icon={ShieldCheck}
                  type="submit"
                  loading={checklistSaving}
                />
              </div>
            </form>
          </div>
        </div>
      )}

      {/* TAB 3: FINDINGS */}
      {activeTab === 'findings' && (
        <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="card-title">Associated Security Findings</h3>
            <span className="text-xs font-mono text-slate-400">{findings.length} findings cataloged</span>
          </div>

          {findings.length === 0 ? (
            <EmptyState
              title="No findings for this target yet"
              description="Launch an investigation audit to discover candidate issues."
              actionLabel="Launch Investigation"
              actionLink="/investigations"
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 uppercase text-[10px] font-mono">
                    <th className="py-2.5 px-3">Severity</th>
                    <th className="py-2.5 px-3">Title & Category</th>
                    <th className="py-2.5 px-3">Verification</th>
                    <th className="py-2.5 px-3 text-right">Confidence</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-sans">
                  {findings.map((f) => (
                    <tr key={f.id} className="hover:bg-slate-800/30 transition-colors">
                      <td className="py-2.5 px-3">
                        <StatusIndicator status={f.severity} type="severity" />
                      </td>
                      <td className="py-2.5 px-3">
                        <Link to={`/findings/${f.id}`} className="font-semibold text-slate-200 hover:text-cyan-300 block">
                          {f.title}
                        </Link>
                        <span className="text-[10px] text-slate-400 font-mono">{f.category}</span>
                      </td>
                      <td className="py-2.5 px-3">
                        <StatusIndicator status={f.verification_status || 'UNVERIFIED'} />
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono font-bold text-slate-200">
                        {f.confidence_score ? `${Math.round(f.confidence_score * 100)}%` : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* TAB 4: WORKFLOW & READINESS */}
      {activeTab === 'workflow' && (
        <div className="space-y-6">
          {/* External Engagement Readiness Gate */}
          {readiness && (
            <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-4">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <h3 className="card-title flex items-center space-x-2">
                  <ShieldAlert className={`w-4 h-4 ${readiness.ready_for_active_engagement ? 'text-emerald-400' : 'text-amber-400'}`} />
                  <span>External Engagement Readiness Gate</span>
                </h3>
                <span className={`px-2.5 py-0.5 rounded-full text-xs font-mono font-medium ${
                  readiness.ready_for_active_engagement
                    ? 'bg-emerald-950/80 text-emerald-300 border border-emerald-700/60'
                    : 'bg-amber-950/80 text-amber-300 border border-amber-700/60'
                }`}>
                  {readiness.passed_criteria_count}/{readiness.total_criteria_count} — {readiness.allowed_posture}
                </span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                {(readiness.criteria || []).map((crit) => (
                  <div key={crit.criterion_id} className="p-3 bg-slate-950/80 border border-slate-800 rounded-xl flex items-start space-x-2.5">
                    <CheckCircle2 className={`w-4 h-4 shrink-0 mt-0.5 ${crit.passed ? 'text-emerald-400' : 'text-rose-400'}`} />
                    <div>
                      <div className="text-slate-200 font-semibold">{crit.title}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5">{crit.detail}</div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Past Investigations List */}
          <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-4">
            <h3 className="card-title border-b border-slate-800 pb-3">Audit Job History</h3>
            {investigations.length === 0 ? (
              <p className="text-xs text-slate-400 py-2">No audits executed for this target yet.</p>
            ) : (
              <div className="space-y-2">
                {investigations.map((inv) => (
                  <div key={inv.id} className="p-3 bg-slate-950 border border-slate-800 rounded-xl flex items-center justify-between text-xs">
                    <div>
                      <div className="font-semibold text-slate-200">{inv.title || `Investigation #${inv.id}`}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5">{inv.target_url}</div>
                    </div>
                    <StatusIndicator status={inv.status} />
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Scope Governance Modal */}
      <Modal
        isOpen={isAuthModalOpen}
        onClose={() => setIsAuthModalOpen(false)}
        title="Configure Scope Governance & Authorization"
      >
        <form onSubmit={handleAuthSubmit} className="space-y-4 text-xs font-sans">
          {authError && (
            <div className="p-3 bg-rose-950/50 border border-rose-800 rounded-xl text-rose-300">
              {authError}
            </div>
          )}

          <div>
            <label className="block text-slate-300 mb-1 font-medium">Authorization Status</label>
            <select
              value={authForm.authorization_status}
              onChange={(e) => setAuthForm({ ...authForm, authorization_status: e.target.value })}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
            >
              <option value="UNAUTHORIZED_PASSIVE_ONLY">UNAUTHORIZED_PASSIVE_ONLY (Passive inspection)</option>
              <option value="AUTHORIZED_VDP_POLICY">AUTHORIZED_VDP_POLICY (Public VDP / Safe Harbor)</option>
              <option value="AUTHORIZED_PRIVATE_BOUNTY">AUTHORIZED_PRIVATE_BOUNTY (Private invitation)</option>
              <option value="AUTHORIZED_WRITTEN_CONSENT">AUTHORIZED_WRITTEN_CONSENT (Explicit contract)</option>
            </select>
          </div>

          <div>
            <label className="block text-slate-300 mb-1 font-medium">Operator Approval</label>
            <select
              value={authForm.operator_approval_status}
              onChange={(e) => setAuthForm({ ...authForm, operator_approval_status: e.target.value })}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
            >
              <option value="PENDING_REVIEW">PENDING_REVIEW</option>
              <option value="APPROVED">APPROVED</option>
              <option value="REJECTED">REJECTED</option>
            </select>
          </div>

          <div>
            <label className="block text-slate-300 mb-1 font-medium">In-Scope Hosts / Paths (JSON array or string)</label>
            <input
              type="text"
              value={authForm.in_scope_paths}
              onChange={(e) => setAuthForm({ ...authForm, in_scope_paths: e.target.value })}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 font-mono text-xs"
            />
          </div>

          <div>
            <label className="block text-slate-300 mb-1 font-medium">Out-of-Scope Paths (Excluded)</label>
            <input
              type="text"
              value={authForm.out_of_scope_paths}
              onChange={(e) => setAuthForm({ ...authForm, out_of_scope_paths: e.target.value })}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 font-mono text-xs"
            />
          </div>

          <div className="flex justify-end space-x-3 pt-3 border-t border-slate-800">
            <SecondaryAction
              label="Cancel"
              onClick={() => setIsAuthModalOpen(false)}
            />
            <PrimaryAction
              label="Save Governance"
              type="submit"
              loading={authSaving}
            />
          </div>
        </form>
      </Modal>
    </div>
  );
}
