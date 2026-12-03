import React, { useState, useEffect } from 'react';
import {
  Building2,
  Users,
  CheckCircle2,
  AlertCircle,
  ShieldCheck,
  FileText,
  Mail,
  Send,
  Lock,
  Award,
  DollarSign,
  Clock,
  ArrowRight,
  Search,
  Filter,
  Download,
  ExternalLink,
  Eye,
  RefreshCw,
  Plus,
  ChevronRight,
  Sparkles,
  ShieldAlert,
  Info,
} from 'lucide-react';
import { api } from '../services/api';
import { useResearchMode } from '../context/ResearchModeContext';

export function OutreachPage() {
  const { researchMode, isGuided } = useResearchMode();
  const [activeTab, setActiveTab] = useState('dashboard');
  const [analytics, setAnalytics] = useState(null);
  const [companies, setCompanies] = useState([]);
  const [selectedCompany, setSelectedCompany] = useState(null);
  const [reminders, setReminders] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [filterClass, setFilterClass] = useState('ALL');

  // Wizard State
  const [wizardStep, setWizardStep] = useState(1);
  const [wizardTarget, setWizardTarget] = useState(null);
  const [wizardCompany, setWizardCompany] = useState(null);
  const [wizardFindings, setWizardFindings] = useState([]);
  const [selectedFindingIds, setSelectedFindingIds] = useState([]);
  const [groupedFindings, setGroupedFindings] = useState([]);
  const [campaignId, setCampaignId] = useState(null);
  const [evidencePackage, setEvidencePackage] = useState(null);
  const [generatedReport, setGeneratedReport] = useState(null);
  const [emailDraft, setEmailDraft] = useState(null);
  const [isApproved, setIsApproved] = useState(false);
  const [dispatchResult, setDispatchResult] = useState(null);
  const [approverName, setApproverName] = useState('Lead Researcher');
  const [approvalNotes, setApprovalNotes] = useState('Scope verified. Ready for disclosure.');

  const fetchCoreData = async () => {
    try {
      setLoading(true);
      setError(null);
      const [analyticsRes, companiesRes, remindersRes] = await Promise.all([
        api.getOutreachAnalytics(),
        api.getOutreachCompanies(),
        api.getOutreachReminders(),
      ]);
      setAnalytics(analyticsRes);
      setCompanies(companiesRes?.companies || []);
      setReminders(remindersRes?.reminders || []);
    } catch (err) {
      console.error('Failed to load outreach data:', err);
      setError('Unable to connect to Outreach Manager backend services.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchCoreData();
  }, []);

  const handleSelectCompany = async (companyId) => {
    try {
      const details = await api.getOutreachCompany(companyId);
      setSelectedCompany(details);
    } catch (err) {
      console.error('Failed to fetch company details:', err);
    }
  };

  const handleStartWizard = (company) => {
    setWizardCompany(company);
    if (company.targets && company.targets.length > 0) {
      setWizardTarget(company.targets[0]);
    }
    setWizardStep(1);
    setActiveTab('wizard');
  };

  const handleLoadFindingsForWizard = async () => {
    if (!wizardCompany) return;
    try {
      setLoading(true);
      const res = await api.getOutreachCompanyFindings(wizardCompany.id);
      setWizardFindings(res.findings || []);
      // Select all findings ready for reporting by default
      const readyIds = (res.findings || []).map((f) => f.id);
      setSelectedFindingIds(readyIds);
      setWizardStep(2);
    } catch (err) {
      console.error('Failed to load findings:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleCreateCampaignAndGroup = async () => {
    if (!wizardCompany || !wizardTarget) return;
    try {
      setLoading(true);
      // 1. Create campaign
      const camp = await api.createOutreachCampaign({
        name: `Outreach — ${wizardCompany.name} (${wizardTarget.domain})`,
        company_id: wizardCompany.id,
        target_id: wizardTarget.id,
        campaign_type: 'COMBINED',
      });
      setCampaignId(camp.id);

      // 2. Group findings
      const grpRes = await api.groupOutreachFindings(camp.id, {
        finding_ids: selectedFindingIds,
      });
      setGroupedFindings(grpRes.groups || []);
      setWizardStep(4);
    } catch (err) {
      console.error('Failed to group findings:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleBuildEvidence = async () => {
    if (!campaignId) return;
    try {
      setLoading(true);
      const pkg = await api.buildOutreachEvidence(campaignId, {});
      setEvidencePackage(pkg);
      setWizardStep(6);
    } catch (err) {
      console.error('Failed to build evidence package:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleGenerateReport = async (reportType = 'COMBINED') => {
    if (!campaignId) return;
    try {
      setLoading(true);
      const rep = await api.generateOutreachReport(campaignId, { report_type: reportType });
      setGeneratedReport(rep);
      setWizardStep(7);
    } catch (err) {
      console.error('Failed to generate report:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleComposeEmail = async (templateName = 'INITIAL_OUTREACH') => {
    if (!campaignId) return;
    try {
      setLoading(true);
      const draft = await api.composeOutreachEmail(campaignId, { template_name: templateName });
      setEmailDraft(draft);
      setWizardStep(8);
    } catch (err) {
      console.error('Failed to compose draft:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleApprove = async () => {
    if (!campaignId) return;
    try {
      setLoading(true);
      await api.approveOutreachCampaign(campaignId, {
        approved_by: approverName,
        approval_notes: approvalNotes,
      });
      setIsApproved(true);
      setWizardStep(10);
    } catch (err) {
      console.error('Approval error:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleDispatch = async () => {
    if (!campaignId) return;
    try {
      setLoading(true);
      const res = await api.dispatchOutreachCampaign(campaignId, {
        channel: 'MANUAL_EMAIL',
        notes: 'Dispatched with verified evidence package and report.',
      });
      setDispatchResult(res);
      setWizardStep(11);
      fetchCoreData();
    } catch (err) {
      console.error('Dispatch error:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleDismissReminder = async (id) => {
    try {
      await api.dismissOutreachReminder(id);
      fetchCoreData();
    } catch (err) {
      console.error('Failed to dismiss reminder:', err);
    }
  };

  const filteredCompanies = companies.filter((c) => {
    const matchesSearch =
      c.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      c.domain.toLowerCase().includes(searchQuery.toLowerCase());
    const matchesClass = filterClass === 'ALL' || c.classification === filterClass;
    return matchesSearch && matchesClass;
  });

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 border-b border-slate-800 pb-5">
        <div>
          <div className="flex items-center space-x-2">
            <h1 className="text-2xl font-bold font-mono text-slate-100 flex items-center gap-2">
              <Building2 className="w-6 h-6 text-cyan-400" />
              Company Disclosure & Outreach Manager
            </h1>
            <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-cyan-500/10 text-cyan-300 border border-cyan-500/30 font-semibold">
              v3.0.0 Stable
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1 font-mono">
            Intelligent finding-to-company reporting, evidence packaging, contact intelligence & responsible communication.
          </p>
        </div>

        {/* Quick Navigation Tabs */}
        <div className="flex items-center gap-1.5 bg-slate-900/90 p-1 rounded-lg border border-slate-800">
          {[
            { id: 'dashboard', label: 'Dashboard & Analytics', icon: Sparkles },
            { id: 'directory', label: 'Company Directory', icon: Building2 },
            { id: 'wizard', label: 'Finding-to-Company Wizard', icon: Send },
            { id: 'reminders', label: 'SLA Reminders', icon: Clock },
          ].map((tab) => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`flex items-center space-x-1.5 px-3 py-1.5 rounded-md text-xs font-mono font-medium transition-all ${
                activeTab === tab.id
                  ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 shadow-sm'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
              }`}
            >
              <tab.icon className="w-3.5 h-3.5" />
              <span>{tab.label}</span>
            </button>
          ))}
        </div>
      </div>

      {/* Guided Mode Banner */}
      {isGuided && (
        <div className="p-3.5 rounded-lg bg-cyan-950/40 border border-cyan-500/30 flex items-start space-x-3">
          <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
          <div className="text-xs text-slate-300 space-y-1">
            <div className="font-semibold text-cyan-300 font-mono">
              Guided Mode Active: Finding-to-Company Disclosure Journey
            </div>
            <p className="text-slate-400 leading-relaxed">
              ProofHunt X helps you transform verified technical findings into professional company reports.
              Select a target, group common root causes, discover official security contacts, attach cryptographically
              hashed evidence, and require explicit approval before any external communication.
            </p>
          </div>
        </div>
      )}

      {/* TAB 1: DASHBOARD & ANALYTICS */}
      {activeTab === 'dashboard' && analytics && (
        <div className="space-y-6">
          {/* Main KPI Matrix */}
          <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-3">
            {[
              {
                label: 'Researched Companies',
                value: analytics.metrics?.total_companies_researched ?? 0,
                icon: Building2,
                color: 'text-cyan-400',
              },
              {
                label: 'Companies with Findings',
                value: analytics.metrics?.companies_with_verified_findings ?? 0,
                icon: ShieldAlert,
                color: 'text-amber-400',
              },
              {
                label: 'Verified Ready Findings',
                value: analytics.metrics?.verified_findings_ready_for_reporting ?? 0,
                icon: CheckCircle2,
                color: 'text-emerald-400',
              },
              {
                label: 'Reports Generated',
                value: analytics.metrics?.reports_generated ?? 0,
                icon: FileText,
                color: 'text-blue-400',
              },
              {
                label: 'Reports Dispatched',
                value: analytics.metrics?.reports_submitted ?? 0,
                icon: Send,
                color: 'text-purple-400',
              },
              {
                label: 'Confirmed Revenue',
                value: `₹${(analytics.metrics?.confirmed_monetary_rewards ?? 0).toFixed(2)}`,
                icon: DollarSign,
                color: 'text-emerald-400',
              },
            ].map((kpi, idx) => (
              <div
                key={idx}
                className="p-3.5 rounded-lg bg-slate-900/80 border border-slate-800/80 flex flex-col justify-between"
              >
                <div className="flex items-center justify-between text-slate-400 mb-2">
                  <span className="text-[11px] font-mono uppercase">{kpi.label}</span>
                  <kpi.icon className={`w-4 h-4 ${kpi.color}`} />
                </div>
                <div className={`text-xl font-bold font-mono ${kpi.color}`}>{kpi.value}</div>
              </div>
            ))}
          </div>

          {/* Operational Metrics & Rates */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="p-4 rounded-lg bg-slate-900/80 border border-slate-800">
              <h3 className="text-xs font-mono font-bold text-slate-200 uppercase mb-3 flex items-center gap-2">
                <Users className="w-4 h-4 text-cyan-400" />
                Response & Acceptance Rates
              </h3>
              <div className="space-y-3 text-xs">
                <div>
                  <div className="flex justify-between text-slate-400 mb-1">
                    <span>Vendor Response Rate</span>
                    <span className="font-mono text-cyan-300">
                      {analytics.metrics?.response_rate_percent}%
                    </span>
                  </div>
                  <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                    <div
                      className="h-full bg-cyan-500 rounded-full"
                      style={{ width: `${Math.min(100, analytics.metrics?.response_rate_percent || 0)}%` }}
                    />
                  </div>
                </div>
                <div>
                  <div className="flex justify-between text-slate-400 mb-1">
                    <span>Finding Acceptance Rate</span>
                    <span className="font-mono text-emerald-300">
                      {analytics.metrics?.acceptance_rate_percent}%
                    </span>
                  </div>
                  <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                    <div
                      className="h-full bg-emerald-500 rounded-full"
                      style={{ width: `${Math.min(100, analytics.metrics?.acceptance_rate_percent || 0)}%` }}
                    />
                  </div>
                </div>
                <div>
                  <div className="flex justify-between text-slate-400 mb-1">
                    <span>Report Conversion</span>
                    <span className="font-mono text-purple-300">
                      {analytics.metrics?.conversion_rate_percent}%
                    </span>
                  </div>
                  <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                    <div
                      className="h-full bg-purple-500 rounded-full"
                      style={{ width: `${Math.min(100, analytics.metrics?.conversion_rate_percent || 0)}%` }}
                    />
                  </div>
                </div>
              </div>
            </div>

            <div className="p-4 rounded-lg bg-slate-900/80 border border-slate-800">
              <h3 className="text-xs font-mono font-bold text-slate-200 uppercase mb-3 flex items-center gap-2">
                <Building2 className="w-4 h-4 text-cyan-400" />
                Company Classifications
              </h3>
              <div className="space-y-2 text-xs">
                {Object.entries(analytics.charts?.companies_by_classification || {}).map(([cls, count]) => (
                  <div key={cls} className="flex justify-between items-center text-slate-300">
                    <span className="capitalize">{cls.replace(/_/g, ' ').toLowerCase()}</span>
                    <span className="px-1.5 py-0.5 rounded bg-slate-800 font-mono text-[10px] text-cyan-300">
                      {count}
                    </span>
                  </div>
                ))}
              </div>
            </div>

            <div className="p-4 rounded-lg bg-slate-900/80 border border-slate-800">
              <h3 className="text-xs font-mono font-bold text-slate-200 uppercase mb-3 flex items-center gap-2">
                <Clock className="w-4 h-4 text-cyan-400" />
                Active SLA Reminders ({reminders.length})
              </h3>
              {reminders.length === 0 ? (
                <p className="text-xs text-slate-500 font-mono">No pending follow-up deadlines.</p>
              ) : (
                <div className="space-y-2">
                  {reminders.slice(0, 3).map((r) => (
                    <div
                      key={r.id}
                      className="p-2 rounded bg-slate-950/60 border border-slate-800 flex justify-between items-center text-xs"
                    >
                      <div>
                        <div className="font-semibold text-slate-200">{r.company_name}</div>
                        <div className="text-[10px] text-slate-400 font-mono">{r.reminder_tier} reminder</div>
                      </div>
                      <button
                        onClick={() => handleDismissReminder(r.id)}
                        className="text-[10px] px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300"
                      >
                        Dismiss
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Quick Actions & Recent Timeline */}
          <div className="p-4 rounded-lg bg-slate-900/80 border border-slate-800">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-xs font-mono font-bold text-slate-200 uppercase flex items-center gap-2">
                <Clock className="w-4 h-4 text-cyan-400" />
                Recent Outreach Communication Stream
              </h3>
              <button
                onClick={() => setActiveTab('directory')}
                className="text-xs text-cyan-400 hover:underline flex items-center gap-1 font-mono"
              >
                Browse Company Directory <ArrowRight className="w-3 h-3" />
              </button>
            </div>
            {analytics.recent_timeline?.length === 0 ? (
              <p className="text-xs text-slate-500 font-mono py-4 text-center">
                Zero outreach communications dispatched yet. Ready to start your first campaign.
              </p>
            ) : (
              <div className="divide-y divide-slate-800">
                {analytics.recent_timeline.map((item) => (
                  <div key={item.id} className="py-2.5 flex items-center justify-between text-xs">
                    <div>
                      <span className="font-semibold text-slate-200">{item.summary}</span>
                      <span className="text-[10px] text-slate-500 ml-2 font-mono">{item.reference_code}</span>
                    </div>
                    <span className="text-[10px] text-slate-400 font-mono">{item.date?.split('T')[0]}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: COMPANY DIRECTORY */}
      {activeTab === 'directory' && (
        <div className="space-y-4">
          {/* Search & Filter Bar */}
          <div className="flex flex-col sm:flex-row gap-3 items-center justify-between bg-slate-900/80 p-3 rounded-lg border border-slate-800">
            <div className="relative flex-1 w-full sm:max-w-md">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search companies by name, domain, industry..."
                className="w-full pl-9 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-md text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 font-mono"
              />
            </div>
            <div className="flex items-center gap-2 w-full sm:w-auto">
              <Filter className="w-3.5 h-3.5 text-slate-400" />
              <select
                value={filterClass}
                onChange={(e) => setFilterClass(e.target.value)}
                className="bg-slate-950 border border-slate-800 text-xs text-slate-300 rounded-md px-2.5 py-1.5 focus:outline-none focus:border-cyan-500 font-mono"
              >
                <option value="ALL">All Classifications</option>
                <option value="GENERAL_BUSINESS">General Business</option>
                <option value="ECOMMERCE">E-Commerce</option>
                <option value="TECH_COMPANY">Tech Company</option>
                <option value="BUG_BOUNTY_ORG">Bug Bounty Program</option>
                <option value="PUBLIC_VDP">Public VDP</option>
              </select>
            </div>
          </div>

          {/* Company Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {filteredCompanies.map((c) => (
              <div
                key={c.id}
                className="p-4 rounded-lg bg-slate-900/80 border border-slate-800/80 hover:border-cyan-500/40 transition-all flex flex-col justify-between"
              >
                <div>
                  <div className="flex items-start justify-between gap-2 mb-2">
                    <div>
                      <h4 className="font-semibold text-sm text-slate-100">{c.name}</h4>
                      <p className="text-[11px] font-mono text-cyan-400 truncate max-w-[200px]">{c.domain}</p>
                    </div>
                    <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-300 border border-slate-700">
                      {c.classification_label || c.classification}
                    </span>
                  </div>
                  <p className="text-xs text-slate-400 line-clamp-2 mb-3">
                    {c.industry || 'General Web Services'} • {c.country || 'Global'}
                  </p>
                  <div className="flex items-center gap-3 text-[11px] font-mono text-slate-400 mb-3">
                    <span>{c.targets_count} target(s)</span>
                    <span>•</span>
                    <span className="text-amber-400">{c.findings_count} finding(s)</span>
                    <span>•</span>
                    <span>{c.contacts_count} contact(s)</span>
                  </div>
                </div>

                <div className="flex items-center gap-2 pt-3 border-t border-slate-800/80">
                  <button
                    onClick={() => handleSelectCompany(c.id)}
                    className="flex-1 py-1 px-2.5 rounded bg-slate-800 hover:bg-slate-750 text-slate-200 text-xs font-mono transition-all text-center"
                  >
                    View Details
                  </button>
                  <button
                    onClick={() => handleStartWizard(c)}
                    className="flex-1 py-1 px-2.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-mono transition-all font-semibold text-center flex items-center justify-center gap-1"
                  >
                    Start Outreach <ChevronRight className="w-3 h-3" />
                  </button>
                </div>
              </div>
            ))}
          </div>

          {/* Company Details Modal / Drawer */}
          {selectedCompany && (
            <div className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4">
              <div className="bg-slate-900 border border-slate-800 rounded-xl max-w-2xl w-full max-h-[85vh] overflow-y-auto p-6 space-y-4 shadow-2xl">
                <div className="flex justify-between items-start border-b border-slate-800 pb-3">
                  <div>
                    <h3 className="text-lg font-bold text-slate-100">{selectedCompany.name}</h3>
                    <p className="text-xs font-mono text-cyan-400">{selectedCompany.domain}</p>
                  </div>
                  <button
                    onClick={() => setSelectedCompany(null)}
                    className="text-slate-400 hover:text-slate-200 text-sm font-mono"
                  >
                    Close [X]
                  </button>
                </div>

                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div>
                    <span className="text-slate-400">Industry:</span>
                    <p className="font-semibold text-slate-200">{selectedCompany.industry || 'N/A'}</p>
                  </div>
                  <div>
                    <span className="text-slate-400">Classification:</span>
                    <p className="font-semibold text-cyan-300">{selectedCompany.classification_label}</p>
                  </div>
                  <div>
                    <span className="text-slate-400">Security Contact:</span>
                    <p className="font-semibold text-slate-200">
                      {selectedCompany.security_txt_url ? (
                        <a href={selectedCompany.security_txt_url} target="_blank" rel="noreferrer" className="text-cyan-400 underline">
                          RFC 9116 security.txt
                        </a>
                      ) : (
                        'Standard Form'
                      )}
                    </p>
                  </div>
                  <div>
                    <span className="text-slate-400">Total Findings:</span>
                    <p className="font-semibold text-amber-400">{selectedCompany.total_findings}</p>
                  </div>
                </div>

                {/* Contacts List */}
                <div>
                  <h4 className="text-xs font-mono font-bold text-slate-300 uppercase mb-2">
                    Verified Contacts ({selectedCompany.contacts?.length || 0})
                  </h4>
                  {selectedCompany.contacts?.length === 0 ? (
                    <p className="text-xs text-slate-500 font-mono">No direct contacts indexed yet.</p>
                  ) : (
                    <div className="space-y-1.5">
                      {selectedCompany.contacts.map((ct) => (
                        <div
                          key={ct.id}
                          className="p-2 rounded bg-slate-950 border border-slate-800 flex justify-between items-center text-xs"
                        >
                          <div>
                            <span className="font-semibold text-slate-200">{ct.email_or_url}</span>
                            <span className="text-[10px] text-slate-400 ml-2">({ct.department})</span>
                          </div>
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-cyan-950 text-cyan-300 border border-cyan-800">
                            {ct.confidence_level}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="flex justify-end gap-2 pt-3 border-t border-slate-800">
                  <button
                    onClick={() => {
                      const c = selectedCompany;
                      setSelectedCompany(null);
                      handleStartWizard(c);
                    }}
                    className="px-4 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-mono text-xs font-semibold"
                  >
                    Launch Outreach Wizard
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 3: 12-STEP FINDING-TO-COMPANY WIZARD */}
      {activeTab === 'wizard' && (
        <div className="p-6 rounded-xl bg-slate-900/90 border border-slate-800 space-y-6">
          {/* Stepper Progress */}
          <div className="border-b border-slate-800 pb-4">
            <div className="flex items-center justify-between text-xs font-mono text-slate-400 mb-2">
              <span>Step {wizardStep} of 12</span>
              <span className="text-cyan-400 font-semibold">
                {wizardCompany ? `${wizardCompany.name} (${wizardTarget?.domain})` : 'Select Target'}
              </span>
            </div>
            <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
              <div
                className="h-full bg-cyan-500 transition-all duration-300"
                style={{ width: `${(wizardStep / 12) * 100}%` }}
              />
            </div>
          </div>

          {/* STEP 1: Select Target & Company */}
          {wizardStep === 1 && (
            <div className="space-y-4">
              <h3 className="text-sm font-mono font-bold text-slate-200 uppercase flex items-center gap-2">
                <Building2 className="w-4 h-4 text-cyan-400" />
                Step 1: Select Company & In-Scope Target
              </h3>
              <p className="text-xs text-slate-400">
                Choose the company and affected target domain you want to evaluate and report on.
              </p>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 max-h-72 overflow-y-auto">
                {companies.map((c) => (
                  <div
                    key={c.id}
                    onClick={() => {
                      setWizardCompany(c);
                      if (c.targets && c.targets.length > 0) setWizardTarget(c.targets[0]);
                    }}
                    className={`p-3 rounded-lg border cursor-pointer transition-all ${
                      wizardCompany?.id === c.id
                        ? 'bg-cyan-950/40 border-cyan-500 text-white'
                        : 'bg-slate-950/60 border-slate-800 text-slate-300 hover:border-slate-700'
                    }`}
                  >
                    <div className="font-semibold text-xs">{c.name}</div>
                    <div className="text-[11px] font-mono text-slate-400">{c.domain}</div>
                  </div>
                ))}
              </div>
              <div className="flex justify-end pt-3">
                <button
                  disabled={!wizardCompany}
                  onClick={handleLoadFindingsForWizard}
                  className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-xs font-mono font-semibold flex items-center gap-2"
                >
                  Continue to Findings <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}

          {/* STEP 2: Findings Selection & Quality Gate */}
          {wizardStep === 2 && (
            <div className="space-y-4">
              <h3 className="text-sm font-mono font-bold text-slate-200 uppercase flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-cyan-400" />
                Step 2 & 3: Findings Selection & Quality Gate
              </h3>
              <p className="text-xs text-slate-400">
                Review findings for {wizardCompany?.name}. Findings are checked against quality gates (reproduction steps, verified URLs, non-false positive).
              </p>
              {wizardFindings.length === 0 ? (
                <div className="p-8 text-center text-slate-500 font-mono text-xs border border-dashed border-slate-800 rounded-lg">
                  No findings cataloged for this company yet.
                </div>
              ) : (
                <div className="space-y-2 max-h-80 overflow-y-auto">
                  {wizardFindings.map((f) => {
                    const isSelected = selectedFindingIds.includes(f.id);
                    return (
                      <div
                        key={f.id}
                        onClick={() => {
                          setSelectedFindingIds((prev) =>
                            isSelected ? prev.filter((id) => id !== f.id) : [...prev, f.id]
                          );
                        }}
                        className={`p-3 rounded-lg border cursor-pointer transition-all flex items-start justify-between gap-3 ${
                          isSelected
                            ? 'bg-cyan-950/30 border-cyan-500/50'
                            : 'bg-slate-950 border-slate-800 opacity-70'
                        }`}
                      >
                        <div className="space-y-1">
                          <div className="flex items-center gap-2">
                            <input type="checkbox" checked={isSelected} readOnly className="rounded" />
                            <span className="font-semibold text-xs text-slate-200">{f.title}</span>
                          </div>
                          <p className="text-[11px] font-mono text-slate-400">{f.affected_url}</p>
                          <div className="flex items-center gap-2 text-[10px] font-mono">
                            <span className="px-1.5 py-0.2 rounded bg-slate-800 text-cyan-300">{f.audit_type}</span>
                            <span className="px-1.5 py-0.2 rounded bg-slate-800 text-amber-300">{f.severity}</span>
                            <span>Score: {f.readiness?.quality_score}%</span>
                          </div>
                        </div>
                        <span
                          className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                            f.readiness?.is_ready
                              ? 'bg-emerald-950 text-emerald-300 border-emerald-800'
                              : 'bg-amber-950 text-amber-300 border-amber-800'
                          }`}
                        >
                          {f.readiness?.readiness_status}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
              <div className="flex justify-between pt-3">
                <button
                  onClick={() => setWizardStep(1)}
                  className="px-3 py-1.5 rounded bg-slate-800 text-slate-300 text-xs font-mono"
                >
                  Back
                </button>
                <button
                  disabled={selectedFindingIds.length === 0}
                  onClick={handleCreateCampaignAndGroup}
                  className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-xs font-mono font-semibold flex items-center gap-2"
                >
                  Group Findings & Deduplicate <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}

          {/* STEP 4: Intelligent Grouping */}
          {wizardStep === 4 && (
            <div className="space-y-4">
              <h3 className="text-sm font-mono font-bold text-slate-200 uppercase flex items-center gap-2">
                <Filter className="w-4 h-4 text-cyan-400" />
                Step 4: Canonical Grouping & Shared-Template Identification
              </h3>
              <p className="text-xs text-slate-400">
                Findings have been consolidated into unique root causes. Multiple occurrences on shared templates are combined.
              </p>
              <div className="space-y-2">
                {groupedFindings.map((g, idx) => (
                  <div key={idx} className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-xs text-slate-100">{g.group_label}</span>
                      <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-950 text-cyan-300 border border-cyan-800">
                        {g.instances_count} instance(s)
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-400">
                      <strong>Affected URLs ({g.total_affected_urls}):</strong>
                      <div className="font-mono text-[10px] text-cyan-400 truncate mt-0.5">
                        {g.affected_urls.join(', ')}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
              <div className="flex justify-between pt-3">
                <button
                  onClick={() => setWizardStep(2)}
                  className="px-3 py-1.5 rounded bg-slate-800 text-slate-300 text-xs font-mono"
                >
                  Back
                </button>
                <button
                  onClick={handleBuildEvidence}
                  className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-mono font-semibold flex items-center gap-2"
                >
                  Sanitize & Build Evidence Package <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}

          {/* STEP 6: Evidence Package Builder */}
          {wizardStep === 6 && (
            <div className="space-y-4">
              <h3 className="text-sm font-mono font-bold text-slate-200 uppercase flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-cyan-400" />
                Step 6: Sanitized Evidence Package Built
              </h3>
              <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-3 text-xs">
                <div className="flex items-center gap-2 text-emerald-400 font-mono font-bold">
                  <CheckCircle2 className="w-4 h-4" /> Evidence Packaged & Cryptographically Audited
                </div>
                <div className="grid grid-cols-2 gap-2 font-mono text-[11px] text-slate-300">
                  <div>Total Items: {evidencePackage?.total_items}</div>
                  <div>Archive Size: {evidencePackage?.total_bytes} bytes</div>
                  <div className="col-span-2 truncate">Manifest SHA-256: {evidencePackage?.manifest_sha256}</div>
                </div>
                <p className="text-slate-400 text-[11px]">
                  All sensitive tokens (Bearer tokens, cookies, auth headers) have been automatically redacted in the export package.
                  Original records in the Evidence Vault remain 100% intact.
                </p>
              </div>
              <div className="flex justify-between pt-3">
                <button
                  onClick={() => setWizardStep(4)}
                  className="px-3 py-1.5 rounded bg-slate-800 text-slate-300 text-xs font-mono"
                >
                  Back
                </button>
                <button
                  onClick={() => handleGenerateReport('COMBINED')}
                  className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-mono font-semibold flex items-center gap-2"
                >
                  Generate 18-Section Company Report <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}

          {/* STEP 7: Report Generation */}
          {wizardStep === 7 && (
            <div className="space-y-4">
              <h3 className="text-sm font-mono font-bold text-slate-200 uppercase flex items-center gap-2">
                <FileText className="w-4 h-4 text-cyan-400" />
                Step 7: Professional Assessment Report Ready
              </h3>
              <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-3 text-xs">
                <div className="flex items-center gap-2 text-emerald-400 font-mono font-bold">
                  <CheckCircle2 className="w-4 h-4" /> 18-Section Assessment Dossier Compiled
                </div>
                <div className="space-y-1 font-mono text-[11px] text-slate-300">
                  <div>Title: {generatedReport?.title}</div>
                  <div>Total Verified Findings: {generatedReport?.total_findings}</div>
                  <div>Formats: PDF (Print-Ready), Self-Contained HTML, Markdown</div>
                </div>
                <div className="flex gap-2 pt-2">
                  <a
                    href={`/api/v1/outreach/download-report/${generatedReport?.report_id}?fmt=html`}
                    target="_blank"
                    rel="noreferrer"
                    className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 font-mono text-xs flex items-center gap-1.5"
                  >
                    <Eye className="w-3.5 h-3.5" /> Preview HTML
                  </a>
                  <a
                    href={`/api/v1/outreach/download-report/${generatedReport?.report_id}?fmt=pdf`}
                    target="_blank"
                    rel="noreferrer"
                    className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 font-mono text-xs flex items-center gap-1.5"
                  >
                    <Download className="w-3.5 h-3.5" /> Download PDF
                  </a>
                </div>
              </div>
              <div className="flex justify-between pt-3">
                <button
                  onClick={() => setWizardStep(6)}
                  className="px-3 py-1.5 rounded bg-slate-800 text-slate-300 text-xs font-mono"
                >
                  Back
                </button>
                <button
                  onClick={() => handleComposeEmail('INITIAL_OUTREACH')}
                  className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-mono font-semibold flex items-center gap-2"
                >
                  Compose Tailored Email Draft <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}

          {/* STEP 8: Email Draft Composition & Review */}
          {wizardStep === 8 && (
            <div className="space-y-4">
              <h3 className="text-sm font-mono font-bold text-slate-200 uppercase flex items-center gap-2">
                <Mail className="w-4 h-4 text-cyan-400" />
                Step 8 & 9: Review Tailored Email & Attachments
              </h3>
              <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-3 text-xs">
                <div className="flex justify-between items-center border-b border-slate-800 pb-2">
                  <span className="text-slate-400">Recipient:</span>
                  <span className="font-mono text-cyan-300 font-semibold">{emailDraft?.recipient_email}</span>
                </div>
                <div className="flex justify-between items-center border-b border-slate-800 pb-2">
                  <span className="text-slate-400">Subject:</span>
                  <span className="font-semibold text-slate-200">{emailDraft?.subject}</span>
                </div>
                <div>
                  <span className="text-slate-400 block mb-1">Message Preview:</span>
                  <pre className="p-3 rounded bg-slate-900 border border-slate-850 font-mono text-[11px] text-slate-300 whitespace-pre-wrap max-h-48 overflow-y-auto">
                    {emailDraft?.body_text}
                  </pre>
                </div>
                <div>
                  <span className="text-slate-400 block mb-1">Attached Files:</span>
                  <div className="flex flex-wrap gap-2">
                    {emailDraft?.attachments?.map((att, i) => (
                      <span
                        key={i}
                        className="px-2 py-1 rounded bg-slate-900 border border-slate-800 font-mono text-[10px] text-cyan-400"
                      >
                        {att.filename} ({Math.round(att.size_bytes / 1024)} KB)
                      </span>
                    ))}
                  </div>
                </div>
              </div>

              {/* STEP 10: Human Approval Gate */}
              <div className="p-4 rounded-lg bg-amber-950/20 border border-amber-500/30 space-y-3">
                <div className="flex items-center gap-2 text-amber-300 font-mono font-bold text-xs">
                  <Lock className="w-4 h-4" /> Step 10: Mandatory Human Approval Gate
                </div>
                <p className="text-[11px] text-slate-300">
                  Under strict ProofHunt X governance, automated or unsolicited mass messaging is prohibited.
                  You must explicitly approve this disclosure before dispatch.
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                  <div>
                    <label className="text-slate-400 block mb-1">Approver Name / Role:</label>
                    <input
                      type="text"
                      value={approverName}
                      onChange={(e) => setApproverName(e.target.value)}
                      className="w-full px-2.5 py-1.5 bg-slate-900 border border-slate-800 rounded text-xs text-slate-200 font-mono"
                    />
                  </div>
                  <div>
                    <label className="text-slate-400 block mb-1">Approval Verification Notes:</label>
                    <input
                      type="text"
                      value={approvalNotes}
                      onChange={(e) => setApprovalNotes(e.target.value)}
                      className="w-full px-2.5 py-1.5 bg-slate-900 border border-slate-800 rounded text-xs text-slate-200 font-mono"
                    />
                  </div>
                </div>
                <button
                  disabled={isApproved}
                  onClick={handleApprove}
                  className={`w-full py-2 rounded text-xs font-mono font-bold transition-all ${
                    isApproved
                      ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                      : 'bg-amber-600 hover:bg-amber-500 text-white'
                  }`}
                >
                  {isApproved ? '✓ Human Operator Approval Granted' : 'Confirm & Grant Human Approval'}
                </button>
              </div>

              <div className="flex justify-between pt-3">
                <button
                  onClick={() => setWizardStep(7)}
                  className="px-3 py-1.5 rounded bg-slate-800 text-slate-300 text-xs font-mono"
                >
                  Back
                </button>
                <button
                  disabled={!isApproved}
                  onClick={handleDispatch}
                  className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-xs font-mono font-semibold flex items-center gap-2"
                >
                  Execute Authorized Dispatch <Send className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}

          {/* STEP 11 & 12: Dispatch Complete & Tracking */}
          {wizardStep >= 11 && (
            <div className="space-y-4">
              <h3 className="text-sm font-mono font-bold text-slate-200 uppercase flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                Step 11 & 12: Dispatch Completed & Tracking Active
              </h3>
              <div className="p-4 rounded-lg bg-emerald-950/20 border border-emerald-500/30 space-y-3 text-xs">
                <div className="font-mono font-bold text-emerald-300">
                  Successfully Recorded Outreach Dispatch
                </div>
                <div className="space-y-1 font-mono text-[11px] text-slate-300">
                  <div>Reference Code: {dispatchResult?.reference_code}</div>
                  <div>Submission ID: {dispatchResult?.submission_id}</div>
                  <div>Channel: {dispatchResult?.channel}</div>
                  <div>Follow-up 7-Day SLA Reminder Scheduled: {dispatchResult?.follow_up_due?.split('T')[0]}</div>
                </div>
                <div className="flex gap-2 pt-2">
                  {emailDraft?.mailto_link && (
                    <a
                      href={emailDraft.mailto_link}
                      className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-mono text-xs flex items-center gap-1.5"
                    >
                      <Mail className="w-3.5 h-3.5" /> Open in Mail Client
                    </a>
                  )}
                  <button
                    onClick={() => setActiveTab('dashboard')}
                    className="px-3 py-1.5 rounded bg-slate-800 text-slate-300 hover:text-white font-mono text-xs"
                  >
                    Return to Dashboard
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 4: SLA REMINDERS */}
      {activeTab === 'reminders' && (
        <div className="space-y-4">
          <div className="flex justify-between items-center bg-slate-900/80 p-3 rounded-lg border border-slate-800">
            <h3 className="text-xs font-mono font-bold text-slate-200 uppercase flex items-center gap-2">
              <Clock className="w-4 h-4 text-cyan-400" />
              Configured SLA Follow-Up Reminders ({reminders.length})
            </h3>
            <span className="text-[11px] text-slate-400 font-mono">
              7-Day (Ack), 14-Day (Status), 30-Day (Resolution)
            </span>
          </div>

          {reminders.length === 0 ? (
            <div className="p-8 text-center text-slate-500 font-mono text-xs border border-dashed border-slate-800 rounded-lg">
              No active SLA reminders pending.
            </div>
          ) : (
            <div className="space-y-2">
              {reminders.map((r) => (
                <div
                  key={r.id}
                  className="p-4 rounded-lg bg-slate-900/80 border border-slate-800 flex items-center justify-between gap-4"
                >
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-xs text-slate-100">{r.company_name}</span>
                      <span className="px-2 py-0.2 rounded text-[10px] font-mono bg-cyan-950 text-cyan-300 border border-cyan-800">
                        {r.reminder_tier}
                      </span>
                      {r.is_overdue && (
                        <span className="px-1.5 py-0.2 rounded text-[10px] font-mono bg-rose-950 text-rose-300 border border-rose-800">
                          OVERDUE
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-slate-400 mt-1">{r.notes}</p>
                    <p className="text-[10px] font-mono text-slate-500 mt-0.5">Due: {r.due_date?.split('T')[0]}</p>
                  </div>
                  <button
                    onClick={() => handleDismissReminder(r.id)}
                    className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 font-mono text-xs whitespace-nowrap"
                  >
                    Dismiss Reminder
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default OutreachPage;

