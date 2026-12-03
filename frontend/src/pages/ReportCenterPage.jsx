import React, { useState, useEffect } from 'react';
import {
  FileText,
  Download,
  Plus,
  Eye,
  Trash2,
  ExternalLink,
  Shield,
  Layers,
  CheckCircle2,
  Calendar,
  User,
  Settings,
  Sparkles,
  FileCode,
  Package,
} from 'lucide-react';
import { api } from '../services/api';
import {
  PageHeader,
  PrimaryAction,
  SecondaryAction,
  StatusIndicator,
  ProgressIndicator,
  GuidedInstruction,
  LoadingSpinner,
  EmptyState,
  Modal,
  ConfirmationModal,
} from '../components/common';

export function ReportCenterPage() {
  const [reports, setReports] = useState([]);
  const [targets, setTargets] = useState([]);
  const [templates, setTemplates] = useState([]);
  const [targetFindings, setTargetFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [compiling, setCompiling] = useState(false);
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [selectedReport, setSelectedReport] = useState(null);

  // Delete modal state
  const [deleteModalOpen, setDeleteModalOpen] = useState(false);
  const [reportToDelete, setReportToDelete] = useState(null);

  // New Report Form
  const [newReport, setNewReport] = useState({
    target_id: '',
    finding_ids: [],
    include_all_findings: true,
    template_type: 'SECURITY_DISCLOSURE',
    report_category: 'SECURITY_DISCLOSURE',
    includes_commercial_proposal: false,
    format: 'PDF',
    title: '',
    executive_summary: '',
    disclosure_notes: '',
    embed_screenshots: true,
    researcher_name: 'ProofHunt X Security Research',
  });

  useEffect(() => {
    loadInitialData();
  }, []);

  useEffect(() => {
    if (newReport.target_id) {
      loadFindingsForTarget(newReport.target_id);
    }
  }, [newReport.target_id]);

  const loadInitialData = async () => {
    setLoading(true);
    try {
      const [rData, tData, tmplData] = await Promise.all([
        api.getReports({ page: 1, page_size: 50 }),
        api.getTargets({ page: 1, page_size: 50 }),
        api.getReportTemplates().catch(() => ({ data: [] })),
      ]);
      setReports(rData?.items || []);
      const tItems = tData?.items || [];
      setTargets(tItems);
      setTemplates(tmplData?.data || []);

      if (tItems.length > 0) {
        const first = tItems[0];
        setNewReport((prev) => ({
          ...prev,
          target_id: first.id,
          title: `Security Assessment Dossier — ${first.name}`,
          executive_summary: `Ethical security assessment identifying key findings on ${first.domain}. Testing was executed strictly in accordance with non-destructive, safe-harbor guidelines.`,
          disclosure_notes: `Coordinated Vulnerability Disclosure (CVD) notice: Shared confidentially under standard 90-day safe harbor window.`,
        }));
      }
    } catch (err) {
      console.error('Failed to load initial report data:', err);
    } finally {
      setLoading(false);
    }
  };

  const loadFindingsForTarget = async (targetId) => {
    try {
      const res = await api.getFindings({ target_id: targetId, page: 1, page_size: 100 });
      setTargetFindings(res?.items || []);
    } catch (err) {
      console.error('Failed to load findings for target:', err);
    }
  };

  // Calculate live report completeness score (0 to 100)
  const calculateCompleteness = () => {
    let score = 0;
    if (newReport.target_id) score += 20;
    if (newReport.title.trim().length > 5) score += 20;
    if (newReport.executive_summary.trim().length > 10) score += 20;
    if (newReport.include_all_findings || newReport.finding_ids.length > 0) score += 20;
    if (newReport.disclosure_notes.trim().length > 5) score += 20;
    return score;
  };

  const handleGenerate = async (e) => {
    e.preventDefault();
    setCompiling(true);
    try {
      const payload = {
        target_id: newReport.target_id,
        finding_ids: newReport.include_all_findings ? null : newReport.finding_ids,
        template_type: newReport.template_type,
        report_category: newReport.report_category,
        includes_commercial_proposal:
          newReport.report_category === 'SECURITY_DISCLOSURE' || newReport.template_type === 'SECURITY_DISCLOSURE'
            ? false
            : newReport.includes_commercial_proposal,
        format: newReport.format,
        title: newReport.title.trim() || undefined,
        executive_summary: newReport.executive_summary.trim() || undefined,
        disclosure_notes: newReport.disclosure_notes.trim() || undefined,
        embed_screenshots: newReport.embed_screenshots,
        researcher_name: newReport.researcher_name.trim() || 'ProofHunt X Security Research',
      };

      await api.generateReport(payload);
      setIsModalOpen(false);
      await loadInitialData();
    } catch (err) {
      alert(`Report compilation error: ${err.message}`);
    } finally {
      setCompiling(false);
    }
  };

  const confirmDelete = (rep, e) => {
    e.stopPropagation();
    setReportToDelete(rep);
    setDeleteModalOpen(true);
  };

  const executeDelete = async () => {
    if (!reportToDelete) return;
    try {
      await api.deleteReport(reportToDelete.id);
      setReports((prev) => prev.filter((r) => r.id !== reportToDelete.id));
      if (selectedReport?.id === reportToDelete.id) setSelectedReport(null);
      setDeleteModalOpen(false);
      setReportToDelete(null);
    } catch (err) {
      alert(`Delete error: ${err.message}`);
    }
  };

  const handleDownload = (reportId, e) => {
    if (e) e.stopPropagation();
    const downloadUrl = api.downloadReport(reportId);
    window.open(downloadUrl, '_blank');
  };

  const toggleFindingSelection = (findingId) => {
    setNewReport((prev) => {
      const current = prev.finding_ids || [];
      if (current.includes(findingId)) {
        return { ...prev, finding_ids: current.filter((id) => id !== findingId) };
      } else {
        return { ...prev, finding_ids: [...current, findingId] };
      }
    });
  };

  if (loading) return <LoadingSpinner message="Querying generated report dossiers..." />;

  const completeness = calculateCompleteness();

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <PageHeader
        title="Report Center"
        subtitle="Compile standardized, ISO/IEC 29147 compliant vulnerability disclosure dossiers with attached SHA-256 evidence."
        badge={`${reports.length} Compiled`}
        breadcrumbs={[{ label: 'Report Center' }]}
        actions={
          <PrimaryAction
            label="Compile New Dossier"
            icon={Plus}
            onClick={() => setIsModalOpen(true)}
            disabled={targets.length === 0}
          />
        }
      />

      {/* Guided Instruction */}
      <GuidedInstruction
        title="Step 9 of Research Journey: Report Generation"
        variant="tip"
      >
        A professional disclosure report requires verifiable reproduction steps, attached cryptographic evidence, and an ethical 90-day safe harbor notice. Aim for a 100% completeness score before exporting.
      </GuidedInstruction>

      {/* Reports Grid */}
      {reports.length === 0 ? (
        <EmptyState
          title="No reports compiled yet"
          description="Synthesize your verified findings into an exportable vulnerability report."
          actionLabel="Compile New Dossier"
          onAction={() => setIsModalOpen(true)}
          icon={FileText}
        />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {reports.map((rep) => {
            let findingCount = 0;
            if (rep.included_finding_ids) {
              try {
                const parsed = JSON.parse(rep.included_finding_ids);
                findingCount = Array.isArray(parsed) ? parsed.length : 0;
              } catch (_) {}
            }

            return (
              <div
                key={rep.id}
                onClick={() => setSelectedReport(rep)}
                className="p-5 bg-slate-900/90 border border-slate-800/90 rounded-2xl space-y-3 cursor-pointer hover:border-cyan-500/40 transition-all shadow-sm flex flex-col justify-between"
              >
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="px-2 py-0.5 rounded font-mono text-[10px] font-bold bg-cyan-950/80 text-cyan-400 border border-cyan-800/60">
                      {rep.format || 'PDF'}
                    </span>
                    <span className="text-[11px] text-slate-400 font-mono">
                      {rep.created_at ? new Date(rep.created_at).toLocaleDateString() : 'Recent'}
                    </span>
                  </div>

                  <h4 className="text-sm font-semibold text-slate-100 line-clamp-1">
                    {rep.title || 'Security Disclosure Report'}
                  </h4>

                  <p className="text-xs text-slate-400 line-clamp-2 leading-relaxed">
                    {rep.executive_summary || 'Standard vulnerability disclosure dossier.'}
                  </p>

                  <div className="text-[11px] text-slate-400 font-mono pt-1">
                    Target: <span className="text-slate-200">{rep.target?.domain || rep.target_id?.slice(0, 8)}</span> • {findingCount > 0 ? `${findingCount} findings` : 'All findings'}
                  </div>
                </div>

                <div className="pt-3 border-t border-slate-800/80 flex items-center justify-between">
                  <button
                    type="button"
                    onClick={(e) => handleDownload(rep.id, e)}
                    className="inline-flex items-center space-x-1 text-xs text-cyan-400 hover:text-cyan-300 font-medium"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Download {rep.format}</span>
                  </button>
                  <button
                    type="button"
                    onClick={(e) => confirmDelete(rep, e)}
                    className="p-1 text-slate-500 hover:text-rose-400 transition-colors"
                    title="Delete report"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Compile Report Wizard Modal */}
      <Modal
        isOpen={isModalOpen}
        onClose={() => setIsModalOpen(false)}
        title="3-Step Report Compilation Wizard"
        maxWidth="max-w-3xl"
      >
        <form onSubmit={handleGenerate} className="space-y-5 text-xs font-sans">
          {/* Completeness Score Bar */}
          <div className="p-3.5 bg-slate-950 rounded-xl border border-slate-800 space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-slate-200">Report Completeness Score</span>
              <span className="font-mono text-cyan-400 font-bold">{completeness}% / 100%</span>
            </div>
            <ProgressIndicator value={completeness} max={100} showPercentage={false} />
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-1.5 pt-1 text-[10px] font-mono">
              <span className={newReport.target_id ? 'text-emerald-400' : 'text-slate-500'}>
                ✓ Target ({newReport.target_id ? '20%' : '0%'})
              </span>
              <span className={newReport.title.trim().length > 5 ? 'text-emerald-400' : 'text-slate-500'}>
                ✓ Title ({newReport.title.trim().length > 5 ? '20%' : '0%'})
              </span>
              <span className={newReport.executive_summary.trim().length > 10 ? 'text-emerald-400' : 'text-slate-500'}>
                ✓ Summary ({newReport.executive_summary.trim().length > 10 ? '20%' : '0%'})
              </span>
              <span className={newReport.include_all_findings || newReport.finding_ids.length > 0 ? 'text-emerald-400' : 'text-slate-500'}>
                ✓ Findings ({newReport.include_all_findings || newReport.finding_ids.length > 0 ? '20%' : '0%'})
              </span>
              <span className={newReport.disclosure_notes.trim().length > 5 ? 'text-emerald-400' : 'text-slate-500'}>
                ✓ CVD Notice ({newReport.disclosure_notes.trim().length > 5 ? '20%' : '0%'})
              </span>
            </div>
          </div>

          {/* Step 1: Target & Format */}
          <div className="space-y-3">
            <span className="text-xs font-semibold text-slate-300 uppercase font-mono tracking-wider block">
              1. Target & Format
            </span>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-400 mb-1">Target Scope</label>
                <select
                  value={newReport.target_id}
                  onChange={(e) => setNewReport({ ...newReport, target_id: e.target.value })}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
                >
                  {targets.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name} ({t.domain})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Export Format</label>
                <select
                  value={newReport.format}
                  onChange={(e) => setNewReport({ ...newReport, format: e.target.value })}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
                >
                  <option value="PDF">PDF (Formatted Dossier)</option>
                  <option value="MARKDOWN">Markdown (GitHub/Bugcrowd Compatible)</option>
                  <option value="HTML">HTML (Interactive Web Report)</option>
                </select>
              </div>
            </div>
          </div>

          {/* Step 2: Content & Title */}
          <div className="space-y-3">
            <span className="text-xs font-semibold text-slate-300 uppercase font-mono tracking-wider block">
              2. Title & Executive Summary
            </span>
            <div>
              <label className="block text-slate-400 mb-1">Report Title</label>
              <input
                type="text"
                required
                value={newReport.title}
                onChange={(e) => setNewReport({ ...newReport, title: e.target.value })}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
              />
            </div>

            <div>
              <label className="block text-slate-400 mb-1">Executive Summary</label>
              <textarea
                rows="3"
                value={newReport.executive_summary}
                onChange={(e) => setNewReport({ ...newReport, executive_summary: e.target.value })}
                className="w-full p-3 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 leading-relaxed font-sans"
              />
            </div>
          </div>

          {/* Step 3: CVD & Disclosure Safe Harbor */}
          <div className="space-y-3">
            <span className="text-xs font-semibold text-slate-300 uppercase font-mono tracking-wider block">
              3. Coordinated Disclosure Notice
            </span>
            <div>
              <label className="block text-slate-400 mb-1">90-Day Safe Harbor Notice</label>
              <input
                type="text"
                value={newReport.disclosure_notes}
                onChange={(e) => setNewReport({ ...newReport, disclosure_notes: e.target.value })}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
              />
            </div>

            <div className="flex items-center space-x-2 pt-1">
              <input
                type="checkbox"
                id="embed_screenshots"
                checked={newReport.embed_screenshots}
                onChange={(e) => setNewReport({ ...newReport, embed_screenshots: e.target.checked })}
                className="rounded bg-slate-950 border-slate-800 text-cyan-500"
              />
              <label htmlFor="embed_screenshots" className="text-slate-300 cursor-pointer">
                Embed captured proof-of-concept screenshots inline
              </label>
            </div>
          </div>

          <div className="flex justify-end space-x-3 pt-3 border-t border-slate-800">
            <SecondaryAction
              label="Cancel"
              onClick={() => setIsModalOpen(false)}
            />
            <PrimaryAction
              label="Compile & Export Dossier"
              type="submit"
              loading={compiling}
            />
          </div>
        </form>
      </Modal>

      {/* Delete Confirmation Modal */}
      <ConfirmationModal
        isOpen={deleteModalOpen}
        onClose={() => setDeleteModalOpen(false)}
        onConfirm={executeDelete}
        title="Delete Report Dossier"
        message="Are you sure you want to delete this generated report dossier? You can re-compile it anytime from your verified findings."
        confirmLabel="Delete Report"
        isDanger={true}
      />
    </div>
  );
}
