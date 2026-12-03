import React, { useState, useEffect } from 'react';
import {
  Database,
  Image,
  FileText,
  Search,
  ShieldCheck,
  Download,
  Trash2,
  Eye,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Package,
  Hash,
  ExternalLink,
} from 'lucide-react';
import { api } from '../services/api';
import {
  PageHeader,
  PrimaryAction,
  SecondaryAction,
  StatusIndicator,
  GuidedInstruction,
  AdvancedSettings,
  LoadingSpinner,
  EmptyState,
  Modal,
  ConfirmationModal,
} from '../components/common';

export function EvidenceVaultPage() {
  const [evidenceList, setEvidenceList] = useState([]);
  const [loading, setLoading] = useState(true);
  const [typeFilter, setTypeFilter] = useState('');
  const [integrityFilter, setIntegrityFilter] = useState('');
  const [selectedArtifact, setSelectedArtifact] = useState(null);
  const [previewData, setPreviewData] = useState(null);
  const [verifying, setVerifying] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [exportNotice, setExportNotice] = useState(null);
  const [auditSummary, setAuditSummary] = useState(null);
  const [reconciliation, setReconciliation] = useState(null);
  const [forensicAudit, setForensicAudit] = useState(null);

  // Delete modal state
  const [deleteModalOpen, setDeleteModalOpen] = useState(false);
  const [artifactToDelete, setArtifactToDelete] = useState(null);

  useEffect(() => {
    loadEvidence();
  }, [typeFilter, integrityFilter]);

  const loadEvidence = async () => {
    setLoading(true);
    try {
      const params = { page: 1, page_size: 100 };
      if (typeFilter) params.evidence_type = typeFilter;
      if (integrityFilter) params.integrity_status = integrityFilter;
      const [res, recon, forensic] = await Promise.all([
        api.getEvidence(params),
        api.getEvidenceReconciliation().catch(() => null),
        api.getEvidenceForensicAudit(false).catch(() => null),
      ]);
      setEvidenceList(res?.items || []);
      setReconciliation(recon);
      setForensicAudit(forensic);
    } catch (err) {
      console.error('Failed to load evidence vault:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleVerifyAll = async () => {
    setVerifying(true);
    try {
      const res = await api.verifyAllEvidence();
      setAuditSummary(res);
      await loadEvidence();
    } catch (err) {
      alert(`Audit failed: ${err.message}`);
    } finally {
      setVerifying(false);
    }
  };

  const handleExportPackage = async () => {
    setExporting(true);
    setExportNotice(null);
    try {
      const res = await api.exportEvidence();
      setExportNotice(res);
    } catch (err) {
      alert(`Export failed: ${err.message}`);
    } finally {
      setExporting(false);
    }
  };

  const handleInspect = async (ev) => {
    setSelectedArtifact(ev);
    setPreviewData(null);
    try {
      const res = await api.previewEvidence(ev.id);
      setPreviewData(res);
    } catch (err) {
      console.error('Preview load error:', err);
    }
  };

  const handleVerifySingle = async (evId) => {
    try {
      const res = await api.verifyEvidence(evId);
      alert(`Cryptographic Verification: ${res.status} (Hash: ${res.expected_hash?.slice(0, 16)}...)`);
      await loadEvidence();
      if (selectedArtifact && selectedArtifact.id === evId) {
        setSelectedArtifact((prev) => ({ ...prev, integrity_status: res.status }));
      }
    } catch (err) {
      alert(`Verification failed: ${err.message}`);
    }
  };

  const confirmDelete = (ev, e) => {
    e.stopPropagation();
    setArtifactToDelete(ev);
    setDeleteModalOpen(true);
  };

  const executeDelete = async () => {
    if (!artifactToDelete) return;
    try {
      await api.deleteEvidence(artifactToDelete.id);
      setEvidenceList((prev) => prev.filter((ev) => ev.id !== artifactToDelete.id));
      if (selectedArtifact?.id === artifactToDelete.id) setSelectedArtifact(null);
      setDeleteModalOpen(false);
      setArtifactToDelete(null);
    } catch (err) {
      alert(`Delete failed: ${err.message}`);
    }
  };

  if (loading && evidenceList.length === 0) {
    return <LoadingSpinner message="Mounting evidence vault records..." />;
  }

  const evidenceTypes = [
    'SCREENSHOT',
    'FULLPAGE_SCREENSHOT',
    'HTML_EXCERPT',
    'HTTP_REQUEST',
    'HTTP_RESPONSE',
    'CONSOLE_LOG',
    'SCANNER_OUTPUT',
    'REPRODUCTION_STEPS',
  ];

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <PageHeader
        title="Evidence Vault"
        subtitle="Cryptographically sealed (SHA-256) local storage for screenshots, DOM snapshots, network payloads, and PoC replays."
        badge={`${evidenceList.length} Artifacts`}
        breadcrumbs={[{ label: 'Evidence Vault' }]}
        actions={
          <div className="flex items-center space-x-2.5">
            <SecondaryAction
              label="Verify Vault Hashes"
              icon={ShieldCheck}
              onClick={handleVerifyAll}
              loading={verifying}
            />
            <PrimaryAction
              label="Export Evidence (.zip)"
              icon={Package}
              onClick={handleExportPackage}
              loading={exporting}
            />
          </div>
        }
      />

      {/* Guided Instruction */}
      <GuidedInstruction
        title="Step 8 of Research Journey: Evidence Integrity"
        variant="tip"
      >
        Every proof-of-concept evidence item is hashed locally with SHA-256 upon capture. This ensures non-repudiation and tamper resistance when submitting vulnerability disclosure packages to vendor security teams.
      </GuidedInstruction>

      {/* Export Notice */}
      {exportNotice && (
        <div className="p-4 bg-emerald-950/40 border border-emerald-800/60 rounded-xl flex items-center justify-between text-xs text-emerald-300">
          <div className="flex items-center space-x-2.5">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <div>
              <span className="font-semibold">Evidence Archive Exported:</span> {exportNotice.archive_path || 'Sealed zip file ready'}
            </div>
          </div>
          <button
            type="button"
            onClick={() => setExportNotice(null)}
            className="text-slate-400 hover:text-white"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Filter Toolbar */}
      <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-4 shadow-sm flex flex-wrap items-center gap-3 text-xs">
        <select
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value)}
          className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-slate-300 focus:outline-none focus:border-cyan-500/50"
        >
          <option value="">All Artifact Types</option>
          {evidenceTypes.map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </select>

        <select
          value={integrityFilter}
          onChange={(e) => setIntegrityFilter(e.target.value)}
          className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-slate-300 focus:outline-none focus:border-cyan-500/50"
        >
          <option value="">All Integrity Statuses</option>
          <option value="VERIFIED">VERIFIED (100% SHA-256 Matched)</option>
          <option value="FAILED">FAILED (Integrity Disputed)</option>
        </select>
      </div>

      {/* Collapsible Forensic Integrity Diagnostics */}
      {reconciliation && (
        <AdvancedSettings
          title="Forensic Evidence Reconciliation & Integrity Diagnostics"
          subtitle="Inspect database-inline SHA-256 verification and physical disk coverage metrics"
        >
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div className="p-3 bg-slate-950/80 border border-slate-800 rounded-xl">
              <span className="text-[10px] text-slate-400 uppercase font-mono block">DB Inline SHA-256</span>
              <span className="text-base font-bold text-emerald-400 mt-1 block font-mono">
                {reconciliation.database_metrics?.db_payload_integrity_pct}%
              </span>
              <span className="text-[10px] text-slate-500 mt-0.5 block">
                {reconciliation.database_metrics?.inline_valid_sha256} verified
              </span>
            </div>
            <div className="p-3 bg-slate-950/80 border border-slate-800 rounded-xl">
              <span className="text-[10px] text-slate-400 uppercase font-mono block">Disk File Coverage</span>
              <span className="text-base font-bold text-cyan-400 mt-1 block font-mono">
                {reconciliation.database_metrics?.physical_disk_coverage_pct}%
              </span>
              <span className="text-[10px] text-slate-500 mt-0.5 block">
                {reconciliation.database_metrics?.file_backed_records} file-backed
              </span>
            </div>
            <div className="p-3 bg-slate-950/80 border border-slate-800 rounded-xl">
              <span className="text-[10px] text-slate-400 uppercase font-mono block">Quarantined Stubs</span>
              <span className="text-base font-bold text-slate-300 mt-1 block font-mono">
                {reconciliation.disk_metrics?.quarantined_test_leaks_count}
              </span>
              <span className="text-[10px] text-slate-500 mt-0.5 block">Isolated leaks</span>
            </div>
            <div className="p-3 bg-slate-950/80 border border-slate-800 rounded-xl">
              <span className="text-[10px] text-slate-400 uppercase font-mono block">Unreferenced Orphans</span>
              <span className="text-base font-bold text-emerald-400 mt-1 block font-mono">
                {reconciliation.disk_metrics?.unreferenced_orphan_files_count}
              </span>
              <span className="text-[10px] text-slate-500 mt-0.5 block">Disk clean state</span>
            </div>
          </div>
        </AdvancedSettings>
      )}

      {/* Evidence Gallery / Cards */}
      {evidenceList.length === 0 ? (
        <EmptyState
          title="No evidence artifacts found"
          description="Execute investigations or render pages in browser to capture evidence."
          actionLabel="Launch Investigation"
          actionLink="/investigations"
          icon={Database}
        />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {evidenceList.map((ev) => (
            <div
              key={ev.id}
              onClick={() => handleInspect(ev)}
              className="p-4 bg-slate-900/90 border border-slate-800/90 rounded-2xl space-y-3 cursor-pointer hover:border-cyan-500/40 transition-all shadow-sm flex flex-col justify-between"
            >
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="px-2 py-0.5 rounded font-mono text-[10px] font-semibold bg-slate-800 text-cyan-300 border border-slate-700">
                    {ev.evidence_type}
                  </span>
                  <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950/80 px-2 py-0.5 rounded border border-emerald-800/60">
                    {ev.integrity_status || 'VERIFIED'}
                  </span>
                </div>

                <h4 className="text-xs font-semibold text-slate-200 line-clamp-1 font-mono">
                  {ev.caption || ev.file_path || 'Evidence Transaction'}
                </h4>

                {ev.sha256_hash && (
                  <div className="text-[10px] text-slate-500 font-mono truncate">
                    SHA-256: {ev.sha256_hash}
                  </div>
                )}
              </div>

              <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between text-xs">
                <span className="text-cyan-400 hover:text-cyan-300 font-medium">
                  Inspect Artifact →
                </span>
                <button
                  type="button"
                  onClick={(e) => confirmDelete(ev, e)}
                  className="p-1 text-slate-500 hover:text-rose-400 transition-colors"
                  title="Purge artifact"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Artifact Preview Modal */}
      <Modal
        isOpen={!!selectedArtifact}
        onClose={() => setSelectedArtifact(null)}
        title={selectedArtifact?.caption || 'Evidence Artifact Dossier'}
        maxWidth="max-w-4xl"
      >
        {selectedArtifact && (
          <div className="space-y-4 text-xs font-sans">
            <div className="grid grid-cols-2 gap-3">
              <div className="p-3 bg-slate-950 rounded-xl border border-slate-800">
                <span className="text-[10px] font-mono uppercase text-slate-400 block">Evidence Type</span>
                <span className="text-slate-200 font-semibold mt-1 block">{selectedArtifact.evidence_type}</span>
              </div>
              <div className="p-3 bg-slate-950 rounded-xl border border-slate-800">
                <span className="text-[10px] font-mono uppercase text-slate-400 block">SHA-256 Integrity</span>
                <span className="text-emerald-400 font-mono font-bold mt-1 block truncate">
                  {selectedArtifact.sha256_hash}
                </span>
              </div>
            </div>

            {selectedArtifact.file_path &&
              (selectedArtifact.file_path.endsWith('.png') || selectedArtifact.file_path.endsWith('.jpg')) && (
                <div className="p-2 bg-slate-950 rounded-xl border border-slate-800 flex items-center justify-center max-h-[60vh] overflow-auto">
                  <img
                    src={`/api/v1/evidence/${selectedArtifact.id}/download`}
                    alt="Artifact preview"
                    className="max-w-full max-h-[55vh] object-contain rounded"
                    onError={(e) => {
                      e.target.style.display = 'none';
                    }}
                  />
                </div>
              )}

            {selectedArtifact.payload_data && (
              <div>
                <span className="text-slate-400 block mb-1">Payload Content</span>
                <pre className="p-3 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 max-h-56 overflow-y-auto font-mono text-[11px]">
                  {selectedArtifact.payload_data}
                </pre>
              </div>
            )}

            <div className="flex justify-end space-x-3 pt-3 border-t border-slate-800">
              <SecondaryAction
                label="Re-Verify SHA-256"
                icon={ShieldCheck}
                onClick={() => handleVerifySingle(selectedArtifact.id)}
              />
              <PrimaryAction
                label="Close"
                onClick={() => setSelectedArtifact(null)}
              />
            </div>
          </div>
        )}
      </Modal>

      {/* Delete Confirmation Modal */}
      <ConfirmationModal
        isOpen={deleteModalOpen}
        onClose={() => setDeleteModalOpen(false)}
        onConfirm={executeDelete}
        title="Purge Evidence Artifact"
        message="Are you sure you want to delete this cryptographic evidence artifact? This action cannot be undone."
        confirmLabel="Purge Artifact"
        isDanger={true}
      />
    </div>
  );
}
