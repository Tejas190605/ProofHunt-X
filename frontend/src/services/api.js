/**
 * Centralized API service client for ProofHunt X backend (http://127.0.0.1:8000/api/v1).
 */

const API_BASE = '/api/v1';

async function request(endpoint, options = {}) {
  const url = `${API_BASE}${endpoint}`;
  const headers = {
    'Content-Type': 'application/json',
    ...options.headers,
  };

  try {
    const response = await fetch(url, { ...options, headers });
    const json = await response.json().catch(() => null);

    if (!response.ok) {
      const errorMsg = json?.message || `HTTP ${response.status}: ${response.statusText}`;
      const error = new Error(errorMsg);
      error.status = response.status;
      error.details = json?.errors || [];
      throw error;
    }

    return json?.data !== undefined ? json.data : json;
  } catch (err) {
    console.error(`API Error on [${options.method || 'GET'} ${url}]:`, err);
    throw err;
  }
}

export const api = {
  // 1. Health
  getHealth: () => request('/health'),
  getReadiness: () => request('/health/ready'),

  // 2. Dashboard
  getDashboardSummary: () => request('/dashboard/summary'),

  // 3. Targets
  getTargets: (params = {}) => {
    const query = new URLSearchParams(params).toString();
    return request(`/targets?${query}`);
  },
  getTarget: (id) => request(`/targets/${id}`),
  createTarget: (data) => request('/targets', { method: 'POST', body: JSON.stringify(data) }),
  updateTarget: (id, data) => request(`/targets/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
  deleteTarget: (id) => request(`/targets/${id}`, { method: 'DELETE' }),
  analyzeTarget: (data) => request('/targets/analyze', { method: 'POST', body: JSON.stringify(data) }),
  importTargets: (data) => request('/targets/import', { method: 'POST', body: JSON.stringify(data) }),
  probeTarget: (id) => request(`/targets/${id}/probe`, { method: 'POST' }),
  discoverTarget: (id) => request(`/targets/${id}/discover`, { method: 'POST' }),
  getTargetAuthorization: (id) => request(`/targets/${id}/authorization`),
  updateTargetAuthorization: (id, data) => request(`/targets/${id}/authorization`, { method: 'PATCH', body: JSON.stringify(data) }),
  exportTargetEvidenceUrl: (id) => `${API_BASE}/targets/${id}/export-evidence`,

  // 4. Investigations
  getInvestigations: (params = {}) => {
    const query = new URLSearchParams(params).toString();
    return request(`/investigations?${query}`);
  },
  getInvestigation: (id) => request(`/investigations/${id}`),
  createInvestigation: (data) => request('/investigations', { method: 'POST', body: JSON.stringify(data) }),
  updateInvestigation: (id, data) => request(`/investigations/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
  deleteInvestigation: (id) => request(`/investigations/${id}`, { method: 'DELETE' }),
  runFunctionalAudit: (investigationId, data = {}) =>
    request(`/investigations/${investigationId}/run-functional`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  runSecurityAudit: (investigationId, data = {}) =>
    request(`/investigations/${investigationId}/run-security`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),

  // 5. Audits
  getSupportedAudits: () => request('/audits/supported-types'),
  executeAuditJob: (jobId) => request(`/audits/${jobId}/execute`, { method: 'POST' }),

  // 6. Findings
  getFindings: (params = {}) => {
    const query = new URLSearchParams(params).toString();
    return request(`/findings?${query}`);
  },
  getCanonicalDefects: (params = {}) => {
    const query = new URLSearchParams(params).toString();
    return request(`/findings/canonical?${query}`);
  },
  getCanonicalDefect: (defectId) => request(`/findings/canonical/${defectId}`),
  clusterCanonicalDefects: (params = {}) => {
    const query = new URLSearchParams(params).toString();
    return request(`/findings/canonical/cluster${query ? `?${query}` : ''}`, { method: 'POST' });
  },
  mergeCanonicalDefects: (data) =>
    request('/findings/canonical/merge', { method: 'POST', body: JSON.stringify(data) }),
  splitCanonicalDefect: (defectId, data) =>
    request(`/findings/canonical/${defectId}/split`, { method: 'POST', body: JSON.stringify(data) }),
  reassignFindingCanonical: (findingId, data) =>
    request(`/findings/${findingId}/reassign-canonical`, { method: 'POST', body: JSON.stringify(data) }),
  getFinding: (id) => request(`/findings/${id}`),
  createFinding: (data) => request('/findings', { method: 'POST', body: JSON.stringify(data) }),
  updateFinding: (id, data) => request(`/findings/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
  deleteFinding: (id) => request(`/findings/${id}`, { method: 'DELETE' }),
  reviewFinding: (id, data) => request(`/findings/${id}/review`, { method: 'PATCH', body: JSON.stringify(data) }),
  renderFindingBrowser: (id, params = {}) => {
    const query = new URLSearchParams(params).toString();
    return request(`/findings/${id}/render-browser${query ? `?${query}` : ''}`, { method: 'POST' });
  },
  getFindingDuplicates: (id) => request(`/findings/${id}/duplicates`),
  markFindingDuplicate: (id, canonicalId, notes) => {
    const query = new URLSearchParams({ canonical_id: canonicalId, ...(notes ? { notes } : {}) }).toString();
    return request(`/findings/${id}/mark-duplicate?${query}`, { method: 'POST' });
  },

  // 7. Validation
  validateFinding: (id) => request(`/findings/${id}/validate`, { method: 'POST' }),
  verifyFindingEmpirically: (id, params = {}) => {
    const query = new URLSearchParams(params).toString();
    return request(`/findings/${id}/verify${query ? `?${query}` : ''}`, { method: 'POST' });
  },
  getFindingValidations: (id) => request(`/findings/${id}/validations`),

  // 8. Evidence Vault
  getEvidence: (params = {}) => {
    const query = new URLSearchParams(params).toString();
    return request(`/evidence?${query}`);
  },
  getSingleEvidence: (id) => request(`/evidence/${id}`),
  createEvidence: (data) => request('/evidence', { method: 'POST', body: JSON.stringify(data) }),
  attachEvidence: (findingId, data) => request(`/findings/${findingId}/evidence`, { method: 'POST', body: JSON.stringify(data) }),
  verifyEvidence: (id) => request(`/evidence/${id}/verify`, { method: 'POST' }),
  verifyAllEvidence: (data = {}) => request('/evidence/verify-all', { method: 'POST', body: JSON.stringify(data) }),
  getEvidenceReconciliation: () => request('/evidence/reconciliation'),
  previewEvidence: (id) => request(`/evidence/${id}/preview`),
  downloadEvidenceUrl: (id) => `${API_BASE}/evidence/${id}/download`,
  exportEvidence: (data = {}) => request('/evidence/export', { method: 'POST', body: JSON.stringify(data) }),
  getVaultIndex: () => request('/evidence/vault/index'),
  deleteEvidence: (id) => request(`/evidence/${id}`, { method: 'DELETE' }),

  // 9. Opportunities
  getOpportunities: (params = {}) => {
    const query = new URLSearchParams(params).toString();
    return request(`/opportunities?${query}`);
  },
  researchOpportunities: (data) => request('/opportunities/research', { method: 'POST', body: JSON.stringify(data) }),
  createOpportunity: (data) => request('/opportunities', { method: 'POST', body: JSON.stringify(data) }),
  updateOpportunity: (id, data) => request(`/opportunities/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
  deleteOpportunity: (id) => request(`/opportunities/${id}`, { method: 'DELETE' }),

  // 10. Contacts & Policies
  getContacts: (params = {}) => {
    const query = new URLSearchParams(params).toString();
    return request(`/contacts?${query}`);
  },
  getTargetContacts: (targetId) => request(`/targets/${targetId}/contacts`),
  discoverContacts: (data) => request('/contacts/discover', { method: 'POST', body: JSON.stringify(data) }),
  verifyContact: (id) => request(`/contacts/${id}/verify`, { method: 'POST' }),
  addContactChannel: (targetId, data) => request(`/targets/${targetId}/contacts`, { method: 'POST', body: JSON.stringify(data) }),
  updateContactChannel: (id, data) => request(`/contacts/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
  deleteContactChannel: (id) => request(`/contacts/${id}`, { method: 'DELETE' }),
  setDisclosurePolicy: (targetId, data) => request(`/targets/${targetId}/policy`, { method: 'POST', body: JSON.stringify(data) }),

  // 11. Reports
  getReports: (params = {}) => {
    const query = new URLSearchParams(params).toString();
    return request(`/reports?${query}`);
  },
  getReportTemplates: () => request('/reports/templates'),
  getReport: (id) => request(`/reports/${id}`),
  createReport: (data) => request('/reports', { method: 'POST', body: JSON.stringify(data) }),
  generateReport: (data) => request('/reports/generate', { method: 'POST', body: JSON.stringify(data) }),
  downloadReport: (id) => `${API_BASE}/reports/${id}/download`,
  updateReport: (id, data) => request(`/reports/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
  deleteReport: (id) => request(`/reports/${id}`, { method: 'DELETE' }),

  // 12. Submissions & Rewards
  getSubmissions: (params = {}) => {
    const query = new URLSearchParams(params).toString();
    return request(`/submissions?${query}`);
  },
  getSubmissionDashboard: () => request('/submissions/dashboard'),
  getSubmissionMetrics: () => request('/submissions/dashboard'),
  getSubmissionReminders: () => request('/submissions/reminders'),
  getSubmission: (id) => request(`/submissions/${id}`),
  createSubmission: (data) => request('/submissions', { method: 'POST', body: JSON.stringify(data) }),
  updateSubmission: (id, data) => request(`/submissions/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
  deleteSubmission: (id) => request(`/submissions/${id}`, { method: 'DELETE' }),
  addSubmissionResponse: (subId, data) => request(`/submissions/${subId}/responses`, { method: 'POST', body: JSON.stringify(data) }),
  recordReward: (subId, data) => request(`/submissions/${subId}/rewards`, { method: 'POST', body: JSON.stringify(data) }),
  updateReward: (subId, rewardId, data) => request(`/submissions/${subId}/rewards/${rewardId}`, { method: 'PUT', body: JSON.stringify(data) }),

  // 13. Analytics
  getAnalytics: (params = {}) => {
    const query = new URLSearchParams(params).toString();
    return request(`/analytics/overview?${query}`);
  },
  getAnalyticsComparison: (targetA, targetB) =>
    request(`/analytics/comparison?target_a=${encodeURIComponent(targetA)}&target_b=${encodeURIComponent(targetB)}`),
  getAnalyticsExportUrl: (targetId = '') =>
    `${API_BASE}/analytics/export${targetId ? `?target_id=${encodeURIComponent(targetId)}` : ''}`,

  // 14. Settings
  getSettings: (params = {}) => {
    const query = new URLSearchParams(params).toString();
    return request(`/settings?${query}`);
  },
  setSetting: (data) => request('/settings', { method: 'POST', body: JSON.stringify(data) }),
  updateSetting: (key, data) => request(`/settings/${key}`, { method: 'PUT', body: JSON.stringify(data) }),
  deleteSetting: (key) => request(`/settings/${key}`, { method: 'DELETE' }),

  // 15. Batch Auditing & Intelligence
  getBatchAudits: (params = {}) => {
    const query = new URLSearchParams(params).toString();
    return request(`/batch-audits?${query}`);
  },
  getBatchAudit: (id) => request(`/batch-audits/${id}`),
  createBatchAudit: (data) => request('/batch-audits', { method: 'POST', body: JSON.stringify(data) }),
  pauseBatchAudit: (id) => request(`/batch-audits/${id}/pause`, { method: 'POST' }),
  resumeBatchAudit: (id) => request(`/batch-audits/${id}/resume`, { method: 'POST' }),
  cancelBatchAudit: (id) => request(`/batch-audits/${id}/cancel`, { method: 'POST' }),
  previewBatchAudit: (data) => request('/batch-audits/preview', { method: 'POST', body: JSON.stringify(data) }),
  generateBatchReport: (batchJobId, format = 'PDF', researcherName = 'ProofHunt X Research Lead') =>
    request(`/reports/batch/${batchJobId}/generate?output_format=${encodeURIComponent(format)}&researcher_name=${encodeURIComponent(researcherName)}`, { method: 'POST' }),
  generateOutreachDraft: (targetId, proposalType = 'BUSINESS_PROPOSAL') =>
    request(`/submissions/generate-draft?target_id=${encodeURIComponent(targetId)}&proposal_type=${encodeURIComponent(proposalType)}`, { method: 'POST' }),

  // 16. Phase T: Investigation Intelligence, Change Monitoring & Outcomes
  getIntelligenceQueue: (limit = 50) => request(`/intelligence/queue?limit_per_lane=${limit}`),
  getRootCauseClusters: () => request('/intelligence/root-causes'),
  getRelatedFindings: (findingId) => request(`/intelligence/findings/${findingId}/related`),
  suppressFindingFalsePositive: (findingId, reason, notes = '') =>
    request(`/intelligence/findings/${findingId}/suppress-fp`, {
      method: 'POST',
      body: JSON.stringify({ reason, notes }),
    }),
  getTargetChangeTimeline: (targetId) => request(`/intelligence/targets/${targetId}/timeline`),
  captureTargetSnapshot: (targetId, data = {}) =>
    request(`/intelligence/targets/${targetId}/capture-snapshot`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  getOrganizationDossier: (targetId) => request(`/intelligence/targets/${targetId}/dossier`),
  discoverOrganizationContacts: (targetId) =>
    request(`/intelligence/targets/${targetId}/discover-contacts`, { method: 'POST' }),
  exportInvestigationReportUrl: (investigationId, format = 'md') =>
    `${API_BASE}/intelligence/reports/${investigationId}/export?format=${format}`,
  getDisclosuresDashboard: () => request('/intelligence/disclosures/dashboard'),
  advanceDisclosureStage: (submissionId, data) =>
    request(`/intelligence/disclosures/${submissionId}/stage`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    }),
  getIntelligenceAnalytics: (params = {}) => {
    const query = new URLSearchParams(params).toString();
    return request(`/intelligence/analytics${query ? `?${query}` : ''}`);
  },
  getExportAnalyticsUrl: (params = {}) => {
    const query = new URLSearchParams(params).toString();
    return `${API_BASE}/intelligence/analytics/export${query ? `?${query}` : ''}`;
  },

  // 17. Phase W: Controlled Lab, Benchmarks, Operator Workflow & Engagement Readiness
  getLabStatus: () => request('/lab/status'),
  getLabFixtures: () => request('/lab/fixtures'),
  getLabExperiments: (limit = 25) => request(`/lab/experiments?limit=${limit}`),
  runLabExperiment: (data) => request('/lab/run-experiment', { method: 'POST', body: JSON.stringify(data) }),
  getLabBenchmarks: () => request('/lab/benchmarks'),
  runLabBenchmark: (data = {}) => request('/lab/benchmark/run', { method: 'POST', body: JSON.stringify(data) }),
  exportLabBenchmarkCsvUrl: (runId = '') =>
    `${API_BASE}/lab/benchmarks/export-csv${runId ? `?run_id=${encodeURIComponent(runId)}` : ''}`,
  getLabEngagementReadiness: () => request('/lab/engagement-readiness'),
  getTargetWorkflow: (targetId) => request(`/intelligence/targets/${targetId}/workflow`),
  updateTargetWorkflowStep: (targetId, stepNumber, data) =>
    request(`/intelligence/targets/${targetId}/workflow/steps/${stepNumber}`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  resetTargetWorkflow: (targetId) => request(`/intelligence/targets/${targetId}/workflow/reset`, { method: 'POST' }),
  getTargetEngagementReadiness: (targetId) => request(`/targets/${targetId}/engagement-readiness`),

  // 18. Phase X: Authorization Checklist, VDP Candidates, Human Verification & Forensics
  submitTargetApprovalChecklist: (targetId, data) =>
    request(`/targets/${targetId}/authorization/checklist`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  getAuthorizedVdpCandidates: () => request('/targets/authorized-research/candidates'),
  humanVerifyFinding: (findingId, data) =>
    request(`/findings/${findingId}/human-verify`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),

  // 19. Phase Y: Operational Readiness, Recovery, Delivery & Researcher Portfolio
  getAuthorizationPortfolioAudit: () => request('/targets/authorization/portfolio-audit'),
  onboardTargetAuthorization: (targetId, data) =>
    request(`/targets/${targetId}/authorization/onboard`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  getTargetAuthorizationHistory: (targetId) => request(`/targets/${targetId}/authorization/history`),
  getEvidenceForensicAudit: (persist = false) => request(`/evidence/forensic-audit?persist=${persist}`),
  getFindingsNeedingEvidence: () => request('/evidence/findings-needing-evidence'),
  recoverEvidenceItem: (evidenceId) => request(`/evidence/${evidenceId}/recover`, { method: 'POST' }),
  scanSecrets: (content) => request('/evidence/scan-secrets', { method: 'POST', body: JSON.stringify({ content }) }),
  getRealWorldCohortMetrics: () => request('/lab/real-world-cohort-metrics'),
  classifyTargetEngagement: (targetId, data) =>
    request(`/intelligence/targets/${targetId}/classify-engagement`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  getSubmissionDeliveryChecklist: (subId) => request(`/submissions/${subId}/delivery-checklist`),
  generateDeliveryDraft: (subId, channel = 'EMAIL') =>
    request(`/submissions/${subId}/delivery-draft?delivery_channel=${encodeURIComponent(channel)}`, { method: 'POST' }),
  getPortfolio: (privacyMode = 'full') => request(`/portfolio?privacy_mode=${encodeURIComponent(privacyMode)}`),
  exportPortfolioUrl: (format = 'md', privacyMode = 'pseudonymous') =>
    `${API_BASE}/portfolio/export?format=${encodeURIComponent(format)}&privacy_mode=${encodeURIComponent(privacyMode)}`,

  // 20. Phase Z: External Engagements, Program Dossiers & Backup Integrity
  getProgramDossiers: () => request('/engagements/programs'),
  upsertProgramDossier: (data) => request('/engagements/programs', { method: 'POST', body: JSON.stringify(data) }),
  transitionProgramStatus: (dossierId, data) =>
    request(`/engagements/programs/${dossierId}/transition`, { method: 'POST', body: JSON.stringify(data) }),
  getExternalPilots: () => request('/engagements/pilots'),
  recordExternalPilot: (data) => request('/engagements/pilots', { method: 'POST', body: JSON.stringify(data) }),
  getExternalAnalytics: () => request('/engagements/analytics'),
  getEngagementBackups: () => request('/engagements/backups'),
  createEngagementBackup: (data) => request('/engagements/backups/create', { method: 'POST', body: JSON.stringify(data) }),
  verifyBackupRestore: (backupId) => request(`/engagements/backups/${backupId}/verify-restore`, { method: 'POST' }),

  // 21. Phase AA: Activation Checklist, Commercial Proposals & Outcome Verification
  getActivationChecklist: (dossierId) => request(`/engagements/programs/${dossierId}/activation-checklist`),
  activateProgram: (dossierId, data) =>
    request(`/engagements/programs/${dossierId}/activate`, { method: 'POST', body: JSON.stringify(data) }),
  generateCommercialProposal: (targetId, currency = 'INR', customHourlyRate = null, operatorNotes = '') => {
    let url = `/submissions/commercial-proposal?target_id=${encodeURIComponent(targetId)}&currency=${encodeURIComponent(currency)}`;
    if (customHourlyRate) url += `&custom_hourly_rate=${encodeURIComponent(customHourlyRate)}`;
    if (operatorNotes) url += `&operator_notes=${encodeURIComponent(operatorNotes)}`;
    return request(url, { method: 'POST' });
  },

  // 22. Phase AB: Policy Revalidation, Manual Review Gates, Retesting & Lifecycle Events
  revalidateProgramPolicy: (dossierId, data = {}) =>
    request(`/engagements/programs/${dossierId}/revalidate-policy`, { method: 'POST', body: JSON.stringify(data) }),
  executeRetestProbe: (data) =>
    request('/engagements/retest', { method: 'POST', body: JSON.stringify(data) }),
  signoffRetest: (recordId, data) =>
    request(`/engagements/retest/${recordId}/signoff`, { method: 'POST', body: JSON.stringify(data) }),
  getRetestRecords: () => request('/engagements/retest'),
  generateDossierPackage: (data) =>
    request('/engagements/dossier/package', { method: 'POST', body: JSON.stringify(data) }),
  manualReviewFinding: (findingId, data) =>
    request(`/findings/${findingId}/manual-review`, { method: 'POST', body: JSON.stringify(data) }),
  checkDuplicateSubmission: (data) =>
    request('/submissions/check-duplicate', { method: 'POST', body: JSON.stringify(data) }),
  recordLifecycleEvent: (subId, data) =>
    request(`/submissions/${subId}/lifecycle-events`, { method: 'POST', body: JSON.stringify(data) }),

  // 23. Phase 6: Workspace Cockpit, Opportunity Prioritization, Campaigns & Productivity
  getPrioritizedOpportunities: () => request('/opportunities/prioritized'),
  getDailyWorkspaceSummary: () => request('/workspace/daily-summary'),
  getProductivityMetrics: () => request('/workspace/productivity'),
  getFindingLifecycleAnalytics: () => request('/workspace/lifecycle-analytics'),
  getCampaigns: () => request('/workspace/campaigns'),
  createCampaign: (data) => request('/workspace/campaigns', { method: 'POST', body: JSON.stringify(data) }),
  transitionCampaign: (data) => request('/workspace/campaigns/transition', { method: 'POST', body: JSON.stringify(data) }),
  revalidateCampaign: (data) => request('/workspace/campaigns/revalidate', { method: 'POST', body: JSON.stringify(data) }),
  getCampaignSummary: (id) => request(`/workspace/campaigns/${id}/summary`),
  linkFindingToCampaign: (findingId, data) =>
    request(`/workspace/findings/${findingId}/campaign`, { method: 'POST', body: JSON.stringify(data) }),

  // 24. Company Disclosure & Outreach Manager
  getOutreachAnalytics: () => request('/outreach/analytics'),
  getOutreachCompanies: (params = {}) => {
    const query = new URLSearchParams(params).toString();
    return request(`/outreach/companies?${query}`);
  },
  getOutreachCompany: (id) => request(`/outreach/companies/${id}`),
  createOutreachCompany: (data) => request('/outreach/companies', { method: 'POST', body: JSON.stringify(data) }),
  addOutreachContact: (companyId, data) =>
    request(`/outreach/companies/${companyId}/contacts`, { method: 'POST', body: JSON.stringify(data) }),
  discoverOutreachContacts: (companyId) =>
    request(`/outreach/companies/${companyId}/discover-contacts`, { method: 'POST' }),
  getOutreachCompanyFindings: (companyId, params = {}) => {
    const query = new URLSearchParams(params).toString();
    return request(`/outreach/companies/${companyId}/findings?${query}`);
  },
  createOutreachCampaign: (data) =>
    request('/outreach/campaigns', { method: 'POST', body: JSON.stringify(data) }),
  getOutreachCampaign: (id) => request(`/outreach/campaigns/${id}`),
  groupOutreachFindings: (campaignId, data) =>
    request(`/outreach/campaigns/${campaignId}/group-findings`, { method: 'POST', body: JSON.stringify(data) }),
  buildOutreachEvidence: (campaignId, data = {}) =>
    request(`/outreach/campaigns/${campaignId}/build-evidence`, { method: 'POST', body: JSON.stringify(data) }),
  generateOutreachReport: (campaignId, data = {}) =>
    request(`/outreach/campaigns/${campaignId}/generate-report`, { method: 'POST', body: JSON.stringify(data) }),
  composeOutreachEmail: (campaignId, data = {}) =>
    request(`/outreach/campaigns/${campaignId}/compose-email`, { method: 'POST', body: JSON.stringify(data) }),
  approveOutreachCampaign: (campaignId, data) =>
    request(`/outreach/campaigns/${campaignId}/approve`, { method: 'POST', body: JSON.stringify(data) }),
  dispatchOutreachCampaign: (campaignId, data) =>
    request(`/outreach/campaigns/${campaignId}/dispatch`, { method: 'POST', body: JSON.stringify(data) }),
  recordOutreachResponse: (campaignId, data) =>
    request(`/outreach/campaigns/${campaignId}/response`, { method: 'POST', body: JSON.stringify(data) }),
  getOutreachReminders: (includeDismissed = false) =>
    request(`/outreach/reminders?include_dismissed=${includeDismissed}`),
  dismissOutreachReminder: (id) =>
    request(`/outreach/reminders/${id}/dismiss`, { method: 'POST' }),
  recordOutreachRecognition: (companyId, data) =>
    request(`/outreach/companies/${companyId}/recognitions`, { method: 'POST', body: JSON.stringify(data) }),
  recordOutreachReward: (companyId, data) =>
    request(`/outreach/companies/${companyId}/rewards`, { method: 'POST', body: JSON.stringify(data) }),
};





