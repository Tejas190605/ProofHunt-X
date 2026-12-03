import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { ThemeProvider } from './context/ThemeContext';
import { ResearchModeProvider } from './context/ResearchModeContext';
import { AppLayout } from './components/layout/AppLayout';

import { DashboardPage } from './pages/DashboardPage';
import { TargetExplorerPage } from './pages/TargetExplorerPage';
import { AddTargetPage } from './pages/AddTargetPage';
import { TargetDetailsPage } from './pages/TargetDetailsPage';
import { InvestigationQueuePage } from './pages/InvestigationQueuePage';
import { InvestigationWorkspacePage } from './pages/InvestigationWorkspacePage';
import { BatchAuditPage } from './pages/BatchAuditPage';
import { AuditConfigurationPage } from './pages/AuditConfigurationPage';
import { RunningInvestigationsPage } from './pages/RunningInvestigationsPage';
import { FindingsExplorerPage } from './pages/FindingsExplorerPage';
import { FindingDetailsPage } from './pages/FindingDetailsPage';
import { ValidationWorkspacePage } from './pages/ValidationWorkspacePage';
import { EvidenceVaultPage } from './pages/EvidenceVaultPage';
import { OpportunityIntelligencePage } from './pages/OpportunityIntelligencePage';
import { ContactIntelligencePage } from './pages/ContactIntelligencePage';
import { ReportCenterPage } from './pages/ReportCenterPage';
import { SubmissionTrackerPage } from './pages/SubmissionTrackerPage';
import { AnalyticsPage } from './pages/AnalyticsPage';
import { SettingsPage } from './pages/SettingsPage';
import { LaboratoryPage } from './pages/LaboratoryPage';
import { ResearcherPortfolioPage } from './pages/ResearcherPortfolioPage';
import { ExternalEngagementsPage } from './pages/ExternalEngagementsPage';
import { OutreachPage } from './pages/OutreachPage';

export function App() {
  return (
    <ThemeProvider>
      <ResearchModeProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/" element={<AppLayout />}>
              <Route index element={<DashboardPage />} />
              <Route path="targets" element={<TargetExplorerPage />} />
              <Route path="targets/add" element={<AddTargetPage />} />
              <Route path="targets/:id" element={<TargetDetailsPage />} />
              <Route path="batch-audit" element={<BatchAuditPage />} />
              <Route path="investigations/queue" element={<InvestigationQueuePage />} />
              <Route path="investigations" element={<InvestigationWorkspacePage />} />
              <Route path="audits/config" element={<AuditConfigurationPage />} />
              <Route path="audit-config" element={<AuditConfigurationPage />} />
              <Route path="investigations/running" element={<RunningInvestigationsPage />} />
              <Route path="findings" element={<FindingsExplorerPage />} />
              <Route path="findings/:id" element={<FindingDetailsPage />} />
              <Route path="validation" element={<ValidationWorkspacePage />} />
              <Route path="evidence" element={<EvidenceVaultPage />} />
              <Route path="opportunities" element={<OpportunityIntelligencePage />} />
              <Route path="contacts" element={<ContactIntelligencePage />} />
              <Route path="reports" element={<ReportCenterPage />} />
              <Route path="outreach" element={<OutreachPage />} />
              <Route path="submissions" element={<SubmissionTrackerPage />} />
              <Route path="engagements" element={<ExternalEngagementsPage />} />
              <Route path="portfolio" element={<ResearcherPortfolioPage />} />
              <Route path="analytics" element={<AnalyticsPage />} />
              <Route path="lab" element={<LaboratoryPage />} />
              <Route path="settings" element={<SettingsPage />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Route>
          </Routes>
        </BrowserRouter>
      </ResearchModeProvider>
    </ThemeProvider>
  );
}

export default App;
