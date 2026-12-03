"""Consolidated API v1 Router for all 18 ProofHunt X Modules."""
from fastapi import APIRouter
from app.api.v1.health import router as health_router
from app.api.v1.dashboard import router as dashboard_router
from app.api.v1.targets import router as targets_router
from app.api.v1.investigations import router as investigations_router
from app.api.v1.audits import router as audits_router
from app.api.v1.findings import router as findings_router
from app.api.v1.validation import router as validation_router
from app.api.v1.evidence import router as evidence_router
from app.api.v1.opportunities import router as opportunities_router
from app.api.v1.contacts import router as contacts_router
from app.api.v1.reports import router as reports_router
from app.api.v1.submissions import router as submissions_router
from app.api.v1.analytics import router as analytics_router
from app.api.v1.settings import router as settings_router
from app.api.v1.batch_audits import router as batch_audits_router
from app.api.v1.intelligence import router as intelligence_router
from app.api.v1.lab import router as lab_router
from app.api.v1.portfolio import router as portfolio_router
from app.api.v1.engagements import router as engagements_router
from app.api.v1.workspace import router as workspace_router
from app.api.v1.research import router as research_router
from app.api.v1.outreach import router as outreach_router

api_router = APIRouter()

# 1. System Health
api_router.include_router(health_router, tags=["System Health"])

# 2. Module 1: Dashboard
api_router.include_router(dashboard_router, tags=["Module 01: Dashboard"])

# 3. Modules 2 & 3: Target Management & Website Discovery
api_router.include_router(targets_router, tags=["Modules 02 & 03: Targets & Website Discovery"])

# 4. Module 4: Investigation Engine
api_router.include_router(investigations_router, tags=["Module 04: Investigation Engine"])

# 5. Modules 5, 6, 7, 8, 9: Audits (Functional, Accessibility, SEO, Performance, Security)
api_router.include_router(audits_router, tags=["Modules 05-09: Audit Engines"])

# 6. Module 10: Finding Management
api_router.include_router(findings_router, tags=["Module 10: Finding Management"])

# 7. Module 11: Finding Validation
api_router.include_router(validation_router, tags=["Module 11: Finding Validation"])

# 8. Module 12: Evidence Vault
api_router.include_router(evidence_router, tags=["Module 12: Evidence Vault"])

# 9. Module 13: Opportunity Intelligence
api_router.include_router(opportunities_router, tags=["Module 13: Opportunity Intelligence"])

# 10. Module 14: Contact Intelligence & Policies
api_router.include_router(contacts_router, tags=["Module 14: Contact Intelligence"])

# 11. Module 15: Report Generator
api_router.include_router(reports_router, tags=["Module 15: Report Generator"])

# 12. Module 16: Submission Tracker
api_router.include_router(submissions_router, tags=["Module 16: Submission Tracker"])

# 13. Module 17: Analytics
api_router.include_router(analytics_router, tags=["Module 17: Analytics"])

# 14. Module 18: Settings
api_router.include_router(settings_router, tags=["Module 18: Settings"])

# 15. Batch Auditing & Multi-Website Orchestration
api_router.include_router(batch_audits_router, tags=["Batch Auditing"])

# 16. Phase T: Investigation Intelligence, Change Monitoring & Outcomes
api_router.include_router(intelligence_router, tags=["Investigation Intelligence"])

# 17. Phase W: Controlled Laboratory, Benchmarking & Engagement Readiness
api_router.include_router(lab_router, tags=["Controlled Laboratory & Benchmarks"])

# 18. Phase Y: Researcher Portfolio & Privacy-Safe Exports
api_router.include_router(portfolio_router, tags=["Researcher Portfolio"])

# 19. Phase Z: External Engagements, 10-Point Program Authorization & Operational Analytics
api_router.include_router(engagements_router, tags=["External Engagements & Authorization"])

# 20. Phase AD: Personal Research Workspace
api_router.include_router(workspace_router, tags=["Personal Research Workspace"])

# 21. Phase AE: Advanced Vulnerability Research & Discovery Engine
api_router.include_router(research_router, tags=["Vulnerability Research & Discovery Engine"])

# 22. Company Disclosure & Outreach Manager
api_router.include_router(outreach_router, tags=["Company Disclosure & Outreach Manager"])

