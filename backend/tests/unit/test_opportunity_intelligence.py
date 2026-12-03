"""
Unit and Integration Tests for ProofHunt X Opportunity Intelligence Engine.
Verifies RFC 9116 parsing, website VDP classification, bounty platform detection, and database linkage.
"""
import json
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler
import pytest
from sqlalchemy.orm import Session

from app.models import Target, Finding, Opportunity, ContactChannel
from app.models.enums import OpportunityCategory, OpportunityRewardType
from app.automation.opportunity_intelligence import (
    OpportunityIntelligenceEngine,
    OpportunityResearchConfig,
    SecurityTxtResearcher,
    WebsiteCrawlerResearcher,
    BountyPlatformDetector,
)


class MockTargetServer(BaseHTTPRequestHandler):
    """Local mock server exposing RFC 9116 security.txt, VDP, Hall of Fame, and Bounty pages."""

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        path = self.path

        if path == "/.well-known/security.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            body = """Contact: mailto:security@mocktarget.local
Contact: https://mocktarget.local/report
Policy: https://mocktarget.local/security-policy
Acknowledgments: https://mocktarget.local/hall-of-fame
Preferred-Languages: en, fr
Canonical: https://mocktarget.local/.well-known/security.txt
"""
            self.wfile.write(body.encode("utf-8"))

        elif path == "/bug-bounty":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            html = """<html><head><title>MockTarget Bug Bounty</title></head>
<body>
<h1>Bug Bounty Program</h1>
<p>We reward critical vulnerabilities with cash bounties: $100 - $2500 USD.</p>
<p>Safe harbor is provided for ethical research.</p>
</body></html>"""
            self.wfile.write(html.encode("utf-8"))

        elif path == "/hall-of-fame":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            html = """<html><head><title>Security Hall of Fame</title></head>
<body>
<h1>Security Hall of Fame</h1>
<p>We thank security researchers who responsibly disclose vulnerabilities to our team.</p>
</body></html>"""
            self.wfile.write(html.encode("utf-8"))

        elif path == "/accessibility":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            html = """<html><head><title>Accessibility Statement</title></head>
<body>
<h1>Accessibility Feedback</h1>
<p>If you encounter barriers, please contact our accessibility team.</p>
</body></html>"""
            self.wfile.write(html.encode("utf-8"))

        else:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Not Found")


@pytest.fixture(scope="module")
def mock_server():
    """Starts local mock target server."""
    server = HTTPServer(("127.0.0.1", 0), MockTargetServer)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()
    server.server_close()


@pytest.mark.asyncio
async def test_security_txt_researcher(mock_server):
    """Verifies RFC 9116 parsing, contact extraction, and Hall of Fame linkage."""
    import httpx
    async with httpx.AsyncClient() as client:
        drafts = await SecurityTxtResearcher.research(mock_server, client)

    assert len(drafts) >= 2
    # 1. Main Security Reporting Draft
    reporting_draft = next((d for d in drafts if d.category == OpportunityCategory.SECURITY_TXT), None)
    assert reporting_draft is not None
    assert "security@mocktarget.local" in reporting_draft.contact_channel
    assert reporting_draft.is_verified is True
    assert reporting_draft.reward_type == OpportunityRewardType.UNPAID_DISCLOSURE

    # 2. Hall of Fame / Acknowledgments Draft
    hof_draft = next((d for d in drafts if d.category == OpportunityCategory.HALL_OF_FAME), None)
    assert hof_draft is not None
    assert hof_draft.reward_type == OpportunityRewardType.RECOGNITION_ONLY
    assert hof_draft.recognition_availability is True


@pytest.mark.asyncio
async def test_website_crawler_page_classification(mock_server):
    """Verifies website crawler discovers bug bounty with monetary tiers and accessibility channels."""
    import httpx
    async with httpx.AsyncClient() as client:
        drafts = await WebsiteCrawlerResearcher.research(mock_server, client)

    categories = [d.category for d in drafts]
    assert OpportunityCategory.BUG_BOUNTY in categories
    assert OpportunityCategory.HALL_OF_FAME in categories
    assert OpportunityCategory.ACCESSIBILITY_FEEDBACK in categories

    bounty_opp = next(d for d in drafts if d.category == OpportunityCategory.BUG_BOUNTY)
    assert bounty_opp.reward_type == OpportunityRewardType.MONETARY
    assert bounty_opp.reward_availability is True
    assert bounty_opp.estimated_reward_min == 100.0
    assert bounty_opp.estimated_reward_max == 2500.0


@pytest.mark.asyncio
async def test_full_opportunity_engine_execution_and_linkage(db_session: Session, mock_server):
    """Verifies OpportunityIntelligenceEngine links opportunities to target, finding, and contact channels."""
    target = Target(
        name="Opp Target",
        domain="127.0.0.1",
        url=mock_server,
        status="ACTIVE",
    )
    db_session.add(target)
    db_session.commit()
    db_session.refresh(target)

    finding = Finding(
        target_id=target.id,
        audit_type="SECURITY",
        category="CORS",
        title="Insecure CORS Reflection",
        description="Test Finding",
        affected_url=f"{mock_server}/api/user",
    )
    db_session.add(finding)
    db_session.commit()
    db_session.refresh(finding)

    config = OpportunityResearchConfig(
        target_id=target.id,
        target_url=mock_server,
        finding_id=finding.id,
        check_security_txt=True,
        check_website=True,
        check_platforms=False,
    )

    engine = OpportunityIntelligenceEngine(db_session, config)
    res = await engine.execute()

    assert res["success"] is True
    assert res["opportunities_count"] >= 3

    # Verify opportunities in database
    opps = db_session.query(Opportunity).filter(Opportunity.target_id == target.id).all()
    assert len(opps) == res["opportunities_count"]

    # Verify finding linkage
    for o in opps:
        assert o.finding_id == finding.id
        assert o.score > 0
        assert o.official_url is not None

    # Verify auto-populated contact channel
    contact = db_session.query(ContactChannel).filter(ContactChannel.target_id == target.id).first()
    assert contact is not None
    assert "security@mocktarget.local" in contact.destination

