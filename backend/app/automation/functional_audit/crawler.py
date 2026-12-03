"""Asynchronous HTTP crawler with depth control, robots.txt, and boundary enforcement."""
import asyncio
import logging
import time
from typing import Dict, List, Set, Tuple, Optional
from urllib.parse import urlparse, urljoin
import urllib.robotparser
import httpx
from bs4 import BeautifulSoup

from app.automation.functional_audit.models import FunctionalAuditConfig, CrawledPage
from app.services.url_normalizer import normalize_url, InvalidURLException
from app.services.ssrf_protector import validate_url_safety, SSRFValidationError

logger = logging.getLogger(__name__)


class WebsiteCrawler:
    """Bounded, polite, asynchronous website crawler for functional auditing."""

    def __init__(self, config: FunctionalAuditConfig):
        self.config = config
        self.root_url = config.target_url
        parsed = urlparse(self.root_url)
        self.target_domain = parsed.hostname.lower() if parsed.hostname else ""
        self.origin = f"{parsed.scheme}://{parsed.netloc}"
        
        self.visited_urls: Set[str] = set()
        self.crawled_pages: Dict[str, CrawledPage] = {}
        self.robot_parser: Optional[urllib.robotparser.RobotFileParser] = None

    async def init_robots_txt(self, client: httpx.AsyncClient):
        """Fetch and parse robots.txt if configured to respect it."""
        if not self.config.respect_robots_txt:
            return

        robots_url = urljoin(self.origin, "/robots.txt")
        try:
            resp = await client.get(robots_url, timeout=5.0)
            if resp.status_code == 200:
                self.robot_parser = urllib.robotparser.RobotFileParser()
                self.robot_parser.parse(resp.text.splitlines())
                logger.info("Parsed robots.txt from %s", robots_url)
        except Exception as e:
            logger.debug("Robots.txt check skipped or failed for %s: %s", self.root_url, e)

    def is_allowed_by_robots(self, url: str) -> bool:
        """Check if URL path is permitted under parsed robots.txt."""
        if not self.robot_parser:
            return True
        try:
            return self.robot_parser.can_fetch(self.config.user_agent, url)
        except Exception:
            return True

    def is_same_domain(self, url: str) -> bool:
        """Enforce strict boundary: only crawl pages matching the target host domain."""
        try:
            host = urlparse(url).hostname
            if not host:
                return False
            host_clean = host.lower()
            return host_clean == self.target_domain or host_clean == f"www.{self.target_domain}"
        except Exception:
            return False

    async def crawl(self) -> List[CrawledPage]:
        """Execute bounded BFS crawl starting from target root URL."""
        # Validate SSRF on root
        try:
            validate_url_safety(self.root_url, allow_private=self.config.allow_private_ips, require_resolvable=not self.config.allow_private_ips)
        except SSRFValidationError as e:
            logger.error("Root URL SSRF check failed: %s", e)
            return [CrawledPage(url=self.root_url, status_code=0, error=f"SSRF Safety Block: {str(e)}")]

        # Normalized root URL
        try:
            norm_root = normalize_url(self.root_url)["normalized_url"]
        except InvalidURLException:
            norm_root = self.root_url

        # Queue contains: (url, current_depth)
        queue: List[Tuple[str, int]] = [(norm_root, 0)]
        self.visited_urls.add(norm_root)

        transport = httpx.AsyncHTTPTransport(retries=1)
        headers = {
            "User-Agent": self.config.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }

        async with httpx.AsyncClient(transport=transport, headers=headers, follow_redirects=True, timeout=self.config.timeout_seconds) as client:
            await self.init_robots_txt(client)

            while queue and len(self.crawled_pages) < self.config.max_pages:
                current_url, depth = queue.pop(0)

                # Robots.txt permission check
                if not self.is_allowed_by_robots(current_url):
                    logger.info("Skipping %s (Disallowed by robots.txt)", current_url)
                    continue

                # Rate limiting delay
                if self.config.rate_limit_delay > 0:
                    await asyncio.sleep(self.config.rate_limit_delay)

                page_record = await self._fetch_and_parse_page(client, current_url, depth)
                self.crawled_pages[current_url] = page_record

                # If within max depth and page was successfully parsed HTML, queue internal links
                if depth < self.config.max_depth and page_record.status_code == 200 and "text/html" in page_record.content_type:
                    for link in page_record.links:
                        if link not in self.visited_urls and len(self.visited_urls) < (self.config.max_pages * 3):
                            if self.is_same_domain(link):
                                self.visited_urls.add(link)
                                queue.append((link, depth + 1))

        return list(self.crawled_pages.values())

    async def _fetch_and_parse_page(self, client: httpx.AsyncClient, url: str, depth: int) -> CrawledPage:
        """Fetch page via HTTPX, record redirects, and extract discoverable links."""
        start_time = time.perf_counter()
        redirect_chain = []

        try:
            resp = await client.get(url)
            elapsed_ms = (time.perf_counter() - start_time) * 1000

            if resp.history:
                redirect_chain = [str(r.url) for r in resp.history]

            content_type = resp.headers.get("content-type", "")
            raw_text = resp.text if "text" in content_type or "xml" in content_type else ""

            # Extract links if HTML
            discovered_links: Set[str] = set()
            if "text/html" in content_type and raw_text:
                try:
                    soup = BeautifulSoup(raw_text, "html.parser")
                    for a_tag in soup.find_all("a", href=True):
                        raw_href = a_tag["href"].strip()
                        if raw_href and not raw_href.startswith(("mailto:", "tel:", "javascript:", "#")):
                            joined = urljoin(str(resp.url), raw_href)
                            try:
                                norm = normalize_url(joined)["normalized_url"]
                                discovered_links.add(norm)
                            except InvalidURLException:
                                pass
                except Exception as parse_err:
                    logger.debug("HTML link extraction failed for %s: %s", url, parse_err)

            return CrawledPage(
                url=str(resp.url),
                status_code=resp.status_code,
                headers=dict(resp.headers),
                content_type=content_type,
                html=raw_text,
                depth=depth,
                redirect_chain=redirect_chain,
                links=discovered_links,
                page_load_time_ms=elapsed_ms,
            )

        except httpx.HTTPStatusError as e:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return CrawledPage(
                url=url,
                status_code=e.response.status_code,
                headers=dict(e.response.headers) if hasattr(e.response, "headers") else {},
                depth=depth,
                page_load_time_ms=elapsed_ms,
                error=f"HTTP status error: {e.response.status_code}",
            )
        except httpx.TimeoutException:
            return CrawledPage(
                url=url,
                status_code=0,
                depth=depth,
                error="HTTP connection timed out",
            )
        except Exception as e:
            return CrawledPage(
                url=url,
                status_code=0,
                depth=depth,
                error=str(e),
            )

