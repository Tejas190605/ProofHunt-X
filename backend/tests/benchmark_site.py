"""
Controlled Local Benchmark Web Server for ProofHunt X Audits and Verification.

Simulates:
1. Broken links (404, 500).
2. Broken images (missing image files, empty assets).
3. Accessibility violations (missing alt, unlabeled form inputs, missing lang, empty buttons).
4. SEO defects (missing meta description, no canonical, no h1, noindex).
5. Performance problems (heavy payload > 1.5MB, render blocking scripts, missing cache headers).
6. JavaScript failures (unhandled console exceptions).
7. Security misconfigurations (missing HSTS/CSP/XFO, sensitive comments).
8. RFC 9116 security.txt & VDP disclosure channels.
"""
import threading
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import Tuple


class BenchmarkRequestHandler(BaseHTTPRequestHandler):
    """Custom HTTP request handler serving targeted test fixtures."""

    def log_message(self, format, *args):
        """Suppress default stderr HTTP request logging during tests."""
        pass

    def do_GET(self):
        path = self.path.split("?")[0]

        # 1. Broken Links & Error Endpoints
        if path == "/does-not-exist-404":
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"404 Not Found")
            return

        if path == "/server-error-500":
            self.send_response(500)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"500 Internal Server Error")
            return

        if path == "/missing-image.png":
            self.send_response(404)
            self.end_headers()
            return

        if path == "/empty.png":
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.end_headers()
            return

        if path == "/blocking.js":
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            self.wfile.write(b"console.log('blocking script executed');")
            return

        # 2. RFC 9116 security.txt
        if path in ["/.well-known/security.txt", "/security.txt"]:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            sec_txt = (
                "Contact: mailto:security@benchmark.local\n"
                "Contact: https://benchmark.local/security/portal\n"
                "Expires: 2027-12-31T23:59:59.000Z\n"
                "Policy: https://benchmark.local/security/policy\n"
                "Acknowledgments: https://benchmark.local/security/hall-of-fame\n"
                "Preferred-Languages: en\n"
            )
            self.wfile.write(sec_txt.encode("utf-8"))
            return

        # 3. Security & Opportunity VDP page
        if path == "/security":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            vdp_html = """<!DOCTYPE html>
<html lang="en">
<head><title>Vulnerability Disclosure Program</title></head>
<body>
    <h1>Security Disclosure & Bug Bounty Program</h1>
    <p>We welcome ethical researchers. Report issues to security@benchmark.local.</p>
    <p>Eligible reports may receive monetary rewards up to $2,500 and induction into our Hall of Fame.</p>
</body>
</html>"""
            self.wfile.write(vdp_html.encode("utf-8"))
            return

        # 4. Broken Links simulation page
        if path == "/broken-links":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            html = """<!DOCTYPE html>
<html lang="en">
<head><title>Broken Links Simulation</title></head>
<body>
    <h1>Broken Links Page</h1>
    <a href="/does-not-exist-404" id="link-404">Link to 404 Page</a>
    <a href="/server-error-500" id="link-500">Link to 500 Page</a>
    <a href="/working-page" id="link-ok">Link to Working Page</a>
</body>
</html>"""
            self.wfile.write(html.encode("utf-8"))
            return

        # 5. Broken Images simulation page
        if path == "/broken-images":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            html = """<!DOCTYPE html>
<html lang="en">
<head><title>Broken Images Simulation</title></head>
<body>
    <h1>Broken Images Page</h1>
    <img src="/missing-image.png" alt="Missing Resource">
    <img src="/empty.png">
</body>
</html>"""
            self.wfile.write(html.encode("utf-8"))
            return

        # 6. Accessibility Issues simulation page
        if path == "/accessibility-issues":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            # Missing lang on html, missing alt on img, unlabeled input, button with no text
            html = """<!DOCTYPE html>
<html>
<head><title>Accessibility Defects</title></head>
<body>
    <h1>Accessibility Issues Page</h1>
    <img src="/logo.png">
    <form>
        <input type="text" name="username">
        <button type="submit"></button>
    </form>
</body>
</html>"""
            self.wfile.write(html.encode("utf-8"))
            return

        # 7. SEO Issues simulation page
        if path == "/seo-issues":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            # Missing meta description, missing canonical, missing h1, missing viewport, robots noindex
            html = """<!DOCTYPE html>
<html lang="en">
<head>
    <title>SEO</title>
    <meta name="robots" content="noindex, nofollow">
</head>
<body>
    <p>Page without H1 heading and missing canonical link.</p>
</body>
</html>"""
            self.wfile.write(html.encode("utf-8"))
            return

        # 8. Performance Issues simulation page
        if path == "/performance-issues":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            # Intentionally omitting Cache-Control
            self.end_headers()
            # Embed blocking script and a 1.6MB padding blob to trigger payload size defect
            padding = "<!-- heavy payload padding -->\n" * 50000
            html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <title>Performance Bottlenecks</title>
    <script src="/blocking.js"></script>
</head>
<body>
    <h1>Heavy Page</h1>
    {padding}
</body>
</html>"""
            self.wfile.write(html.encode("utf-8"))
            return

        # 9. JavaScript Failures simulation page
        if path == "/js-failures":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            html = """<!DOCTYPE html>
<html lang="en">
<head><title>JS Exception</title></head>
<body>
    <h1>Runtime JavaScript Failure</h1>
    <script>
        // Uncaught ReferenceError
        window.nonExistentObject.triggerFailure();
    </script>
</body>
</html>"""
            self.wfile.write(html.encode("utf-8"))
            return

        # 10. Security Misconfigurations simulation page
        if path == "/security-misconfigurations":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            # Omitting Strict-Transport-Security, Content-Security-Policy, X-Frame-Options
            self.end_headers()
            html = """<!DOCTYPE html>
<html lang="en">
<head><title>Security Misconfiguration</title></head>
<body>
    <h1>Security Header & Secrets Flaws</h1>
    <!-- DEVELOPER SECRET: gh_p_test_token_9876543210abcdef -->
</body>
</html>"""
            self.wfile.write(html.encode("utf-8"))
            return

        # 11. WAF Challenge Simulation page (Cloudflare HTTP 403 Challenge)
        if path == "/waf-challenge-403":
            self.send_response(403)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Server", "cloudflare")
            self.send_header("cf-ray", "8899aabbccddeeff-BOM")
            self.end_headers()
            html = """<!DOCTYPE html>
<html>
<head><title>Attention Required! | Cloudflare</title></head>
<body>
    <p>Please wait, just a moment while we verify your browser...</p>
</body>
</html>"""
            self.wfile.write(html.encode("utf-8"))
            return

        # 12. UI / UX Layout Issues simulation page
        if path == "/ui-ux-issues":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            html = """<!DOCTYPE html>
<html lang="en">
<head><title>UI UX Flaws</title></head>
<body>
    <h1>UI Layout Defects</h1>
    <div style="width: 1400px; max-width: none;">Fixed width horizontal overflow element</div>
    <a href="#" style="display:inline-block; width:12px; height:12px;">x</a>
</body>
</html>"""
            self.wfile.write(html.encode("utf-8"))
            return

        # 13. Content Quality Issues simulation page
        if path == "/content-quality-issues":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            html = """<!DOCTYPE html>
<html lang="en">
<head><title>Content Defects</title></head>
<body>
    <h1>Content Quality Testing</h1>
    <p>Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore magna aliqua.</p>
    <a href="#non-existent-anchor">Dead Anchor Link</a>
    <footer>&copy; 2017 Benchmark Corporation</footer>
</body>
</html>"""
            self.wfile.write(html.encode("utf-8"))
            return

        # 14. Misinformation & Fact-Checking simulation page
        if path == "/misinformation-claims":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            html = """<!DOCTYPE html>
<html lang="en">
<head><title>Factual Assertions</title></head>
<body>
    <h1>Corporate Claims</h1>
    <p>We are India's #1 leading provider offering 100% guaranteed success in all engagements.</p>
    <p>All cloud systems are ISO 9001 certified and government approved for zero risk.</p>
    <p>Trusted by more than 5 million users across the world.</p>
</body>
</html>"""
            self.wfile.write(html.encode("utf-8"))
            return

        # 15. Clean Compliant Reference Page (100% compliant: tests zero false-positive generation)
        if path == "/clean-compliant-page":
            import gzip
            html = """<!DOCTYPE html>
<html lang="en">
<head>
    <title>ProofHunt X Official Benchmark - Verified Enterprise Standards</title>
    <meta name="description" content="Official compliant benchmark website adhering to modern web standards, accessibility guidelines, and search engine best practices.">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="canonical" href="http://127.0.0.1:8999/clean-compliant-page">
    <meta property="og:title" content="Clean Compliant Enterprise">
    <meta property="og:description" content="Exemplary reference implementation.">
    <meta property="og:image" content="/logo.png">
    <meta name="twitter:card" content="summary_large_image">
    <script type="application/ld+json">{"@context": "https://schema.org", "@type": "Organization", "name": "Clean Benchmark Org", "url": "http://127.0.0.1:8999"}</script>
</head>
<body>
    <h1>ProofHunt X Benchmark Reference Page</h1>
    <p>Welcome to the clean compliant portal. Contact us at <a href="tel:+919876543210">+91 9876543210</a> or <a href="mailto:support@benchmark.local">support@benchmark.local</a>.</p>
    <p>Operating hours: Monday to Friday: 9:00 AM - 6:00 PM IST.</p>
    <form action="#" method="POST">
        <label for="name-input">Full Name</label>
        <input id="name-input" type="text" name="name">
        <button type="submit">Send Message</button>
    </form>
    <img src="/empty.png" alt="Clean Compliant Company Logo" width="200" height="60">
    <footer>&copy; 2026 ProofHunt X Benchmark Org. All rights reserved. <a href="/clean-compliant-page">Home</a></footer>
</body>
</html>"""
            compressed = gzip.compress(html.encode("utf-8"))
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            self.send_header("Cache-Control", "public, max-age=3600")
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(compressed)))
            self.end_headers()
            self.wfile.write(compressed)
            return

        # Default / root index
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        html = """<!DOCTYPE html>
<html lang="en">
<head>
    <title>Benchmark Local Test Site</title>
    <meta name="description" content="Local controlled benchmark site for ProofHunt X testing.">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="canonical" href="http://127.0.0.1/">
</head>
<body>
    <h1>ProofHunt X Benchmark Test Target</h1>
    <nav>
        <a href="/broken-links">Broken Links</a>
        <a href="/broken-images">Broken Images</a>
        <a href="/accessibility-issues">Accessibility Issues</a>
        <a href="/seo-issues">SEO Issues</a>
        <a href="/performance-issues">Performance Issues</a>
        <a href="/js-failures">JS Failures</a>
        <a href="/security-misconfigurations">Security Misconfigurations</a>
        <a href="/security">Security & VDP Policy</a>
    </nav>
</body>
</html>"""
        self.wfile.write(html.encode("utf-8"))


def start_benchmark_server(port: int = 8999) -> Tuple[HTTPServer, str]:
    """Starts the benchmark HTTP server on 127.0.0.1 in a daemon thread."""
    server = HTTPServer(("127.0.0.1", port), BenchmarkRequestHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.1)  # Allow socket bind
    base_url = f"http://127.0.0.1:{port}"
    return server, base_url


if __name__ == "__main__":
    import sys
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 9123
    print(f"Starting ProofHunt X Benchmark Server on http://127.0.0.1:{port} ...")
    server = HTTPServer(("127.0.0.1", port), BenchmarkRequestHandler)
    print(f"Benchmark Server running at http://127.0.0.1:{port} (Press Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping benchmark server...")
        server.server_close()


