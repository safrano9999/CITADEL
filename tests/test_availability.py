import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
import unittest
from unittest.mock import MagicMock, patch

from functions import availability


class Routes(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append(self.path)
        routes = {
            "/": (200, {}),
            "/readyz": (200, {}),
            "/healthz": (302, {"Location": "/readyz"}),
            "/access": (302, {"Location": "https://team.cloudflareaccess.com/cdn-cgi/access/login/firefly"}),
            "/unrelated": (302, {"Location": "https://example.org/"}),
            "/challenge": (403, {"cf-mitigated": "challenge"}),
            "/auth": (401, {"WWW-Authenticate": 'Bearer realm="fixture"'}),
            "/down": (503, {}),
            "/start": (302, {"Location": "/login", "Set-Cookie": "visit=1; Path=/"}),
            "/login": (200, {}) if self.headers.get("Cookie") == "visit=1" else (302, {"Location": "/login"}),
        }
        code, headers = routes.get(self.path, (404, {}))
        self.send_response(code)
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()

    def log_message(self, *_):
        pass


class AvailabilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Routes)
        server.requests = []
        cls.requests = server.requests
        cls.url = f"http://127.0.0.1:{server.server_port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        cls.addClassCleanup(server.server_close)
        cls.addClassCleanup(server.shutdown)

    def setUp(self):
        self.requests.clear()

    def test_fallbacks_stop_on_first_direct_success_and_report_original_path(self):
        self.assertEqual(availability.probe(self.url + "/ui?view=1"),
                         ("up", "/readyz: HTTP 200 OK (/ui: HTTP 404 Not Found)"))
        self.assertEqual(self.requests, ["/ui?view=1", "/health", "/ready", "/healthz", "/readyz"])

    def test_blank_disables_fallbacks_and_primary_results_other_than_404_stop(self):
        with patch.dict(os.environ, {"CITADEL_CHECK_FALLBACK_PATHS": ""}):
            self.assertEqual(availability.probe(self.url + "/missing"), ("down", "HTTP 404 Not Found"))
        for path in ("/", "/down", "/auth"):
            availability.probe(self.url + path)
        self.assertEqual(self.requests, ["/missing", "/", "/down", "/auth"])

    def test_custom_paths_stay_on_origin_and_skip_duplicates(self):
        paths = "//example.org/x, https://example.org/y, /missing, /custom, /custom, /readyz"
        with patch.dict(os.environ, {"CITADEL_CHECK_FALLBACK_PATHS": paths}):
            self.assertEqual(availability.probe(self.url + "/missing")[0], "up")
        self.assertEqual(self.requests, ["/missing", "/custom", "/readyz"])

    def test_other_listening_ports_never_send_requests(self):
        dashboard = {"http_tiles": [{"port": 8001, "provider_urls": {"local": self.url + "/missing"}}],
                     "other_ports": [{"port": 53}, {"port": 8001}]}
        async def collect():
            targets = availability.tile_urls(dashboard, "local", {"53", "8001"})
            return [chunk async for chunk in availability.stream(targets)]
        self.assertEqual(asyncio.run(collect()), ["event: done\ndata: {}\n\n"])
        self.assertEqual(self.requests, [])
        self.assertEqual(dashboard["other_ports"], [{"port": 53}, {"port": 8001}])

    def test_hover_details_and_access_boundaries(self):
        for path, state, detail in [
            ("/", "up", "HTTP 200 OK"), ("/access", "auth", "Cloudflare Access"),
            ("/unrelated", "down", "redirect outside"), ("/auth", "auth", "Bearer"),
            ("/challenge", "auth", "Cloudflare browser challenge"), ("/down", "down", "503 Service Unavailable"),
        ]:
            with self.subTest(path=path):
                actual, tooltip = availability.probe(self.url + path)
                self.assertEqual(actual, state)
                self.assertIn(detail, tooltip)

    def test_availability_uses_configured_scan_timeout_across_redirects(self):
        redirect = MagicMock(status=302, headers={"Location": "/login"}, reason="Found")
        redirect.__enter__.return_value = redirect
        with patch.dict(os.environ, {"CITADEL_SCAN_PAGE_TIMEOUT_SECONDS": "10"}), \
                patch.object(availability, "monotonic", side_effect=[100, 100, 106]), \
                patch.object(availability, "build_opener") as build:
            opener = build.return_value
            opener.open.side_effect = [redirect, TimeoutError()]
            self.assertEqual(availability.probe(self.url), ("down", "Connection or response timed out (10 s)"))
            self.assertEqual([call.kwargs["timeout"] for call in opener.open.call_args_list], [10, 4])

    def test_redirect_cookies_are_limited_to_one_probe(self):
        self.assertEqual(availability.probe(self.url + "/start")[0], "up")
        self.assertEqual(availability.probe(self.url + "/login"), ("down", "Redirect limit exceeded"))

    def test_https_upgrade_uses_final_response_and_rejects_downgrade(self):
        def response(code, headers):
            obj = MagicMock(status=code, headers=headers, reason="fixture")
            obj.__enter__.return_value = obj
            return obj
        with patch.object(availability, "build_opener") as build:
            opener = build.return_value
            upgrade = response(308, {"Location": "https://example.com/p?q=1"})
            for code, state in [(200, "up"), (503, "down")]:
                opener.open.side_effect = [upgrade, response(code, {})]
                self.assertEqual(availability.probe("http://example.com/p?q=1")[0], state)
                self.assertEqual(opener.open.call_args.args[0].full_url, "https://example.com/p?q=1")
            opener.open.side_effect = [upgrade, response(302, {"Location": "http://example.com/"})]
            self.assertIn("outside", availability.probe("http://example.com/")[1])

    def test_only_requested_indexed_tiles_and_active_link_are_checked(self):
        dashboard = {"http_tiles": [
            {"port": 10, "provider_urls": {"local": self.url + "/down"}},
            {"port": 11, "provider_urls": {}, "interface_links": {"local": [{"url": self.url + "/"}]}},
            {"port": 12, "provider_urls": {"local": self.url + "/access"}},
        ]}
        async def collect():
            targets = availability.tile_urls(dashboard, "local", {"10", "11", "999"})
            return [chunk async for chunk in availability.stream(targets)]
        events = asyncio.run(collect())
        self.assertTrue(events[-1].startswith("event: done"))
        results = {row["port"]: row["state"] for row in (json.loads(e[6:]) for e in events[:-1])}
        self.assertEqual(results, {"10": "down", "11": "up"})
