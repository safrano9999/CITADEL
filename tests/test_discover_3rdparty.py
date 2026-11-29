import json
from pathlib import Path
import unittest

from functions.exporters.discover_3rdparty import load_rules, match_tiles
from api_discovery import Probe


class ThirdPartyMetadataTests(unittest.TestCase):
    def test_match_identity_independently_of_port_and_preserve_native_icons(self):
        root = Path(__file__).resolve().parents[1]
        rules = load_rules(root / "extensions/enabled/discover-3rdparty", root)
        services = [
            {"port": 42, "name": "Gotenberg", "title": "HTTP Service"},
            {"port": 2016, "title": "HTTP Service"},
            {"title": "Welcome to the Apache Tika 10.2 Server"},
            {"title": "Paperless-ngx sign in", "icon": "icons/native.ico"},
            {"title": "Other DataForSEO MCP Client"},
        ]
        result = match_tiles(services, rules)
        self.assertEqual(set(result), {"Gotenberg", "Welcome to the Apache Tika 10.2 Server", "Paperless-ngx sign in"})
        self.assertEqual(result["Welcome to the Apache Tika 10.2 Server"]["name"], "Tika")
        self.assertEqual(result["Paperless-ngx sign in"], {"name": "Paperless-ngx"})
        self.assertTrue((root / result["Gotenberg"]["icon"]).is_file())

    def test_importer_and_third_party_mcp_names(self):
        root = Path(__file__).resolve().parents[1]
        rules = load_rules(root / "extensions/enabled/discover-3rdparty", root)
        names = ["Mailfathom MCP", "Mailfathom MCP 0.6.0", "Mailfathom 0.8.0 MCP",
                 "Nextcloud MCP", "Firefly III Data Importer // Index"]
        matches = match_tiles([{"title": name} for name in names], rules)
        self.assertEqual(set(matches), set(names))
        self.assertEqual(matches[names[1]], matches[names[2]])
        self.assertEqual(matches[names[-1]]["name"], "Firefly III Data Importer")


    def test_protected_opencode_is_identified_by_its_listener(self):
        root = Path(__file__).resolve().parents[1]
        rules = load_rules(root / "extensions/enabled/discover-3rdparty", root)
        result = match_tiles([{"title": "HTTP Service", "process": "opencode"},
                              {"title": "HTTP Service", "process": "caddy"}], rules)
        self.assertEqual(result, {"process:opencode": {"name": "OpenCode",
                                                      "icon": "assets/3rd-party/opencode.svg"}})

    def test_login_title_and_nginx_welcome_page(self):
        root = Path(__file__).resolve().parents[1]
        rules = load_rules(root / "extensions/enabled/discover-3rdparty", root)
        names = ["Sign in - Matomo", "Welcome to nginx!", "Sign in - Other"]
        matches = match_tiles([{"title": name} for name in names], rules)
        self.assertEqual(matches[names[0]], {"name": "Matomo"})
        self.assertEqual(matches[names[1]], {"name": "Nginx", "icon": "assets/3rd-party/nginx.webp"})
        self.assertNotIn(names[2], matches)

    def test_generic_titles_only_match_the_listener_with_a_product_signature(self):
        root = Path(__file__).resolve().parents[1]
        rules = load_rules(root / "extensions/enabled/discover-3rdparty", root)
        auth = "https://gateway.example/auth/v1"
        discovery = {"issuer": auth, "token_endpoint": auth + "/oauth/token",
                     "jwks_uri": auth + "/.well-known/jwks.json"}
        services = [{"port": port, "scheme": "http", "title": "OpenAI v1 API"}
                    for port in range(12001, 12006)]
        responses = {
            (12001, "/health"): (200, {"status": "ok", "platform": "hermes-agent"}),
            (12002, "/auth/v1/.well-known/openid-configuration"): (200, discovery),
            (12003, "/health"): (200, {"status": "ok"}),
            (12004, "/health"): (401, {"platform": "hermes-agent"}),
            (12005, "/auth/v1/.well-known/openid-configuration"): (200, {"issuer": auth}),
        }

        def probe_factory(scheme, port, *, seconds):
            def get(path):
                status, body = responses.get((port, path), (404, {}))
                return Probe(status, {"content-type": "application/json"}, json.dumps(body).encode())
            return get

        self.assertEqual(match_tiles(services, rules, probe_factory), {
            "endpoint:http:12001": {"name": "Hermes Agent API"},
            "endpoint:http:12002": {"name": "Superbase API Gateway", "icon": "assets/3rd-party/supabase.svg"},
        })

    def test_rclone_matches_product_title_or_process(self):
        root = Path(__file__).resolve().parents[1]
        rules = load_rules(root / "extensions/enabled/discover-3rdparty", root)
        services = [{"title": "Rclone WebDAV Server"}, {"title": "HTTP Service", "process": "rclone"},
                    {"title": "WebDAV", "process": "other"}]
        fields = {"name": "rclone", "icon": "assets/3rd-party/rclone.png"}
        self.assertEqual(match_tiles(services, rules),
                         {"Rclone WebDAV Server": fields, "process:rclone": fields})
