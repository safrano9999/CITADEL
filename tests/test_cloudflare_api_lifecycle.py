from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import DEFAULT, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "functions"))
sys.path.insert(0, str(ROOT / "functions/providers"))

from cloudflare_api import CloudflareAPIError, merge_access_fields
from cloudflare_api_policy import APISettings, route_id
from cloudflare_api_access import parse_entries
from cloudflare_api_state import table_from_settings
from cloudflare_apply import APIReconciler, create_bindings, prepare_tunnel, remote_inventory
from cloudflare_plan import api_routes, combine_routes, merge_ingress


class FakeCloudflare:
    """Stateful remote API double: each new scan re-reads remote ownership."""
    def __init__(self):
        self.events = []
        self.sequence = 0
        self.config = {"ingress": [{"service": "http_status:404"}]}
        self.records, self.apps, self.policies, self.tokens, self.domains = [], [], [], [], []
        self.ruleset = None
        self.worker = None
        self.subdomain = {"enabled": False, "previews_enabled": False}
        self.fail = None

    def identity(self, kind):
        self.sequence += 1
        return f"{kind}-{self.sequence}"

    def event(self, kind, value):
        self.events.append((kind, deepcopy(value)))
        if kind == self.fail:
            raise CloudflareAPIError("injected failure")

    def request(self, method, path, *, payload=None):
        if method == "GET" and path.endswith("/phases/http_request_dynamic_redirect/entrypoint"):
            return deepcopy(self.ruleset)
        if method == "POST" and path == "/zones/zone/rulesets" and self.ruleset is None:
            self.event("create_ruleset", payload)
            self.ruleset = {**deepcopy(payload), "id": self.identity("ruleset")}
            for rule in self.ruleset["rules"]:
                rule["id"] = self.identity("rule")
            return deepcopy(self.ruleset)
        raise AssertionError(f"Unexpected ruleset operation {method} {path}")

    def tunnel_configuration(self, *_): return deepcopy(self.config)
    def dns_records(self, *_): return deepcopy(self.records)
    def access_apps(self, *_): return deepcopy(self.apps)
    def access_policies(self, *_): return deepcopy(self.policies)
    def service_tokens(self, *_): return deepcopy(self.tokens)
    def worker_domains(self, *_): return deepcopy(self.domains)
    def worker_subdomain(self, *_): return deepcopy(self.subdomain)
    def access_organization(self, *_): return {"auth_domain": "testing.cloudflareaccess.com"}
    def access_identity_providers(self, *_): return [{"type": "onetimepin"}]

    def worker_settings(self, *_):
        result = deepcopy(self.worker)
        if result:
            for binding in result["bindings"]:
                if binding["type"] == "secret_text":
                    binding.pop("text", None)
        return result

    def create_service_token(self, account, name):
        token = {"id": self.identity("service"), "name": name, "client_id": "service.access", "client_secret": "private-origin"}
        self.event("service_create", {"name": name})
        self.tokens.append({key: value for key, value in token.items() if key != "client_secret"})
        return token

    def delete_service_token(self, account, identity):
        self.event("service_delete", identity)
        self.tokens = [token for token in self.tokens if token["id"] != identity]

    def create_access_policy(self, account, payload):
        self.event("policy_create", payload)
        policy = {**deepcopy(payload), "id": self.identity("policy")}
        self.policies.append(policy)
        return deepcopy(policy)

    def create_access_app(self, account, payload):
        self.event("app_create", payload)
        app = {**deepcopy(payload), "id": self.identity("app"), "aud": self.identity("audience")}
        self.apps.append(app)
        return deepcopy(app)

    def update_access_policy(self, account, identity, changes):
        self.event("policy_update", changes)
        value = next(item for item in self.policies if item["id"] == identity)
        value.update(deepcopy(changes))
        return deepcopy(value)

    def update_access_app(self, account, identity, changes):
        self.event("app_update", changes)
        value = next(item for item in self.apps if item["id"] == identity)
        value.update(merge_access_fields(value, deepcopy(changes)))
        return deepcopy(value)

    def delete_access_app(self, account, identity):
        self.event("app_delete", identity)
        self.apps = [item for item in self.apps if item["id"] != identity]

    def delete_access_policy(self, account, identity):
        self.event("policy_delete", identity)
        self.policies = [item for item in self.policies if item["id"] != identity]

    def update_tunnel_configuration(self, account, tunnel, config):
        self.event("tunnel_update", config)
        self.config = deepcopy(config)

    def create_tunnel_dns(self, zone, hostname, tunnel):
        self.event("dns_create", hostname)
        self.records.append({"id": self.identity("dns"), "name": hostname, "type": "CNAME",
                             "content": f"{tunnel}.cfargotunnel.com", "proxied": True, "ttl": 1})

    def delete_dns_record(self, zone, identity):
        self.event("dns_delete", identity)
        self.records = [item for item in self.records if item["id"] != identity]

    def upload_worker(self, account, name, metadata, modules):
        self.event("worker_upload", {"table": table_from_settings(metadata), "name": name})
        previous = self.worker or {}
        self.worker = deepcopy(metadata)
        # Cloudflare retains omitted secrets, even without keep_bindings.
        names = {binding["name"] for binding in metadata["bindings"]}
        self.worker["bindings"] += [deepcopy(binding) for binding in previous.get("bindings", [])
            if binding["type"] == "secret_text" and binding["name"] not in names]
        return {"id": name}

    def delete_worker_secret(self, account, name, secret):
        self.event("secret_delete", secret)
        self.worker["bindings"] = [b for b in self.worker["bindings"] if b["name"] != secret]

    def disable_worker_subdomain(self, *_):
        self.event("subdomain_disable", {})
        self.subdomain = {"enabled": False, "previews_enabled": False}

    def create_worker_domain(self, account, zone, name, hostname):
        self.event("domain_create", hostname)
        domain = {"id": self.identity("domain"), "hostname": hostname, "zone_id": zone,
                  "service": name, "environment": "production"}
        self.domains.append(domain)
        return deepcopy(domain)

    def delete_worker_domain(self, account, identity):
        self.event("domain_delete", identity)
        self.domains = [item for item in self.domains if item["id"] != identity]


class APILifecycleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        target = self.root / "workers/cloudflare-api/worker.mjs"
        target.parent.mkdir(parents=True)
        target.write_bytes((ROOT / "workers/cloudflare-api/worker.mjs").read_bytes())
        self.api = FakeCloudflare()
        self.endpoint = {"id": route_id(3070, "mcp", "/mcp"), "port": 3070, "scheme": "https", "path": "/mcp",
                         "protocol": "mcp", "status": "ready", "operations": [{"path": "/mcp", "method": "POST"}]}
        self.browser = {"8000.example.com": {"port": 8000, "scheme": "https", "origin_host": "127.0.0.1",
                        "origin_port": 8000, "whitelist": True, "emails": ["owner@example.com"]}}

    def settings(self, bearer=True, oauth=True, excluded=()):
        self.access = {self.endpoint["id"]: parse_entries(
            ",".join((["client;backend"] if bearer else []) + (["owner@example.com;backend"] if oauth else [])))}
        return APISettings(enabled=True, oauth=oauth, excluded=frozenset(excluded),
                           allowed_redirect_uris=("https://client.example/callback",))

    def apply(self, settings=None, *, add=False, endpoints=None):
        settings = settings if settings is not None else self.settings()
        snapshot = remote_inventory(self.api, "account", "zone", "tunnel")
        participant = APIReconciler(self.api, self.root, "account", "zone", "tunnel",
            api_routes([self.endpoint] if endpoints is None else endpoints, settings, "example.com", self.access), settings, self.access, snapshot, add=add)
        desired = combine_routes(self.browser, participant.plan["origins"])
        prepare_tunnel(self.api, "account", "zone", "tunnel", desired, True, add,
                       inventory=snapshot, preflight_only=True)
        participant.quiesce()
        participant.protect()
        desired = combine_routes(self.browser, participant.plan["origins"])
        config, dns, policies, apps = prepare_tunnel(self.api, "account", "zone", "tunnel", desired, True, add, inventory=snapshot)
        create_bindings(self.api, "account", "zone", "tunnel", desired, dns, policies, apps)
        updated = merge_ingress(config, desired, add=add)
        if updated != config:
            self.api.update_tunnel_configuration("account", "tunnel", updated)
        participant.publish()
        return participant

    def test_full_scan_accepts_delayed_secret_inventory_without_another_upload(self):
        stale = {"bindings": [{"name": "OLD_SECRET", "type": "secret_text"}]}
        # Preflight sees no Worker. Two post-upload reads lag before the real inventory arrives.
        with patch.object(self.api, "worker_settings", wraps=self.api.worker_settings,
                          side_effect=[None, None, stale, DEFAULT]), patch("cloudflare_apply.time.sleep") as sleep:
            self.apply()
        self.assertEqual(sleep.call_count, 2)
        self.assertEqual(sum(kind == "worker_upload" for kind, _ in self.api.events), 1)
        self.assertTrue(self.api.domains)

    def test_full_scan_refuses_to_publish_with_unverified_secret_inventory(self):
        with patch.object(self.api, "worker_settings", return_value=None), patch("cloudflare_apply.time.sleep"):
            with self.assertRaisesRegex(CloudflareAPIError, "Worker secret synchronization could not be verified"):
                self.apply()
        self.assertEqual(self.api.domains, [])

    def test_removed_grants_delete_retained_worker_secrets_and_origins(self):
        config = self.settings()
        self.apply(config)
        self.api.worker["bindings"].append({"name": "BACKEND_legacy", "type": "secret_text", "text": "old"})
        self.access = {}
        self.api.events.clear()
        self.apply(config)
        self.assertEqual(table_from_settings(self.api.worker)["hosts"], {})
        self.assertEqual({b["name"] for b in self.api.worker["bindings"] if b["type"] == "secret_text"}, {"SESSION_KEY"})
        self.assertIn(("secret_delete", "BACKEND_legacy"), self.api.events)

    def test_changed_grants_replace_secret_invalidate_sessions_and_preserve_app_ids(self):
        config = self.settings()
        self.apply(config)
        before = table_from_settings(self.api.worker)["hosts"]["oauth.api-3070.example.com"]["routes"][0]
        app_ids = {app["id"] for app in self.api.apps}
        self.access[self.endpoint["id"]] = parse_entries("new-client;new-backend,new@example.com;new-user-backend")
        self.apply(config)
        after = table_from_settings(self.api.worker)["hosts"]["oauth.api-3070.example.com"]
        self.assertNotEqual(before["access_revision"], after["routes"][0]["access_revision"])
        self.assertEqual(after["emails"], ["new@example.com"])
        self.assertEqual(app_ids, {app["id"] for app in self.api.apps})
        secret = next(b["text"] for b in self.api.worker["bindings"] if b["name"].startswith("ACCESS_"))
        self.assertNotIn("owner@example.com", secret)
        self.assertIn("new-user-backend", secret)
        self.assertNotIn("new-client", secret)

    def test_repeat_scan_preserves_app_ids_and_performs_no_writes(self):
        self.apply()
        identities = [(app["id"], app["aud"]) for app in self.api.apps]
        self.api.events.clear()
        self.apply()
        self.assertEqual(self.api.events, [])
        self.assertEqual([(app["id"], app["aud"]) for app in self.api.apps], identities)

    def test_grant_preset_change_keeps_existing_apps_and_performs_no_writes(self):
        config = self.settings()
        self.apply(config)
        before = deepcopy(self.api.apps)
        self.api.events.clear()
        self.apply(replace(config, oauth_grant_duration="720h"))
        self.assertEqual(self.api.events, [])
        self.assertEqual(self.api.apps, before)

    def test_new_oauth_app_uses_configured_grant_preset(self):
        self.apply(replace(self.settings(), oauth_grant_duration="720h"))
        oauth = next(app for app in self.api.apps if "oauth_configuration" in app)
        self.assertEqual(oauth["oauth_configuration"]["grant"], {
            "access_token_lifetime": "5m", "session_duration": "720h"})

    def test_device_authorization_updates_existing_oauth_apps_on_full_scan(self):
        config = self.settings()
        self.apply(config)
        app = next(app for app in self.api.apps if "oauth_configuration" in app)
        origin = next(app for app in self.api.apps if " origin " in app["name"])
        self.assertNotIn("oauth_configuration", origin)
        oauth = app["oauth_configuration"]
        self.assertEqual(oauth.pop("device_authorization"), {"enabled": True})
        expected = deepcopy(app)
        self.api.events.clear()
        self.apply(config, add=True)
        self.assertEqual(app, expected)

        for enabled in (True, False, True):
            with self.subTest(enabled=enabled):
                self.api.events.clear()
                selected = replace(config, oauth_device_authorization=enabled)
                self.apply(selected)
                expected["oauth_configuration"]["device_authorization"] = {"enabled": enabled}
                self.assertEqual(app, expected)
                self.assertEqual([kind for kind, _ in self.api.events], ["app_update"])
                self.api.events.clear()
                self.apply(selected)
                self.assertEqual(self.api.events, [])

        # Cloudflare may omit the field when disabled.
        app["oauth_configuration"].pop("device_authorization")
        self.apply(replace(config, oauth_device_authorization=False))
        self.assertEqual(self.api.events, [])

    def test_callback_update_keeps_existing_grant_and_app_identity(self):
        config = self.settings()
        self.apply(config)
        oauth = next(app for app in self.api.apps if "oauth_configuration" in app)
        original_grant = {"access_token_lifetime": "10m", "session_duration": "336h"}
        oauth["oauth_configuration"]["grant"] = deepcopy(original_grant)
        identity = (oauth["id"], oauth["aud"])
        self.api.events.clear()
        self.apply(replace(config, oauth_grant_duration="720h",
                           allowed_redirect_uris=("https://new.example/callback",)))
        oauth = next(app for app in self.api.apps if "oauth_configuration" in app)
        self.assertEqual((oauth["id"], oauth["aud"]), identity)
        self.assertEqual(oauth["oauth_configuration"]["grant"], original_grant)
        self.assertNotIn("app_delete", [kind for kind, _ in self.api.events])

    def test_legacy_implicit_grant_is_not_overwritten_by_preset(self):
        config = self.settings()
        self.apply(config)
        oauth = next(app for app in self.api.apps if "oauth_configuration" in app)
        oauth["oauth_configuration"].pop("grant")
        self.api.events.clear()
        self.apply(replace(config, oauth_grant_duration="720h"))
        self.assertEqual(self.api.events, [])
        self.assertNotIn("grant", oauth["oauth_configuration"])

    def test_origin_wildcard_collision_fails_before_writes(self):
        self.api.apps.append({"id": "foreign", "name": "Other application", "domain": "origin-api-*.example.com"})
        with self.assertRaises(CloudflareAPIError):
            self.apply()
        self.assertEqual(self.api.events, [])

    def test_otp_setup_failure_does_not_publish_oauth_or_block_bearer(self):
        with patch.object(self.api, "access_identity_providers", side_effect=CloudflareAPIError("OTP unavailable")):
            participant = self.apply()
        self.assertEqual(set(table_from_settings(self.api.worker)["hosts"]), {"api-3070.example.com"})
        self.assertTrue(participant.errors)
        self.assertFalse(any(domain["hostname"].startswith("oauth.") for domain in self.api.domains))

    def test_upload_failure_leaves_machine_origin_protected_and_public_host_unbound(self):
        self.api.fail = "worker_upload"
        with self.assertRaises(CloudflareAPIError):
            self.apply()
        self.assertEqual(self.api.domains, [])
        origin = next(entry for entry in self.api.config["ingress"] if entry.get("hostname", "").startswith("origin-api-"))
        self.assertTrue(origin["originRequest"]["access"]["required"])

    def test_full_scan_removes_missing_or_unresponsive_endpoints(self):
        config = self.settings()
        for endpoints in ([], [{**self.endpoint, "status": "unknown", "http_status": 0}],
                          [{**self.endpoint, "status": "unknown", "http_status": 502}]):
            with self.subTest(endpoints=endpoints):
                self.apply(config)
                browser = next(app for app in self.api.apps if app["domain"] == "8000.example.com")
                self.apply(config, endpoints=endpoints)
                self.assertEqual(table_from_settings(self.api.worker)["hosts"], {})
                self.assertEqual(self.api.domains, [])
                self.assertEqual(self.api.tokens, [])
                self.assertEqual(self.api.apps, [browser])
                self.assertEqual([entry.get("hostname") for entry in self.api.config["ingress"]],
                                 ["8000.example.com", None])

    def test_both_public_modes_share_one_worker_and_machine_protected_origin(self):
        participant = self.apply()
        self.assertEqual(set(table_from_settings(self.api.worker)["hosts"]), {
            "api-3070.example.com", "oauth.api-3070.example.com"})
        self.assertEqual({domain["service"] for domain in self.api.domains}, {participant.name})
        origin = next(entry for entry in self.api.config["ingress"] if entry.get("hostname", "").startswith("origin-api-"))
        self.assertTrue(origin["originRequest"]["access"]["required"])
        self.assertEqual(origin["originRequest"]["httpHostHeader"], "127.0.0.1:3070")
        browser = next(entry for entry in self.api.config["ingress"] if entry.get("hostname") == "8000.example.com")
        self.assertEqual(browser["originRequest"]["httpHostHeader"], "127.0.0.1:8000")
        self.assertNotIn("access", browser["originRequest"])
        policy = next(policy for policy in self.api.policies if policy["decision"] == "non_identity")
        self.assertEqual(policy["include"], [{"service_token": {"token_id": self.api.tokens[0]["id"]}}])
        events = [event[0] for event in self.api.events]
        self.assertLess(events.index("app_create"), events.index("domain_create"))

    def test_ignore_removes_both_modes_and_keeps_browser_otp(self):
        self.apply()
        browser = next(app for app in self.api.apps if app["domain"] == "8000.example.com")
        self.api.events.clear()
        self.apply(self.settings(excluded=[3070]))
        self.assertEqual(table_from_settings(self.api.worker)["hosts"], {})
        self.assertEqual(self.api.domains, [])
        self.assertEqual(self.api.tokens, [])
        self.assertEqual(self.api.apps, [browser])
        self.assertEqual(self.api.config["ingress"][0]["hostname"], "8000.example.com")
        events = [event[0] for event in self.api.events]
        self.assertLess(events.index("worker_upload"), events.index("domain_delete"))
        self.assertLess(events.index("domain_delete"), events.index("app_delete"))

    def test_oauth_only_removes_bearer_secret_and_preserves_oauth_identity(self):
        self.apply()
        oauth = next(app for app in self.api.apps if app["domain"].startswith("oauth."))
        self.apply(self.settings(bearer=False))
        self.assertEqual(set(table_from_settings(self.api.worker)["hosts"]), {"oauth.api-3070.example.com"})
        self.assertEqual(next(app for app in self.api.apps if app["domain"].startswith("oauth."))["id"], oauth["id"])
        value = next(binding["text"] for binding in self.api.worker["bindings"] if binding["name"].startswith("ACCESS_"))
        self.assertEqual(json.loads(value)["bearer"], [])

    def test_disabled_extension_cleans_resources_without_using_cached_route_ids(self):
        self.apply()
        self.apply(APISettings())
        self.assertFalse(table_from_settings(self.api.worker)["hosts"])
        self.assertFalse(self.api.domains)
        self.assertEqual(len(self.api.apps), 1)

    def test_add_preserves_excluded_routes_and_reports_pending_removal(self):
        self.apply()
        before = deepcopy(self.api.config)
        participant = self.apply(self.settings(excluded=[3070]), add=True)
        self.assertEqual(self.api.config, before)
        self.assertEqual(len(table_from_settings(self.api.worker)["hosts"]), 2)
        self.assertTrue(any("full scan" in warning for warning in participant.warnings))

    def test_failure_updating_origin_policy_leaves_origin_blocked(self):
        self.apply()
        policy = next(policy for policy in self.api.policies if policy["decision"] == "non_identity")
        policy["decision"] = "bypass"
        self.api.fail = "policy_update"
        with self.assertRaises(CloudflareAPIError):
            self.apply()
        self.assertFalse(any(entry.get("hostname", "").startswith("origin-api-") for entry in self.api.config["ingress"]))

    def test_foreign_worker_and_access_collisions_abort_before_writes(self):
        self.api.worker = {"tags": ["someone-else"], "bindings": []}
        with self.assertRaises(CloudflareAPIError):
            self.apply()
        self.assertEqual(self.api.events, [])
        self.api.worker = None
        self.api.apps = [{"id": "foreign", "name": "Other installation", "domain": "oauth.api-3070.example.com"}]
        with self.assertRaises(CloudflareAPIError):
            self.apply()
        self.assertEqual(self.api.events, [])

    def test_oauth_failure_does_not_publish_unprotected_oauth_or_disable_valid_bearer(self):
        original = self.api.create_access_app

        def create(account, payload):
            if payload["domain"].startswith("oauth."):
                raise CloudflareAPIError("Managed OAuth unavailable")
            return original(account, payload)

        with patch.object(self.api, "create_access_app", side_effect=create):
            participant = self.apply()
        self.assertEqual(set(table_from_settings(self.api.worker)["hosts"]), {"api-3070.example.com"})
        self.assertEqual([domain["hostname"] for domain in self.api.domains], ["api-3070.example.com"])
        self.assertTrue(participant.errors)


if __name__ == "__main__":
    unittest.main()
