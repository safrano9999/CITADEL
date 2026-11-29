"""
core.py — CITADEL dashboard business logic.
No Flask/HTTP dependencies. Returns plain dicts/lists.
"""

import json
import os
from pathlib import Path
from webui_transport import tcp_address
from runtime_state import data_directory, provider_output

from cloudflare_api_access import load_access

from cloudflare_policy import (
    cloudflare_rules,
    default_subdomains,
    normalize_emails,
    normalize_rule,
    read_policy,
    write_cloudflare_rules,
)

BASE_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = data_directory(BASE_DIR)
SERVICES_FILE = DATA_DIR / "services.json"
LAST_SCAN_FILE = DATA_DIR / "last_scan.txt"
EXTENSIONS_DIR = BASE_DIR / "extensions"
ENABLED_EXT_DIR = EXTENSIONS_DIR / "enabled"
DISABLED_EXT_DIR = EXTENSIONS_DIR / "disabled"
PROVIDERS_STATE_FILE = DATA_DIR / "providers_state.json"
UI_CONFIG_FILE = EXTENSIONS_DIR / "ui.json"
PORT_FILTER_FILE = DATA_DIR / "ports.filter.json"


# ── Helpers ───────────────────────────────────────────────────────────────


def _read_json(path: Path, default: dict | list | None = None):
    """Read a JSON file, returning the default on any error."""
    if default is None:
        default = {}
    if not path.is_file():
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, (dict, list)) else default
    except Exception:
        return default


def _provider_routes_file(provider_dir: Path) -> Path:
    return provider_output(provider_dir.parents[2], provider_dir.name)


def _route_url(route: object) -> str:
    if not isinstance(route, dict):
        return ""
    url = route.get("url")
    return url if isinstance(url, str) else ""


def _configured_subnet_ip() -> str:
    value = os.environ.get("CITADEL_SUBNET_IP", "").strip()
    return "" if value.casefold() == "blank" else value


def _cloudflare_assignment(port: str, subdomain: str) -> str:
    value = subdomain.strip().rstrip(".").lower()
    domain = os.environ.get("CITADEL_CLOUDFLARE_DOMAIN", "").strip().rstrip(".").lower()
    if value in {"domain", "@"} and domain:
        return domain
    if "." in value or not domain:
        return value or port
    return f"{value or port}.{domain}"


def _cloudflare_assignments(port: str, rule: dict) -> list[str]:
    aliases = rule.get("subdomains") or default_subdomains(port)
    return [_cloudflare_assignment(port, str(alias)) for alias in aliases]


def _service_port(tile: dict) -> int:
    try:
        return int(tile.get("port", 0))
    except (TypeError, ValueError):
        return 0


def _is_citadel_service(tile: dict) -> bool:
    if tile.get("citadel_webui") is True:
        return True
    configured_ports = {
        int(value)
        for key in ("CITADEL_WEBUI_PORT",)
        if (value := os.environ.get(key, "").strip()).isdigit()
        and 1 <= int(value) <= 65535
    }
    port = _service_port(tile)
    if configured_ports:
        return port in configured_ports
    name = str(tile.get("name") or tile.get("title") or "").strip().casefold()
    return name == "citadel"


def _cloudflare_default_emails() -> list[str]:
    policy = read_policy(PORT_FILTER_FILE)
    defaults = policy.get("cloudflare_defaults", {})
    values = defaults.get("emails", []) if isinstance(defaults, dict) else []
    emails = normalize_emails(values)
    if emails:
        return emails
    return normalize_emails(os.environ.get("CLOUDFLARE_EMAIL", "").split(","))


# ── Server Config ─────────────────────────────────────────────────────────


def load_server_config() -> tuple[str, int]:
    """Read host/port from the already loaded environment."""
    return tcp_address()


# ── Provider Discovery ────────────────────────────────────────────────────


def _load_providers() -> dict:
    """
    Scan extensions/enabled for provider directories.
    Returns dict with keys: provider_options, provider_urls_by_port,
    provider_header_meta, provider_order, alerts.
    """
    providers_state = _read_json(PROVIDERS_STATE_FILE, {
        "considered_providers": [],
        "available_providers": [],
        "errors": [],
    })

    alerts: list[str] = []
    provider_options: dict[str, str] = {}
    provider_urls_by_port: dict[str, dict[str, str]] = {}
    provider_endpoints_by_port: dict[str, dict[str, list[dict]]] = {}
    provider_header_meta: list[dict[str, str]] = []
    tile_metadata = {}

    # Collect dispatch errors
    for err in providers_state.get("errors") or []:
        if isinstance(err, str) and err:
            alerts.append(f"[dispatch] {err}")

    # Find enabled provider directories
    enabled_dirs: list[Path] = []
    if ENABLED_EXT_DIR.is_dir():
        enabled_dirs = sorted(
            [d for d in ENABLED_EXT_DIR.iterdir() if d.is_dir()],
            key=lambda p: p.name,
        )

    if not enabled_dirs:
        alerts.append(
            "No extensions found in extensions/enabled. "
            "Enable at least localhost, subnet or tailscale."
        )

    considered = [str(x) for x in providers_state.get("considered_providers") or []]
    available = [str(x) for x in providers_state.get("available_providers") or []]

    for provider_dir in enabled_dirs:
        pid = provider_dir.name
        ext = _read_json(provider_dir / "extension.json", {})
        kind = ext.get("kind", "provider")
        if kind == "export":
            status = _read_json(provider_output(provider_dir.parents[2], pid, "export"), {})
            if pid == "discover-3rdparty" and ext.get("enabled", True) and status.get("available"):
                tile_metadata = _read_json(data_directory(provider_dir.parents[2]) / "discover-3rdparty-tiles.json", {})
            for err in status.get("errors") or []:
                if err:
                    alerts.append(f"[{pid}] {err}")
            if status.get("considered") and not status.get("available"):
                alerts.append(f"[{pid}] Export beim letzten Scan nicht verfuegbar.")
            continue
        if kind != "provider":
            alerts.append(f"[{pid}] Unknown extension kind: {kind!r}")
            continue
        if pid == "subnet" and not _configured_subnet_ip():
            continue

        routes = _read_json(_provider_routes_file(provider_dir), {})

        if pid == "CLOUDFLARE-API":
            for mode, view in (routes.get("views") or {}).items():
                if mode not in {"api-bearer", "api-oauth"} or not isinstance(view, dict) or not view.get("considered"):
                    continue
                provider_options[mode] = "API-Bearer" if mode == "api-bearer" else "API-OAuth"
                detected = {}
                for endpoint in routes.get("discovered") or []:
                    if not isinstance(endpoint, dict):
                        continue
                    port = str(endpoint.get("port"))
                    status = endpoint.get("status")
                    # An unsupported OpenAPI map identifies a schema document, not a callable REST base.
                    if endpoint.get("protocol") == "rest" and status == "unsupported":
                        continue
                    detected.setdefault(port, {})[endpoint.get("id")] = {
                        **{key: endpoint.get(key) for key in ("id", "protocol", "path")},
                        "url": "", "status": "not-published" if status == "ready" else status,
                    }
                for port, route in (view.get("services") or {}).items():
                    if not isinstance(route, dict):
                        continue
                    endpoints = [{**{key: endpoint.get(key) for key in ("id", "protocol", "path", "url", "status", "retained")},
                                  "access_configured": endpoint.get("access_configured", bool(routes.get("remote_verified")))}
                                 for endpoint in route.get("endpoints", []) if isinstance(endpoint, dict)]
                    detected.setdefault(str(port), {}).update({endpoint["id"]: endpoint for endpoint in endpoints})
                for port, endpoints in detected.items():
                    values = sorted(endpoints.values(), key=lambda endpoint: (endpoint["protocol"], endpoint["path"]))
                    provider_endpoints_by_port.setdefault(mode, {})[port] = values
                    provider_urls_by_port.setdefault(mode, {})[port] = next((endpoint["url"] for endpoint in values if endpoint.get("url")), "")
            for message in [*(routes.get("errors") or []), *(message for message in (routes.get("warnings") or [])
                           if message != "Add preserves deployed credentials; changes require a full scan")]:
                if message:
                    alerts.append(f"[{pid}] {message}")
            # Unverified probes stay in the discovery inventory. A guessed path
            # returning a login page/401 does not belong in the API service list.
            if routes.get("considered") and not routes.get("services"):
                alerts.append(f"[{pid}] No API routes published during the last scan.")
            continue

        label = str(routes.get("label") or ext.get("label") or pid.capitalize())

        is_considered = bool(routes.get("considered", pid in considered))
        is_available = bool(routes.get("available", pid in available))

        # Header meta (IP / domain display)
        header_value = ""
        if pid == "localhost":
            header_value = "127.0.0.1"
        elif pid == "subnet":
            header_value = str(routes.get("subnet_ip") or "")
        elif pid == "tailscale":
            header_value = str(routes.get("domain") or "")
        elif pid == "cloudflare":
            header_value = str(routes.get("domain") or "")

        if is_considered and header_value:
            provider_header_meta.append({"label": label, "value": header_value})

        if is_considered:
            provider_options[pid] = label

        # Service URLs by port
        svc_routes = routes.get("services") or {}
        if isinstance(svc_routes, dict):
            for port_str, route in svc_routes.items():
                url = _route_url(route)
                if url:
                    provider_urls_by_port.setdefault(pid, {})[str(port_str)] = url

        # Provider-level errors
        for err in routes.get("errors") or []:
            if err:
                alerts.append(f"[{pid}] {err}")

        if is_considered and not is_available:
            alerts.append(
                f"[{pid}] included in the last scan, "
                "but no active routes."
            )

    if not provider_options:
        alerts.append(
            "No providers from extensions/enabled were included in the last scan."
        )

    api_state = _read_json(provider_output(BASE_DIR, "CLOUDFLARE-API"), {})
    if api_state.get("cleanup_pending"):
        alerts.append("[Cloudflare API] Remote cleanup is pending; disabling local configuration has not verified revocation.")

    return {
        "provider_options": provider_options,
        "provider_urls_by_port": provider_urls_by_port,
        "provider_endpoints_by_port": provider_endpoints_by_port,
        "provider_header_meta": provider_header_meta,
        "tile_metadata": tile_metadata,
        "provider_order": list(provider_options.keys()),
        "cloudflare_available": "cloudflare" in available and "cloudflare" in provider_options,
        "alerts": alerts,
    }


# ── Dashboard Payload ─────────────────────────────────────────────────────


def build_dashboard() -> dict:
    """
    Build the full dashboard payload for rendering.
    Returns everything the template needs in one dict.
    """
    # Services
    services_payload = _read_json(SERVICES_FILE, {
        "http_services": [],
        "other_ports": [],
    })
    http_tiles = [
        dict(item)
        for item in services_payload.get("http_services") or []
        if isinstance(item, dict) and item.get("hide_webui_http") is not True
    ]
    other_ports = services_payload.get("other_ports") or []
    cloudflare = cloudflare_rules(PORT_FILTER_FILE)
    # UI config
    ui_cfg = _read_json(UI_CONFIG_FILE, {
        "default_provider": "localhost",
        "default_refresh_seconds": 0,
    })

    # Providers
    providers = _load_providers()
    provider_order = providers["provider_order"]
    known_ports = {str(tile.get("port")) for tile in http_tiles}
    for ports in providers.get("provider_endpoints_by_port", {}).values():
        for port, endpoints in ports.items():
            if port not in known_ports and any(endpoint.get("retained") and endpoint.get("url") for endpoint in endpoints):
                http_tiles.append({"port": int(port), "scheme": "https", "name": f"MCP :{port}", "api_only": True})
                known_ports.add(port)

    # Default mode
    configured_default = str(ui_cfg.get("default_provider") or "localhost")
    default_mode = configured_default
    if default_mode not in providers["provider_options"]:
        default_mode = provider_order[0] if provider_order else "localhost"

    default_refresh = int(ui_cfg.get("default_refresh_seconds") or 0)
    appearance = _read_json(DATA_DIR / "appearance.json", {})
    opacity = appearance.get("tile_background_opacity") if isinstance(appearance, dict) else None
    tile_background_opacity = opacity if type(opacity) is int and 0 <= opacity <= 100 else 60

    # Last scan timestamp
    last_scan = None
    if LAST_SCAN_FILE.is_file():
        last_scan = LAST_SCAN_FILE.read_text().strip() or None

    # Only expose a per-port boolean, never the access entries or credentials.
    try:
        access_ports = {identity.split('_', 1)[0][1:]
                        for identity, entries in load_access(BASE_DIR).items() if entries.strip()}
    except (ValueError, OSError):
        access_ports = set()

    # Build tile URL maps for template
    for tile in http_tiles:
        port = str(int(tile.get("port", 0)))
        metadata = providers.get("tile_metadata", {})
        fields = (metadata.get(tile.get("name")) or metadata.get(tile.get("title")) or
                  metadata.get(f"process:{tile.get('process')}") or
                  metadata.get(f"endpoint:{tile.get('scheme')}:{port}") or {})
        if fields.get("icon") and not tile.get("icon"):
            tile["icon"] = fields["icon"]
        if fields.get("name"):
            tile["name"] = fields["name"]
        name = str(tile.get("name") or tile.get("title") or f"Port {port}")
        tile["featured"] = _is_citadel_service(tile)
        tile["display_name"] = f"⭐ {name} ⭐" if tile["featured"] else name
        tile["cloudflare_rule"] = cloudflare.get(
            port,
            {"subdomains": default_subdomains(port), "whitelist": False, "emails": []},
        )
        tile_urls: dict[str, str] = {}
        for pid in provider_order:
            url = (
                providers["provider_urls_by_port"]
                .get(pid, {})
                .get(port, "")
            )
            if not url:
                url = (tile.get("urls") or {}).get(pid, "")
            tile_urls[pid] = url
        tile["provider_urls"] = tile_urls
        tile["access_configured"] = port in access_ports
        probe = _read_json(BASE_DIR / "cache" / f"{port}.json", {})
        probe = probe if isinstance(probe, dict) else {}
        tile["browser_http"] = probe.get("kind") == "html" and probe.get("browser_page") is not False
        tile["service_reachable"] = (probe.get("scheme") in {"http", "https"}
                                     and probe.get("kind") in {"html", "openai-v1", "http-service"})
        tile["provider_endpoints"] = {
                    mode: ports.get(port, []) for mode, ports in providers.get("provider_endpoints_by_port", {}).items()
        }
        protocols = {endpoint.get("protocol") for endpoints in tile["provider_endpoints"].values()
                     for endpoint in endpoints}
        # Discovery landing pages and explicitly named MCP services belong to the MCP filter,
        # even when the service also has a login page or has no published API route.
        tile["mcp_tile"] = ((probe.get("kind") == "html" and probe.get("browser_page") is False)
                            or name.casefold().split()[-1:] == ["mcp"])
        tile["protocol_filters"] = (["mcp"] if tile["mcp_tile"] or "mcp" in protocols else []) + (
            ["api"] if protocols & {"rest", "graphql", "rpc"} or probe.get("kind") == "openai-v1" else [])
        # Display known direct interfaces too, without pretending that an
        # unpublished API has a managed OAuth route.
        browser_url = next((tile_urls.get(mode) or (tile.get("urls") or {}).get(mode)
                            for mode in ("cloudflare", "tailscale", "subnet", "localhost")
                            if tile_urls.get(mode) or (tile.get("urls") or {}).get(mode)), "")
        priority = {"mcp": 0, "rest": 1, "graphql": 1, "rpc": 1}
        tile["interface_links"] = {}
        for mode, endpoints in tile["provider_endpoints"].items():
            links = []
            for endpoint in sorted(endpoints, key=lambda item: (priority.get(item.get("protocol"), 2), item.get("path", ""))):
                url = endpoint.get("url")
                if not url and browser_url and str(endpoint.get("path", "")).startswith("/"):
                    url = browser_url.rstrip("/") + endpoint["path"]
                if url:
                    links.append({"protocol": endpoint["protocol"], "url": url,
                                  "managed": bool(endpoint.get("url"))})
            if tile["browser_http"] and browser_url:
                links.append({"protocol": "http", "url": browser_url, "managed": False})
            tile["interface_links"][mode] = links

    http_tiles.sort(key=lambda tile: (not tile["featured"], _service_port(tile)))

    return {
        "tile_background_opacity": tile_background_opacity,
        "http_tiles": http_tiles,
        "other_ports": other_ports,
        "alerts": providers["alerts"],
        "provider_options": providers["provider_options"],
        "provider_header_meta": providers["provider_header_meta"],
        "provider_order": provider_order,
        "cloudflare_available": providers["cloudflare_available"],
        "default_mode": default_mode,
        "default_refresh": default_refresh,
        "last_scan": last_scan,
        "cloudflare_default_emails": _cloudflare_default_emails(),
    }


def save_cloudflare_rule(port: int, payload: dict) -> dict:
    if not (1 <= port <= 65535):
        raise ValueError("Port must be between 1 and 65535.")

    services = _read_json(SERVICES_FILE, {"http_services": []})
    known_services = list(services.get("http_services", []))
    known_ports = {
        int(item.get("port", 0))
        for item in known_services
        if (
            isinstance(item, dict)
            and str(item.get("port", "")).isdigit()
        )
    }
    if port not in known_ports:
        raise ValueError(f"Port {port} is not a discovered HTTP service.")

    rule = normalize_rule(payload, port)
    rules = cloudflare_rules(PORT_FILTER_FILE)
    for assignment in _cloudflare_assignments(str(port), rule):
        for other_port, other_rule in rules.items():
            if other_port == str(port):
                continue
            if assignment in _cloudflare_assignments(other_port, other_rule):
                raise ValueError(f"Subdomain or hostname is already assigned to port {other_port}.")

    rules[str(port)] = rule
    write_cloudflare_rules(PORT_FILTER_FILE, rules)
    return rule


def save_all_cloudflare_rules(payload: dict) -> dict[str, dict]:
    if not isinstance(payload, dict):
        raise ValueError("Rules must be a JSON object keyed by port.")

    services = _read_json(SERVICES_FILE, {"http_services": []})
    known_services = list(services.get("http_services", []))
    known_ports = {
        str(int(item.get("port", 0)))
        for item in known_services
        if (
            isinstance(item, dict)
            and str(item.get("port", "")).isdigit()
        )
    }

    existing = cloudflare_rules(PORT_FILTER_FILE)
    incoming: dict[str, dict] = {}
    for raw_port, raw_rule in payload.items():
        port = str(int(str(raw_port))) if str(raw_port).isdigit() else ""
        if port not in known_ports:
            raise ValueError(f"Port {raw_port} is not a discovered HTTP service.")
        incoming[port] = normalize_rule(raw_rule, int(port))

    rules: dict[str, dict] = {
        port: rule
        for port, rule in existing.items()
        if port not in incoming
    }
    assigned: dict[str, str] = {}

    for port, rule in rules.items():
        for assignment in _cloudflare_assignments(port, rule):
            assigned[assignment] = port

    for port, rule in incoming.items():
        for assignment in _cloudflare_assignments(port, rule):
            if assignment in assigned:
                raise ValueError(
                    f"Subdomain or hostname is assigned to ports {assigned[assignment]} and {port}."
                )
            assigned[assignment] = port
        rules[port] = rule

    write_cloudflare_rules(PORT_FILTER_FILE, rules)
    return rules
