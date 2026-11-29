"""Export whitelist matches from scanned service titles and display names."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

functions_dir = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(functions_dir), str(functions_dir / "providers")]
from api_discovery import LocalProbes, json_message
from atomic_io import atomic_write_json
from common import now_iso


def load_rules(directory, root):
    rules = []
    for entry in json.loads((directory / "whitelist.json").read_text(encoding="utf-8")):
        pattern = re.compile(entry["match"], re.IGNORECASE)
        fields = {}
        if title := entry.get("title"):
            fields["name"] = title
        if icon := entry.get("icon"):
            if Path(icon).name != icon or not (root / "assets/3rd-party" / icon).is_file():
                raise ValueError(f"Invalid third-party icon: {icon!r}")
            fields["icon"] = f"assets/3rd-party/{icon}"
        if not fields:
            raise ValueError(f"Missing tile metadata for {pattern.pattern!r}")
        rules.append((pattern, entry.get("process"), fields, entry.get("probe")))
    return rules


def matches_probe(get, probe):
    response = get(probe["path"])
    document = json_message(response) if response.status == 200 else None
    if not isinstance(document, dict):
        return False
    fields = probe.get("fields", {})
    paths = probe.get("url_paths", {})
    if not (fields or paths) or any(document.get(key) != value for key, value in fields.items()):
        return False
    for key, expected in paths.items():
        value = document.get(key)
        if not isinstance(value, str):
            return False
        try:
            url = urlsplit(value)
        except ValueError:
            return False
        if url.scheme not in {"http", "https"} or not url.netloc or url.path != expected:
            return False
    return True


def match_tiles(services, rules, probe_factory=LocalProbes):
    matches = {}
    for service in services:
        for value in (service.get("name"), service.get("title")):
            if not isinstance(value, str) or not value.strip():
                continue
            for pattern, _, fields, _ in rules:
                if pattern.fullmatch(value.strip()):
                    matches[value] = fields
                    break
        process = service.get("process")
        if process:
            for _, expected_process, fields, _ in rules:
                if process == expected_process:
                    matches[f"process:{process}"] = fields
                    break
        scheme, port = service.get("scheme"), service.get("port")
        names = {service.get("name"), service.get("title")} - {None, ""}
        if (scheme not in {"http", "https"} or type(port) is not int or not 1 <= port <= 65535
                or names - {"HTTP Service", "OpenAI v1 API", f"Port {port}"}):
            continue
        get = probe_factory(scheme, port, seconds=2)
        for _, _, fields, probe in rules:
            if probe and matches_probe(get, probe):
                matches[f"endpoint:{scheme}:{port}"] = fields
                break
    return matches


def main():
    parser = argparse.ArgumentParser()
    for name in ("provider-dir", "services-file", "routes-out"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("cache-dir", "config-ini", "tailscale-file"):
        parser.add_argument("--" + name)
    args = parser.parse_args()
    root = args.provider_dir.resolve().parents[2]
    status = {"kind": "export", "provider_id": "discover-3rdparty", "label": "Third-party tile metadata",
              "services": {}, "considered": True, "available": False, "artifacts": [],
              "errors": [], "generated_at": now_iso()}
    try:
        rules = load_rules(args.provider_dir, root)
        services = json.loads(args.services_file.read_text(encoding="utf-8"))["http_services"]
        matches = match_tiles(services, rules)
        artifact = args.routes_out.with_name("discover-3rdparty-tiles.json")
        atomic_write_json(artifact, matches)
        status["artifacts"] = [{"path": str(artifact.relative_to(root)),
                                "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest()}]
        status["available"] = True
    except (KeyError, OSError, TypeError, ValueError, re.error) as error:
        status["errors"].append(str(error))
    atomic_write_json(args.routes_out, status)
    return int(bool(status["errors"]))


if __name__ == "__main__":
    raise SystemExit(main())
