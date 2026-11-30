"""Read-only availability checks for the URLs shown on Citadel's dashboard."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPException
from http.cookiejar import CookieJar
import json
import re
import socket
import ssl
from time import monotonic
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPCookieProcessor, HTTPRedirectHandler, ProxyHandler, Request, build_opener

from python_header import get, get_int


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


_workers = ThreadPoolExecutor(max_workers=6, thread_name_prefix="citadel-availability")


DEFAULT_FALLBACK_PATHS = "/health,/ready,/healthz,/readyz,/healthy,/livez"


def tile_urls(dashboard, mode, ports):
    other_ports = {str(row["port"]) for row in dashboard.get("other_ports", [])}
    for tile in dashboard["http_tiles"]:
        port = str(tile["port"])
        if port not in ports or port in other_ports:
            continue
        links = tile.get("interface_links", {}).get(mode, [])
        url = links[0]["url"] if links else tile["provider_urls"].get(mode)
        if url:
            yield port, url


def request_page(opener, url, deadline):
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError
    request = Request(url, headers={"User-Agent": "CITADEL-Availability/1", "Accept": "*/*"})
    try:
        return opener.open(request, timeout=remaining)
    except HTTPError as error:
        return error


def healthy_fallback(url, opener, deadline):
    origin = urlsplit(url)
    visited = {origin.path or "/"} if not origin.query else set()
    for entry in get("CITADEL_CHECK_FALLBACK_PATHS", DEFAULT_FALLBACK_PATHS).split(","):
        path = entry.strip()
        if path in visited or not re.fullmatch(r"/(?!/)[A-Za-z0-9._~/-]*", path):
            continue
        visited.add(path)
        target = origin._replace(path=path, query="", fragment="").geturl()
        with request_page(opener, target, deadline) as response:
            if response.status == 200 and response.headers.get("cf-mitigated", "").lower() != "challenge":
                return path
    return None


def probe(url):
    timeout = get_int("CITADEL_SCAN_PAGE_TIMEOUT_SECONDS", 3)
    if timeout <= 0:
        return "down", "CITADEL_SCAN_PAGE_TIMEOUT_SECONDS must be positive"
    deadline = monotonic() + timeout
    opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()), NoRedirect())
    try:
        initial = urlsplit(url)
        if initial.scheme not in {"https", "http"} or not initial.hostname or initial.username is not None:
            return "down", "Invalid indexed service URL"
        for _ in range(6):
            with request_page(opener, url, deadline) as response:
                code = response.status
                detail = f"HTTP {code} {response.reason or ''}".rstrip()
                if response.headers.get("cf-mitigated", "").lower() == "challenge":
                    return "auth", f"{detail} — Cloudflare browser challenge. Backend behind challenge was not checked."
                if code in (301, 302, 303, 307, 308) and response.headers.get("Location"):
                    current = urlsplit(url)
                    url = urljoin(url, response.headers["Location"])
                    target = urlsplit(url)
                    if target.scheme == "https" and (target.hostname or "").endswith(".cloudflareaccess.com") and target.path.startswith("/cdn-cgi/access/login/") and target.username is None:
                        return "auth", f"{detail} — Cloudflare Access login at {target.hostname}. Backend behind login was not checked."
                    upgrade = (current.scheme == "http" and target.scheme == "https"
                               and target.hostname == current.hostname and target.username is None
                               and ((current.port or 80) == 80 and (target.port or 443) == 443
                                    or current.port is not None and current.port == target.port))
                    if not upgrade and (target.scheme, target.netloc) != (current.scheme, current.netloc):
                        return "down", f"{detail} — redirect outside the indexed service"
                    continue
                if code == 401 and response.headers.get("WWW-Authenticate"):
                    method = response.headers["WWW-Authenticate"].split()[0]
                    return "auth", f"{detail} — {method} authentication required"
                if code == 200:
                    path = urlsplit(url).path.rstrip("/").lower().split("/")[-1]
                    if path in {"login", "signin", "sign-in", "access"} and "text/html" in response.headers.get("Content-Type", ""):
                        sample = response.read(16384).lower()
                        if b'password' in sample and b'<form' in sample:
                            return "auth", f"{detail} — login form"
                    return "up", detail
                if code == 404:
                    path = healthy_fallback(url, opener, deadline)
                    if path:
                        return "up", f"{path}: HTTP 200 OK ({urlsplit(url).path or '/'}: {detail})"
                return "down", detail
        return "down", "Redirect limit exceeded"
    except (URLError, OSError, HTTPException, ValueError) as error:
        reason = getattr(error, "reason", error)
        if isinstance(reason, ssl.SSLCertVerificationError):
            return "down", f"TLS certificate error: {reason.verify_message}"
        if isinstance(reason, socket.gaierror):
            return "down", f"DNS lookup failed: {reason.strerror}"
        if isinstance(reason, TimeoutError):
            return "down", f"Connection or response timed out ({timeout} s)"
        return "down", f"{type(reason).__name__}: {reason}"


async def stream(targets):
    loop = asyncio.get_running_loop()
    pending = {}
    targets = iter(targets)
    try:
        while True:
            while len(pending) < 4:
                target = next(targets, None)
                if target is None:
                    break
                port, url = target
                pending[loop.run_in_executor(_workers, probe, url)] = port
            if not pending:
                break
            ready, _ = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
            for future in ready:
                state, detail = future.result()
                result = {"port": pending.pop(future), "state": state, "detail": detail}
                yield "data: " + json.dumps(result) + "\n\n"
        yield "event: done\ndata: {}\n\n"
    finally:
        for future in pending:
            future.cancel()
