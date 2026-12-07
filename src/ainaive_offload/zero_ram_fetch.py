"""Pure-stdlib SSRF-hardened US-Direct Zero-RAM Web-to-Markdown & FreeTSA Witness Oracle."""

from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import math
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .airgap_sandbox import redact_secrets

try:
    from part202_radar.radar import request_freetsa_timestamp
except ImportError:
    try:
        from radar import request_freetsa_timestamp  # type: ignore[import-not-found]
    except ImportError:
        request_freetsa_timestamp = None  # type: ignore[assignment]

_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".arpa", ".lan", ".home", ".corp", ".localdomain")
_ALLOWED_SCHEMES = frozenset({"http", "https"})
_ALLOWED_PORTS = frozenset({None, 80, 443})
_USER_AGENT = "CausalBazaar-ZeroRAMWebFetch/1.0 (+https://github.com/pjrpjr/ainaive-cloud-offload-lite)"
_MAX_RAW_BYTES = 1_500_000
_MAX_REDIRECTS = 4
_MIN_OUTPUT_CHARS = 500
_MAX_OUTPUT_CHARS = 32_000
_MIN_TIMEOUT_SEC = 3
_MAX_TIMEOUT_SEC = 25
_MAX_RETRIES = 3
_MAX_RETRY_BACKOFF_SEC = 5.0
_RETRYABLE_HTTP_STATUSES = frozenset({429, 500, 502, 503, 504})
_FALLBACK_HTTP_STATUSES = frozenset({403, 429, 500, 502, 503, 504})


def validate_public_url(
    raw_url: str,
    *,
    dns_resolver: Optional[Callable[[str, int], List[Any]]] = None,
) -> Tuple[str, str, List[str]]:
    """Fail-closed SSRF validator for public HTTP(S) URLs.

    Returns (normalized_url, hostname, resolved_global_ips).
    Rejects non-http(s), userinfo credentials, non-80/443 ports, direct IP literals,
    internal suffixes, and any host resolving to a non-global IP (RFC1918/loopback/metadata/CGNAT).
    """
    cand = str(raw_url or "").strip()
    if not cand or len(cand) > 2048:
        raise ValueError("URL must be a non-empty string <= 2048 chars")
    parsed = urllib.parse.urlsplit(cand)
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise ValueError(f"Disallowed URL scheme: {scheme!r} (only http/https permitted)")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are rejected")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid URL port: {exc}") from exc
    if port not in _ALLOWED_PORTS:
        raise ValueError(f"Disallowed URL port: {port} (only 80/443 permitted)")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or not _HOST_RE.match(host) or host == "localhost" or host.endswith(_BLOCKED_SUFFIXES):
        raise ValueError(f"Disallowed target hostname: {host!r}")
    try:
        ipaddress.ip_address(host)
        raise ValueError("Direct IP literals are rejected for SSRF protection")
    except ValueError as exc:
        if "rejected for SSRF" in str(exc):
            raise

    resolver = dns_resolver or (lambda h, p: socket.getaddrinfo(h, p, type=socket.SOCK_STREAM))
    try:
        infos = resolver(host, port or (443 if scheme == "https" else 80))
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for {host}: {exc}") from exc
    if not infos:
        raise ValueError(f"No public IP records found for {host}")

    global_ips: List[str] = []
    for info in infos:
        sockaddr = info[4] if len(info) >= 5 else info
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        ip_obj = ipaddress.ip_address(ip_str)
        check_ip = (
            ip_obj.ipv4_mapped
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None
            else ip_obj
        )
        if (
            not check_ip.is_global
            or check_ip.is_multicast
            or check_ip.is_reserved
            or check_ip.is_private
            or check_ip.is_loopback
            or check_ip.is_link_local
        ):
            raise ValueError(f"Non-public resolved IP blocked for SSRF protection: {ip_str}")
        if ip_str not in global_ips:
            global_ips.append(ip_str)

    normalized = urllib.parse.urlunsplit((scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))
    return normalized, host, global_ips[:8]


class _MarkdownExtractor(HTMLParser):
    """Lightweight stdlib HTML -> clean Markdown converter (zero external deps)."""

    _SKIP_TAGS = frozenset({"script", "style", "noscript", "svg", "iframe", "template", "object", "embed"})
    _HEADING_TAGS = {"h1": "# ", "h2": "## ", "h3": "### ", "h4": "#### ", "h5": "##### ", "h6": "###### "}

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self._skip_depth = 0
        self._in_title = False
        self._in_pre = False
        self._in_code = False
        self._link_href: Optional[str] = None
        self._link_text: List[str] = []
        self.title_parts: List[str] = []
        self.meta_description = ""
        self.canonical_url = ""
        self.chunks: List[str] = []
        self.links: List[Dict[str, str]] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t in self._SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if t == "title":
            self._in_title = True
        elif t == "meta" and attr_map.get("name", "").lower() == "description" and not self.meta_description:
            self.meta_description = attr_map.get("content", "").strip()[:500]
        elif t == "link" and attr_map.get("rel", "").lower() == "canonical" and not self.canonical_url:
            self.canonical_url = attr_map.get("href", "").strip()[:1000]
        elif t in self._HEADING_TAGS:
            self.chunks.append(f"\n\n{self._HEADING_TAGS[t]}")
        elif t in ("p", "div", "section", "article", "tr"):
            self.chunks.append("\n\n")
        elif t == "br":
            self.chunks.append("\n")
        elif t == "li":
            self.chunks.append("\n- ")
        elif t == "blockquote":
            self.chunks.append("\n> ")
        elif t == "pre":
            self._in_pre = True
            self.chunks.append("\n```\n")
        elif t == "code" and not self._in_pre:
            self._in_code = True
            self.chunks.append("`")
        elif t in ("td", "th"):
            self.chunks.append(" | ")
        elif t == "a":
            href = attr_map.get("href", "").strip()
            if href and not href.lower().startswith(("javascript:", "mailto:", "#")):
                self._link_href = urllib.parse.urljoin(self.base_url, href)
                self._link_text = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if self._skip_depth > 0:
            return
        if t == "title":
            self._in_title = False
        elif t in self._HEADING_TAGS or t in ("p", "blockquote"):
            self.chunks.append("\n")
        elif t == "pre":
            self._in_pre = False
            self.chunks.append("\n```\n")
        elif t == "code" and self._in_code:
            self._in_code = False
            self.chunks.append("`")
        elif t == "a" and self._link_href is not None:
            label = " ".join("".join(self._link_text).split()).strip()
            href = self._link_href
            if label:
                self.chunks.append(f"[{label}]({href})")
                if len(self.links) < 25:
                    self.links.append({"text": label[:120], "url": href[:500]})
            self._link_href = None
            self._link_text = []

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_title:
            self.title_parts.append(data)
            return
        if self._link_href is not None:
            self._link_text.append(data)
            return
        if self._in_pre:
            self.chunks.append(data)
        else:
            cleaned = re.sub(r"[ \t\r\f\v]+", " ", data)
            if cleaned:
                self.chunks.append(cleaned)

    def render(self) -> Tuple[str, str]:
        title = " ".join("".join(self.title_parts).split()).strip()
        raw_md = html.unescape("".join(self.chunks))
        lines = [ln.rstrip() for ln in raw_md.splitlines()]
        collapsed: List[str] = []
        blank_run = 0
        for ln in lines:
            if not ln.strip():
                blank_run += 1
                if blank_run <= 1:
                    collapsed.append("")
            else:
                blank_run = 0
                collapsed.append(ln)
        return title, "\n".join(collapsed).strip()


def html_to_markdown(raw_html: str, base_url: str) -> Dict[str, Any]:
    parser = _MarkdownExtractor(base_url)
    parser.feed(raw_html)
    parser.close()
    title, md = parser.render()
    return {
        "title": title[:300],
        "meta_description": parser.meta_description,
        "canonical_url": parser.canonical_url,
        "markdown": md,
        "links_sample": parser.links[:15],
    }


def _safe_http_fetch(
    url: str,
    *,
    timeout: int = 12,
    dns_resolver: Optional[Callable[[str, int], List[Any]]] = None,
) -> Dict[str, Any]:
    """Fetch public HTTP(S) URL with per-hop SSRF re-validation on every redirect."""
    hop_count = 0
    current_url = url
    visited_ips: List[str] = []

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    t0 = time.monotonic()

    while True:
        norm_url, _host, ips = validate_public_url(current_url, dns_resolver=dns_resolver)
        visited_ips = ips
        req = urllib.request.Request(
            norm_url,
            headers={
                "User-Agent": _USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.5",
                "Accept-Language": "en-US,en;q=0.9",
            },
            method="GET",
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read(_MAX_RAW_BYTES + 1)
                truncated = len(raw) > _MAX_RAW_BYTES
                if truncated:
                    raw = raw[:_MAX_RAW_BYTES]
                return {
                    "status": int(resp.status),
                    "final_url": norm_url,
                    "content_type": str(resp.headers.get("Content-Type") or ""),
                    "raw_bytes": raw,
                    "raw_truncated": truncated,
                    "redirects": hop_count,
                    "resolved_ips": visited_ips,
                    "fetch_ms": int((time.monotonic() - t0) * 1000),
                }
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303, 307, 308):
                loc = e.headers.get("Location")
                if not loc:
                    raise ValueError(f"Redirect {e.code} without Location header") from e
                hop_count += 1
                if hop_count > _MAX_REDIRECTS:
                    raise ValueError(f"Too many redirects (> {_MAX_REDIRECTS})") from e
                current_url = urllib.parse.urljoin(norm_url, loc)
                continue
            raw_err = e.read(65_536)
            return {
                "status": int(e.code),
                "final_url": norm_url,
                "content_type": str(e.headers.get("Content-Type") or ""),
                "raw_bytes": raw_err,
                "raw_truncated": False,
                "redirects": hop_count,
                "resolved_ips": visited_ips,
                "fetch_ms": int((time.monotonic() - t0) * 1000),
            }


def fetch_zero_ram_markdown(
    url: str,
    *,
    max_chars: int = 12_000,
    include_tsa: bool = False,
    timeout: int = 12,
    dns_resolver: Optional[Callable[[str, int], List[Any]]] = None,
    fetcher: Optional[Callable[[str, int], Dict[str, Any]]] = None,
    fallback_fetchers: Optional[Sequence[Callable[[str, int], Dict[str, Any]]]] = None,
    max_retries: int = 0,
    retry_backoff_sec: float = 0.0,
    sleep_fn: Optional[Callable[[float], None]] = None,
    tsa_requester: Optional[Callable[[str], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Fetch any public URL as clean Markdown with 0 browser RAM and optional RFC 3161 TSA seal."""
    if isinstance(max_chars, bool):
        raise ValueError("max_chars must be an integer")
    if isinstance(timeout, bool):
        raise ValueError("timeout must be an integer")
    if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0:
        raise ValueError("max_retries must be a non-negative integer")
    if (
        isinstance(retry_backoff_sec, bool)
        or not isinstance(retry_backoff_sec, (int, float))
        or not math.isfinite(float(retry_backoff_sec))
        or float(retry_backoff_sec) < 0.0
    ):
        raise ValueError("retry_backoff_sec must be a finite number >= 0")

    bounded_chars = max(_MIN_OUTPUT_CHARS, min(int(max_chars), _MAX_OUTPUT_CHARS))
    bounded_timeout = max(_MIN_TIMEOUT_SEC, min(int(timeout), _MAX_TIMEOUT_SEC))
    bounded_retries = min(max_retries, _MAX_RETRIES)
    bounded_backoff = min(float(retry_backoff_sec), _MAX_RETRY_BACKOFF_SEC)
    do_sleep = sleep_fn or time.sleep

    norm_url, host, ips = validate_public_url(url, dns_resolver=dns_resolver)

    primary_backend = fetcher or (lambda u, t: _safe_http_fetch(u, timeout=t, dns_resolver=dns_resolver))
    backends: List[Callable[[str, int], Dict[str, Any]]] = [primary_backend]
    if fallback_fetchers:
        backends.extend(fallback_fetchers)

    attempts: List[Dict[str, Any]] = []
    fetched: Optional[Dict[str, Any]] = None
    used_backend_index = 0
    last_response: Optional[Dict[str, Any]] = None
    last_backend_idx = 0
    last_exc: Optional[BaseException] = None

    for backend_idx, backend_fn in enumerate(backends):
        for attempt in range(bounded_retries + 1):
            try:
                candidate = backend_fn(norm_url, bounded_timeout)
            except (TimeoutError, urllib.error.URLError, OSError, RuntimeError) as exc:
                attempts.append(
                    {
                        "backend_index": backend_idx,
                        "attempt": attempt,
                        "status": 0,
                        "error": redact_secrets(str(exc)[:300]),
                    }
                )
                last_exc = exc
                if attempt < bounded_retries:
                    if bounded_backoff > 0.0:
                        do_sleep(min(bounded_backoff * (2 ** attempt), _MAX_RETRY_BACKOFF_SEC))
                    continue
                break

            raw_final_url = candidate.get("final_url")
            if raw_final_url and str(raw_final_url) != norm_url:
                validate_public_url(str(raw_final_url), dns_resolver=dns_resolver)

            status = int(candidate.get("status") or 0)
            attempts.append(
                {
                    "backend_index": backend_idx,
                    "attempt": attempt,
                    "status": status,
                    "error": "",
                }
            )
            last_response = candidate
            last_backend_idx = backend_idx

            if status in _RETRYABLE_HTTP_STATUSES and attempt < bounded_retries:
                if bounded_backoff > 0.0:
                    do_sleep(min(bounded_backoff * (2 ** attempt), _MAX_RETRY_BACKOFF_SEC))
                continue
            if (status <= 0 or status in _FALLBACK_HTTP_STATUSES) and (backend_idx + 1 < len(backends)):
                break

            fetched = candidate
            used_backend_index = backend_idx
            break

        if fetched is not None:
            break

    if fetched is None:
        if last_response is not None:
            fetched = last_response
            used_backend_index = last_backend_idx
        elif last_exc is not None:
            raise last_exc
        else:
            raise RuntimeError("No fetch backend executed")

    raw_bytes = fetched.get("raw_bytes") or b""
    if isinstance(raw_bytes, str):
        raw_bytes = raw_bytes.encode("utf-8", errors="replace")
    content_type = str(fetched.get("content_type") or "")
    final_url = str(fetched.get("final_url") or norm_url)
    text = raw_bytes.decode("utf-8", errors="replace")

    lower_ct = content_type.lower()
    if "application/json" in lower_ct:
        try:
            pretty = json.dumps(json.loads(text), indent=2, ensure_ascii=False)
        except Exception:
            pretty = text
        extracted = {
            "title": host,
            "meta_description": "",
            "canonical_url": final_url,
            "markdown": f"```json\n{pretty[:bounded_chars]}\n```",
            "links_sample": [],
        }
        format_kind = "json"
    elif "text/plain" in lower_ct or "text/markdown" in lower_ct:
        extracted = {
            "title": host,
            "meta_description": "",
            "canonical_url": final_url,
            "markdown": text.strip()[:bounded_chars],
            "links_sample": [],
        }
        format_kind = "text"
    else:
        extracted = html_to_markdown(text, final_url)
        extracted["markdown"] = extracted["markdown"][:bounded_chars]
        format_kind = "html_to_markdown"

    md_text = extracted["markdown"]
    raw_sha = hashlib.sha256(raw_bytes).hexdigest()
    md_sha = hashlib.sha256(md_text.encode("utf-8")).hexdigest()

    receipt: Dict[str, Any] = {
        "schema_version": "us_zero_ram_fetch.v1",
        "ok": 200 <= int(fetched.get("status") or 0) < 400,
        "http_status": int(fetched.get("status") or 0),
        "requested_url": norm_url,
        "final_url": final_url,
        "host": host,
        "resolved_ips": fetched.get("resolved_ips") or ips,
        "redirects": int(fetched.get("redirects") or 0),
        "fallback_used": used_backend_index > 0,
        "backend_index": used_backend_index,
        "attempts": attempts,
        "content_type": content_type,
        "format": format_kind,
        "title": extracted["title"],
        "meta_description": extracted["meta_description"],
        "canonical_url": extracted["canonical_url"],
        "markdown": md_text,
        "markdown_chars": len(md_text),
        "word_count": len(md_text.split()),
        "links_sample": extracted["links_sample"],
        "raw_bytes_len": len(raw_bytes),
        "raw_truncated": bool(fetched.get("raw_truncated", False)),
        "fetch_ms": int(fetched.get("fetch_ms") or 0),
        "browser_ram_mb": 0,
        "raw_body_sha256": raw_sha,
        "markdown_sha256": md_sha,
        "fetched_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    capture_sha = hashlib.sha256(
        json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    receipt["capture_sha256"] = capture_sha

    if include_tsa:
        req_tsa = tsa_requester or (
            (lambda h: request_freetsa_timestamp(h, timeout=bounded_timeout))
            if request_freetsa_timestamp is not None
            else None
        )
        if req_tsa is not None:
            receipt["tsa_receipt"] = req_tsa(capture_sha)
    return receipt
