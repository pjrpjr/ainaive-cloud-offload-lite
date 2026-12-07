"""Deterministic tests for 0-RAM fetch fallback chains and timeout/retry/size boundaries."""

from __future__ import annotations

import hashlib
import io
import json
import sys
import unittest
import urllib.error
from email.message import Message
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ainaive_offload.zero_ram_fetch import (
    _MAX_RAW_BYTES,
    _safe_http_fetch,
    fetch_zero_ram_markdown,
    validate_public_url,
)

_PUBLIC_DNS = lambda _h, _p: [(0, 0, 0, "", ("93.184.216.34", 443))]


def _make_html_response(url: str, body: str = "<h1>Hello</h1>", status: int = 200) -> Dict[str, Any]:
    return {
        "status": status,
        "final_url": url,
        "content_type": "text/html; charset=utf-8",
        "raw_bytes": body.encode("utf-8"),
        "raw_truncated": False,
        "redirects": 0,
        "resolved_ips": ["93.184.216.34"],
        "fetch_ms": 12,
    }


class _FakeHTTPResponse:
    def __init__(self, status: int, body: bytes, content_type: str = "text/html") -> None:
        self.status = status
        self._body = body
        self.headers = Message()
        self.headers["Content-Type"] = content_type

    def read(self, n: int = -1) -> bytes:
        return self._body if n < 0 else self._body[:n]

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *_args: Any) -> bool:
        return False


class FetchFallbackChainTests(unittest.TestCase):
    def test_primary_success_skips_fallbacks(self) -> None:
        called: List[str] = []

        def primary(u: str, _t: int) -> Dict[str, Any]:
            called.append("primary")
            return _make_html_response(u, "<h1>Primary</h1>")

        def secondary(u: str, _t: int) -> Dict[str, Any]:
            called.append("secondary")
            return _make_html_response(u, "<h1>Secondary</h1>")

        res = fetch_zero_ram_markdown(
            "https://example.com/",
            dns_resolver=_PUBLIC_DNS,
            fetcher=primary,
            fallback_fetchers=[secondary],
        )
        self.assertEqual(called, ["primary"])
        self.assertTrue(res["ok"])
        self.assertFalse(res["fallback_used"])
        self.assertEqual(res["backend_index"], 0)
        self.assertEqual(len(res["attempts"]), 1)
        self.assertIn("# Primary", res["markdown"])

    def test_fallback_on_network_exceptions(self) -> None:
        for exc in (TimeoutError("timed out"), urllib.error.URLError("dns stall"), OSError("conn reset")):
            with self.subTest(exc=type(exc).__name__):
                def primary(_u: str, _t: int, e: BaseException = exc) -> Dict[str, Any]:
                    raise e

                res = fetch_zero_ram_markdown(
                    "https://example.com/docs",
                    dns_resolver=_PUBLIC_DNS,
                    fetcher=primary,
                    fallback_fetchers=[lambda u, _t: _make_html_response(u, "<h1>Recovered</h1>")],
                )
                self.assertTrue(res["ok"])
                self.assertTrue(res["fallback_used"])
                self.assertEqual(res["backend_index"], 1)
                self.assertEqual(len(res["attempts"]), 2)
                self.assertEqual(res["attempts"][0]["status"], 0)
                self.assertTrue(res["attempts"][0]["error"])
                self.assertEqual(res["attempts"][1]["status"], 200)

    def test_fallback_on_retryable_and_403_statuses(self) -> None:
        for code in (403, 429, 503):
            with self.subTest(status=code):
                res = fetch_zero_ram_markdown(
                    "https://example.com/",
                    dns_resolver=_PUBLIC_DNS,
                    fetcher=lambda u, _t, c=code: _make_html_response(u, "blocked", status=c),
                    fallback_fetchers=[lambda u, _t: _make_html_response(u, "<h1>Fallback</h1>", status=200)],
                )
                self.assertTrue(res["ok"])
                self.assertTrue(res["fallback_used"])
                self.assertEqual(res["backend_index"], 1)
                self.assertEqual(res["attempts"][0]["status"], code)
                self.assertEqual(res["attempts"][1]["status"], 200)

    def test_404_does_not_fallback_or_retry(self) -> None:
        calls: List[str] = []

        def primary(u: str, _t: int) -> Dict[str, Any]:
            calls.append("primary")
            return _make_html_response(u, "not found", status=404)

        def secondary(u: str, _t: int) -> Dict[str, Any]:
            calls.append("secondary")
            return _make_html_response(u, "<h1>Unexpected</h1>", status=200)

        res = fetch_zero_ram_markdown(
            "https://example.com/missing",
            dns_resolver=_PUBLIC_DNS,
            fetcher=primary,
            fallback_fetchers=[secondary],
            max_retries=2,
        )
        self.assertEqual(calls, ["primary"])
        self.assertFalse(res["ok"])
        self.assertEqual(res["http_status"], 404)
        self.assertFalse(res["fallback_used"])
        self.assertEqual(res["backend_index"], 0)
        self.assertEqual(len(res["attempts"]), 1)

    def test_three_tier_fallback_chain_trace(self) -> None:
        res = fetch_zero_ram_markdown(
            "https://example.com/chain",
            dns_resolver=_PUBLIC_DNS,
            fetcher=lambda _u, _t: (_ for _ in ()).throw(TimeoutError("edge timeout")),
            fallback_fetchers=[
                lambda u, _t: _make_html_response(u, "upstream busy", status=503),
                lambda u, _t: _make_html_response(u, "<h1>Tier3</h1>", status=200),
            ],
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["fallback_used"])
        self.assertEqual(res["backend_index"], 2)
        self.assertEqual([a["backend_index"] for a in res["attempts"]], [0, 1, 2])
        self.assertEqual([a["status"] for a in res["attempts"]], [0, 503, 200])

    def test_all_backends_fail_or_return_503(self) -> None:
        with self.assertRaises(RuntimeError):
            fetch_zero_ram_markdown(
                "https://example.com/",
                dns_resolver=_PUBLIC_DNS,
                fetcher=lambda _u, _t: (_ for _ in ()).throw(TimeoutError("t1")),
                fallback_fetchers=[
                    lambda _u, _t: (_ for _ in ()).throw(RuntimeError("r2")),
                ],
            )

        res = fetch_zero_ram_markdown(
            "https://example.com/",
            dns_resolver=_PUBLIC_DNS,
            fetcher=lambda u, _t: _make_html_response(u, "down-1", status=503),
            fallback_fetchers=[
                lambda u, _t: _make_html_response(u, "down-2", status=503),
            ],
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["http_status"], 503)
        self.assertTrue(res["fallback_used"])
        self.assertEqual(res["backend_index"], 1)
        self.assertEqual(len(res["attempts"]), 2)

    def test_ssrf_fails_closed_before_and_during_fallback(self) -> None:
        called: List[str] = []

        for bad_ip in ("100.64.0.1", "169.254.169.254", "::ffff:224.0.0.1"):
            with self.subTest(bad_ip=bad_ip):
                with self.assertRaises(ValueError):
                    fetch_zero_ram_markdown(
                        "https://example.com/",
                        dns_resolver=lambda _h, _p, ip=bad_ip: [(0, 0, 0, "", (ip, 443))],
                        fetcher=lambda u, _t: (called.append("p") or _make_html_response(u)),
                        fallback_fetchers=[lambda u, _t: (called.append("f") or _make_html_response(u))],
                    )
        self.assertEqual(called, [])

        # Primary raising ValueError must NOT retry or invoke fallbacks
        with self.assertRaises(ValueError):
            fetch_zero_ram_markdown(
                "https://example.com/",
                dns_resolver=_PUBLIC_DNS,
                fetcher=lambda _u, _t: (called.append("p") or (_ for _ in ()).throw(ValueError("Too many redirects (> 4)"))),
                fallback_fetchers=[lambda u, _t: (called.append("f") or _make_html_response(u))],
                max_retries=2,
            )
        self.assertEqual(called, ["p"])

        # Fallback returning an internal final_url must be rejected
        with self.assertRaises(ValueError):
            fetch_zero_ram_markdown(
                "https://example.com/",
                dns_resolver=_PUBLIC_DNS,
                fetcher=lambda u, _t: _make_html_response(u, "busy", status=503),
                fallback_fetchers=[
                    lambda _u, _t: _make_html_response("http://169.254.169.254/latest/meta-data/", "secret", status=200)
                ],
            )

    def test_content_formats_tsa_and_capture_hash_integrity(self) -> None:
        json_res = fetch_zero_ram_markdown(
            "https://api.example.com/v1",
            dns_resolver=_PUBLIC_DNS,
            fetcher=lambda u, _t: {
                "status": 200,
                "final_url": u,
                "content_type": "application/json",
                "raw_bytes": b'{"z":1,"a":2}',
            },
        )
        self.assertEqual(json_res["format"], "json")
        self.assertIn("```json", json_res["markdown"])

        bad_json_res = fetch_zero_ram_markdown(
            "https://api.example.com/bad",
            dns_resolver=_PUBLIC_DNS,
            fetcher=lambda u, _t: {
                "status": 200,
                "final_url": u,
                "content_type": "application/json",
                "raw_bytes": b"{not-json",
            },
        )
        self.assertEqual(bad_json_res["format"], "json")
        self.assertIn("{not-json", bad_json_res["markdown"])

        txt_res = fetch_zero_ram_markdown(
            "https://example.com/readme.txt",
            dns_resolver=_PUBLIC_DNS,
            fetcher=lambda u, _t: {
                "status": 200,
                "final_url": u,
                "content_type": "text/plain",
                "raw_bytes": b"  plain text body  ",
            },
        )
        self.assertEqual(txt_res["format"], "text")
        self.assertEqual(txt_res["markdown"], "plain text body")

        tsa_hashes: List[str] = []
        html_res = fetch_zero_ram_markdown(
            "https://example.com/",
            include_tsa=True,
            dns_resolver=_PUBLIC_DNS,
            fetcher=lambda u, _t: _make_html_response(u, "<h1>Sealed</h1>"),
            tsa_requester=lambda h: (tsa_hashes.append(h) or {"status": "stamped", "hash": h}),
        )
        self.assertEqual(tsa_hashes, [html_res["capture_sha256"]])
        self.assertEqual(html_res["tsa_receipt"]["status"], "stamped")

        # Verify capture_sha256 matches canonical JSON of receipt excluding capture_sha256 & tsa_receipt
        canonical = {k: v for k, v in html_res.items() if k not in ("capture_sha256", "tsa_receipt")}
        expected_sha = hashlib.sha256(
            json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        ).hexdigest()
        self.assertEqual(html_res["capture_sha256"], expected_sha)


class FetchTimeoutRetryAndRedirectBoundaryTests(unittest.TestCase):
    def test_timeout_and_max_chars_clamping_and_validation(self) -> None:
        observed_timeouts: List[int] = []

        def cap_fetcher(u: str, t: int) -> Dict[str, Any]:
            observed_timeouts.append(t)
            return {
                "status": 200,
                "final_url": u,
                "content_type": "text/plain",
                "raw_bytes": ("x" * 40_000).encode("utf-8"),
            }

        for raw_t, exp_t in ((-1, 3), (0, 3), (2, 3), (3, 3), (25, 25), (999, 25)):
            fetch_zero_ram_markdown("https://example.com/", timeout=raw_t, dns_resolver=_PUBLIC_DNS, fetcher=cap_fetcher)
            self.assertEqual(observed_timeouts[-1], exp_t)

        r_min = fetch_zero_ram_markdown("https://example.com/", max_chars=100, dns_resolver=_PUBLIC_DNS, fetcher=cap_fetcher)
        r_max = fetch_zero_ram_markdown("https://example.com/", max_chars=99_999, dns_resolver=_PUBLIC_DNS, fetcher=cap_fetcher)
        self.assertEqual(r_min["markdown_chars"], 500)
        self.assertEqual(r_max["markdown_chars"], 32_000)

        for bad_kw in ({"timeout": True}, {"max_chars": False}, {"max_retries": -1}, {"max_retries": True}, {"retry_backoff_sec": -0.1}, {"retry_backoff_sec": float("nan")}, {"retry_backoff_sec": float("inf")}, {"retry_backoff_sec": True}):
            with self.subTest(bad_kw=bad_kw):
                with self.assertRaises(ValueError):
                    fetch_zero_ram_markdown("https://example.com/", dns_resolver=_PUBLIC_DNS, fetcher=cap_fetcher, **bad_kw)  # type: ignore[arg-type]

    def test_retry_count_and_exponential_backoff_boundaries(self) -> None:
        sleeps: List[float] = []
        calls = 0

        def flaky(u: str, _t: int) -> Dict[str, Any]:
            nonlocal calls
            calls += 1
            if calls < 4:
                return _make_html_response(u, "retry", status=503)
            return _make_html_response(u, "<h1>Done</h1>", status=200)

        res = fetch_zero_ram_markdown(
            "https://example.com/",
            dns_resolver=_PUBLIC_DNS,
            fetcher=flaky,
            max_retries=10,  # capped at _MAX_RETRIES == 3
            retry_backoff_sec=0.5,
            sleep_fn=sleeps.append,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(calls, 4)
        self.assertEqual(sleeps, [0.5, 1.0, 2.0])

        # Backoff clamped to 5.0s ceiling, zero sleep when retry_backoff_sec == 0.0
        capped_sleeps: List[float] = []
        res2 = fetch_zero_ram_markdown(
            "https://example.com/",
            dns_resolver=_PUBLIC_DNS,
            fetcher=lambda u, _t: _make_html_response(u, "err", status=502),
            max_retries=2,
            retry_backoff_sec=10.0,
            sleep_fn=capped_sleeps.append,
        )
        self.assertFalse(res2["ok"])
        self.assertEqual(capped_sleeps, [5.0, 5.0])

        zero_sleeps: List[float] = []
        fetch_zero_ram_markdown(
            "https://example.com/",
            dns_resolver=_PUBLIC_DNS,
            fetcher=lambda u, _t: _make_html_response(u, "err", status=429),
            max_retries=2,
            retry_backoff_sec=0.0,
            sleep_fn=zero_sleeps.append,
        )
        self.assertEqual(zero_sleeps, [])

    def test_safe_http_fetch_redirect_and_size_boundaries(self) -> None:
        def make_redirect_err(url: str, location: str | None) -> urllib.error.HTTPError:
            hdrs = Message()
            if location is not None:
                hdrs["Location"] = location
            return urllib.error.HTTPError(url, 302, "Found", hdrs, io.BytesIO(b""))

        # Exactly 4 redirects succeeds
        seq_4 = [
            make_redirect_err("https://example.com/", "/r1"),
            make_redirect_err("https://example.com/r1", "/r2"),
            make_redirect_err("https://example.com/r2", "/r3"),
            make_redirect_err("https://example.com/r3", "/r4"),
            _FakeHTTPResponse(200, b"ok"),
        ]

        class _FakeOpener:
            def __init__(self, items: List[Any]) -> None:
                self._items = list(items)

            def open(self, _req: Any, timeout: int = 12) -> Any:
                nxt = self._items.pop(0)
                if isinstance(nxt, BaseException):
                    raise nxt
                return nxt

        with patch("urllib.request.build_opener", return_value=_FakeOpener(seq_4)):
            out4 = _safe_http_fetch("https://example.com/", dns_resolver=_PUBLIC_DNS)
            self.assertEqual(out4["status"], 200)
            self.assertEqual(out4["redirects"], 4)
            self.assertEqual(out4["final_url"], "https://example.com/r4")

        # 5th redirect fails closed
        seq_5 = [
            make_redirect_err("https://example.com/", "/r1"),
            make_redirect_err("https://example.com/r1", "/r2"),
            make_redirect_err("https://example.com/r2", "/r3"),
            make_redirect_err("https://example.com/r3", "/r4"),
            make_redirect_err("https://example.com/r4", "/r5"),
        ]
        with patch("urllib.request.build_opener", return_value=_FakeOpener(seq_5)):
            with self.assertRaises(ValueError):
                _safe_http_fetch("https://example.com/", dns_resolver=_PUBLIC_DNS)

        # Redirect without Location header fails closed
        with patch("urllib.request.build_opener", return_value=_FakeOpener([make_redirect_err("https://example.com/", None)])):
            with self.assertRaises(ValueError):
                _safe_http_fetch("https://example.com/", dns_resolver=_PUBLIC_DNS)

        # Redirect to private DNS target fails closed on hop validation
        def hop_dns(h: str, _p: int) -> List[Any]:
            if h == "internal-hop.example.com":
                return [(0, 0, 0, "", ("127.0.0.1", 443))]
            return [(0, 0, 0, "", ("93.184.216.34", 443))]

        with patch(
            "urllib.request.build_opener",
            return_value=_FakeOpener([make_redirect_err("https://example.com/", "https://internal-hop.example.com/secret")]),
        ):
            with self.assertRaises(ValueError):
                _safe_http_fetch("https://example.com/", dns_resolver=hop_dns)

        # Exact _MAX_RAW_BYTES vs _MAX_RAW_BYTES + 1
        exact_bytes = b"a" * _MAX_RAW_BYTES
        over_bytes = b"b" * (_MAX_RAW_BYTES + 1)
        with patch("urllib.request.build_opener", return_value=_FakeOpener([_FakeHTTPResponse(200, exact_bytes)])):
            r_exact = _safe_http_fetch("https://example.com/", dns_resolver=_PUBLIC_DNS)
            self.assertFalse(r_exact["raw_truncated"])
            self.assertEqual(len(r_exact["raw_bytes"]), _MAX_RAW_BYTES)

        with patch("urllib.request.build_opener", return_value=_FakeOpener([_FakeHTTPResponse(200, over_bytes)])):
            r_over = _safe_http_fetch("https://example.com/", dns_resolver=_PUBLIC_DNS)
            self.assertTrue(r_over["raw_truncated"])
            self.assertEqual(len(r_over["raw_bytes"]), _MAX_RAW_BYTES)

        # Non-redirect HTTP 500 returns structured error dict
        hdrs_err = Message()
        hdrs_err["Content-Type"] = "text/plain"
        err_500 = urllib.error.HTTPError("https://example.com/", 500, "ISE", hdrs_err, io.BytesIO(b"upstream error"))
        with patch("urllib.request.build_opener", return_value=_FakeOpener([err_500])):
            r_500 = _safe_http_fetch("https://example.com/", dns_resolver=_PUBLIC_DNS)
            self.assertEqual(r_500["status"], 500)
            self.assertEqual(r_500["raw_bytes"], b"upstream error")

    def test_validate_public_url_length_and_port_boundaries(self) -> None:
        max_url = "https://example.com/" + ("a" * (2048 - len("https://example.com/")))
        self.assertEqual(len(max_url), 2048)
        norm, host, _ips = validate_public_url(max_url, dns_resolver=_PUBLIC_DNS)
        self.assertEqual(host, "example.com")
        self.assertEqual(len(norm), 2048)

        with self.assertRaises(ValueError):
            validate_public_url(max_url + "x", dns_resolver=_PUBLIC_DNS)


if __name__ == "__main__":
    unittest.main()
