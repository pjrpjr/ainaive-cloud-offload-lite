"""Deterministic unit and red-team security tests for ainaive-cloud-offload-lite."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ainaive_offload import (
    compute_arbitrage_table,
    execute_airgapped_sandbox,
    fetch_zero_ram_markdown,
    html_to_markdown,
    route_compute_tier,
    validate_exec_request,
    validate_public_url,
)


class AinaiveOffloadLiteTests(unittest.TestCase):
    def test_ssrf_blocks_private_and_metadata_targets(self) -> None:
        for bad in (
            "file:///etc/passwd",
            "http://localhost/",
            "http://127.0.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "https://user:pass@example.com/",
            "https://example.com:6379/",
            "https://internal.local/",
        ):
            with self.assertRaises(ValueError):
                validate_public_url(bad)
        with self.assertRaises(ValueError):
            validate_public_url(
                "https://rebind.example.com/",
                dns_resolver=lambda _h, _p: [(0, 0, 0, "", ("10.0.0.1", 443))],
            )

    def test_zero_ram_html_to_markdown_and_receipt(self) -> None:
        raw = "<html><head><title>Doc</title><script>bad()</script></head><body><h1>Hi</h1><a href='/x'>Link</a></body></html>"
        ext = html_to_markdown(raw, "https://example.com/")
        self.assertIn("# Hi", ext["markdown"])
        self.assertIn("[Link](https://example.com/x)", ext["markdown"])
        self.assertNotIn("bad()", ext["markdown"])

        res = fetch_zero_ram_markdown(
            "https://example.com/",
            dns_resolver=lambda _h, _p: [(0, 0, 0, "", ("93.184.216.34", 443))],
            fetcher=lambda u, _t: {
                "status": 200,
                "final_url": u,
                "content_type": "text/html",
                "raw_bytes": raw.encode("utf-8"),
                "raw_truncated": False,
                "redirects": 0,
                "resolved_ips": ["93.184.216.34"],
                "fetch_ms": 80,
            },
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["browser_ram_mb"], 0)
        self.assertEqual(len(res["capture_sha256"]), 64)

    def test_airgap_sandbox_always_destroys_on_error(self) -> None:
        destroyed: List[str] = []
        with self.assertRaises(ValueError):
            validate_exec_request(runtime="lean4", code="#eval 1", profile="lite")
        self.assertEqual(validate_exec_request(runtime="c", code="int main(){return 0;}", profile="auto")["profile"], "lite")

        with self.assertRaises(RuntimeError):
            execute_airgapped_sandbox(
                runtime="python3",
                code="print(1)",
                spawn_fn=lambda snap: {"id": "sb-1", "snapshot": snap, "networkBlockAll": True, "spawn_ms": 900},
                exec_fn=lambda _sid, _sc, _t: (_ for _ in ()).throw(RuntimeError("fail")),
                delete_fn=lambda sid: (destroyed.append(sid) or {"destroyed": True, "destroy_ms": 100}),
            )
        self.assertEqual(destroyed, ["sb-1"])

    def test_arbitrage_table_and_router(self) -> None:
        table = compute_arbitrage_table()
        by_id = {r["id"]: r for r in table}
        self.assertGreater(float(by_id["budget_us_vps_4g"]["discount_vs_aws_ondemand"]), 90.0)
        self.assertEqual(route_compute_tier(ram_gb=4.0, hours=1.0, needs_airgap_sandbox=True)["selected_tier"], "daytona_airgap_us")
        self.assertEqual(route_compute_tier(ram_gb=12.0, hours=4.0, needs_docker=True)["selected_tier"], "github_codespaces_16g")


if __name__ == "__main__":
    unittest.main()
