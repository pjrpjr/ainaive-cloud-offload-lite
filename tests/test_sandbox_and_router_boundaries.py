"""Boundary tests for airgap_sandbox and arbitrage_router."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path
from typing import Dict, List
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ainaive_offload.airgap_sandbox import (
    ALLOWED_RUNTIMES,
    FOUNDRY_ONLY_RUNTIMES,
    MAX_CODE_BYTES,
    build_sandbox_runner_script,
    _default_delete,
    _default_exec,
    execute_airgapped_sandbox,
    validate_exec_request,
)
from ainaive_offload.arbitrage_router import compute_arbitrage_table, route_compute_tier


class AirgapSandboxBoundaryTests(unittest.TestCase):
    def test_validate_exec_request_timeout_and_code_boundaries(self) -> None:
        for bad_t in (0, -1, 26, True, False, 1.5):
            with self.subTest(timeout_sec=bad_t):
                with self.assertRaises(ValueError):
                    validate_exec_request(runtime="python3", code="print(1)", timeout_sec=bad_t)  # type: ignore[arg-type]

        self.assertEqual(validate_exec_request(runtime="python3", code="print(1)", timeout_sec=1)["timeout_sec"], 1)
        self.assertEqual(validate_exec_request(runtime="python3", code="print(1)", timeout_sec=25)["timeout_sec"], 25)

        exact_code = "a" * MAX_CODE_BYTES
        self.assertEqual(validate_exec_request(runtime="bash", code=exact_code)["code_bytes"], MAX_CODE_BYTES)
        with self.assertRaises(ValueError):
            validate_exec_request(runtime="bash", code=exact_code + "b")

        # Multi-byte UTF-8 boundary: 4-byte char * 4097 = 16388 bytes > 16384
        with self.assertRaises(ValueError):
            validate_exec_request(runtime="python3", code="\U0001f680" * 4097)

        for blank in ("", "   \n\t "):
            with self.assertRaises(ValueError):
                validate_exec_request(runtime="python3", code=blank)

    def test_runtime_and_profile_combinations(self) -> None:
        for rt in sorted(ALLOWED_RUNTIMES):
            req = validate_exec_request(runtime=rt, code="x", profile="auto")
            expected_prof = "foundry" if rt in FOUNDRY_ONLY_RUNTIMES else "lite"
            self.assertEqual(req["profile"], expected_prof)

        for rt in sorted(FOUNDRY_ONLY_RUNTIMES):
            with self.assertRaises(ValueError):
                validate_exec_request(runtime=rt, code="x", profile="lite")

        with self.assertRaises(ValueError):
            validate_exec_request(runtime="javascript", code="console.log(1)")
        with self.assertRaises(ValueError):
            validate_exec_request(runtime="python3", code="print(1)", profile="gpu-xl")

    def test_build_sandbox_runner_script_isolation_and_timeout(self) -> None:
        injection = "$(rm -rf /); `id`; ' \" \\n"
        for rt in sorted(ALLOWED_RUNTIMES):
            script = build_sandbox_runner_script(rt, injection, 7)
            self.assertNotIn("$(rm -rf /)", script)
            self.assertIn("base64 -d", script)
            self.assertIn("timeout 7", script)

    def test_default_delete_retry_and_404_behavior(self) -> None:
        sleeps: List[float] = []
        responses = iter([{"ok": False, "status": 500, "error": "err"}, {"ok": True, "status": 200, "data": {}}])
        with patch("ainaive_offload.airgap_sandbox._daytona_http", side_effect=lambda *_a, **_kw: next(responses)):
            res = _default_delete("key", "sb-1", max_attempts=2, sleep_fn=sleeps.append)
        self.assertTrue(res["destroyed"])
        self.assertEqual(sleeps, [0.5])

        sleeps_404: List[float] = []
        with patch("ainaive_offload.airgap_sandbox._daytona_http", return_value={"ok": False, "status": 404, "error": "gone"}):
            res_404 = _default_delete("key", "sb-1", max_attempts=3, sleep_fn=sleeps_404.append)
        self.assertTrue(res_404["destroyed"])
        self.assertEqual(sleeps_404, [])

        sleeps_fail: List[float] = []
        with patch("ainaive_offload.airgap_sandbox._daytona_http", return_value={"ok": False, "status": 0, "error": "net"}):
            res_fail = _default_delete("key", "sb-1", max_attempts=3, sleep_fn=sleeps_fail.append)
        self.assertFalse(res_fail["destroyed"])
        self.assertEqual(sleeps_fail, [0.5, 0.5])

    def test_default_exec_polling_and_execute_airgap_invariant(self) -> None:
        sleeps: List[float] = []
        get_states = iter([
            {"ok": True, "status": 200, "data": {"state": "starting"}},
            {"ok": True, "status": 200, "data": {"state": "started"}},
        ])

        def fake_http(_k: str, method: str, path: str, **_kw: object) -> Dict[str, object]:
            if method == "GET":
                return next(get_states)
            return {"ok": True, "status": 200, "data": {"token": "tok_abcdefgh"}}

        fake_proc = subprocess.CompletedProcess(args=["ssh"], returncode=0, stdout="42\n", stderr="")
        with patch("ainaive_offload.airgap_sandbox._daytona_http", side_effect=fake_http):
            with patch("subprocess.run", return_value=fake_proc):
                out = _default_exec("key", "sb-1", "echo 42", 10, poll_attempts=5, sleep_fn=sleeps.append)
        self.assertEqual(out["exit_code"], 0)
        self.assertEqual(out["stdout"], "42\n")
        self.assertEqual(sleeps, [1.0])

        # networkBlockAll=False must destroy immediately and never call exec_fn
        deleted: List[str] = []
        exec_called: List[str] = []
        with self.assertRaises(RuntimeError):
            execute_airgapped_sandbox(
                runtime="python3",
                code="print(1)",
                spawn_fn=lambda _s: {"id": "sb-unsafe", "networkBlockAll": False, "spawn_ms": 5},
                exec_fn=lambda sid, _sc, _t: (exec_called.append(sid) or {"exit_code": 0}),
                delete_fn=lambda sid: (deleted.append(sid) or {"destroyed": True, "destroy_ms": 1}),
            )
        self.assertEqual(deleted, ["sb-unsafe"])
        self.assertEqual(exec_called, [])

        # include_tsa invokes tsa_requester with receipt_sha256
        tsa_calls: List[str] = []
        ok_res = execute_airgapped_sandbox(
            runtime="python3",
            code="print(1)",
            include_tsa=True,
            spawn_fn=lambda _s: {"id": "sb-ok", "networkBlockAll": True, "spawn_ms": 5},
            exec_fn=lambda _sid, _sc, _t: {"exit_code": 0, "stdout": "1\n", "stderr": "", "exec_ms": 2},
            delete_fn=lambda _sid: {"destroyed": True, "destroy_ms": 1},
            tsa_requester=lambda h: (tsa_calls.append(h) or {"status": "ok"}),
        )
        self.assertEqual(tsa_calls, [ok_res["receipt_sha256"]])
        self.assertEqual(ok_res["tsa_receipt"], {"status": "ok"})


class ArbitrageRouterBoundaryTests(unittest.TestCase):
    def test_invalid_numeric_inputs_rejected(self) -> None:
        for bad in (0.0, -1.0, float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                route_compute_tier(ram_gb=bad, hours=1.0)
            with self.assertRaises(ValueError):
                route_compute_tier(ram_gb=1.0, hours=bad)
        for bad_budget in (-0.01, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                route_compute_tier(ram_gb=1.0, hours=1.0, budget_usd=bad_budget)

    def test_routing_threshold_boundaries(self) -> None:
        self.assertEqual(route_compute_tier(ram_gb=3.8, hours=10.0)["selected_tier"], "budget_us_vps_4g")
        self.assertEqual(route_compute_tier(ram_gb=3.81, hours=10.0)["selected_tier"], "daytona_airgap_us")
        self.assertEqual(route_compute_tier(ram_gb=8.0, hours=10.0)["selected_tier"], "daytona_airgap_us")
        self.assertEqual(route_compute_tier(ram_gb=8.01, hours=30.0)["selected_tier"], "github_codespaces_16g")
        self.assertEqual(route_compute_tier(ram_gb=16.0, hours=30.0)["selected_tier"], "github_codespaces_16g")
        self.assertEqual(route_compute_tier(ram_gb=16.0, hours=30.1)["selected_tier"], "home_ecc_bare_metal")
        self.assertEqual(route_compute_tier(ram_gb=32.0, hours=2.0, budget_usd=0.12)["selected_tier"], "aws_spot_m6i_2xl")
        self.assertEqual(route_compute_tier(ram_gb=32.0, hours=2.0, budget_usd=0.1199)["selected_tier"], "home_ecc_bare_metal")
        self.assertEqual(route_compute_tier(ram_gb=2.0, hours=24.0, needs_always_on=True, needs_playwright=True)["selected_tier"], "home_ecc_bare_metal")
        self.assertEqual(route_compute_tier(ram_gb=2.0, hours=24.0, needs_always_on=True)["selected_tier"], "budget_us_vps_4g")

    def test_compute_arbitrage_table_covers_all_eight_tiers(self) -> None:
        rows = compute_arbitrage_table()
        self.assertEqual(len(rows), 8)
        for row in rows:
            if row["effective_usd_hr"] <= 0.0:
                self.assertEqual(row["discount_vs_aws_ondemand"], "INF_FREE")
                self.assertEqual(row["savings_pct"], 100.0)
            else:
                self.assertGreater(float(row["discount_vs_aws_ondemand"]), 1.0)


if __name__ == "__main__":
    unittest.main()
