"""CLI quickstart and error-handling smoke tests (zero external network)."""

from __future__ import annotations

import contextlib
import importlib
import io
import json
import os
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
sys.path.insert(0, str(SRC_DIR))

from ainaive_offload import __version__, cli


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC_DIR)
    return subprocess.run(
        [sys.executable, "-m", "ainaive_offload.cli", *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )


class CLISmokeTests(unittest.TestCase):
    def test_help_and_version_commands(self) -> None:
        for args in (("--help",), ("fetch", "--help"), ("arbitrage", "--help"), ("route", "--help")):
            with self.subTest(args=args):
                proc = _run_cli(*args)
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                self.assertIn("usage:", proc.stdout.lower())

        ver = _run_cli("--version")
        self.assertEqual(ver.returncode, 0, msg=ver.stderr)
        self.assertIn(__version__, ver.stdout)

    def test_quickstart_arbitrage_and_route_commands(self) -> None:
        arb = _run_cli("arbitrage")
        self.assertEqual(arb.returncode, 0, msg=arb.stderr)
        arb_data = json.loads(arb.stdout)
        tier_ids = {t["id"] for t in arb_data["tiers"]}
        self.assertEqual(
            tier_ids,
            {
                "github_actions_ubuntu",
                "github_codespaces_16g",
                "daytona_airgap_us",
                "e2b_microvm",
                "budget_us_vps_4g",
                "cloudflare_workers_free",
                "aws_spot_m6i_2xl",
                "home_ecc_bare_metal",
            },
        )

        r1 = _run_cli("route", "--ram-gb", "8", "--hours", "1", "--airgap")
        self.assertEqual(r1.returncode, 0, msg=r1.stderr)
        r1_data = json.loads(r1.stdout)
        self.assertEqual(r1_data["selected_tier"], "daytona_airgap_us")
        self.assertEqual(r1_data["estimated_cost_usd"], 0.0)

        r2 = _run_cli("route", "--ram-gb", "12", "--hours", "4", "--docker")
        self.assertEqual(r2.returncode, 0, msg=r2.stderr)
        self.assertEqual(json.loads(r2.stdout)["selected_tier"], "github_codespaces_16g")

        r3 = _run_cli("route", "--ram-gb", "32", "--hours", "2", "--budget-usd", "0.20")
        self.assertEqual(r3.returncode, 0, msg=r3.stderr)
        self.assertEqual(json.loads(r3.stdout)["selected_tier"], "aws_spot_m6i_2xl")

    def test_cli_rejects_ssrf_and_invalid_route_with_json_stderr(self) -> None:
        for bad_cmd in (
            ("fetch", "http://127.0.0.1/"),
            ("fetch", "http://169.254.169.254/latest/meta-data/"),
            ("route", "--ram-gb", "-1", "--hours", "1"),
        ):
            with self.subTest(cmd=bad_cmd):
                proc = _run_cli(*bad_cmd)
                self.assertEqual(proc.returncode, 2)
                self.assertNotIn("Traceback", proc.stderr)
                err_obj = json.loads(proc.stderr)
                self.assertFalse(err_obj["ok"])
                self.assertTrue(err_obj["error"])

    def test_cli_fetch_forwards_options_and_outputs_json(self) -> None:
        captured: List[Dict[str, Any]] = []

        def fake_fetch(url: str, *, max_chars: int, timeout: int, max_retries: int) -> Dict[str, Any]:
            captured.append(
                {
                    "url": url,
                    "max_chars": max_chars,
                    "timeout": timeout,
                    "max_retries": max_retries,
                }
            )
            return {
                "schema_version": "us_zero_ram_fetch.v1",
                "ok": True,
                "http_status": 200,
                "requested_url": url,
                "markdown": "# Example",
            }

        buf = io.StringIO()
        with patch("ainaive_offload.cli.fetch_zero_ram_markdown", side_effect=fake_fetch):
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["fetch", "https://example.com", "--max-chars", "1000", "--timeout", "5", "--retries", "1"])

        self.assertEqual(rc, 0)
        self.assertEqual(
            captured,
            [{"url": "https://example.com", "max_chars": 1000, "timeout": 5, "max_retries": 1}],
        )
        out = json.loads(buf.getvalue())
        self.assertTrue(out["ok"])
        self.assertEqual(out["markdown"], "# Example")

    def test_pyproject_entrypoint_resolves_to_callable_main(self) -> None:
        data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(data["project"]["dependencies"], [])
        ep = data["project"]["scripts"]["ainaive-offload"]
        mod_name, attr_name = ep.split(":", 1)
        mod = importlib.import_module(mod_name)
        self.assertTrue(callable(getattr(mod, attr_name)))


if __name__ == "__main__":
    unittest.main()
