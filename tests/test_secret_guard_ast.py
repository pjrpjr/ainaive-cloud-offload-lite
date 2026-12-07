"""AST static security checks and runtime secret-guard redaction tests."""

from __future__ import annotations

import ast
import io
import subprocess
import sys
import unittest
import urllib.error
from email.message import Message
from pathlib import Path
from typing import Dict, List, Set
from unittest.mock import patch

SRC_PKG = Path(__file__).resolve().parents[1] / "src" / "ainaive_offload"
sys.path.insert(0, str(SRC_PKG.parent))

from ainaive_offload import redact_secrets
from ainaive_offload.airgap_sandbox import (
    _SECRET_RE,
    _daytona_http,
    _default_exec,
    execute_airgapped_sandbox,
)
from ainaive_offload.zero_ram_fetch import fetch_zero_ram_markdown


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        parts: List[str] = [node.func.attr]
        cur = node.func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


class SecretGuardASTTests(unittest.TestCase):
    def _src_files(self) -> List[Path]:
        files = sorted(SRC_PKG.glob("*.py"))
        self.assertGreater(len(files), 0)
        return files

    def test_all_source_files_parse_cleanly_with_no_hardcoded_secrets(self) -> None:
        for path in self._src_files():
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    self.assertIsNone(
                        _SECRET_RE.search(node.value),
                        msg=f"Potential hardcoded secret literal found in {path.name}",
                    )

    def test_no_dangerous_dynamic_exec_or_shell_true_in_source(self) -> None:
        forbidden_calls = {
            "eval",
            "exec",
            "compile",
            "__import__",
            "os.system",
            "os.popen",
            "pickle.loads",
            "marshal.loads",
        }
        for path in self._src_files():
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    name = _call_name(node)
                    self.assertNotIn(name, forbidden_calls, msg=f"Forbidden call {name} in {path.name}")
                    if name.startswith("subprocess."):
                        for kw in node.keywords:
                            if kw.arg == "shell":
                                self.assertFalse(
                                    isinstance(kw.value, ast.Constant) and kw.value.value is True,
                                    msg=f"subprocess(..., shell=True) forbidden in {path.name}",
                                )

    def test_airgap_sandbox_ast_invariants(self) -> None:
        sandbox_path = SRC_PKG / "airgap_sandbox.py"
        tree = ast.parse(sandbox_path.read_text(encoding="utf-8"), filename=str(sandbox_path))
        funcs: Dict[str, ast.FunctionDef] = {
            n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)
        }

        # 1. _default_spawn sets networkBlockAll=True and exposes no override arg
        spawn_fn = funcs["_default_spawn"]
        spawn_args = [a.arg for a in spawn_fn.args.args + spawn_fn.args.kwonlyargs]
        for arg in spawn_args:
            self.assertNotIn("network", arg.lower())
        found_network_block_true = False
        for node in ast.walk(spawn_fn):
            if isinstance(node, ast.Dict):
                for k, v in zip(node.keys, node.values):
                    if (
                        isinstance(k, ast.Constant)
                        and k.value == "networkBlockAll"
                        and isinstance(v, ast.Constant)
                        and v.value is True
                    ):
                        found_network_block_true = True
        self.assertTrue(found_network_block_true, "networkBlockAll=True missing from _default_spawn payload")

        # 2. execute_airgapped_sandbox calls do_delete inside a Try.finalbody
        exec_sandbox_fn = funcs["execute_airgapped_sandbox"]
        has_finally_delete = False
        for node in ast.walk(exec_sandbox_fn):
            if isinstance(node, ast.Try) and node.finalbody:
                for f_node in node.finalbody:
                    for sub in ast.walk(f_node):
                        if isinstance(sub, ast.Call) and _call_name(sub) == "do_delete":
                            has_finally_delete = True
        self.assertTrue(has_finally_delete, "do_delete must be inside finally block")

        # 3. _daytona_http, _default_exec, and execute_airgapped_sandbox call redact_secrets
        for fn_name in ("_daytona_http", "_default_exec", "execute_airgapped_sandbox"):
            calls: Set[str] = {
                _call_name(n) for n in ast.walk(funcs[fn_name]) if isinstance(n, ast.Call)
            }
            self.assertIn("redact_secrets", calls, msg=f"{fn_name} must call redact_secrets")


class RuntimeSecretRedactionTests(unittest.TestCase):
    def test_redact_secrets_covers_all_token_classes_and_extra_tokens(self) -> None:
        samples = [
            "sk2_" + "aB34567890",
            "sk-" + "projABCDEF1234567890",
            "ghp_" + "A1B2C3D4E5F6G7H8",
            "gho_" + "A1B2C3D4E5F6G7H8",
            "ghu_" + "A1B2C3D4E5F6G7H8",
            "ghs_" + "A1B2C3D4E5F6G7H8",
            "ghr_" + "A1B2C3D4E5F6G7H8",
            "github_pat_" + "11ABCDEFG22HIJKLMN33",
            "dtn_" + "secretToken12345",
            "e2b_" + "secretToken12345",
            "jina_" + "secretToken12345",
            "fc-" + "firecrawlKey12345",
            "AIza" + "SyD1234567890abcdefghijk",
            "AKIA" + "IOSFODNN7EXAMPLE",
            "Bearer " + "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----",
        ]
        for tok in samples:
            with self.subTest(prefix=tok[:12]):
                redacted = redact_secrets(f"prefix {tok} suffix")
                self.assertNotIn(tok, redacted)
                self.assertIn("[REDACTED]", redacted)

        # extra_tokens >= 8 chars redacted; < 8 chars ignored
        out = redact_secrets("tok=longsecret99 short=abc123", ("longsecret99", "abc123"))
        self.assertEqual(out, "tok=[REDACTED] short=abc123")

    def test_execute_airgapped_sandbox_redacts_before_hashing(self) -> None:
        secret = "sk2_" + "liveLeakTest9988"
        res = execute_airgapped_sandbox(
            runtime="python3",
            code="print('hi')",
            spawn_fn=lambda snap: {"id": "sb-red", "snapshot": snap, "networkBlockAll": True, "spawn_ms": 10},
            exec_fn=lambda _sid, _sc, _t: {
                "exit_code": 0,
                "stdout": f"out={secret}",
                "stderr": f"err=Bearer {secret}",
                "exec_ms": 5,
            },
            delete_fn=lambda _sid: {"destroyed": True, "destroy_ms": 5},
        )
        self.assertNotIn(secret, res["stdout"])
        self.assertNotIn(secret, res["stderr"])
        self.assertIn("[REDACTED]", res["stdout"])
        self.assertIn("[REDACTED]", res["stderr"])

    def test_daytona_http_redacts_on_http_and_url_errors(self) -> None:
        api_key = "custom_daytona_api_key_xyz"
        hdrs = Message()
        err = urllib.error.HTTPError(
            "https://app.daytona.io/api/sandbox",
            401,
            "Unauthorized",
            hdrs,
            io.BytesIO(f"bad key {api_key} and ghp_ABCDEF1234567890".encode("utf-8")),
        )
        with patch("urllib.request.urlopen", side_effect=err):
            r_http = _daytona_http(api_key, "GET", "/api/sandbox")
        self.assertFalse(r_http["ok"])
        self.assertEqual(r_http["status"], 401)
        self.assertNotIn(api_key, r_http["error"])
        self.assertNotIn("ghp_ABCDEF1234567890", r_http["error"])

        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError(f"proxy auth {api_key}")):
            r_url = _daytona_http(api_key, "GET", "/api/sandbox")
        self.assertFalse(r_url["ok"])
        self.assertEqual(r_url["status"], 0)
        self.assertNotIn(api_key, r_url["error"])
        self.assertIn("[REDACTED]", r_url["error"])

    def test_default_exec_redacts_ssh_token_on_timeout_and_success(self) -> None:
        api_key = "dtn_" + "apiKeySecret12345"
        ssh_tok = "ephemeral_ssh_tok_987654"

        def fake_http(_k: str, method: str, path: str, **_kw: object) -> Dict[str, object]:
            if method == "GET":
                return {"ok": True, "status": 200, "data": {"state": "started"}}
            return {"ok": True, "status": 200, "data": {"token": ssh_tok}}

        timeout_exc = subprocess.TimeoutExpired(
            cmd=["ssh", f"{ssh_tok}@ssh.app.daytona.io", "bash -s"],
            timeout=5,
            output=f"partial {ssh_tok}".encode("utf-8"),
            stderr=f"err {api_key}".encode("utf-8"),
        )
        with patch("ainaive_offload.airgap_sandbox._daytona_http", side_effect=fake_http):
            with patch("subprocess.run", side_effect=timeout_exc):
                res = _default_exec(api_key, "sb-1", "echo hi", 5, poll_attempts=1, sleep_fn=lambda _s: None)

        self.assertEqual(res["exit_code"], 124)
        self.assertTrue(res["timed_out"])
        self.assertNotIn(ssh_tok, res["stdout"])
        self.assertNotIn(api_key, res["stderr"])
        self.assertIn("[REDACTED]", res["stdout"])
        self.assertIn("[REDACTED]", res["stderr"])

    def test_fetch_fallback_attempts_redact_secrets_in_errors(self) -> None:
        leaked = "sk-" + "fallbackLeak9876543210"
        res = fetch_zero_ram_markdown(
            "https://example.com/",
            dns_resolver=lambda _h, _p: [(0, 0, 0, "", ("93.184.216.34", 443))],
            fetcher=lambda _u, _t: (_ for _ in ()).throw(RuntimeError(f"auth failed for {leaked}")),
            fallback_fetchers=[
                lambda u, _t: {
                    "status": 200,
                    "final_url": u,
                    "content_type": "text/plain",
                    "raw_bytes": b"ok",
                }
            ],
        )
        self.assertTrue(res["ok"])
        self.assertNotIn(leaked, res["attempts"][0]["error"])
        self.assertIn("[REDACTED]", res["attempts"][0]["error"])


if __name__ == "__main__":
    unittest.main()
