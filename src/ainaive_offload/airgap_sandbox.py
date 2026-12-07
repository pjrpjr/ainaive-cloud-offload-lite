"""Pure-stdlib Air-Gapped Ephemeral US Cloud Sandbox Executor (`networkBlockAll=True`).

Spawns a brand-new disposable Daytona US container with outbound internet hard-blocked
(`networkBlockAll: true`), executes buyer code over zero-secret ephemeral SSH stdin
(`bash -s`), captures bounded stdout/stderr/exit_code + SHA-256 + optional FreeTSA
RFC 3161 seal, and UNCONDITIONALLY destroys the sandbox in `finally`.

Security invariants:
  - Outbound internet ALWAYS blocked (`networkBlockAll: True`, non-overridable).
  - Never executes untrusted code on RackNerd, owner Codespace, or local Mac.
  - Never interpolates untrusted code or tokens into shell argv; passes code via stdin.
  - Redacts API keys and ephemeral SSH tokens from all outputs.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shlex
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

try:
    from part202_radar.radar import request_freetsa_timestamp
except ImportError:
    try:
        from radar import request_freetsa_timestamp  # type: ignore[import-not-found]
    except ImportError:
        request_freetsa_timestamp = None  # type: ignore[assignment]

MAX_CODE_BYTES = 16_384
MAX_STDOUT_CHARS = 16_000
MAX_STDERR_CHARS = 4_000
MIN_TIMEOUT_SEC = 1
MAX_TIMEOUT_SEC = 25

ALLOWED_RUNTIMES = frozenset({"python3", "bash", "c", "rust", "z3", "lean4"})
ALLOWED_PROFILES = {
    "lite": {"snapshot": "daytona-small", "vcpu": 1, "ram_gb": 1},
    "foundry": {"snapshot": "omega-foundry-fullstack-v2", "vcpu": 4, "ram_gb": 8},
}
FOUNDRY_ONLY_RUNTIMES = frozenset({"rust", "z3", "lean4"})

_SECRET_RE = re.compile(
    r"(sk2_[A-Za-z0-9_\-]{8,}|sk-[A-Za-z0-9_\-]{16,}|gh[pousr]_[A-Za-z0-9_]{12,}|"
    r"github_pat_[A-Za-z0-9_]{16,}|dtn_[A-Za-z0-9_\-]{12,}|e2b_[A-Za-z0-9_\-]{12,}|"
    r"jina_[A-Za-z0-9_\-]{12,}|fc-[A-Za-z0-9_\-]{12,}|AIza[A-Za-z0-9_\-]{20,}|"
    r"AKIA[0-9A-Z]{16}|(?i:Bearer\s+[A-Za-z0-9_\-\.]{16,})|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)"
)


def redact_secrets(text: str, extra_tokens: Tuple[str, ...] = ()) -> str:
    out = _SECRET_RE.sub("[REDACTED]", str(text or ""))
    for tok in extra_tokens:
        if tok and len(tok) >= 8:
            out = out.replace(tok, "[REDACTED]")
    return out


def validate_exec_request(
    *,
    runtime: str,
    code: str,
    profile: str = "auto",
    timeout_sec: int = 15,
) -> Dict[str, Any]:
    rt = str(runtime or "python3").strip().lower()
    if rt not in ALLOWED_RUNTIMES:
        raise ValueError(f"Unsupported runtime {rt!r}; allowed: {sorted(ALLOWED_RUNTIMES)}")

    if not isinstance(code, str) or not code.strip():
        raise ValueError("code must be a non-empty UTF-8 string")
    raw_bytes = code.encode("utf-8")
    if len(raw_bytes) > MAX_CODE_BYTES:
        raise ValueError(f"code exceeds {MAX_CODE_BYTES} byte limit ({len(raw_bytes)} bytes)")

    prof = str(profile or "auto").strip().lower()
    if prof == "auto":
        prof = "foundry" if rt in FOUNDRY_ONLY_RUNTIMES else "lite"
    if prof not in ALLOWED_PROFILES:
        raise ValueError(f"Unsupported profile {prof!r}; allowed: auto, lite, foundry")
    if rt in FOUNDRY_ONLY_RUNTIMES and prof != "foundry":
        raise ValueError(f"Runtime {rt!r} requires profile='foundry' (omega-foundry-fullstack-v2)")

    if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, int):
        raise ValueError("timeout_sec must be an integer")
    if timeout_sec < MIN_TIMEOUT_SEC or timeout_sec > MAX_TIMEOUT_SEC:
        raise ValueError(f"timeout_sec must be between {MIN_TIMEOUT_SEC} and {MAX_TIMEOUT_SEC}")

    return {
        "runtime": rt,
        "code": code,
        "code_bytes": len(raw_bytes),
        "code_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "profile": prof,
        "snapshot": ALLOWED_PROFILES[prof]["snapshot"],
        "vcpu": ALLOWED_PROFILES[prof]["vcpu"],
        "ram_gb": ALLOWED_PROFILES[prof]["ram_gb"],
        "timeout_sec": timeout_sec,
    }


def build_sandbox_runner_script(runtime: str, code: str, timeout_sec: int) -> str:
    """Build deterministic runner script passed via stdin (code is base64-decoded inside sandbox)."""
    code_b64 = base64.b64encode(code.encode("utf-8")).decode("ascii")
    t = int(timeout_sec)
    preamble = (
        'export PATH="/root/.elan/bin:/root/.cargo/bin:/root/.wasmtime/bin:/opt/omega_venv/bin:$PATH"\n'
        'WORK=$(mktemp -d /tmp/ainaive_sb.XXXXXX)\n'
        'trap "rm -rf \\"$WORK\\"" EXIT\n'
        'cd "$WORK"\n'
    )
    if runtime == "python3":
        return preamble + f'echo "{code_b64}" | base64 -d > main.py\ntimeout {t} python3 -I main.py\n'
    if runtime == "bash":
        return preamble + f'echo "{code_b64}" | base64 -d > main.sh\ntimeout {t} bash main.sh\n'
    if runtime == "z3":
        return (
            preamble
            + f'echo "{code_b64}" | base64 -d > main.py\n'
            + f'PY=$( [ -x /opt/omega_venv/bin/python ] && echo /opt/omega_venv/bin/python || echo python3 )\n'
            + f'timeout {t} "$PY" main.py\n'
        )
    if runtime == "c":
        return (
            preamble
            + f'echo "{code_b64}" | base64 -d > main.c\n'
            + f'timeout {t} gcc -O2 -Wall main.c -o main_bin -lm && timeout {t} ./main_bin\n'
        )
    if runtime == "rust":
        return (
            preamble
            + f'echo "{code_b64}" | base64 -d > main.rs\n'
            + f'timeout {t} rustc -O main.rs -o main_bin && timeout {t} ./main_bin\n'
        )
    if runtime == "lean4":
        return (
            preamble
            + f'echo "{code_b64}" | base64 -d > Main.lean\n'
            + f'timeout {t} lean Main.lean\n'
        )
    raise ValueError(f"Unsupported runtime: {runtime}")


def _load_daytona_key(key_file: Optional[str] = None) -> str:
    env_k = str(os.environ.get("DAYTONA_API_KEY") or "").strip()
    if env_k:
        return env_k
    candidates = [key_file] if key_file else [
        str(Path.home() / ".daytona_api_key"),
    ]
    for cand in candidates:
        if cand and os.path.isfile(cand):
            val = Path(cand).read_text(encoding="utf-8").strip()
            if val:
                return val
    raise RuntimeError("Daytona API key not configured on host")


def _daytona_http(api_key: str, method: str, path: str, payload: Optional[Mapping[str, Any]] = None, timeout: int = 30) -> Dict[str, Any]:
    data = json.dumps(dict(payload)).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        "https://app.daytona.io" + path,
        data=data,
        method=method,
        headers={
            "Authorization": "Bearer " + api_key,
            "Content-Type": "application/json",
            "User-Agent": "CausalBazaar-AirgapSandbox/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(262_144).decode("utf-8", errors="replace")
            body = json.loads(raw) if raw.strip() else {}
            return {"ok": True, "status": resp.status, "data": body}
    except urllib.error.HTTPError as e:
        raw = e.read(65_536).decode("utf-8", errors="replace")
        return {"ok": False, "status": e.code, "error": redact_secrets(raw[:600], (api_key,))}
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return {"ok": False, "status": 0, "error": redact_secrets(str(e)[:600], (api_key,))}


def _default_spawn(api_key: str, snapshot: str) -> Dict[str, Any]:
    t0 = time.monotonic()
    res = _daytona_http(
        api_key,
        "POST",
        "/api/sandbox",
        payload={
            "name": f"cb-airgap-{int(time.time() * 1000) % 10_000_000}",
            "snapshot": snapshot,
            "target": "us",
            "autoStopInterval": 5,
            "networkBlockAll": True,
        },
        timeout=35,
    )
    if not res.get("ok"):
        raise RuntimeError(f"Daytona spawn failed ({res.get('status')}): {res.get('error')}")
    d = res.get("data") if isinstance(res.get("data"), dict) else {}
    if not d.get("id"):
        raise RuntimeError("Daytona spawn returned no sandbox id")
    if d.get("networkBlockAll") is not True:
        # Fail closed: immediately destroy if air-gap isolation wasn't honored!
        _default_delete(api_key, str(d["id"]))
        raise RuntimeError("Air-gap invariant violated: networkBlockAll was not enabled")
    return {
        "id": str(d["id"]),
        "state": str(d.get("state") or ""),
        "networkBlockAll": True,
        "spawn_ms": int((time.monotonic() - t0) * 1000),
    }


def _default_exec(
    api_key: str,
    sandbox_id: str,
    script: str,
    timeout_sec: int,
    *,
    poll_attempts: int = 10,
    sleep_fn: Optional[Callable[[float], None]] = None,
) -> Dict[str, Any]:
    if isinstance(poll_attempts, bool) or not isinstance(poll_attempts, int):
        raise ValueError("poll_attempts must be an integer")
    polls = max(1, min(int(poll_attempts), 30))
    do_sleep = sleep_fn or time.sleep
    t0 = time.monotonic()
    # Wait briefly if sandbox is still starting
    for i in range(polls):
        st_r = _daytona_http(api_key, "GET", f"/api/sandbox/{sandbox_id}", timeout=15)
        st = str((st_r.get("data") or {}).get("state") or "").lower()
        if st == "started":
            break
        if i + 1 < polls:
            do_sleep(1.0)

    ssh_r = _daytona_http(api_key, "POST", f"/api/sandbox/{sandbox_id}/ssh-access?expiresInMinutes=5", payload={}, timeout=20)
    if not ssh_r.get("ok"):
        raise RuntimeError(f"Daytona ssh-access failed: {ssh_r.get('error')}")
    ssh_info = ssh_r.get("data") if isinstance(ssh_r.get("data"), dict) else {}
    tok = str(ssh_info.get("token") or "").strip()
    ssh_cmd = str(ssh_info.get("sshCommand") or "").strip()

    ssh_args = [
        "ssh",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=15",
        "-o", "LogLevel=ERROR",
    ]
    if ssh_cmd:
        parts = shlex.split(ssh_cmd)
        ssh_args.extend(parts[1:] if parts and parts[0] == "ssh" else parts)
    elif tok:
        ssh_args.append(f"{tok}@ssh.app.daytona.io")
    else:
        raise RuntimeError("Daytona ssh-access returned neither token nor sshCommand")

    ssh_args.append("bash -s")
    try:
        proc = subprocess.run(ssh_args, input=script, capture_output=True, text=True, timeout=timeout_sec + 15)
    except subprocess.TimeoutExpired as exc:
        raw_out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        raw_err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        out = redact_secrets(raw_out[:MAX_STDOUT_CHARS], (api_key, tok))
        err = redact_secrets(raw_err[:MAX_STDERR_CHARS], (api_key, tok))
        return {
            "exit_code": 124,
            "stdout": out,
            "stderr": err or "Execution timed out",
            "exec_ms": int((time.monotonic() - t0) * 1000),
            "timed_out": True,
        }
    return {
        "exit_code": int(proc.returncode),
        "stdout": redact_secrets((proc.stdout or "")[:MAX_STDOUT_CHARS], (api_key, tok)),
        "stderr": redact_secrets((proc.stderr or "")[:MAX_STDERR_CHARS], (api_key, tok)),
        "exec_ms": int((time.monotonic() - t0) * 1000),
    }


def _default_delete(
    api_key: str,
    sandbox_id: str,
    *,
    max_attempts: int = 2,
    sleep_fn: Optional[Callable[[float], None]] = None,
) -> Dict[str, Any]:
    if isinstance(max_attempts, bool) or not isinstance(max_attempts, int):
        raise ValueError("max_attempts must be an integer")
    attempts = max(1, min(int(max_attempts), 5))
    do_sleep = sleep_fn or time.sleep
    t0 = time.monotonic()
    for i in range(attempts):
        res = _daytona_http(api_key, "DELETE", f"/api/sandbox/{sandbox_id}", timeout=20)
        if res.get("ok") or res.get("status") == 404:
            return {"destroyed": True, "destroy_ms": int((time.monotonic() - t0) * 1000)}
        if i + 1 < attempts:
            do_sleep(0.5)
    return {"destroyed": False, "destroy_ms": int((time.monotonic() - t0) * 1000)}


def execute_airgapped_sandbox(
    *,
    runtime: str = "python3",
    code: str = "",
    profile: str = "auto",
    timeout_sec: int = 15,
    include_tsa: bool = False,
    key_file: Optional[str] = None,
    spawn_fn: Optional[Callable[[str], Dict[str, Any]]] = None,
    exec_fn: Optional[Callable[[str, str, int], Dict[str, Any]]] = None,
    delete_fn: Optional[Callable[[str], Dict[str, Any]]] = None,
    tsa_requester: Optional[Callable[[str], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Execute untrusted code in a fresh air-gapped Daytona US container & unconditionally destroy it."""
    req = validate_exec_request(runtime=runtime, code=code, profile=profile, timeout_sec=timeout_sec)
    script = build_sandbox_runner_script(req["runtime"], req["code"], req["timeout_sec"])

    api_key = "" if (spawn_fn and exec_fn and delete_fn) else _load_daytona_key(key_file)
    do_spawn = spawn_fn or (lambda snap: _default_spawn(api_key, snap))
    do_exec = exec_fn or (lambda sid, sc, t: _default_exec(api_key, sid, sc, t))
    do_delete = delete_fn or (lambda sid: _default_delete(api_key, sid))

    t_total = time.monotonic()
    spawned = do_spawn(req["snapshot"])
    sid = str(spawned["id"])
    if spawned.get("networkBlockAll") is not True:
        do_delete(sid)
        raise RuntimeError("Air-gap invariant failed: networkBlockAll != True")

    destroy_info: Dict[str, Any] = {"destroyed": False, "destroy_ms": 0}
    try:
        exec_res = do_exec(sid, script, req["timeout_sec"])
    finally:
        destroy_info = do_delete(sid)

    stdout = redact_secrets(str(exec_res.get("stdout") or "")[:MAX_STDOUT_CHARS], (api_key,))
    stderr = redact_secrets(str(exec_res.get("stderr") or "")[:MAX_STDERR_CHARS], (api_key,))
    exit_code = int(exec_res.get("exit_code", -1))
    out_sha = hashlib.sha256((stdout + "\n---\n" + stderr).encode("utf-8")).hexdigest()

    receipt: Dict[str, Any] = {
        "schema_version": "us_airgapped_sandbox_exec.v1",
        "ok": exit_code == 0,
        "runtime": req["runtime"],
        "profile": req["profile"],
        "snapshot": req["snapshot"],
        "resources": {"vcpu": req["vcpu"], "ram_gb": req["ram_gb"], "region": "us"},
        "airgapped_network_blocked": True,
        "ephemeral_destroyed": bool(destroy_info.get("destroyed", False)),
        "exit_code": exit_code,
        "stdout": stdout,
        "stderr": stderr,
        "code_bytes": req["code_bytes"],
        "code_sha256": req["code_sha256"],
        "output_sha256": out_sha,
        "timings_ms": {
            "spawn_ms": int(spawned.get("spawn_ms") or 0),
            "exec_ms": int(exec_res.get("exec_ms") or 0),
            "destroy_ms": int(destroy_info.get("destroy_ms") or 0),
            "total_ms": int((time.monotonic() - t_total) * 1000),
        },
        "executed_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    receipt_sha = hashlib.sha256(
        json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    receipt["receipt_sha256"] = receipt_sha

    if include_tsa:
        req_tsa = tsa_requester or (
            (lambda h: request_freetsa_timestamp(h, timeout=10))
            if request_freetsa_timestamp is not None
            else None
        )
        if req_tsa is not None:
            receipt["tsa_receipt"] = req_tsa(receipt_sha)
    return receipt
