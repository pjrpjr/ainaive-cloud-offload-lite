"""CLI entrypoint for ainaive-cloud-offload-lite."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
from typing import Optional, Sequence

from . import __version__
from .airgap_sandbox import redact_secrets
from .arbitrage_router import compute_arbitrage_table, route_compute_tier
from .zero_ram_fetch import fetch_zero_ram_markdown


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="ainaive-offload", description="Zero-dependency Zero-RAM Web Fetch & Multi-Cloud Arbitrage CLI")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_fetch = sub.add_parser("fetch", help="SSRF-hardened zero-RAM web-to-Markdown fetch")
    p_fetch.add_argument("url")
    p_fetch.add_argument("--max-chars", type=int, default=12000)
    p_fetch.add_argument("--timeout", type=int, default=12)
    p_fetch.add_argument("--retries", type=int, default=0, help="Max transient retries (0-3)")

    sub.add_parser("arbitrage", help="Print multi-cloud unit-cost arbitrage table vs AWS On-Demand")

    p_route = sub.add_parser("route", help="Select optimal zero/low-cost cloud tier for a workload")
    p_route.add_argument("--ram-gb", type=float, required=True)
    p_route.add_argument("--hours", type=float, required=True)
    p_route.add_argument("--docker", action="store_true")
    p_route.add_argument("--playwright", action="store_true")
    p_route.add_argument("--always-on", action="store_true")
    p_route.add_argument("--airgap", action="store_true")
    p_route.add_argument("--budget-usd", type=float, default=0.0)

    args = ap.parse_args(argv)
    try:
        if args.cmd == "fetch":
            out = fetch_zero_ram_markdown(
                args.url,
                max_chars=args.max_chars,
                timeout=args.timeout,
                max_retries=args.retries,
            )
        elif args.cmd == "arbitrage":
            out = {"tiers": compute_arbitrage_table()}
        else:
            out = route_compute_tier(
                ram_gb=args.ram_gb,
                hours=args.hours,
                needs_docker=args.docker,
                needs_playwright=args.playwright,
                needs_always_on=args.always_on,
                needs_airgap_sandbox=args.airgap,
                budget_usd=args.budget_usd,
            )
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": redact_secrets(str(exc))}, ensure_ascii=False), file=sys.stderr)
        return 2
    except (RuntimeError, OSError, urllib.error.URLError) as exc:
        print(json.dumps({"ok": False, "error": redact_secrets(str(exc))}, ensure_ascii=False), file=sys.stderr)
        return 1

    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
