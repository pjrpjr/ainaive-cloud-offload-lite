"""Zero-dependency Multi-Cloud CPU/Sandbox/Spot Arbitrage Table & Workload Router."""

from __future__ import annotations

import math
from typing import Any, Dict, List, Mapping, Sequence, Tuple

AWS_ONDEMAND_USD_PER_VCPU_HR = 0.048  # AWS m6i.2xlarge ($0.384/hr / 8 vCPU)
AWS_ONDEMAND_USD_PER_GIB_HR = 0.012   # AWS m6i.2xlarge ($0.384/hr / 32 GiB)

DEFAULT_TIERS: Tuple[Dict[str, Any], ...] = (
    {
        "id": "github_actions_ubuntu",
        "name": "GitHub Actions ubuntu-latest (4C/16GB)",
        "vcpu": 4.0,
        "ram_gb": 16.0,
        "effective_usd_hr": 0.0,
        "free_allowance": "2,000 min/mo private + unlimited public",
        "best_for": "CI builds, deterministic benchmarks, scheduled artifact publishing",
    },
    {
        "id": "github_codespaces_16g",
        "name": "GitHub Codespaces standardLinux32gb (4C/16GB)",
        "vcpu": 4.0,
        "ram_gb": 16.0,
        "effective_usd_hr": 0.0,
        "free_allowance": "120 core-hrs/mo (30h/mo free, no card; 45h Student Pack)",
        "best_for": "Persistent Docker + Playwright + multi-agent dev container",
    },
    {
        "id": "daytona_airgap_us",
        "name": "Daytona Cloud US Air-Gapped Sandbox ($200 free credits)",
        "vcpu": 4.0,
        "ram_gb": 8.0,
        "effective_usd_hr": 0.0,
        "free_allowance": "$200 free credits, ~1.6-2.5s spawn, networkBlockAll=true",
        "best_for": "Air-gapped Python/Bash/C/Rust/Z3/Lean4 execution",
    },
    {
        "id": "e2b_microvm",
        "name": "E2B Firecracker MicroVM ($100 free credits)",
        "vcpu": 2.0,
        "ram_gb": 2.0,
        "effective_usd_hr": 0.0,
        "free_allowance": "$100 free credits",
        "best_for": "Sub-second code interpreter sandboxes",
    },
    {
        "id": "budget_us_vps_4g",
        "name": "Budget 4C/4GB 24x7 US VPS (~$18/yr prepaid)",
        "vcpu": 4.0,
        "ram_gb": 3.8,
        "effective_usd_hr": 0.0021,
        "free_allowance": "24x7 direct US fiber egress (~$0.0021/hr amortized)",
        "best_for": "24x7 daemons, zero-RAM web fetchers, x402 edge hands",
    },
    {
        "id": "cloudflare_workers_free",
        "name": "Cloudflare Workers Free Edge",
        "vcpu": 1.0,
        "ram_gb": 0.128,
        "effective_usd_hr": 0.0,
        "free_allowance": "100,000 req/day free global edge",
        "best_for": "Zero-cost webhook ingress & edge routing",
    },
    {
        "id": "aws_spot_m6i_2xl",
        "name": "AWS EC2 Spot m6i.2xlarge (8C/32GB)",
        "vcpu": 8.0,
        "ram_gb": 32.0,
        "effective_usd_hr": 0.06,
        "free_allowance": "~$0.04-$0.06/hr Spot vs $0.384/hr On-Demand (6.4x discount)",
        "best_for": "High-RAM 32 GB burst workloads with persistent EBS volume",
    },
    {
        "id": "home_ecc_bare_metal",
        "name": "Secondhand 128-256 GB ECC Bare-Metal Server",
        "vcpu": 32.0,
        "ram_gb": 128.0,
        "effective_usd_hr": 0.0,
        "free_allowance": "$0 cloud marginal spend (local power only)",
        "best_for": "24x7 heavy KVM/Docker/Playwright/multi-agent swarms > 32 GB RAM",
    },
)


def compute_arbitrage_table(tiers: Sequence[Mapping[str, Any]] = DEFAULT_TIERS) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for item in tiers:
        vcpu = float(item["vcpu"])
        ram_gb = float(item["ram_gb"])
        eff = float(item["effective_usd_hr"])
        aws_eq = round(max(vcpu * AWS_ONDEMAND_USD_PER_VCPU_HR, ram_gb * AWS_ONDEMAND_USD_PER_GIB_HR), 4)
        discount: Any = "INF_FREE" if eff <= 0.0 else round(aws_eq / eff, 2)
        savings_pct = 100.0 if eff <= 0.0 else round(max(0.0, (1.0 - eff / max(aws_eq, 1e-9)) * 100.0), 2)
        rows.append(
            {
                "id": item["id"],
                "name": item["name"],
                "vcpu": vcpu,
                "ram_gb": ram_gb,
                "effective_usd_hr": eff,
                "aws_ondemand_equiv_usd_hr": aws_eq,
                "discount_vs_aws_ondemand": discount,
                "savings_pct": savings_pct,
                "free_allowance": item["free_allowance"],
                "best_for": item["best_for"],
            }
        )
    return rows


def route_compute_tier(
    *,
    ram_gb: float,
    hours: float,
    needs_docker: bool = False,
    needs_playwright: bool = False,
    needs_always_on: bool = False,
    needs_airgap_sandbox: bool = False,
    budget_usd: float = 0.0,
) -> Dict[str, Any]:
    if not math.isfinite(ram_gb) or ram_gb <= 0:
        raise ValueError("ram_gb must be finite > 0")
    if not math.isfinite(hours) or hours <= 0:
        raise ValueError("hours must be finite > 0")
    if not math.isfinite(budget_usd) or budget_usd < 0:
        raise ValueError("budget_usd must be finite >= 0")

    spot_est = round(0.06 * hours, 4)
    heavy = needs_docker or needs_playwright

    if needs_airgap_sandbox and ram_gb <= 8.0:
        tier, cost = "daytona_airgap_us", 0.0
    elif needs_always_on and ram_gb <= 3.8 and not heavy:
        tier, cost = "budget_us_vps_4g", round(0.0021 * hours, 4)
    elif needs_always_on:
        tier, cost = "home_ecc_bare_metal", 0.0
    elif ram_gb <= 3.8 and not heavy:
        tier, cost = "budget_us_vps_4g", round(0.0021 * hours, 4)
    elif ram_gb <= 8.0 and not heavy:
        tier, cost = "daytona_airgap_us", 0.0
    elif ram_gb <= 16.0 and hours <= 30.0:
        tier, cost = "github_codespaces_16g", 0.0
    elif ram_gb <= 32.0 and budget_usd >= spot_est and budget_usd > 0.0:
        tier, cost = "aws_spot_m6i_2xl", spot_est
    else:
        tier, cost = "home_ecc_bare_metal", 0.0

    return {
        "selected_tier": tier,
        "estimated_cost_usd": cost,
        "aws_ondemand_equiv_usd": round(max(ram_gb * AWS_ONDEMAND_USD_PER_GIB_HR, 0.048) * hours, 4),
    }
