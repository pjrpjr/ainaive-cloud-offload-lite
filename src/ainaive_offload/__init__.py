"""ainaive-cloud-offload-lite: Zero-dependency Zero-RAM Web Fetch, Air-Gapped Cloud Sandbox & Multi-Cloud Arbitrage Router."""

from .airgap_sandbox import execute_airgapped_sandbox, redact_secrets, validate_exec_request
from .arbitrage_router import DEFAULT_TIERS, compute_arbitrage_table, route_compute_tier
from .zero_ram_fetch import fetch_zero_ram_markdown, html_to_markdown, validate_public_url

__all__ = [
    "DEFAULT_TIERS",
    "compute_arbitrage_table",
    "execute_airgapped_sandbox",
    "fetch_zero_ram_markdown",
    "html_to_markdown",
    "redact_secrets",
    "route_compute_tier",
    "validate_exec_request",
    "validate_public_url",
]
__version__ = "1.0.0"
