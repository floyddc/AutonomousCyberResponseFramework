import ipaddress
import os
import re
import subprocess
from typing import Callable, Optional

BLOCK_TTL = "1h"
BLOCK_TTL_SECONDS = 3600
TABLE_NAME = "acr"

class FirewallError(RuntimeError):
    pass

def _run_nft(script: str, runner: Callable = subprocess.run) -> str:
    try:
        result = runner(
            ["nft", "-f", "-"],
            input=script,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise FirewallError(f"Unable to run nft: {exc}") from exc
    if result.returncode != 0:
        detail = result.stderr.strip() or "nft command failed"
        raise FirewallError(detail)
    return result.stdout

def _query_nft(script: str, runner: Callable) -> Optional[str]:
    try:
        result = runner(
            ["nft", "-f", "-"],
            input=script,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise FirewallError(f"Unable to run nft: {exc}") from exc
    if result.returncode != 0:
        return None
    return result.stdout

def _ensure_nft_object(
    query: str,
    create: str,
    runner: Callable,
) -> str:
    existing = _query_nft(query, runner)
    if existing is not None:
        return existing
    _run_nft(create, runner)
    existing = _query_nft(query, runner)
    if existing is None:
        raise FirewallError("nft object was not present after creation")
    return existing

def _contains_address(listing: str, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    pattern = rf"(?<![0-9A-Fa-f:.]){re.escape(str(address))}(?![0-9A-Fa-f:.])"
    return re.search(pattern, listing) is not None

def block_ip(
    target: str,
    *,
    runner: Callable = subprocess.run,
    protected_ips: Optional[set[str]] = None,
) -> dict:
    try:
        address = ipaddress.ip_address(target)
    except ValueError as exc:
        raise ValueError("target must be one IPv4 or IPv6 address") from exc
    if address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified:
        raise ValueError("target must not be a loopback, link-local, multicast, or unspecified address")

    configured_protected_ips = {
        value.strip()
        for value in os.environ.get("ACR_PROTECTED_IPS", "").split(",")
        if value.strip()
    }
    if protected_ips:
        configured_protected_ips.update(protected_ips)
    try:
        protected = {ipaddress.ip_address(value) for value in configured_protected_ips}
    except ValueError as exc:
        raise ValueError("ACR_PROTECTED_IPS contains an invalid IP address") from exc
    if address in protected:
        raise ValueError("target matches a protected management IP")

    version = address.version
    set_name = f"blocked_v{version}"
    address_family = "ipv4_addr" if version == 4 else "ipv6_addr"
    selector = "ip" if version == 4 else "ip6"
    table_query = f"list table inet {TABLE_NAME}\n"
    _ensure_nft_object(
        table_query,
        f"add table inet {TABLE_NAME}\n",
        runner,
    )
    set_query = f"list set inet {TABLE_NAME} {set_name}\n"
    set_listing = _ensure_nft_object(
        set_query,
        (
            f"add set inet {TABLE_NAME} {set_name} "
            f"{{ type {address_family}; flags timeout; }}\n"
        ),
        runner,
    )

    chain_query = f"list chain inet {TABLE_NAME} output\n"
    chain_listing = _ensure_nft_object(
        chain_query,
        (
            f"add chain inet {TABLE_NAME} output "
            "{ type filter hook output priority filter; policy accept; }\n"
        ),
        runner,
    )
    rule = f"{selector} daddr @{set_name} counter drop"
    if rule not in chain_listing:
        _run_nft(f"add rule inet {TABLE_NAME} output {rule}\n", runner)

    already_applied = _contains_address(set_listing, address)
    if not already_applied:
        _run_nft(
            f"add element inet {TABLE_NAME} {set_name} "
            f"{{ {address} timeout {BLOCK_TTL} }}\n",
            runner,
        )
        set_listing = _query_nft(set_query, runner)
        if set_listing is None or not _contains_address(set_listing, address):
            raise FirewallError("nft did not confirm the requested IP block")

    return {
        "status": "ok",
        "outcome": "executed",
        "action": "block_ip",
        "target": str(address),
        "direction": "outbound",
        "expires_in_seconds": BLOCK_TTL_SECONDS,
        "already_applied": already_applied,
    }
