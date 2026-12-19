"""Fast asynchronous local TCP port checker for NetScope."""

from __future__ import annotations

import asyncio
import ipaddress
import time
from typing import Any


COMMON_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    53: "DNS",
    80: "HTTP",
    443: "HTTPS",
    445: "SMB",
    3389: "RDP",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}


def _validate_local_ip(ip_str: str) -> str:
    """Ensure the target IP is a valid private/link-local/loopback IPv4 address."""
    ip_obj = ipaddress.ip_address(ip_str)
    if ip_obj.version != 4:
        raise ValueError("Only IPv4 addresses are supported.")
    if not (ip_obj.is_private or ip_obj.is_link_local or ip_obj.is_loopback):
        raise ValueError("Port checks are restricted to local/private network addresses.")
    return str(ip_obj)


async def _check_port(ip: str, port: int, service: str, timeout: float = 0.8) -> dict[str, Any] | None:
    try:
        conn = asyncio.open_connection(ip, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return {"port": port, "service": service, "state": "open"}
    except Exception:
        return None


async def scan_common_ports(ip: str, timeout: float = 0.8) -> dict[str, Any]:
    """Run an async TCP connect check on common local service ports."""
    target_ip = _validate_local_ip(ip)
    started = time.perf_counter()

    tasks = [
        _check_port(target_ip, port, service, timeout=timeout)
        for port, service in COMMON_PORTS.items()
    ]
    results = await asyncio.gather(*tasks)
    open_ports = sorted(
        [r for r in results if r is not None],
        key=lambda item: item["port"],
    )

    duration_ms = round((time.perf_counter() - started) * 1000, 1)
    return {
        "ip": target_ip,
        "scanned_ports": len(COMMON_PORTS),
        "open_ports": open_ports,
        "duration_ms": duration_ms,
    }
