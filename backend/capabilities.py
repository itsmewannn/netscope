"""Runtime capability detection for NetScope Dual-Mode Engine."""

from __future__ import annotations

import ctypes
import os
import platform
from dataclasses import asdict, dataclass


NPCAP_DOWNLOAD_URL = "https://npcap.com/#download"


@dataclass
class Capabilities:
    is_admin: bool
    has_npcap: bool
    has_scapy: bool
    mode: str  # "pro" or "light"
    reason: str
    npcap_download_url: str = NPCAP_DOWNLOAD_URL

    def to_dict(self) -> dict:
        return asdict(self)


def is_admin() -> bool:
    """Return True if the current process has Administrator / root privileges."""
    if platform.system() != "Windows":
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def check_npcap() -> bool:
    """Check whether Npcap (or compatible WinPcap DLL) is installed on Windows."""
    if platform.system() != "Windows":
        return True
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    candidates = [
        os.path.join(system_root, "System32", "Npcap", "wpcap.dll"),
        os.path.join(system_root, "System32", "wpcap.dll"),
    ]
    return any(os.path.isfile(path) for path in candidates)


def check_scapy_usable() -> bool:
    """Verify scapy can be imported and initialized without crashing."""
    try:
        import scapy.all  # noqa: F401
        from scapy.config import conf

        # On Windows, verify pcap interface list can be queried if available
        if platform.system() == "Windows":
            _ = conf.ifaces
        return True
    except Exception:
        return False


def detect_capabilities() -> Capabilities:
    """Determine whether NetScope runs in Pro Mode (Admin + Npcap) or Light Mode."""
    admin = is_admin()
    npcap = check_npcap()
    scapy_ok = check_scapy_usable()

    if admin and npcap and scapy_ok:
        return Capabilities(
            is_admin=True,
            has_npcap=True,
            has_scapy=True,
            mode="pro",
            reason="Administrator privileges and Npcap detected. Running full Scapy L2 ARP discovery & integrity monitoring.",
        )

    missing = []
    if not admin:
        missing.append("Administrator privileges")
    if not npcap:
        missing.append("Npcap packet capture driver")
    if not scapy_ok:
        missing.append("Scapy runtime")

    reason = (
        f"Missing {', '.join(missing)}. "
        "Running in Light Mode (async ping sweep + Windows ARP table parsing)."
    )
    return Capabilities(
        is_admin=admin,
        has_npcap=npcap,
        has_scapy=scapy_ok,
        mode="light",
        reason=reason,
    )
