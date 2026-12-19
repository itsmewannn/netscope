"""Blue Team defensive anomaly & Gateway MAC integrity (MITM) monitor."""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class SecurityAlert:
    id: str
    type: str  # "MITM_GATEWAY_CHANGE" | "MITM_DUPLICATE_GATEWAY_MAC" | "ARP_CONFLICT" | "NEW_DEVICE"
    severity: str  # "critical" | "warning" | "info"
    title: str
    message: str
    timestamp: str
    ip: str | None = None
    mac: str | None = None
    acknowledged: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class NetworkDefender:
    """Monitors gateway MAC stability, ARP conflicts, and unknown devices."""

    def __init__(self, max_alerts: int = 50) -> None:
        self.baseline_gateway_ip: str | None = None
        self.baseline_gateway_mac: str | None = None
        self.seen_macs: set[str] = set()
        self._initialized: bool = False
        self._alert_seq: int = 0
        self.alerts: deque[SecurityAlert] = deque(maxlen=max_alerts)
        self.mitm_active: bool = False

    def _emit(
        self,
        alert_type: str,
        severity: str,
        title: str,
        message: str,
        ip: str | None = None,
        mac: str | None = None,
    ) -> SecurityAlert:
        self._alert_seq += 1
        alert = SecurityAlert(
            id=f"alert-{self._alert_seq}",
            type=alert_type,
            severity=severity,
            title=title,
            message=message,
            timestamp=_utc_now_iso(),
            ip=ip,
            mac=mac,
        )
        self.alerts.appendleft(alert)
        return alert

    def analyze(
        self,
        devices: list[dict[str, Any]],
        gateway_ip: str | None,
        gateway_mac: str | None,
        trusted_macs: set[str],
    ) -> list[dict[str, Any]]:
        """Analyze the latest scan results and return newly generated alerts."""
        new_alerts: list[SecurityAlert] = []
        norm_gw_mac = gateway_mac.upper() if gateway_mac else None
        mitm_detected_this_scan = False

        # 1. Establish or verify Gateway MAC baseline
        if gateway_ip and norm_gw_mac and norm_gw_mac != "UNKNOWN":
            if self.baseline_gateway_ip != gateway_ip:
                # Network changed (e.g. switched Wi-Fi) -> reset baseline cleanly
                self.baseline_gateway_ip = gateway_ip
                self.baseline_gateway_mac = norm_gw_mac
                self.mitm_active = False
            elif self.baseline_gateway_mac is None:
                self.baseline_gateway_mac = norm_gw_mac
            elif self.baseline_gateway_mac != norm_gw_mac:
                mitm_detected_this_scan = True
                new_alerts.append(
                    self._emit(
                        alert_type="MITM_GATEWAY_CHANGE",
                        severity="critical",
                        title="MITM / ARP SPOOFING DETECTED",
                        message=(
                            f"Gateway ({gateway_ip}) MAC changed from "
                            f"{self.baseline_gateway_mac} to {norm_gw_mac}."
                        ),
                        ip=gateway_ip,
                        mac=norm_gw_mac,
                    )
                )

        # 2. Check if another IP claims the Gateway MAC or duplicate MACs exist
        mac_to_ips: dict[str, list[str]] = {}
        for dev in devices:
            mac = (dev.get("mac") or "").upper()
            ip = dev.get("ip") or ""
            if not mac or mac in ("UNKNOWN", "FF:FF:FF:FF:FF:FF"):
                continue
            mac_to_ips.setdefault(mac, []).append(ip)

            if (
                self.baseline_gateway_mac
                and mac == self.baseline_gateway_mac
                and gateway_ip
                and ip != gateway_ip
            ):
                mitm_detected_this_scan = True
                new_alerts.append(
                    self._emit(
                        alert_type="MITM_DUPLICATE_GATEWAY_MAC",
                        severity="critical",
                        title="MITM / ARP SPOOFING DETECTED",
                        message=(
                            f"Host {ip} is claiming the Gateway MAC address "
                            f"({self.baseline_gateway_mac})."
                        ),
                        ip=ip,
                        mac=mac,
                    )
                )

        for mac, ips in mac_to_ips.items():
            if len(ips) > 1 and mac != self.baseline_gateway_mac:
                new_alerts.append(
                    self._emit(
                        alert_type="ARP_CONFLICT",
                        severity="warning",
                        title="DUPLICATE MAC ADDRESS",
                        message=f"MAC {mac} is shared across multiple IPs: {', '.join(ips)}.",
                        ip=ips[0],
                        mac=mac,
                    )
                )

        # 3. Detect new / unknown MAC addresses joining the network
        current_macs = set()
        for dev in devices:
            mac = (dev.get("mac") or "").upper()
            if not mac or mac == "UNKNOWN":
                continue
            current_macs.add(mac)
            if self._initialized and mac not in self.seen_macs and mac not in trusted_macs:
                if not dev.get("is_local") and not dev.get("is_gateway"):
                    name = dev.get("hostname") or dev.get("vendor") or "Unknown Device"
                    new_alerts.append(
                        self._emit(
                            alert_type="NEW_DEVICE",
                            severity="warning",
                            title="NEW UNKNOWN DEVICE",
                            message=f"{name} ({dev.get('ip')}) joined with MAC {mac}.",
                            ip=dev.get("ip"),
                            mac=mac,
                        )
                    )

        self.seen_macs.update(current_macs)
        self._initialized = True

        if mitm_detected_this_scan:
            self.mitm_active = True

        return [a.to_dict() for a in new_alerts]

    def get_defense_status(self) -> str:
        unacked_critical = any(
            a.severity == "critical" and not a.acknowledged for a in self.alerts
        )
        if self.mitm_active or unacked_critical:
            return "MITM ALERT"
        unacked_warning = any(
            a.severity == "warning" and not a.acknowledged for a in self.alerts
        )
        if unacked_warning:
            return "WARNING"
        return "SECURE"

    def acknowledge_all(self, reset_baseline: bool = False) -> None:
        for alert in self.alerts:
            alert.acknowledged = True
        self.mitm_active = False
        if reset_baseline:
            self.baseline_gateway_mac = None

    def get_alerts(self) -> list[dict[str, Any]]:
        return [a.to_dict() for a in self.alerts]
