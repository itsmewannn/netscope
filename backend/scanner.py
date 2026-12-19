"""Dual-Mode Local Network Discovery & Multi-Layer Device Fingerprinting."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import platform
import re
import socket
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

try:
    from mac_vendor_lookup import MacLookup
except Exception:
    MacLookup = None  # type: ignore[assignment]

try:
    from zeroconf import ServiceBrowser, ServiceListener, Zeroconf
except Exception:
    ServiceBrowser = None  # type: ignore[assignment]
    ServiceListener = object  # type: ignore[assignment]
    Zeroconf = None  # type: ignore[assignment]

from backend.capabilities import Capabilities


CREATE_NO_WINDOW = 0x08000000 if platform.system() == "Windows" else 0
logger = logging.getLogger(__name__)

MDNS_SERVICES = [
    "_http._tcp.local.",
    "_airplay._tcp.local.",
    "_raop._tcp.local.",
    "_companion-link._tcp.local.",
    "_googlecast._tcp.local.",
    "_smb._tcp.local.",
    "_workstation._tcp.local.",
    "_ipp._tcp.local.",
    "_hap._tcp.local.",
    "_ssh._tcp.local.",
]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_mac(mac: str | None) -> str:
    if not mac:
        return "UNKNOWN"
    cleaned = mac.strip().replace("-", ":").upper()
    if re.fullmatch(r"([0-9A-F]{2}:){5}[0-9A-F]{2}", cleaned):
        return cleaned
    return "UNKNOWN"


def is_randomized_mac(mac: str) -> bool:
    """Check RFC/IEEE locally-administered unicast bit (2nd hex char in 2, 6, A, E)."""
    norm = normalize_mac(mac)
    if norm == "UNKNOWN":
        return False
    return norm[1] in {"2", "6", "A", "E"}


class MDNSResolver(ServiceListener):  # type: ignore[misc]
    """Lightweight background mDNS/Bonjour listener mapping IPv4 -> friendly hostname."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._ip_to_name: dict[str, str] = {}
        self._zc: Any = None
        self._browsers: list[Any] = []

    def start(self) -> None:
        if Zeroconf is None or ServiceBrowser is None:
            return
        try:
            self._zc = Zeroconf()
            for svc in MDNS_SERVICES:
                self._browsers.append(ServiceBrowser(self._zc, svc, self))
        except Exception:
            self._zc = None

    def stop(self) -> None:
        if self._zc is not None:
            try:
                self._zc.close()
            except Exception:
                pass
            self._zc = None
            self._browsers.clear()

    def _record_service(self, zc: Any, service_type: str, name: str) -> None:
        try:
            info = zc.get_service_info(service_type, name, timeout=1500)
            if not info:
                return
            server = (info.server or "").rstrip(".")
            if not server:
                server = name.split("._")[0]
            for addr in info.parsed_addresses():
                try:
                    ip_obj = ipaddress.ip_address(addr)
                    if ip_obj.version == 4:
                        with self._lock:
                            self._ip_to_name[str(ip_obj)] = server
                except ValueError:
                    continue
        except Exception:
            pass

    def add_service(self, zc: Any, type_: str, name: str) -> None:
        self._record_service(zc, type_, name)

    def update_service(self, zc: Any, type_: str, name: str) -> None:
        self._record_service(zc, type_, name)

    def remove_service(self, zc: Any, type_: str, name: str) -> None:
        pass

    def get_name(self, ip: str) -> str | None:
        with self._lock:
            return self._ip_to_name.get(ip)


class DeviceStore:
    """Persists Trusted device state and custom labels in devices.json."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._data: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            self._data = {}
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._data = {normalize_mac(k): v for k, v in raw.items() if isinstance(v, dict)}
        except Exception:
            self._data = {}

    def _save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._data, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def is_trusted(self, mac: str) -> bool:
        with self._lock:
            entry = self._data.get(normalize_mac(mac))
            return bool(entry and entry.get("trusted"))

    def get_label(self, mac: str) -> str | None:
        with self._lock:
            entry = self._data.get(normalize_mac(mac))
            return entry.get("label") if entry else None

    def get_trusted_macs(self) -> set[str]:
        with self._lock:
            return {m for m, v in self._data.items() if v.get("trusted")}

    def set_trust(self, mac: str, trusted: bool, label: str | None = None) -> dict[str, Any]:
        norm = normalize_mac(mac)
        if norm == "UNKNOWN":
            raise ValueError("Cannot persist trust state for UNKNOWN MAC.")
        with self._lock:
            entry = self._data.get(norm, {})
            entry["trusted"] = bool(trusted)
            if label is not None:
                cleaned = label.strip()
                if cleaned:
                    entry["label"] = cleaned
                else:
                    entry.pop("label", None)
            entry["updated_at"] = _utc_now_iso()
            self._data[norm] = entry
            self._save()
            return dict(entry)


class NetworkScanner:
    """Discovers and fingerprints local network hosts in Pro Mode or Light Mode."""

    def __init__(self, capabilities: Capabilities, store_path: Path) -> None:
        self.capabilities = capabilities
        self.store = DeviceStore(store_path)
        self.mdns = MDNSResolver()
        self._oui_lookup: Any = None
        self._oui_cache: dict[str, str] = {}
        self._hostname_cache: dict[str, str] = {}
        self._first_seen: dict[str, str] = {}
        self._dhcp_lock = threading.Lock()
        self._dhcp_hints: dict[str, dict[str, str]] = {}
        self._dhcp_sniffer: Any = None
        self._init_oui()

    def _init_oui(self) -> None:
        if MacLookup is None:
            return
        try:
            self._oui_lookup = MacLookup()
        except Exception:
            self._oui_lookup = None

    def start(self) -> None:
        self.mdns.start()
        if self.capabilities.mode != "pro":
            return
        sniffer: Any = None
        try:
            from scapy.all import AsyncSniffer
            from scapy.config import conf

            if self._dhcp_sniffer is not None and self._dhcp_sniffer.running:
                return
            network_info = self.detect_network_info()
            local_ip = network_info.get("local_ip")
            interface_name = network_info.get("interface")
            iface = next(
                (
                    device
                    for device in conf.ifaces.values()
                    if local_ip and getattr(device, "ip", None) == local_ip
                ),
                None,
            )
            if iface is None and interface_name:
                iface = next(
                    (
                        device
                        for device in conf.ifaces.values()
                        if interface_name
                        in {
                            getattr(device, "name", None),
                            getattr(device, "description", None),
                        }
                    ),
                    None,
                )
            if iface is None:
                raise RuntimeError(
                    f"Could not match active interface {interface_name!r} "
                    f"({local_ip!r}) to a Scapy interface."
                )
            sniffer = AsyncSniffer(
                iface=iface,
                filter="udp and (port 67 or 68)",
                prn=self._record_dhcp_packet,
                store=False,
            )
            sniffer.start()
            self._dhcp_sniffer = sniffer
        except Exception:
            logger.warning("Could not start passive DHCP capture.", exc_info=True)
            if sniffer is not None:
                try:
                    if sniffer.running:
                        sniffer.stop()
                except Exception:
                    logger.debug("Could not stop partially started DHCP capture.", exc_info=True)
            self._dhcp_sniffer = None

    def stop(self) -> None:
        if self._dhcp_sniffer is not None:
            sniffer = self._dhcp_sniffer
            self._dhcp_sniffer = None
            try:
                if sniffer.running:
                    sniffer.stop()
            except Exception:
                logger.warning("Could not stop passive DHCP capture.", exc_info=True)
        self.mdns.stop()

    def _record_dhcp_packet(self, packet: Any) -> None:
        try:
            bootp = packet.getlayer("BOOTP")
            dhcp = packet.getlayer("DHCP")
            if bootp is None or dhcp is None or bootp.op != 1:
                return

            options: dict[str, Any] = {}
            message_type: Any = None
            for option in dhcp.options:
                if not isinstance(option, tuple) or len(option) < 2:
                    continue
                name = (
                    option[0].decode("ascii", errors="ignore")
                    if isinstance(option[0], bytes)
                    else str(option[0])
                )
                value = option[1]
                if name.lower() == "message-type":
                    message_type = value
                elif name.lower() in {"hostname", "vendor_class_id"}:
                    options[name.lower()] = value

            if isinstance(message_type, bytes):
                message_type = message_type[0] if message_type else None
            if isinstance(message_type, str):
                message_type = message_type.lower()
            if message_type not in (1, 3, "discover", "request"):
                return

            chaddr = bootp.chaddr
            if isinstance(chaddr, bytes):
                client_mac = normalize_mac(":".join(f"{octet:02X}" for octet in chaddr[:6]))
            else:
                client_mac = normalize_mac(str(chaddr))
            if client_mac in {"UNKNOWN", "00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"}:
                ethernet = packet.getlayer("Ether")
                client_mac = normalize_mac(ethernet.src if ethernet is not None else None)
            if client_mac in {"UNKNOWN", "00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"}:
                return

            hint: dict[str, str] = {}
            for key, value in options.items():
                if isinstance(value, bytes):
                    value = value.decode("utf-8", errors="replace")
                cleaned = str(value).strip().strip("\x00")
                if cleaned:
                    hint[key] = cleaned
            if hint:
                with self._dhcp_lock:
                    self._dhcp_hints.setdefault(client_mac, {}).update(hint)
                details = " ".join(f"{key}={value!r}" for key, value in hint.items())
                print(f"[DHCP] {client_mac} {details}", flush=True)
        except Exception:
            logger.debug("Ignoring malformed DHCP packet.", exc_info=True)

    def _get_dhcp_hint(self, mac: str) -> dict[str, str]:
        with self._dhcp_lock:
            return dict(self._dhcp_hints.get(normalize_mac(mac), {}))

    def lookup_vendor(self, mac: str) -> tuple[str, bool]:
        """Return (vendor_label, is_randomized)."""
        norm = normalize_mac(mac)
        if norm == "UNKNOWN":
            return ("Unknown Vendor", False)
        if is_randomized_mac(norm):
            return ("Randomized MAC (Mobile)", True)
        if norm in self._oui_cache:
            return (self._oui_cache[norm], False)

        vendor = "Unknown Vendor"
        if self._oui_lookup is not None:
            try:
                vendor = self._oui_lookup.lookup(norm)
            except Exception:
                vendor = "Unknown Vendor"
        self._oui_cache[norm] = vendor
        return (vendor, False)

    def _get_default_gateway_ip(self) -> str | None:
        """Detect default IPv4 gateway via Windows routing table or Scapy."""
        if self.capabilities.mode == "pro":
            try:
                from scapy.config import conf

                _, _, gw = conf.route.route("0.0.0.0")
                if gw and gw != "0.0.0.0":
                    return gw
            except Exception:
                pass

        try:
            out = subprocess.check_output(
                ["route", "print", "0.0.0.0"],
                text=True,
                encoding="utf-8",
                errors="ignore",
                creationflags=CREATE_NO_WINDOW,
                timeout=4,
            )
            # Match: 0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.15     25
            candidates: list[tuple[int, str]] = []
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    gw_ip = parts[2]
                    try:
                        ipaddress.ip_address(gw_ip)
                        metric = int(parts[4]) if parts[4].isdigit() else 999
                        candidates.append((metric, gw_ip))
                    except ValueError:
                        continue
            if candidates:
                candidates.sort(key=lambda item: item[0])
                return candidates[0][1]
        except Exception:
            pass
        return None

    def _get_outbound_local_ip(self, target_ip: str | None = None) -> str | None:
        probe = target_ip or "8.8.8.8"
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect((probe, 80))
            return sock.getsockname()[0]
        except Exception:
            return None
        finally:
            sock.close()

    def _parse_windows_arp_table(self, local_ip: str | None = None) -> dict[str, str]:
        """Parse `arp -a` output into {ip: MAC}."""
        result: dict[str, str] = {}
        try:
            out = subprocess.check_output(
                ["arp", "-a"],
                text=True,
                encoding="utf-8",
                errors="ignore",
                creationflags=CREATE_NO_WINDOW,
                timeout=5,
            )
        except Exception:
            return result

        current_iface_ip: str | None = None
        for line in out.splitlines():
            iface_match = re.search(r"Interface:\s+([\d.]+)", line, re.IGNORECASE)
            if iface_match:
                current_iface_ip = iface_match.group(1)
                continue
            if local_ip and current_iface_ip and current_iface_ip != local_ip:
                continue
            entry_match = re.match(
                r"^\s*([\d.]+)\s+([0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2})\s+(\w+)",
                line,
            )
            if entry_match:
                ip_str, mac_str, _kind = entry_match.groups()
                norm = normalize_mac(mac_str)
                if norm in ("FF:FF:FF:FF:FF:FF", "UNKNOWN"):
                    continue
                # Skip multicast / broadcast ranges
                try:
                    ip_obj = ipaddress.ip_address(ip_str)
                    if ip_obj.is_multicast or ip_obj.is_loopback or ip_str.endswith(".255"):
                        continue
                except ValueError:
                    continue
                result[ip_str] = norm
        return result

    def detect_network_info(self) -> dict[str, Any]:
        """Detect active network interface, local IP, MAC, /24 subnet, and Gateway."""
        gateway_ip = self._get_default_gateway_ip()
        local_ip = self._get_outbound_local_ip(gateway_ip)
        interface_name = "Unknown"
        local_mac = "UNKNOWN"
        is_wifi = False

        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()

        for iface, iface_addrs in addrs.items():
            if iface in stats and not stats[iface].isup:
                continue
            ipv4 = None
            mac = None
            for addr in iface_addrs:
                if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                    ipv4 = addr.address
                elif addr.family == psutil.AF_LINK:
                    mac = normalize_mac(addr.address)
            if ipv4 and (local_ip is None or ipv4 == local_ip):
                interface_name = iface
                local_ip = ipv4
                local_mac = mac or "UNKNOWN"
                lower_name = iface.lower()
                is_wifi = any(k in lower_name for k in ("wi-fi", "wifi", "wireless", "wlan"))
                break

        subnet = None
        if local_ip:
            net = ipaddress.ip_network(f"{local_ip}/24", strict=False)
            subnet = str(net)

        arp_map = self._parse_windows_arp_table(local_ip)
        gateway_mac = arp_map.get(gateway_ip, "UNKNOWN") if gateway_ip else "UNKNOWN"

        return {
            "interface": interface_name,
            "local_ip": local_ip,
            "local_mac": local_mac,
            "subnet": subnet,
            "gateway_ip": gateway_ip,
            "gateway_mac": gateway_mac,
            "is_wifi": is_wifi,
        }

    def _scapy_arp_scan(self, subnet: str) -> dict[str, str]:
        """Run L2 ARP broadcast sweep using Scapy (Pro Mode)."""
        discovered: dict[str, str] = {}
        try:
            from scapy.all import ARP, Ether, srp

            packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)
            answered, _ = srp(packet, timeout=2.0, retry=1, verbose=False)
            for _sent, received in answered:
                ip_str = received.psrc
                mac_str = normalize_mac(received.hwsrc)
                if mac_str != "UNKNOWN":
                    discovered[ip_str] = mac_str
        except Exception:
            pass
        return discovered

    async def _light_ping_sweep(self, subnet: str, local_ip: str | None) -> dict[str, str]:
        """Parallel async ping sweep + Windows `arp -a` parsing (Light Mode)."""
        net = ipaddress.ip_network(subnet, strict=False)
        sem = asyncio.Semaphore(48)

        async def _ping_one(ip_str: str) -> None:
            async with sem:
                try:
                    proc = await asyncio.create_subprocess_exec(
                        "ping",
                        "-n",
                        "1",
                        "-w",
                        "220",
                        ip_str,
                        stdout=asyncio.subprocess.DEVNULL,
                        stderr=asyncio.subprocess.DEVNULL,
                        creationflags=CREATE_NO_WINDOW,
                    )
                    await asyncio.wait_for(proc.communicate(), timeout=1.2)
                except Exception:
                    pass

        hosts = [str(host) for host in net.hosts()]
        await asyncio.gather(*(_ping_one(ip) for ip in hosts))
        return await asyncio.to_thread(self._parse_windows_arp_table, local_ip)

    async def _resolve_hostname(self, ip: str, is_local: bool = False) -> str:
        if is_local:
            return socket.gethostname()
        mdns_name = self.mdns.get_name(ip)
        if mdns_name:
            self._hostname_cache[ip] = mdns_name
            return mdns_name
        if ip in self._hostname_cache:
            return self._hostname_cache[ip]

        def _rdns() -> str:
            try:
                host, _, _ = socket.gethostbyaddr(ip)
                return host
            except Exception:
                return ""

        try:
            resolved = await asyncio.wait_for(asyncio.to_thread(_rdns), timeout=0.6)
            if resolved:
                self._hostname_cache[ip] = resolved
                return resolved
        except Exception:
            pass
        return ""

    async def scan(self) -> dict[str, Any]:
        """Execute a full network discovery scan and return normalized results."""
        net_info = await asyncio.to_thread(self.detect_network_info)
        subnet = net_info.get("subnet")
        local_ip = net_info.get("local_ip")
        local_mac = net_info.get("local_mac", "UNKNOWN")
        gateway_ip = net_info.get("gateway_ip")

        raw_hosts: dict[str, str] = {}
        if subnet:
            if self.capabilities.mode == "pro":
                scapy_hosts = await asyncio.to_thread(self._scapy_arp_scan, subnet)
                arp_hosts = await asyncio.to_thread(self._parse_windows_arp_table, local_ip)
                raw_hosts.update(arp_hosts)
                raw_hosts.update(scapy_hosts)
            else:
                raw_hosts = await self._light_ping_sweep(subnet, local_ip)

        # Ensure local host is always represented
        if local_ip:
            raw_hosts[local_ip] = local_mac

        # Update gateway MAC from latest scan if discovered
        if gateway_ip and gateway_ip in raw_hosts and raw_hosts[gateway_ip] != "UNKNOWN":
            net_info["gateway_mac"] = raw_hosts[gateway_ip]
        elif gateway_ip and net_info.get("gateway_mac") != "UNKNOWN":
            raw_hosts[gateway_ip] = net_info["gateway_mac"]

        # Filter to active /24 subnet to avoid stale cross-subnet ARP entries
        if subnet:
            active_net = ipaddress.ip_network(subnet, strict=False)
            filtered: dict[str, str] = {}
            for ip_str, mac_str in raw_hosts.items():
                try:
                    if ipaddress.ip_address(ip_str) in active_net or ip_str == gateway_ip:
                        filtered[ip_str] = mac_str
                except ValueError:
                    continue
            raw_hosts = filtered

        now_iso = _utc_now_iso()
        ips_sorted = sorted(raw_hosts.keys(), key=lambda x: tuple(int(p) for p in x.split(".")))

        # Resolve hostnames concurrently
        hostname_tasks = [
            self._resolve_hostname(ip, is_local=(ip == local_ip)) for ip in ips_sorted
        ]
        hostnames = await asyncio.gather(*hostname_tasks)

        devices: list[dict[str, Any]] = []
        for ip, hostname in zip(ips_sorted, hostnames):
            mac = raw_hosts[ip]
            vendor, randomized = self.lookup_vendor(mac)
            is_local = ip == local_ip
            is_gateway = ip == gateway_ip
            trusted = is_local or is_gateway or self.store.is_trusted(mac)
            custom_label = self.store.get_label(mac)
            dhcp_hint = self._get_dhcp_hint(mac)
            dhcp_hostname = dhcp_hint.get("hostname", "")
            if (
                not custom_label
                and dhcp_hostname
                and (
                    not hostname
                    or hostname.lower() == "mobile device"
                    or re.fullmatch(r"Host (?:X|\d+)", hostname, re.IGNORECASE)
                )
            ):
                hostname = dhcp_hostname

            vendor_class_id = dhcp_hint.get("vendor_class_id", "")
            if vendor_class_id and (vendor == "Unknown Vendor" or randomized):
                vendor = vendor_class_id

            if mac != "UNKNOWN" and mac not in self._first_seen:
                self._first_seen[mac] = now_iso

            display_name = custom_label or hostname
            if not display_name:
                if is_gateway:
                    display_name = "Default Gateway"
                elif is_local:
                    display_name = socket.gethostname()
                elif randomized:
                    display_name = "Mobile Device"
                else:
                    display_name = vendor if vendor != "Unknown Vendor" else f"Host {ip.split('.')[-1]}"

            devices.append(
                {
                    "ip": ip,
                    "mac": mac,
                    "hostname": hostname or "",
                    "display_name": display_name,
                    "custom_label": custom_label or "",
                    "vendor": vendor,
                    "is_randomized_mac": randomized,
                    "is_local": is_local,
                    "is_gateway": is_gateway,
                    "trusted": trusted,
                    "status": "Trusted" if trusted else "Unknown",
                    "first_seen": self._first_seen.get(mac, now_iso),
                    "last_seen": now_iso,
                }
            )

        # AP Isolation auto-detector: only local host + gateway visible (0 peers)
        peer_count = sum(
            1 for d in devices if not d["is_local"] and not d["is_gateway"]
        )
        ap_isolation_likely = bool(
            net_info.get("gateway_ip")
            and peer_count == 0
            and len(devices) <= 2
            and net_info.get("is_wifi")
        )

        return {
            "network": net_info,
            "devices": devices,
            "peer_count": peer_count,
            "ap_isolation_likely": ap_isolation_likely,
            "scanned_at": now_iso,
        }
