import random
import threading

try:
    from scapy.all import (
        ARP,
        Ether,
        IPv6,
        ICMPv6ND_RA,
        ICMPv6NDOptSrcLLAddr,
        conf,
        get_if_hwaddr,
        sendp,
    )
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False

BLACKHOLE_MAC = "00:de:ad:be:ef:00"


class QuarantineManager:
    MAX_TARGETS = 15

    def __init__(self, iface=None):
        self.iface = iface
        self._lock = threading.Lock()
        self._active = {}

    def _get_iface(self, iface=None):
        return iface or self.iface or conf.iface

    def start(
        self,
        target_ip: str,
        target_mac: str,
        gateway_ip: str,
        gateway_mac: str,
        mode: str = "standard",
        ipv6_ra: bool = False,
        iface=None,
    ):
        if not SCAPY_AVAILABLE:
            return {"ok": False, "error": "Scapy tidak tersedia (Light Mode)"}

        with self._lock:
            if target_ip in self._active:
                return {"ok": True, "status": "already_isolated"}
            if len(self._active) >= self.MAX_TARGETS:
                return {"ok": False, "error": f"Maksimal {self.MAX_TARGETS} target bersamaan"}

            stop_event = threading.Event()
            active_iface = self._get_iface(iface)
            info = {
                "target_ip": target_ip,
                "target_mac": target_mac,
                "gateway_ip": gateway_ip,
                "gateway_mac": gateway_mac,
                "mode": mode if mode in ("standard", "stealth") else "standard",
                "ipv6_ra": bool(ipv6_ra),
                "iface": active_iface,
            }

            t = threading.Thread(
                target=self._spoof_loop,
                args=(info, stop_event),
                daemon=True,
            )
            self._active[target_ip] = {
                "stop_event": stop_event,
                "thread": t,
                "info": info,
            }
            t.start()

        return {"ok": True, "status": "isolated", "mode": info["mode"], "ipv6_ra": info["ipv6_ra"]}

    def _spoof_loop(self, info: dict, stop_event: threading.Event):
        iface = info["iface"]
        target_ip = info["target_ip"]
        target_mac = info["target_mac"]
        gateway_ip = info["gateway_ip"]
        gateway_mac = info["gateway_mac"]
        mode = info["mode"]
        ipv6_ra = info["ipv6_ra"]

        try:
            own_mac = get_if_hwaddr(iface)
        except Exception:
            own_mac = None

        arp_to_target = Ether(dst=target_mac) / ARP(
            op=2,
            pdst=target_ip,
            hwdst=target_mac,
            psrc=gateway_ip,
            hwsrc=BLACKHOLE_MAC,
        )
        arp_to_gateway = Ether(dst=gateway_mac) / ARP(
            op=2,
            pdst=gateway_ip,
            hwdst=gateway_mac,
            psrc=target_ip,
            hwsrc=BLACKHOLE_MAC,
        )

        ra_pkt = None
        if ipv6_ra and own_mac:
            ra_pkt = (
                Ether(dst="33:33:00:00:00:01")
                / IPv6(dst="ff02::1")
                / ICMPv6ND_RA(routerlifetime=1800)
                / ICMPv6NDOptSrcLLAddr(lladdr=own_mac)
            )

        while not stop_event.is_set():
            try:
                sendp(arp_to_target, iface=iface, verbose=False)
                sendp(arp_to_gateway, iface=iface, verbose=False)
                if ra_pkt is not None:
                    sendp(ra_pkt, iface=iface, verbose=False)
            except Exception as e:
                print(f"[QUARANTINE] Error sending packet to {target_ip}: {e}")

            delay = 2.5 + random.uniform(0.2, 0.6) if mode == "stealth" else 0.15
            stop_event.wait(delay)

    def stop(self, target_ip: str):
        with self._lock:
            entry = self._active.pop(target_ip, None)

        if not entry:
            return {"ok": True, "status": "not_isolated"}

        entry["stop_event"].set()
        entry["thread"].join(timeout=3.0)

        self._send_restore_packets(entry["info"])
        return {"ok": True, "status": "restored"}

    def _send_restore_packets(self, info: dict):
        if not SCAPY_AVAILABLE:
            return

        iface = info["iface"]
        try:
            restore_target = Ether(dst=info["target_mac"]) / ARP(
                op=2,
                pdst=info["target_ip"],
                hwdst=info["target_mac"],
                psrc=info["gateway_ip"],
                hwsrc=info["gateway_mac"],
            )
            restore_gateway = Ether(dst=info["gateway_mac"]) / ARP(
                op=2,
                pdst=info["gateway_ip"],
                hwdst=info["gateway_mac"],
                psrc=info["target_ip"],
                hwsrc=info["target_mac"],
            )
            sendp(restore_target, count=3, iface=iface, verbose=False)
            sendp(restore_gateway, count=3, iface=iface, verbose=False)

            if info.get("ipv6_ra"):
                own_mac = get_if_hwaddr(iface)
                clear_ra = (
                    Ether(dst="33:33:00:00:00:01")
                    / IPv6(dst="ff02::1")
                    / ICMPv6ND_RA(routerlifetime=0)
                    / ICMPv6NDOptSrcLLAddr(lladdr=own_mac)
                )
                sendp(clear_ra, count=3, iface=iface, verbose=False)
        except Exception as e:
            print(f"[QUARANTINE] Error restoring {info['target_ip']}: {e}")

    def stop_all(self):
        with self._lock:
            ips = list(self._active.keys())
        for ip in ips:
            self.stop(ip)

    def get_active(self):
        with self._lock:
            return list(self._active.keys())


quarantine_manager = QuarantineManager()