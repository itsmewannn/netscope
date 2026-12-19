"""NetScope Desktop Wrapper — FastAPI + Uvicorn + pywebview + pystray."""

from __future__ import annotations

import argparse
import os
import socket
import sys
import threading
import time
import urllib.request

import pystray
import uvicorn
import webview
from PIL import Image, ImageDraw

from backend.server import app as fastapi_app


DEFAULT_PORT = 8010
APP_TITLE = "NetScope — Network Radar"


def find_free_port(preferred: int = DEFAULT_PORT) -> int:
    """Return preferred port if free, otherwise ask the OS for an available port."""
    for port in (preferred, 0):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return s.getsockname()[1]
            except OSError:
                continue
    return preferred


def create_tray_icon_image() -> Image.Image:
    """Generate a crisp 64x64 tactical radar tray icon using Pillow."""
    size = 64
    img = Image.new("RGBA", (size, size), (9, 11, 14, 255))
    draw = ImageDraw.Draw(img)

    # Outer & inner radar rings
    draw.ellipse((4, 4, 60, 60), outline=(0, 229, 160, 255), width=3)
    draw.ellipse((16, 16, 48, 48), outline=(0, 229, 160, 140), width=2)
    # Crosshair
    draw.line((32, 6, 32, 58), fill=(0, 229, 160, 90), width=1)
    draw.line((6, 32, 58, 32), fill=(0, 229, 160, 90), width=1)
    # Sweep beam & center node
    draw.line((32, 32, 52, 14), fill=(0, 229, 160, 255), width=3)
    draw.ellipse((27, 27, 37, 37), fill=(0, 229, 160, 255))
    return img


def wait_for_server(port: int, timeout: float = 10.0) -> bool:
    url = f"http://127.0.0.1:{port}/api/health"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.15)
    return False


class NetScopeDesktop:
    def __init__(self, port: int) -> None:
        self.port = port
        self.url = f"http://127.0.0.1:{port}"
        self.server: uvicorn.Server | None = None
        self.server_thread: threading.Thread | None = None
        self.window: webview.Window | None = None
        self.tray: pystray.Icon | None = None
        self._quitting = False

    def start_backend(self) -> None:
        config = uvicorn.Config(
            fastapi_app,
            host="127.0.0.1",
            port=self.port,
            log_level="warning",
            access_log=False,
        )
        self.server = uvicorn.Server(config)
        self.server_thread = threading.Thread(target=self.server.run, daemon=True)
        self.server_thread.start()

    def stop_backend(self) -> None:
        if self.server is not None:
            self.server.should_exit = True

    def _tray_open(self, _icon: pystray.Icon, _item: pystray.MenuItem) -> None:
        if self.window is not None:
            try:
                self.window.show()
                self.window.restore()
            except Exception:
                pass

    def _tray_scan(self, _icon: pystray.Icon, _item: pystray.MenuItem) -> None:
        def _do() -> None:
            try:
                req = urllib.request.Request(f"{self.url}/api/scan", method="POST")
                urllib.request.urlopen(req, timeout=5)
            except Exception:
                pass

        threading.Thread(target=_do, daemon=True).start()

    def _tray_quit(self, _icon: pystray.Icon, _item: pystray.MenuItem) -> None:
        self.shutdown()

    def shutdown(self) -> None:
        if self._quitting:
            return
        self._quitting = True
        self.stop_backend()
        if self.tray is not None:
            try:
                self.tray.stop()
            except Exception:
                pass
        if self.window is not None:
            try:
                self.window.destroy()
            except Exception:
                pass

    def start_tray(self) -> None:
        menu = pystray.Menu(
            pystray.MenuItem("Open Radar", self._tray_open, default=True),
            pystray.MenuItem("Scan Now", self._tray_scan),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Quit NetScope", self._tray_quit),
        )
        self.tray = pystray.Icon(
            "NetScope",
            create_tray_icon_image(),
            APP_TITLE,
            menu,
        )
        threading.Thread(target=self.tray.run, daemon=True).start()

    def run(self, headless: bool = False) -> None:
        self.start_backend()
        if not wait_for_server(self.port):
            print(f"NetScope failed to start backend on port {self.port}.", file=sys.stderr)
            sys.exit(1)

        if headless:
            print(f"NetScope backend running at {self.url} (headless mode). Press Ctrl+C to stop.")
            try:
                while self.server_thread and self.server_thread.is_alive():
                    time.sleep(0.5)
            except KeyboardInterrupt:
                self.stop_backend()
            return

        self.start_tray()
        self.window = webview.create_window(
            title=APP_TITLE,
            url=self.url,
            width=1320,
            height=820,
            min_size=(980, 640),
            background_color="#090B0E",
        )
        self.window.events.closed += self.shutdown
        webview.start(debug=False)
        self.shutdown()


def main() -> None:
    parser = argparse.ArgumentParser(description="NetScope — Local Network Radar")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Preferred local port (default: 8010)")
    parser.add_argument("--headless", action="store_true", help="Run backend server without desktop window")
    args = parser.parse_args()

    # Ensure working directory is project root for relative paths
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    port = find_free_port(args.port)
    desktop = NetScopeDesktop(port=port)
    desktop.run(headless=args.headless)


if __name__ == "__main__":
    main()
