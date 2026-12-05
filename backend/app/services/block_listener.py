"""Catches attempts to open a blocked website.

The hosts file sends blocked names to 127.0.0.1. This listener waits on 127.0.0.1 ports 80 and
443, reads which name the browser asked for (the HTTP Host header, or the TLS 'server name' in
the first HTTPS packet), records the attempt as an alert, and answers HTTP with a short
"Blocked by Threatifier" page. HTTPS cannot show our page without a certificate, so the browser
shows a connection error there, which is still a block.

It only listens on 127.0.0.1 (this computer) and only answers the browser that connected to it.
If a port is already used by another program, that port is skipped and the status says so.
"""

from __future__ import annotations

import logging
import os
import socket
import struct
import threading
from typing import Any

from app.db import SessionLocal
from app.services import blocklist

logger = logging.getLogger(__name__)

PORTS = (80, 443)
BLOCK_PAGE = (
    "<!doctype html><meta charset=utf-8><title>Blocked</title>"
    "<body style='font-family:sans-serif;background:#111;color:#eee;text-align:center;padding:4em'>"
    "<h1 style='color:#EF1D26'>Blocked by Threatifier</h1>"
    "<p>{site} is on your blocklist. This attempt was recorded.</p></body>"
)


def host_from_http(data: bytes) -> str | None:
    """The name in 'Host: evil.com:80' of a plain HTTP request."""
    for line in data.split(b"\r\n")[1:]:
        if not line:
            break
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"host":
            return value.strip().decode("ascii", "replace").split(":")[0].lower() or None
    return None


def sni_from_tls(data: bytes) -> str | None:
    """The server name (SNI) in a TLS ClientHello, or None. Reads only, never answers TLS."""
    try:
        if len(data) < 5 or data[0] != 0x16:  # 0x16 = TLS handshake record
            return None
        pos = 5
        if data[pos] != 0x01:  # ClientHello
            return None
        pos += 4 + 2 + 32  # handshake header, client version, random
        pos += 1 + data[pos]  # session id
        pos += 2 + struct.unpack(">H", data[pos:pos + 2])[0]  # cipher suites
        pos += 1 + data[pos]  # compression methods
        end = pos + 2 + struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 2
        while pos + 4 <= end:
            ext_type, ext_len = struct.unpack(">HH", data[pos:pos + 4])
            pos += 4
            if ext_type == 0:  # server_name
                name_len = struct.unpack(">H", data[pos + 3:pos + 5])[0]
                return data[pos + 5:pos + 5 + name_len].decode("ascii", "replace").lower()
            pos += ext_len
    except (IndexError, struct.error):
        return None
    return None


class BlockListener:
    def __init__(self) -> None:
        self._threads: list[threading.Thread] = []
        self._sockets: list[socket.socket] = []
        self._stop = threading.Event()
        self.ports_open: list[int] = []
        self.errors: dict[int, str] = {}
        self.attempts = 0

    def enabled(self) -> bool:
        return os.environ.get("THREATIFIER_BLOCK_LISTENER", "1") != "0"

    def start(self) -> None:
        if not self.enabled() or self._threads:
            return
        self._stop.clear()
        for port in PORTS:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.bind(("127.0.0.1", port))
                sock.listen(20)
                sock.settimeout(1.0)
            except OSError as exc:
                self.errors[port] = f"port {port} is used by another program ({exc.strerror or exc})"
                continue
            self._sockets.append(sock)
            self.ports_open.append(port)
            thread = threading.Thread(target=self._serve, args=(sock, port), daemon=True, name=f"block-{port}")
            thread.start()
            self._threads.append(thread)

    def stop(self) -> None:
        self._stop.set()
        for sock in self._sockets:
            sock.close()
        self._sockets.clear()
        self._threads.clear()
        self.ports_open.clear()

    def _serve(self, sock: socket.socket, port: int) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = sock.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                return  # socket closed by stop()
            threading.Thread(target=self._handle, args=(conn, port), daemon=True).start()

    def _handle(self, conn: socket.socket, port: int) -> None:
        with conn:
            conn.settimeout(3.0)
            try:
                data = conn.recv(4096)
            except OSError:
                return
            name = sni_from_tls(data) if port == 443 else host_from_http(data)
            site = blocklist.match_site(name) if name else None
            if site:
                self.attempts += 1
                try:
                    with SessionLocal() as session:
                        blocklist.record_attempt(session, "site", site, via="browser blocked by the hosts file",
                                                 detail=f"Address asked for: {name}.")
                except Exception:  # noqa: BLE001 - an alert failure must not crash the listener
                    logger.exception("Could not record a blocked-site attempt")
            if port == 80:
                body = BLOCK_PAGE.format(site=site or name or "This site").encode()
                header = (f"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\n"
                          f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()
                try:
                    conn.sendall(header + body)
                except OSError:
                    pass

    def status(self) -> dict[str, Any]:
        return {"enabled": self.enabled(), "ports_open": list(self.ports_open),
                "errors": dict(self.errors), "attempts_seen": self.attempts}


listener = BlockListener()
