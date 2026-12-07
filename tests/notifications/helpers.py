"""Helpers of the notification tests: the plugin's modules, a free port, what a topic holds, small stand-in servers."""

import asyncio
import json
import socket
import stat
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import import_module
from pathlib import Path
from typing import Optional

import httpx

APP_URL = "https://my-hermes.example.ts.net:8443"  # the phones' address of ntfy in these tests


def module(manager, name: str):
    """A module of the loaded plugin, e.g. ``notifications.settings`` (the copy Hermes loaded)."""
    package = manager._cli_commands["sealish"]["handler_fn"].__module__.rsplit(".", 1)[0]
    return import_module(f"{package}.{name}")


def free_port() -> int:
    """A port nothing listens on right now."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def turn_on(manager, program: str, port: Optional[int] = None):
    """Save notification settings as `hermes sealish ntfy on` would on a Tailscale machine; returns them."""
    cfg = module(manager, "notifications.settings")
    return cfg.save(enabled=True, app_url=APP_URL, port=port or free_port(), program=program)


async def ready(adapter, timeout: float = 20.0) -> None:
    """Wait until the gateway's ntfy server runs and passed its checks."""
    notifier = adapter._hub.notifier
    for _ in range(int(timeout / 0.05)):
        if notifier.ready:
            return
        assert not (notifier.server and notifier.server.problem), notifier.server.problem
        await asyncio.sleep(0.05)
    raise AssertionError("ntfy did not get ready in time")


async def messages(url: str, topic: str, auth: Optional[tuple[str, str]] = None) -> list[dict]:
    """What the ntfy server holds for a topic, read the way a phone's ntfy app reads it (no account)."""
    async with httpx.AsyncClient(timeout=10) as http:
        answer = await http.get(f"{url}/{topic}/json", params={"poll": "1", "since": "all"}, auth=auth)
    assert answer.status_code == 200, (answer.status_code, answer.text)
    return [json.loads(line) for line in answer.text.splitlines() if line.strip()]


async def status(url: str, method: str, path: str, auth: Optional[tuple[str, str]] = None, **kwargs) -> int:
    """HTTP status of one request to the ntfy server."""
    async with httpx.AsyncClient(timeout=10) as http:
        return (await http.request(method, f"{url}{path}", auth=auth, **kwargs)).status_code


def script(path: Path, body: str) -> str:
    """An executable shell script (a stand-in for a program on this machine); returns its path."""
    path.write_text("#!/bin/sh\n" + body + "\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


class Recorder:
    """A small HTTP server on a free port (its own thread) that records every request and answers ``status``."""

    def __init__(self, status: int = 200) -> None:
        self.status = status  # what it answers
        self.requests: list[tuple[str, str, dict, bytes]] = []  # (method, path, headers, body) of each request
        recorder = self

        class Handler(BaseHTTPRequestHandler):
            """Records one request."""

            def _take(self) -> None:
                """Record the request and answer."""
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                recorder.requests.append((self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, body))
                self.send_response(recorder.status)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            do_GET = do_POST = do_PUT = _take

            def log_message(self, *args) -> None:
                """No request log in the test output."""

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]  # where it listens
        self.url = f"http://127.0.0.1:{self.port}"  # its address
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self) -> None:
        """Stop the server."""
        self._server.shutdown()
        self._server.server_close()
