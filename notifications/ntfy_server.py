"""The ntfy server as a child process of the gateway: found, configured, started, checked, restarted, stopped.

Sealish does not install the ntfy program and never uses administrator rights: it starts the program the person
installed, as the user that owns Hermes, with a configuration and data files in Sealish's own ``ntfy`` folder, listening
on 127.0.0.1 only. Every problem ends in ``problem`` (shown by `hermes sealish status`) and a line in the gateway log;
nothing here raises into the gateway.
"""

import asyncio
import json
import logging
import os
import shutil
import signal
import socket
import subprocess
import time
from pathlib import Path
from typing import Optional

from . import settings as cfg

logger = logging.getLogger(__name__)

CONFIG_FILE = "server.yml"  # ntfy's configuration, written by Sealish at every start
PID_FILE = "ntfy.pid"  # the running ntfy's process id, to find one a crashed gateway left behind
LOG_FILE = "ntfy.log"  # ntfy's own output (replaced at every start)
START_S = 15.0  # ntfy has this long to answer its health check after a start
STOP_S = 5.0  # ntfy has this long to end after being asked to
RESTARTS = (3, 600.0)  # at most 3 restarts of a stopped ntfy within 600 s; after that it stays down
CACHE = "12h"  # how long ntfy keeps a notification for a phone that was offline
UPSTREAM = "https://ntfy.sh"  # where ntfy sends the wake-up request for iPhones (message id and topic hash only)


def find_program(configured: str = "") -> tuple[str, str]:
    """(path of an ntfy program that can run a server, "") or ("", why not)."""
    path = configured or shutil.which("ntfy") or ""
    if not path or not Path(path).is_file():
        return "", ("the ntfy program is not installed" if not configured else f"no ntfy program at {configured}")
    try:
        done = subprocess.run([path, "serve", "--help"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        return "", f"the ntfy program at {path} does not run ({type(exc).__name__})"
    if done.returncode != 0 or "ntfy serve" not in done.stdout + done.stderr:
        return "", (f"the ntfy program at {path} has no server in it (some builds, e.g. Homebrew's on macOS, only "
                    "send and subscribe)")
    return path, ""


def config_text(folder: Path, settings: cfg.Settings, upstream: bool) -> str:
    """ntfy's configuration: this machine only, nobody without a rule, files in Sealish's folder."""
    def quoted(value: object) -> str:
        """A YAML string (a JSON string is one)."""
        return json.dumps(str(value))

    lines = [
        "# Written by Sealish at every start of the gateway; changes made here are lost.",
        f"base-url: {quoted(settings.app_url)}",
        f"listen-http: {quoted(f'127.0.0.1:{settings.port}')}",
        f"auth-file: {quoted(folder / 'user.db')}",
        'auth-default-access: "deny-all"',  # nobody reads or writes without a rule
        f"cache-file: {quoted(folder / 'cache.db')}",  # kept in a file: a restart of ntfy loses no notification
        f"cache-duration: {quoted(CACHE)}",
        "enable-signup: false",
        "enable-login: false",
        'web-root: "disable"',  # no web app
        # Phones come through `tailscale serve`: with this, ntfy's request limits count per phone when the proxy
        # names it. Nobody is exempt from the limits: they are what makes guessing a topic slow.
        "behind-proxy: true",
    ]
    if upstream:
        lines.append(f"upstream-base-url: {quoted(UPSTREAM)}")
    return "\n".join(lines) + "\n"


def port_free(port: int) -> bool:
    """Whether nothing listens on 127.0.0.1:port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def _alive(pid: int) -> bool:
    """Whether a process with this id exists."""
    try:
        os.kill(pid, 0)
    except (OSError, ValueError):
        return False
    return True


def stop_leftover(folder: Path) -> bool:
    """Stop an ntfy that an earlier gateway of this deployment left running (found through its pid file, and only
    when that process really is ntfy with this folder's configuration). Returns whether one was stopped."""
    pid_file = folder / PID_FILE
    try:
        pid = int(pid_file.read_text().strip())
    except (OSError, ValueError):
        return False
    stopped = False
    if pid > 1 and _alive(pid):
        try:
            command = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True,
                                     timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            command = ""
        if str(folder / CONFIG_FILE) in command and "serve" in command:
            for sig, wait in ((signal.SIGTERM, STOP_S), (signal.SIGKILL, 2.0)):
                try:
                    os.kill(pid, sig)
                except OSError:
                    break
                deadline = time.monotonic() + wait
                while _alive(pid) and time.monotonic() < deadline:
                    time.sleep(0.05)
                if not _alive(pid):
                    break
            stopped = True
    try:
        pid_file.unlink()
    except OSError:
        pass
    return stopped


class NtfyServer:
    """One ntfy server, run by the gateway for as long as it runs."""

    def __init__(self, settings: cfg.Settings, folder: Optional[Path] = None) -> None:
        self.settings = settings  # the deployment's notification settings
        self.folder = folder or cfg.folder()  # where the configuration, the data and the log are
        self.upstream = False  # the wake-up through ntfy.sh is in the running configuration (iPhones)
        self.problem = ""  # why ntfy is not usable ("" = it runs, or was not started yet)
        self.ready = False  # ntfy runs, is configured and passed its checks
        self._process: Optional[asyncio.subprocess.Process] = None  # the running ntfy
        self._watch: Optional[asyncio.Task] = None  # restarts ntfy when it stops by itself
        self._stopping = False  # stop() was called: a stopped ntfy is not started again
        self._restarts: list[float] = []  # times of recent restarts
        self._lock = asyncio.Lock()  # one start, stop or restart at a time

    @property
    def url(self) -> str:
        """The ntfy server as Sealish reaches it."""
        return self.settings.url

    async def start(self, upstream: bool = False) -> bool:
        """Start ntfy and make it usable; returns whether it is. Never raises."""
        async with self._lock:
            self._stopping = False
            return await self._start(upstream)

    async def _start(self, upstream: bool) -> bool:
        """The start itself (caller holds the lock)."""
        self.ready = False
        try:
            problem = await self._bring_up(upstream)
        except asyncio.CancelledError:
            await self._end_process()
            raise
        except Exception as exc:  # nothing here may reach the gateway
            problem = f"ntfy could not be started ({type(exc).__name__}: {exc})"
        if problem:
            await self._end_process()
            self.problem = problem
            cfg.write_state("problem", problem)
            logger.error("[sealish] notifications are off: %s", problem)
            return False
        self.problem, self.ready, self.upstream = "", True, upstream
        cfg.write_state("running", upstream=upstream)
        logger.info("[sealish] ntfy runs on %s for notifications (experimental)%s", self.url,
                    ", with the wake-up for iPhones through ntfy.sh" if upstream else "")
        self._watch = asyncio.get_running_loop().create_task(self._watch_process(self._process))
        return True

    async def _bring_up(self, upstream: bool) -> str:
        """Find, configure, start, set up and check ntfy; returns "" or what went wrong."""
        if os.name != "posix":
            return "notifications are not supported on this system"
        if self.settings.problem:
            return self.settings.problem
        program, problem = await asyncio.to_thread(find_program, self.settings.program)
        if problem:
            return problem + ". " + cfg.INSTALL_HINT
        if await asyncio.to_thread(stop_leftover, self.folder):
            logger.warning("[sealish] stopped an ntfy server that an earlier gateway left running")
        if not port_free(self.settings.port):
            return (f"port {self.settings.port} on this machine is in use by another program (ntfy's port; another "
                    f"one can be set in {self.folder / cfg.SETTINGS_FILE})")
        config = self.folder / CONFIG_FILE
        config.write_text(config_text(self.folder, self.settings, upstream))
        config.chmod(0o600)
        with open(self.folder / LOG_FILE, "wb") as log:
            self._process = await asyncio.create_subprocess_exec(
                program, "serve", "--config", str(config), stdin=asyncio.subprocess.DEVNULL, stdout=log,
                stderr=asyncio.subprocess.STDOUT, start_new_session=True, umask=0o077)  # its files: owner only
        (self.folder / PID_FILE).write_text(str(self._process.pid))
        if not await self._healthy():
            return "ntfy did not start: " + self._log_tail()
        # The account and the two rules (repeating them changes nothing): Sealish writes its topics, anyone reads them.
        password = cfg.secret()
        for env, args in (({"NTFY_PASSWORD": password}, ("user", "--config", str(config), "add", "--ignore-exists", cfg.ACCOUNT)),
                          ({"NTFY_PASSWORD": password}, ("user", "--config", str(config), "change-pass", cfg.ACCOUNT)),
                          ({}, ("access", "--config", str(config), cfg.ACCOUNT, cfg.PREFIX + "*", "write-only")),
                          ({}, ("access", "--config", str(config), "everyone", cfg.PREFIX + "*", "read-only"))):
            problem = await self._run(program, args, env)
            if problem:
                return f"ntfy's access rules could not be set (`ntfy {args[0]}`: {problem})"
        return await self.check_closed()

    async def _run(self, program: str, args: tuple[str, ...], env: dict[str, str]) -> str:
        """Run one ntfy command; returns "" or its error output."""
        process = await asyncio.create_subprocess_exec(
            program, *args, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT, env={**os.environ, **env})
        try:
            out, _ = await asyncio.wait_for(process.communicate(), timeout=cfg.TIMEOUT_S)
        except asyncio.TimeoutError:
            process.kill()
            return "it did not finish"
        return "" if process.returncode == 0 else out.decode(errors="replace").strip()[-300:]

    async def _healthy(self) -> bool:
        """Wait until ntfy answers its health check; False when it stops or takes too long."""
        import aiohttp  # comes with Hermes's [messaging] extra, like Sealish's own server
        deadline = time.monotonic() + START_S
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=2)) as session:
            while time.monotonic() < deadline:
                if self._process is None or self._process.returncode is not None:
                    return False
                try:
                    async with session.get(f"{self.url}/v1/health", allow_redirects=False) as response:
                        if response.status == 200:
                            return True
                except Exception:  # not listening yet
                    pass
                await asyncio.sleep(0.1)
        return False

    async def check_closed(self) -> str:
        """Check that ntfy refuses a post without Sealish's account; returns "" or why the server cannot be used."""
        import aiohttp
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=cfg.TIMEOUT_S)) as session:
                async with session.post(f"{self.url}/{cfg.CHECK_TOPIC}", data=b"check",
                                        allow_redirects=False) as response:
                    if response.status in (401, 403):
                        return ""
                    return (f"the ntfy server accepts posts without Sealish's account (it answered {response.status}): "
                            "anyone who reaches it could send notifications, so Sealish does not use it")
        except Exception as exc:
            return f"the ntfy server did not answer the access check ({type(exc).__name__})"

    def _log_tail(self) -> str:
        """The last lines ntfy wrote, in one line."""
        try:
            lines = (self.folder / LOG_FILE).read_text(errors="replace").strip().splitlines()[-3:]
        except OSError:
            lines = []
        return " | ".join(lines)[-400:] or "it wrote nothing"

    async def _watch_process(self, process: Optional[asyncio.subprocess.Process]) -> None:
        """Wait for ntfy to end; start it again unless Sealish stopped it or it keeps stopping."""
        if process is None:
            return
        await process.wait()
        if self._stopping or process is not self._process:
            return
        async with self._lock:
            if self._stopping or process is not self._process:
                return
            self.ready = False
            now = time.monotonic()
            self._restarts = [t for t in self._restarts if now - t < RESTARTS[1]] + [now]
            if len(self._restarts) > RESTARTS[0]:
                self.problem = f"ntfy stopped {len(self._restarts)} times in a short time and was not started again"
                cfg.write_state("problem", self.problem)
                logger.error("[sealish] notifications are off: %s (%s)", self.problem, self._log_tail())
                return
            logger.warning("[sealish] ntfy stopped by itself (%s); starting it again", self._log_tail())
            await asyncio.sleep(0.5)
            self._watch = None
            await self._start(self.upstream)

    async def set_upstream(self, wanted: bool) -> None:
        """Turn the wake-up for iPhones on or off: ntfy starts again with the changed configuration."""
        if wanted == self.upstream or not self.ready:
            return
        async with self._lock:
            if wanted == self.upstream or not self.ready or self._stopping:
                return
            logger.info("[sealish] restarting ntfy %s the wake-up for iPhones", "with" if wanted else "without")
            await self._end_process()
            await self._start(wanted)

    async def _end_process(self) -> None:
        """End the running ntfy and its watcher (caller holds the lock or is the only user)."""
        process, self._process = self._process, None
        watch, self._watch = self._watch, None
        self.ready = False
        if watch and watch is not asyncio.current_task():
            watch.cancel()
        if process and process.returncode is None:
            try:
                process.terminate()
                await asyncio.wait_for(process.wait(), timeout=STOP_S)
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()
            except ProcessLookupError:
                pass
        try:
            (self.folder / PID_FILE).unlink()
        except OSError:
            pass

    async def stop(self) -> None:
        """Stop ntfy for good (the gateway stops). Never raises."""
        self._stopping = True
        try:
            async with self._lock:
                await self._end_process()
        except Exception as exc:
            logger.warning("[sealish] ntfy did not stop cleanly: %s", exc)
        cfg.write_state("stopped")
