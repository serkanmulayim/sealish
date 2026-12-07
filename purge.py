"""`hermes sealish purge`: delete Sealish's data (paired devices, keys, chats) for every profile of this Hermes.

Deliberately careful, because nothing is kept:
- only folders named ``sealish`` directly inside a ``plugin-data`` folder of this Hermes's homes, never through a link;
- refused while any profile still serves Sealish or Sealish still answers on its port;
- shows exactly what will go, then asks twice, each time for a typed phrase; terminal only, no flag skips it.
Hermes's own data (sessions, logs, .env) and Sealish's code are never touched.

It also takes away what was running for Sealish outside these folders, after the same two confirmations:
- an ntfy server that Sealish started and that still runs (found through its pid file, and stopped only when that
  process really is ntfy with the configuration in Sealish's folder);
- the `tailscale serve` entries that lead to Sealish's port and to Sealish's ntfy port on this machine, and no other
  entry. Tailscale may allow that only to an administrator: then the lines to run are printed instead.
"""

import json
import os
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Callable, Optional

FIRST_PHRASE = "purge sealish"  # typed answer to the first question
PROFILE_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")  # Hermes's rule for profile names (skips e.g. .deleted)
HOME_MARKERS = ("config.yaml", ".env", "state.db")  # files that show a folder is a Hermes home
NTFY_FOLDER = "ntfy"  # Sealish's ntfy folder inside the main home's data folder (as notifications/settings.py)
NTFY_PID_FILE = "ntfy.pid"  # the process id of the ntfy server Sealish started
NTFY_CONFIG_FILE = "server.yml"  # its configuration: a process is Sealish's ntfy only when it runs with this file
NTFY_SETTINGS_FILE = "settings.json"  # Sealish's notification settings: ntfy's port and the phones' address
MAC_TAILSCALE = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"  # Tailscale's command line on macOS


def root_from_env(environ: "os._Environ[str] | dict[str, str]") -> Path:
    """The main Hermes home from HERMES_HOME (set by Hermes for every command); refuses when it is missing,
    not a folder, or not a Hermes home. A profile's home (…/profiles/<name>) gives its main home."""
    raw = environ.get("HERMES_HOME", "").strip()
    if not raw:
        raise SystemExit("sealish: HERMES_HOME is not set; run purge as `hermes sealish purge`.")
    home = Path(raw).expanduser()
    root = home.parent.parent if home.parent.name == "profiles" else home
    for folder in (home, root):
        if not folder.is_dir() or folder.is_symlink():
            raise SystemExit(f"sealish: HERMES_HOME points to {folder}, which is not a Hermes home folder.")
        if not any((folder / marker).exists() for marker in HOME_MARKERS):
            raise SystemExit(f"sealish: {folder} does not look like a Hermes home (no {', '.join(HOME_MARKERS)}).")
    return root


def _is_enabled(home: Path) -> bool:
    """True when this home's .env still enables Sealish."""
    try:
        lines = (home / ".env").read_text().splitlines()
    except OSError:
        return False
    for line in lines:
        if line.startswith("SEALISH_ENABLED="):
            return line.split("=", 1)[1].strip().strip('"').lower() in ("1", "true", "yes", "on")
    return False


def homes(root: Path) -> list[tuple[str, Path]]:
    """(profile name, home) for the main home and every profile folder."""
    profiles = root / "profiles"
    found = [("default", root)]
    if profiles.is_dir() and not profiles.is_symlink():
        found += [(p.name, p) for p in sorted(profiles.iterdir())
                  if p.is_dir() and not p.is_symlink() and PROFILE_NAME.fullmatch(p.name)]
    return found


def targets(root: Path) -> list[tuple[str, Path]]:
    """Sealish's data folders that exist: the shared one in the main home and one per profile."""
    return [(name, home / "plugin-data" / "sealish") for name, home in homes(root)
            if (home / "plugin-data" / "sealish").exists() or (home / "plugin-data" / "sealish").is_symlink()]


def check_target(root: Path, path: Path) -> Optional[str]:
    """Why ``path`` must not be deleted, or None when it is safely one of Sealish's own data folders."""
    if path.name != "sealish" or path.parent.name != "plugin-data":
        return f"{path}: not a Sealish data folder"
    if path.is_symlink() or path.parent.is_symlink():
        return f"{path}: is a link; not followed"
    if not path.is_dir():
        return f"{path}: not a folder"
    try:
        path.resolve().relative_to(root.resolve())
    except ValueError:
        return f"{path}: outside this Hermes"
    return None


def blockers(root: Path, listener: Optional[tuple[str, int]]) -> list[str]:
    """Reasons to refuse: a profile still serves Sealish, or Sealish still answers on its port."""
    out = []
    for name, home in homes(root):
        link = home / "plugins" / "sealish"
        if _is_enabled(home) or (name != "default" and link.is_symlink()):
            out.append(f"profile '{name}' still serves Sealish: run `hermes sealish disable"
                       f"{'' if name == 'default' else ' ' + name}`")
    if listener and _answers(*listener):
        out.append(f"Sealish still answers on port {listener[1]}: restart the gateway (`hermes gateway restart`)")
    return out


def _answers(host: str, port: int) -> bool:
    """True when something accepts a connection on host:port."""
    target = "127.0.0.1" if host in ("0.0.0.0", "::", "", "localhost") else host
    try:
        with socket.create_connection((target, port), timeout=0.5):
            return True
    except OSError:
        return False


def _count(db: Path, query: str) -> Optional[int]:
    """One number from a database, opened read-only; None if it can't be read."""
    if not db.is_file():
        return None
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            return int(con.execute(query).fetchone()[0])
        finally:
            con.close()
    except sqlite3.Error:
        return None


def _size(path: Path) -> int:
    """Total size in bytes of the files under ``path`` (links not followed)."""
    total = 0
    for dirpath, _dirs, files in os.walk(path, followlinks=False):
        for f in files:
            try:
                total += (Path(dirpath) / f).lstat().st_size
            except OSError:
                pass
    return total


def describe(name: str, path: Path) -> str:
    """One line for the summary: the folder, its size and what it holds."""
    parts = [f"{_size(path) / 1024:.0f} KB"]
    devices = _count(path / "deployment.db", "SELECT COUNT(*) FROM devices WHERE revoked = 0")
    keks = _count(path / "deployment.db", "SELECT COUNT(*) FROM keks")
    chats = _count(path / "chats.db", "SELECT COUNT(*) FROM conversations")
    if devices is not None:
        parts.append(f"{devices} paired device(s)")
    if keks is not None:
        parts.append(f"{keks} encryption key(s), the master key, the pairing key and the HTTPS certificate")
    if chats is not None:
        parts.append(f"{chats} conversation(s)")
    return f"  {path}  ({name}): " + ", ".join(parts)


def _alive(pid: int) -> bool:
    """True while a process with this id exists."""
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except OSError:
        return True


def stop_ntfy(data: Path) -> bool:
    """Stop the ntfy server that Sealish started from this data folder, if it still runs. Only a process whose
    command line names the configuration file in Sealish's folder is stopped. Returns whether one was stopped."""
    folder = data / NTFY_FOLDER
    try:
        pid = int((folder / NTFY_PID_FILE).read_text().strip())
    except (OSError, ValueError):
        return False
    if pid <= 1 or not _alive(pid):
        return False
    try:
        command = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True,
                                 timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    if str(folder / NTFY_CONFIG_FILE) not in command or "serve" not in command:
        return False
    # Ask it to stop, and end it when it does not within a few seconds.
    for sig, wait in ((signal.SIGTERM, 5.0), (signal.SIGKILL, 2.0)):
        try:
            os.kill(pid, sig)
        except OSError:
            break
        deadline = time.monotonic() + wait
        while _alive(pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        if not _alive(pid):
            break
    return not _alive(pid)


def ntfy_ports(data: Path) -> Optional[tuple[int, int]]:
    """(ntfy's port on this machine, the HTTPS port phones use) from Sealish's notification settings; None when
    there are none or they cannot be read."""
    try:
        saved = json.loads((data / NTFY_FOLDER / NTFY_SETTINGS_FILE).read_text())
        port = int(saved.get("port") or 0)
        after_host = str(saved.get("app_url") or "").split("://", 1)[-1]
        app_port = int(after_host.rsplit(":", 1)[1]) if ":" in after_host else 443
    except (OSError, ValueError, AttributeError, IndexError):
        return None
    return (port, app_port) if 1 <= port <= 65535 and 1 <= app_port <= 65535 else None


def _tailscale() -> str:
    """Path of Tailscale's command line, "" when it is not installed."""
    return shutil.which("tailscale") or (MAC_TAILSCALE if Path(MAC_TAILSCALE).is_file() else "")


def _served(program: str) -> Optional[dict]:
    """What `tailscale serve` offers now (its own JSON); None when it cannot be read."""
    try:
        done = subprocess.run([program, "serve", "status", "--json"], capture_output=True, text=True, timeout=10)
        data = json.loads(done.stdout or "{}") if done.returncode == 0 else None
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return data if isinstance(data, dict) else None


def serve_entries(status: dict, sealish_port: Optional[int], ntfy: Optional[tuple[int, int]]) -> list[list[str]]:
    """The `tailscale serve` arguments that take away the entries made for Sealish: the TCP entry that forwards to
    Sealish's port on this machine, and the HTTPS entry whose only target is Sealish's ntfy port. Other entries, and
    an entry on the same port that leads somewhere else, are not listed."""
    out: list[list[str]] = []
    tcp = status.get("TCP") if isinstance(status.get("TCP"), dict) else {}
    web = status.get("Web") if isinstance(status.get("Web"), dict) else {}
    for port, entry in tcp.items():
        forward = entry.get("TCPForward") if isinstance(entry, dict) else None
        if sealish_port and forward in (f"127.0.0.1:{sealish_port}", f"localhost:{sealish_port}"):
            out.append([f"--tcp={port}", "off"])
    if ntfy:
        ntfy_port, app_port = ntfy
        targets_ = [handler.get("Proxy") for host, site in web.items() if str(host).endswith(f":{app_port}")
                    and isinstance(site, dict) for handler in (site.get("Handlers") or {}).values()
                    if isinstance(handler, dict)]
        if targets_ and all(t in (f"http://127.0.0.1:{ntfy_port}", f"http://localhost:{ntfy_port}") for t in targets_):
            out.append([f"--https={app_port}", "off"])
    return out


def clear_tailscale(sealish_port: Optional[int], ntfy: Optional[tuple[int, int]]) -> list[str]:
    """Take away the `tailscale serve` entries made for Sealish. Returns one line per entry, saying that it is gone
    or, when Tailscale did not allow it, the line an administrator runs. Nothing when there is no such entry."""
    if not sealish_port and not ntfy:
        return []
    program = _tailscale()
    status = _served(program) if program else None
    if not status:
        return []
    lines = []
    for args in serve_entries(status, sealish_port, ntfy):
        try:
            subprocess.run([program, "serve", *args], capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.SubprocessError):
            pass
        # Verify in Tailscale's own answer rather than trusting the call.
        after = _served(program)
        if after is not None and args not in serve_entries(after, sealish_port, ntfy):
            lines.append(f"  took away the Tailscale entry: tailscale serve {' '.join(args)}")
        else:
            lines.append(f"  Tailscale still offers this machine's port; run as an administrator: "
                         f"tailscale serve {' '.join(args)}")
    return lines


def run(environ: "os._Environ[str] | dict[str, str]", listener: Optional[tuple[str, int]], dry_run: bool = False,
        ask: Callable[[str], str] = input, interactive: Optional[bool] = None) -> int:
    """Purge Sealish's data after the checks and two typed confirmations; returns how many folders were deleted.
    HERMES_HOME (in ``environ``) decides which Hermes and is checked before anything else."""
    root = root_from_env(environ)
    found = targets(root)
    if not found:
        print("No Sealish data found; nothing to purge.")
        return 0
    problems = [p for p in (check_target(root, path) for _name, path in found) if p]
    if problems:
        raise SystemExit("sealish: purge refused:\n  " + "\n  ".join(problems))
    reasons = blockers(root, listener)
    if reasons:
        raise SystemExit("sealish: purge refused, Sealish is still in use:\n  " + "\n  ".join(reasons))
    print("This deletes Sealish's data for every profile of this Hermes:")
    for name, path in found:
        print(describe(name, path))
    print("Afterwards every phone must pair again, and the chats Sealish stored are gone; there is no backup.")
    print("An ntfy server that Sealish started is stopped, and the `tailscale serve` entries that lead to Sealish are "
          "taken away.")
    print("Hermes's own sessions, logs and settings, and Sealish's code, are not touched.")
    if dry_run:
        print("Dry run: nothing was deleted.")
        return 0
    if interactive is None:
        interactive = os.isatty(0) and os.isatty(1)
    if not interactive:
        raise SystemExit("sealish: purge asks for confirmation; run it in a terminal.")
    second = f"delete {len(found)} folder{'s' if len(found) != 1 else ''}"
    try:
        if ask(f"Type '{FIRST_PHRASE}' to continue: ").strip() != FIRST_PHRASE:
            print("Cancelled; nothing was deleted.")
            return 0
        if ask(f"This cannot be undone. Type '{second}' to delete: ").strip() != second:
            print("Cancelled; nothing was deleted.")
            return 0
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled; nothing was deleted.")
        return 0
    # What ran for Sealish outside its folders goes first: its ntfy server, then its Tailscale entries.
    shared = root / "plugin-data" / "sealish"
    ports = ntfy_ports(shared)
    if stop_ntfy(shared):
        print("  stopped the ntfy server that Sealish had started")
    for line in clear_tailscale(listener[1] if listener else None, ports):
        print(line)
    deleted, failed = 0, []
    for _name, path in found:
        problem = check_target(root, path)  # checked again right before deleting
        if problem:
            failed.append(problem)
            continue
        try:
            shutil.rmtree(path)
        except OSError as exc:
            failed.append(f"{path}: {exc.strerror or exc}")
        # Verify on disk rather than trusting the call: the folder must really be gone.
        if path.exists() or path.is_symlink():
            if not any(f.startswith(str(path)) for f in failed):
                failed.append(f"{path}: still there after deleting")
        else:
            deleted += 1
            print(f"  deleted {path}")
    if failed:
        raise SystemExit(f"sealish: purged {deleted} of {len(found)} folder(s); not deleted:\n  " + "\n  ".join(failed))
    print(f"Purged {deleted} folder(s); checked: none of them exists any more. "
          "Remove the plugin with `hermes plugins remove sealish` if you haven't.")
    return deleted
