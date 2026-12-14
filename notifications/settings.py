"""Settings of the ntfy notifications: one set for the whole deployment, kept in Sealish's ``ntfy`` folder."""

import json
import re
import secrets
import shutil
import subprocess
from pathlib import Path
from typing import Any, NamedTuple, Optional

from ..store import deployment_dir

FOLDER = "ntfy"  # inside the deployment's Sealish folder: settings, ntfy's configuration, its data and its log
SETTINGS_FILE = "settings.json"  # the settings below
SECRET_FILE = "account"  # the password of Sealish's ntfy account (made by Sealish, mode 600)
STATE_FILE = "state.json"  # what the gateway last knew about the ntfy server, for `hermes sealish status`
ACCOUNT = "sealish"  # Sealish's ntfy account: it may only write the topics below
PREFIX = "sealish-"  # every topic starts with this; the access rules cover exactly this prefix
TOPIC_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789"  # a topic's random part
TOPIC_LEN = 12  # characters of the random part (about 62 bits; a guess is one request to the ntfy server)
CHECK_TOPIC = PREFIX + "open-check"  # the topic of the check that a post without Sealish's account is refused
DEFAULT_PORT = 2586  # where ntfy listens, on 127.0.0.1
DEFAULT_APP_PORT = 8443  # the HTTPS port `tailscale serve` offers ntfy on
GRACE_S = 10.0  # a phone that asks for news within this time after a message shows it itself: no notification
TIMEOUT_S = 10.0  # one request to the ntfy server may take this long
TEST_EVERY_S = 60.0  # a phone may ask for one test notification in this time
EXPERIMENTAL = "experimental"  # said wherever the notifications are named
TOPIC_RE = re.compile(r"^sealish-[a-z0-9]{8,32}\Z")  # a phone's topic
# Phones reach ntfy only through Tailscale: https, a ts.net name, a port. Nothing after it (\Z: not even a line break).
APP_URL_RE = re.compile(r"^https://[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.ts\.net(:[0-9]{1,5})?\Z")
NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.ts\.net\Z")  # a Tailscale name
MAC_TAILSCALE = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"  # Tailscale's command line on macOS
HTTPS_HINT = ("If Tailscale prints a web address, open it and turn on HTTPS certificates; the command then finishes "
              "by itself (if it has stopped, run it again).")
DOCS_URL = "https://github.com/serkanmulayim/sealish/blob/main/docs/chapters/notifications.md"  # every step, for people
INSTALL_HINT = ("Install the ntfy program on this machine (https://docs.ntfy.sh/install/; the steps are in Sealish's "
                "docs/chapters/notifications.md, section 2). Sealish starts it with the gateway.")


class Client(NamedTuple):
    """What a notification says for one kind of app."""

    title: str  # notification title
    text: str  # notification text
    click: str  # the link the ntfy app opens on a tap ("" = none)


# The fixed list of clients. A phone names its client id when it turns its switch on; only an id listed here is
# used, any other gets NEUTRAL. A new client is a new line here.
CLIENTS = {"sealwing": Client("Sealwing", "You have messages in Sealwing", "sealwing://open")}
NEUTRAL = Client("Hermes", "You have new messages", "")  # for a client that is not in the list
PLATFORMS = ("android", "ios")  # what a phone may state; an iPhone needs ntfy's wake-up through ntfy.sh


class Settings(NamedTuple):
    """The deployment's notification settings."""

    enabled: bool  # the notifications are on
    app_url: str  # the ntfy server as phones reach it: https://<Tailscale name>:<port>
    port: int  # where ntfy listens on 127.0.0.1
    program: str  # path of the ntfy program ("" = found on PATH)

    @property
    def url(self) -> str:
        """The ntfy server as Sealish reaches it (the same machine)."""
        return f"http://127.0.0.1:{self.port}"

    @property
    def problem(self) -> str:
        """Why these settings cannot be used ("" = they can)."""
        if not APP_URL_RE.match(self.app_url):
            return "the phones' address must be https://<this machine's Tailscale name>:<port>"
        if not 1 <= self.port <= 65535:
            return "ntfy's port must be 1-65535"
        return ""


def folder() -> Path:
    """Sealish's ntfy folder (created on first use, readable by the owner only)."""
    path = deployment_dir() / FOLDER
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o700)
    return path


def load() -> Settings:
    """The saved settings (off and empty when none are saved or the file cannot be read)."""
    try:
        data = json.loads((folder() / SETTINGS_FILE).read_text())
        return Settings(bool(data.get("enabled", False)), str(data.get("app_url") or ""),
                        int(data.get("port") or DEFAULT_PORT), str(data.get("program") or ""))
    except (OSError, ValueError, TypeError):
        return Settings(False, "", DEFAULT_PORT, "")


def save(enabled: Optional[bool] = None, app_url: Optional[str] = None, port: Optional[int] = None,
         program: Optional[str] = None) -> Settings:
    """Write the settings; a value of None keeps the saved one. Returns what is saved now."""
    old = load()
    new = Settings(old.enabled if enabled is None else enabled, old.app_url if app_url is None else app_url,
                   old.port if port is None else port, old.program if program is None else program)
    path = folder() / SETTINGS_FILE
    path.write_text(json.dumps(new._asdict(), indent=2) + "\n")
    path.chmod(0o600)
    return new


def secret() -> str:
    """The password of Sealish's ntfy account: made once, kept in a file only the owner reads."""
    path = folder() / SECRET_FILE
    try:
        value = path.read_text().strip()
        if len(value) >= 32:
            return value
    except OSError:
        pass
    value = secrets.token_urlsafe(32)
    path.write_text(value + "\n")
    path.chmod(0o600)
    return value


def new_topic() -> str:
    """A new random topic for one phone."""
    return PREFIX + "".join(secrets.choice(TOPIC_CHARS) for _ in range(TOPIC_LEN))


def client_of(client_id: Any) -> tuple[str, Client]:
    """(id, entry) of the fixed list for what a phone named; ("", NEUTRAL) for anything else."""
    return (client_id, CLIENTS[client_id]) if isinstance(client_id, str) and client_id in CLIENTS else ("", NEUTRAL)


def platform_of(value: Any) -> str:
    """The platform a phone stated when it is in the fixed list, else ""."""
    return value if isinstance(value, str) and value in PLATFORMS else ""


def write_state(state: str, problem: str = "", upstream: bool = False) -> None:
    """Note what the gateway knows about the ntfy server ("running", "stopped" or "problem"). Never raises."""
    try:
        path = folder() / STATE_FILE
        path.write_text(json.dumps({"state": state, "problem": problem, "upstream": upstream}) + "\n")
        path.chmod(0o600)
    except OSError:
        pass


def read_state() -> dict[str, Any]:
    """The gateway's last note about the ntfy server ({} when there is none)."""
    try:
        data = json.loads((folder() / STATE_FILE).read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def tailscale_name() -> tuple[str, str]:
    """(this machine's full Tailscale name, "") when Tailscale is connected, else ("", why not). Read only: it asks
    `tailscale status --json` and changes nothing."""
    program = shutil.which("tailscale") or (MAC_TAILSCALE if Path(MAC_TAILSCALE).is_file() else "")
    if not program:
        return "", "Tailscale is not installed on this machine (in a container: it runs on the host)"
    try:
        done = subprocess.run([program, "status", "--json"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return "", "Tailscale did not answer"
    if done.returncode != 0:
        return "", "Tailscale is not running on this machine"
    try:
        data = json.loads(done.stdout)
        state = str(data.get("BackendState") or "")
        name = str((data.get("Self") or {}).get("DNSName") or "").rstrip(".").lower()
    except (ValueError, AttributeError):
        return "", "Tailscale's answer could not be read"
    if state != "Running":
        return "", f"Tailscale is not connected (state: {state or 'unknown'})"
    if not NAME_RE.match(name):
        return "", "Tailscale gave no machine name (is MagicDNS on?)"
    return name, ""


def app_url_for(name: str, app_port: int = DEFAULT_APP_PORT) -> str:
    """The phones' address of ntfy for a Tailscale machine name."""
    return f"https://{name}:{app_port}"


def serve_line(settings: Settings) -> str:
    """The `tailscale serve` line that offers ntfy to the tailnet over HTTPS (run once, by the person)."""
    app_port = settings.app_url.rsplit(":", 1)[1] if settings.app_url.count(":") == 2 else "443"
    return f"tailscale serve --bg --https={app_port} {settings.url}"
