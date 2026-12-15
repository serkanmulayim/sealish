"""When a notification is posted, and to which phones; the work behind the notification routes of the API.

One ``Notifier`` belongs to the gateway's hub. Every phone that turned its notifications on has its own topic
(deployment database, table ``notify_topics``); the topics are read each time, so a revoke made by the command line
takes effect at the next post.

Rules:
- A message from any served profile is posted to a phone's topic unless that phone asked that profile for news
  within the grace time after the message (it is connected and shows the message itself).
- One notification per phone until that phone asks for news again.
- A phone is told nothing of a profile it is not assigned (``profiles`` of its topic row; None: every profile).
- Hermes's restart notices send none (the adapter does not report them here).
"""

import asyncio
import base64
import logging
import time
from typing import Any, Optional

from . import settings as cfg
from .ntfy_server import NtfyServer

logger = logging.getLogger(__name__)


def headers(client: cfg.Client, password: str) -> dict[str, str]:
    """The headers of a notification: the client's fixed title and tap link, and Sealish's account."""
    out = {"Title": client.title, "Content-Type": "text/plain; charset=utf-8",
           "Authorization": "Basic " + base64.b64encode(f"{cfg.ACCOUNT}:{password}".encode()).decode()}
    if client.click:
        out["Click"] = client.click
    return out


async def publish(url: str, topic: str, client_id: str, password: str) -> tuple[bool, str]:
    """Post the fixed notification of a client to one topic: (True, "") or (False, why not). Never raises."""
    if not cfg.TOPIC_RE.match(topic):  # only topics Sealish made
        return False, "not a topic of Sealish"
    client = cfg.client_of(client_id)[1]
    try:
        import aiohttp  # comes with Hermes's [messaging] extra, like Sealish's server
        timeout = aiohttp.ClientTimeout(total=cfg.TIMEOUT_S)
        async with aiohttp.ClientSession(timeout=timeout) as session:  # trust_env is off: no proxy from the environment
            async with session.post(f"{url}/{topic}", data=client.text.encode(), headers=headers(client, password),
                                    allow_redirects=False) as response:
                if response.status == 200:
                    return True, ""
                return False, f"the ntfy server answered {response.status}"
    except Exception as exc:  # unreachable, refused, timed out: chats are not affected
        return False, f"the ntfy server did not answer ({type(exc).__name__})"


def reaches(row: dict[str, Any], profile: str) -> bool:
    """Whether the phone of a topic row is assigned a profile: it has every profile, or this one is in its list."""
    profiles = row.get("profiles")
    return profiles is None or profile in profiles


async def post_all(devices: Any, profile: Optional[str] = None) -> tuple[int, int, str]:
    """Post to every phone's topic at once (`hermes send`, cron and the test command run outside the gateway and
    cannot see which phone is connected): (phones, posted, the last problem). Never raises. ``profile``: the
    profile the message is in; phones that are not assigned it are left out (None, the test command: every phone)."""
    settings = cfg.load()
    if not settings.enabled or settings.problem:
        return 0, 0, ""
    try:
        rows = [row for row in devices.notify_topics() if profile is None or reaches(row, profile)]
        password = cfg.secret()
    except Exception as exc:
        return 0, 0, f"{type(exc).__name__}: {exc}"
    posted, problem = 0, ""
    for row in rows:
        sent, why = await publish(settings.url, row["topic"], row["client"], password)
        posted += sent
        problem = why or problem
    return len(rows), posted, problem


class Notifier:
    """The gateway's notifications: the ntfy server, who is connected, who was notified."""

    def __init__(self, devices: Any) -> None:
        self.devices = devices  # the deployment database (devices and their topics)
        self.settings = cfg.load()  # read once: a change needs a gateway restart
        self.server: Optional[NtfyServer] = None  # the ntfy server while the notifications are on
        self.grace = cfg.GRACE_S  # how long a phone has to ask for news before a notification is sent
        self.test_every = cfg.TEST_EVERY_S  # a phone may ask for one test notification in this time
        self._asked: dict[tuple[str, str], float] = {}  # (device id, profile) → when it last asked for news
        self._notified: set[str] = set()  # devices that got a notification and have not asked for news since
        self._waiting: dict[str, asyncio.Task] = {}  # profile → the notification waiting for its grace time
        self._tested: dict[str, float] = {}  # device id → when it last asked for a test notification
        self._starting: Optional[asyncio.Task] = None  # the start of the ntfy server (not waited for by the gateway)
        self._closed = False  # the gateway stops: nothing is posted any more

    @property
    def on(self) -> bool:
        """Whether this deployment has the notifications turned on with usable settings (what apps are told)."""
        return self.settings.enabled and not self.settings.problem

    @property
    def ready(self) -> bool:
        """Whether a notification can be posted now."""
        return self.server is not None and self.server.ready and not self._closed

    def start(self) -> None:
        """Start the ntfy server in the background: the gateway does not wait for it, and no failure reaches it."""
        if not self.settings.enabled:
            cfg.write_state("stopped")
            return
        if self.settings.problem:
            cfg.write_state("problem", self.settings.problem)
            logger.error("[sealish] notifications are off: %s", self.settings.problem)
            return
        self.server = NtfyServer(self.settings)
        self._starting = asyncio.get_running_loop().create_task(self.server.start(self._iphones()))

    async def stop(self) -> None:
        """Stop posting and stop the ntfy server. Never raises."""
        self._closed = True
        for task in [self._starting, *self._waiting.values()]:
            if task:
                task.cancel()
        self._waiting.clear()
        if self._starting:
            await asyncio.gather(self._starting, return_exceptions=True)
        if self.server:
            await self.server.stop()

    def _iphones(self) -> bool:
        """Whether an iPhone has its notifications on (ntfy then needs the wake-up through ntfy.sh)."""
        try:
            return any(row["platform"] == "ios" for row in self.devices.notify_topics())
        except Exception:
            return False

    # -- called by the profiles' APIs --------------------------------------------------------

    def asked(self, device_id: str, profile: str) -> None:
        """A phone asked a profile for news: it shows them itself, and may be notified again later."""
        self._asked[(device_id, profile)] = time.monotonic()
        self._notified.discard(device_id)

    def unseen(self, profile: str) -> None:
        """Hermes wrote a message in a profile: after the grace time, notify the phones that did not ask for it.
        Callers pass nothing from the message in: the notification is the client's fixed text."""
        if not self.on or self._closed:
            return
        waiting = self._waiting.get(profile)
        if waiting:
            waiting.cancel()  # the grace time starts again with every message
        self._waiting[profile] = asyncio.get_running_loop().create_task(self._later(profile, time.monotonic()))

    async def _later(self, profile: str, since: float) -> None:
        """Wait the grace time, then post to every phone that did not ask this profile for news meanwhile."""
        await asyncio.sleep(self.grace)
        try:
            if not self.ready:
                return
            rows = self.devices.notify_topics()
            await self.server.set_upstream(any(row["platform"] == "ios" for row in rows))  # e.g. after a revoke
            if not self.ready:
                return
            password = cfg.secret()
            for row in rows:
                device_id = row["device_id"]
                if not reaches(row, profile):  # read now: an assignment made in the terminal counts at once
                    continue
                if device_id in self._notified or self._asked.get((device_id, profile), 0.0) >= since:
                    continue
                self._notified.add(device_id)
                sent, problem = await publish(self.server.url, row["topic"], row["client"], password)
                if not sent:
                    self._notified.discard(device_id)
                    logger.warning("[sealish] notification for device %s not sent: %s", device_id[:8], problem)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # never into the gateway
            logger.warning("[sealish] notifications: %s: %s", type(exc).__name__, exc)

    # -- the API routes (the hub checked the signature) --------------------------------------

    def details(self, row: dict[str, Any]) -> dict[str, str]:
        """What a phone's ntfy app subscribes to: the server's address for phones and this phone's topic."""
        return {"url": self.settings.app_url, "topic": row["topic"]}

    async def turn_on(self, device_id: str, client: Any, platform: Any) -> Optional[dict[str, str]]:
        """A phone turns its notifications on: it gets its topic (a new one the first time); None when the
        deployment has them off. Only values of Sealish's fixed lists are kept from what the phone states."""
        if not self.on:
            return None
        row = self.devices.notify_topic(device_id)
        topic = row["topic"] if row else cfg.new_topic()
        row = self.devices.set_notify_topic(device_id, topic, cfg.client_of(client)[0], cfg.platform_of(platform))
        await self._settle_upstream()
        return self.details(row)

    async def turn_off(self, device_id: str) -> None:
        """A phone turns its notifications off: its topic is forgotten and nothing is posted to it any more."""
        self.devices.drop_notify_topic(device_id)
        self._notified.discard(device_id)
        await self._settle_upstream()

    async def _settle_upstream(self) -> None:
        """Turn ntfy's wake-up for iPhones on or off to match the phones that have notifications on."""
        if self.server and self.server.ready:
            await self.server.set_upstream(self._iphones())

    async def test(self, device_id: str) -> tuple[int, bool, str]:
        """Post the normal notification to one phone's own topic now: (HTTP status, sent, why not)."""
        row = self.devices.notify_topic(device_id) if self.on else None
        if row is None:
            return 409, False, "Notifications are off for this phone."
        now = time.monotonic()
        if now - self._tested.get(device_id, -self.test_every) < self.test_every:
            return 429, False, "One test notification per minute."
        self._tested[device_id] = now
        if not self.ready:
            problem = self.server.problem if self.server else self.settings.problem
            return 200, False, problem or "the ntfy server is not running yet"
        sent, problem = await publish(self.server.url, row["topic"], row["client"], cfg.secret())
        return 200, sent, problem
