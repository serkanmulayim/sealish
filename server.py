"""Sealish's HTTP API for apps (message bodies, titles and files encrypted between the app and Sealish).

One listener per Hermes gateway (the ``Hub``), shared by every profile that enables Sealish: the first profile's
adapter opens the port, the others join it. Devices pair once per deployment; each profile keeps its own
conversations in its own Hermes home and is reached under ``/v1/p/<profile>/``. Only chat functions exist.
Serves HTTPS only, with its own certificate that apps pin through the pairing QR. Binds to 127.0.0.1 by
default. Spec: docs/chapters/api.md and docs/chapters/encryption-and-pairing-protocol.md.
"""

import secrets
import asyncio
import hmac
import json
import logging
import re
import sys
import time
import types
from pathlib import Path
from collections import deque
from typing import Any, Awaitable, Callable, Optional

from aiohttp import web
from cryptography.hazmat.primitives.asymmetric import ec

from . import crypto
from .notifications.notifier import Notifier
from .openapi import ROUTES
from .store import Store, TITLE_LEN, clean_device_type, clean_name, ecc_only_allowed, load_passphrase

logger = logging.getLogger(__name__)

PROTOCOL_VERSION = 1  # newest protocol this Sealish speaks; bumped on incompatible wire changes
PROTOCOL_MIN = 1  # oldest protocol an app may still use
PROTOCOL_DEPRECATED: tuple[int, ...] = ()  # still served, but apps should update (they show a notice)
PROTOCOL_HEADER = "X-SSMP-Protocol"  # the protocol an app speaks, sent on every call
DEVICE_HEADER = "X-SSMP-Device"  # signed calls: the device id from pairing
TIME_HEADER = "X-SSMP-Time"  # signed calls: Unix time in seconds when the app sent it
NONCE_HEADER = "X-SSMP-Nonce"  # signed calls: a random value used once
SIGNATURE_HEADER = "X-SSMP-Signature"  # ECDSA signature of a request (by the app) or of an answer (by Sealish)
PQ_SIGNATURE_HEADER = "X-SSMP-Signature-PQ"  # post-quantum devices: the ML-DSA-87 signature next to the ECDSA one
TOKEN_HEADER = "X-SSMP-Token"  # unsigned calls, when Sealish has a passphrase: the token of that one call
MAC_HEADER = "X-SSMP-Mac"  # signed calls and their answers: the HMAC under the device's request key
SSMP_HEADERS = (PROTOCOL_HEADER, DEVICE_HEADER, TIME_HEADER, NONCE_HEADER, SIGNATURE_HEADER, PQ_SIGNATURE_HEADER,
                TOKEN_HEADER, MAC_HEADER)  # every header a check reads
UNSIGNED_PATHS = tuple(r.path for r in ROUTES if not r.signed)  # the only requests without signing
# Interface between the shared hub and each profile's plugin copy. 3: the hub's device has ``profiles``, and a
# profile's waiting sync ends when the profile is taken from the device (an older copy would go on answering it).
HUB_VERSION = 3
# Answer to a P-256-only pairing request when the setup setting refuses such phones (error code pq_required).
PQ_REQUIRED = ("This Hermes accepts only phones with post-quantum cryptography (PQC). This phone or app version does "
               "not support it: PQC needs Android 17 or newer, or iOS 26 or newer, and the newest app.")
SYNC_RECHECK_S = 2.0  # a waiting sync re-reads the store this often: picks up messages written by `hermes send`
HUB_MODULE = "_sealish_hub"  # sys.modules key: each profile has its own copy of this plugin, the hub is shared
MAX_BODY_BYTES = 256 * 1024  # request body limit for JSON calls
MAX_FILE_BYTES = 25 * 1024 * 1024  # largest file an app may upload (plain size)
# Largest encrypted upload: the plain limit plus IV and tag of every 64 KB chunk.
MAX_BLOB_BYTES = MAX_FILE_BYTES + (MAX_FILE_BYTES // crypto.CHUNK_BYTES + 1) * (crypto.IV_BYTES + crypto.TAG_BYTES)
# Most bytes of uploads that wait for the first message of their conversation. Such an upload belongs to no
# conversation yet, so deleting a conversation never removes it; an hour later it is deleted.
MAX_WAITING_UPLOAD_BYTES = 4 * MAX_BLOB_BYTES
MAX_TEXT_CHARS = 100_000  # longest message an app may send
PROFILE_NAME_MAX = 40  # longest profile name an app may set
# Characters a profile name from an app may not have. The name is saved in the profile's .env, where Hermes reads
# ${NAME} as a variable and these characters start a reference, a quote, a comment or an assignment.
PROFILE_NAME_REFUSED = "$`\\\"'#="
PAGE_DEFAULT, PAGE_MAX = 50, 200  # items per page for conversation and message lists
MAX_WAIT_S = 600  # longest sync long-poll (apps in the background wait minutes, answered at once on news)
CURSOR_MAX = 2 ** 62  # largest sync cursor taken: the database refuses a number above 2^63
TYPING_TTL_S = 8.0  # a typing signal is shown this long unless renewed
PAIR_LIMIT = (10, 60.0)  # at most 10 pairing attempts per 60 s, from anywhere
# At most 10 wrong passphrase tokens per 60 s, from anywhere. Each wrong token is one guess of the passphrase. While
# 10 are counted, every token is answered 429 without being compared, the right one too: an answer that told
# right from wrong would let the guessing go on at any rate.
TOKEN_LIMIT = (10, 60.0)
# At most 10 wrong MACs of one device per 60 s, counted only when the device's signatures are valid. A device that
# is behind a passphrase change holds the salt, so each wrong MAC of it can be one guess of the passphrase. While
# 10 are counted, every call of that device is answered 429 without being compared, the right MAC too.
MAC_LIMIT = (10, 60.0)
# Client-chosen message, conversation and file ids. Checked with fullmatch: "$" with match() would also accept
# an id that ends in a line break.
ID_RE = re.compile(r"[A-Za-z0-9_-]{8,64}")
# A request nonce: base64url, 16-64 characters. No other character, so a nonce cannot carry the "|" that separates
# the parts of the signed strings.
NONCE_RE = re.compile(r"[A-Za-z0-9_-]{16,64}")
# A request's time: 1-12 ASCII digits. str.isdigit() also accepts digits that int() refuses (such as "²"), and
# int() refuses a number of several thousand digits.
TIME_RE = re.compile(r"[0-9]{1,12}")

def _plugin_version() -> str:
    """Sealish's version from plugin.yaml (shown to apps in /v1/health)."""
    try:
        text = (Path(__file__).resolve().parent / "plugin.yaml").read_text()
        return next(line.split(":", 1)[1].strip() for line in text.splitlines() if line.startswith("version:"))
    except (OSError, StopIteration):
        return ""


SEALISH_VERSION = _plugin_version()  # e.g. "0.1.0"

# Request key for the authenticated device. A plain string on purpose: every profile loads its own copy of this
# module, and the hub (from one copy) hands requests to profile APIs from other copies; an AppKey object would
# differ per copy.
DEVICE_KEY = "sealish.device"
BODY_KEY = "sealish.body"  # request key: the body bytes the signature check read (handlers use these)


class ProfileApi:
    """The chat API of one Hermes profile: its store, its long-polls and its typing state."""

    def __init__(self, profile: str, store: Store, name: str, on_message: Callable[[dict[str, Any]], Awaitable[None]],
                 commands: Callable[[], list[dict[str, str]]],
                 on_card: Callable[[str, str], Awaitable[tuple[int, str]]],
                 on_deleted: Callable[[str], Awaitable[bool]], voice: bool = False,
                 on_rename: Optional[Callable[[str], Awaitable[None]]] = None,
                 on_remove: Optional[Callable[[], Awaitable[bool]]] = None) -> None:
        self.profile = profile  # profile id used in URLs ("default" for the main profile)
        self.store = store  # this profile's database
        self.name = name  # shown in the app
        self.voice = voice  # the app may offer voice messages (SEALISH_VOICE on, Hermes's speech-to-text not off)
        self._on_message = on_message  # hands a new user message to the adapter (runs in the profile's scope)
        self._commands = commands  # slash commands for the app's autocomplete
        self._on_card = on_card  # answers a card: (message id, value) → (HTTP status, error text or "")
        self._on_deleted = on_deleted  # deletes Hermes's sessions of a deleted chat; False = busy, retried later
        self._on_rename = on_rename  # saves a new profile name in the profile's settings
        self._on_remove = on_remove  # stops serving this profile and saves that; False = it is the last profile
        self._changed = asyncio.Event()  # set whenever new sync events exist
        self._typing: dict[str, float] = {}  # conversation id → typing shown until (epoch s)
        self.closed = False  # profile left the hub: wake and end long-polls
        self.boot = ""  # the hub's boot id, set when the hub serves this profile
        self.notifier: Optional[Notifier] = None  # the hub's notifications, set when the hub serves this profile
        self.devices: Optional[Store] = None  # the hub's device store, set when the hub serves this profile

    def notify(self) -> None:
        """New events exist: wake every waiting sync call."""
        self._changed.set()

    def typing(self, conversation_id: str) -> None:
        """Show 'typing' in a conversation for a few seconds."""
        self._typing[conversation_id] = time.time() + TYPING_TTL_S
        self.notify()

    def stop_typing(self, conversation_id: str) -> None:
        """Hide 'typing' (a reply arrived)."""
        self._typing.pop(conversation_id, None)

    def close(self) -> None:
        """Stop serving: end waiting long-polls."""
        self.closed = True
        self._changed.set()

    def unseen(self) -> None:
        """Hermes wrote a message: the hub's notifier decides which phones get a notification (those that do not
        ask this profile for news within the grace time). Nothing of the message is passed on."""
        if self.notifier is not None and not self.closed:
            self.notifier.unseen(self.profile)

    def _lost(self, device_id: str) -> Optional[web.Response]:
        """The refusal for a device that was revoked, or that this profile was taken from, since its request was
        accepted (read from the device store again: both are done in the terminal, by another process); None
        when it still stands."""
        device = self.devices.device(device_id) if self.devices is not None else None
        if device is None:
            return None
        if device["revoked"]:
            return _revoked_refusal(device_id)
        if device["profiles"] is not None and self.profile not in device["profiles"]:
            return _unknown_profile()
        return None

    def summary(self) -> dict[str, Any]:
        """Row for GET /v1/profiles."""
        return {"id": self.profile, "name": self.name, "voice": self.voice}

    # -- handlers (called by the hub after authentication) ---------------------------------

    async def list_conversations(self, request: web.Request) -> web.Response:
        """Conversations by last activity, newest first, a page at a time: {conversations, more}."""
        page = _page_query(request)
        if isinstance(page, web.Response):
            return page
        conversations, more = self.store.conversations_page(*page)
        return web.json_response({"conversations": conversations, "more": more})

    async def list_messages(self, request: web.Request) -> web.Response:
        """One conversation's messages, newest first, a page at a time: {messages, more}."""
        page = _page_query(request)
        if isinstance(page, web.Response):
            return page
        conversation_id = request.match_info["item_id"]
        found = self.store.messages_page(conversation_id, *page) if ID_RE.fullmatch(conversation_id) else None
        if found is None:
            return _error(404, "not_found", "No such conversation.")
        messages, more = found
        return web.json_response({"messages": messages, "more": more})

    async def commands(self, request: web.Request) -> web.Response:
        """The profile's slash commands, for the app's suggestions."""
        return web.json_response({"commands": self._commands()})

    async def rename_profile(self, request: web.Request) -> web.Response:
        """Rename this profile for every device: {name} (1-40 characters after trimming, none of
        ``PROFILE_NAME_REFUSED``). Saved as SEALISH_NAME."""
        name = (await _json(request)).get("name")
        name = name.strip() if isinstance(name, str) else ""
        if (not 1 <= len(name) <= PROFILE_NAME_MAX or not name.isprintable()
                or any(ch in PROFILE_NAME_REFUSED for ch in name)):
            return _error(400, "bad_name", f"name must be 1-{PROFILE_NAME_MAX} characters, without any of "
                                           f"{' '.join(PROFILE_NAME_REFUSED)}")
        if self._on_rename is None:
            return _error(404, "not_found", "This profile cannot be renamed here.")
        await self._on_rename(name)
        self.name = name
        return web.json_response({"profile": self.summary()})

    async def remove_profile(self, request: web.Request) -> web.Response:
        """Stop serving this profile in apps, now and after restarts (its chats stay on the Hermes machine)."""
        if self._on_remove is None:
            return _error(404, "not_found", "This profile cannot be removed here.")
        if not await self._on_remove():
            return _error(409, "last_profile", "This is the only profile served; apps need at least one. To stop "
                                               "Sealish, run `hermes sealish disable` on the Hermes machine.")
        return web.json_response({"removed": self.profile})

    async def rename_conversation(self, request: web.Request) -> web.Response:
        """Rename a conversation: {title: envelope} (1-60 characters after trimming; else 400 bad_title)."""
        body = await _json(request)
        conversation_id = request.match_info["item_id"]
        if self.store.old_key(body.get("title")):
            return _old_key()
        try:
            title = self.store.open_title(conversation_id, body.get("title"))
        except crypto.CryptoError:
            return _error(400, "bad_enc", "title is not a valid envelope for this conversation.")
        # Counted as it would be saved (spaces joined). A longer title is refused, not cut: the app would show
        # a title that differs from the saved one.
        if not 1 <= len(" ".join(title.split())) <= TITLE_LEN:
            return _error(400, "bad_title", f"title must be 1-{TITLE_LEN} characters.")
        row = self.store.rename_conversation(conversation_id, title)
        if row is None:
            return _error(404, "not_found", "No such conversation.")
        self.notify()
        return web.json_response({"conversation": row})

    async def delete_conversation(self, request: web.Request) -> web.Response:
        """Delete a conversation and everything Sealish keeps for it."""
        conversation_id = request.match_info["item_id"]
        if not ID_RE.fullmatch(conversation_id) or not self.store.delete_conversation(conversation_id):
            return _error(404, "not_found", "No such conversation.")
        self.stop_typing(conversation_id)
        self.notify()
        hermes_done = await self._on_deleted(conversation_id)
        return web.json_response({"agent_session": "deleted" if hermes_done else "pending"})

    async def upload(self, request: web.Request) -> web.Response:
        """Store an encrypted file from the app (raw body; ids in the query); returns {file: {id, size}}.

        The file becomes part of a message only when a following POST …/messages names it in its encrypted body
        (with the file key). Sealish cannot read it before that.
        """
        conversation_id, file_id = request.query.get("conversation_id", ""), request.query.get("id", "")
        if not ID_RE.fullmatch(conversation_id) or not ID_RE.fullmatch(file_id):
            return _error(400, "bad_id", "conversation_id and id must be 8-64 characters [A-Za-z0-9_-].")
        if self.store.is_deleted(conversation_id):
            return _error(410, "deleted", "This conversation was deleted; start a new one.")
        if self.store.file(file_id) is not None:
            return _error(409, "exists", "A file with this id exists; choose a new id.")
        data = request[BODY_KEY]  # read whole (and size-checked) by the signature check
        if len(data) < crypto.IV_BYTES + crypto.TAG_BYTES:
            return _error(400, "empty", "The upload is not an encrypted file.")
        if self.store.sweep_uploads() + len(data) > MAX_WAITING_UPLOAD_BYTES and not self.store.has_conversation(
                conversation_id):
            return _error(429, "rate_limited", "Too many uploads wait for their message. Send the messages, or "
                                               "try again in an hour.")
        row = self.store.put_blob(conversation_id, file_id, data)
        return web.json_response({"file": row})

    async def send(self, request: web.Request) -> web.Response:
        """Store a user message (idempotent on its id) and hand it to Hermes.

        Body: {id, conversation_id, type: text|file, enc: envelope}. The envelope holds {text} or, for a file,
        {file_id, key, name, mime, size, caption, voice}.
        """
        body = await _json(request)
        message_id, conversation_id = str(body.get("id") or ""), str(body.get("conversation_id") or "")
        mtype = str(body.get("type") or "")
        if not ID_RE.fullmatch(message_id) or not ID_RE.fullmatch(conversation_id):
            return _error(400, "bad_id", "id and conversation_id must be 8-64 characters [A-Za-z0-9_-].")
        if mtype not in ("text", "file"):
            return _error(400, "bad_type", "type must be text or file.")
        existing = self.store.message_wire(message_id)
        if existing is not None:  # a retry of a message already stored
            return web.json_response({"message": existing})
        if self.store.is_deleted(conversation_id):
            return _error(410, "deleted", "This conversation was deleted; start a new one.")
        if self.store.old_key(body.get("enc")):
            return _old_key()
        try:
            plain = self.store.open_body(conversation_id, message_id, "user", mtype, body.get("enc"))
        except crypto.CryptoError:
            return _error(400, "bad_enc", "enc is not a valid envelope for this message (or its key is unknown).")
        payload, problem = _user_payload(self.store, conversation_id, mtype, plain)
        if problem:
            return _error(400, problem[0], problem[1])
        message, created = self.store.add_message(message_id, conversation_id, "user", mtype, payload, "sent")
        if created:
            self.notify()
            # Schedules delivery in the profile's scope; does not wait for Hermes.
            await self._on_message(self.store.plain(message))
        return web.json_response({"message": message})

    async def sync(self, request: web.Request) -> web.Response:
        """Events after ``cursor``; waits up to ``wait`` seconds for new ones. ``cursor=-1``: only the latest cursor."""
        try:
            cursor = int(request.query.get("cursor", "0"))
            wait = min(MAX_WAIT_S, max(0, int(request.query.get("wait", "0"))))
            if abs(cursor) > CURSOR_MAX:
                raise ValueError("cursor")
        except ValueError:
            return _error(400, "bad_query", "cursor and wait must be integers.")
        if self.notifier is not None:  # a phone asks for news: it shows them itself
            self.notifier.asked(request[DEVICE_KEY]["id"], self.profile)
        if cursor < 0:  # a client that only wants news from now on (e.g. a background notifier)
            return web.json_response({"events": [], "cursor": self.store.last_seq(), "more": False, "typing": [],
                                      "boot": self.boot, "kek": self.store.keyring.current()[0]})
        deadline = time.monotonic() + wait
        device_id = request[DEVICE_KEY]["id"]
        while True:
            self._changed.clear()
            events = self.store.events_after(cursor)
            remaining = deadline - time.monotonic()
            if events or remaining <= 0 or self.closed:
                break
            try:
                await asyncio.wait_for(self._changed.wait(), timeout=min(remaining, SYNC_RECHECK_S))
            except asyncio.TimeoutError:
                pass
            # A request that waits was checked up to 10 minutes ago: a device that was revoked, or that this
            # profile was taken from, meanwhile gets nothing more of it, also not the news that just arrived.
            refusal = self._lost(device_id)
            if refusal is not None:
                return refusal
        now = time.time()
        typing = [c for c, until in self._typing.items() if until > now]
        # "kek": the current KEK's id in every answer, so an app fetches the keys right after a rotation and
        # does not go on sealing with a KEK that a revoked device also holds.
        return web.json_response({"events": events, "cursor": events[-1]["seq"] if events else cursor,
                                  "more": len(events) >= 500, "typing": typing, "boot": self.boot,
                                  "kek": self.store.keyring.current()[0]})

    async def answer_card(self, request: web.Request) -> web.Response:
        """Answer an approval or clarify card with one of its option values (or "other")."""
        body = await _json(request)
        value = body.get("value")
        if not isinstance(value, str) or not value or len(value) > 64:
            return _error(400, "bad_value", "value must be one of the card's option values.")
        message_id = request.match_info["item_id"]
        status, problem = await self._on_card(message_id, value)
        if status != 200:
            return _error(status, {404: "not_found", 409: "card_closed", 403: "not_allowed"}.get(status, "bad_value"),
                          problem)
        self.notify()
        return web.json_response({"message": self.store.message_wire(message_id)})

    async def download(self, request: web.Request) -> web.StreamResponse:
        """A file's encrypted bytes (the key is in the message that announced it)."""
        row = self.store.file(request.match_info["item_id"])
        if row is None:
            return _error(404, "not_found", "No such file.")
        # Whole body in memory (at most the file limit): the answer signature covers it.
        return web.Response(body=Path(row["path"]).read_bytes(), content_type="application/octet-stream")


class Hub:
    """The one listener of a gateway: authentication, pairing, the profile list and routing to profiles."""

    version = HUB_VERSION  # checked by profiles joining an existing hub

    def __init__(self, devices: Store) -> None:
        self.devices = devices  # deployment-wide devices and pairing codes
        self.profiles: dict[str, ProfileApi] = {}  # profile id → its API (profiles currently served)
        self._pair_attempts: deque[float] = deque()  # times of recent pairing attempts
        self._wrong_tokens: deque[float] = deque()  # times of recent wrong passphrase tokens
        self._wrong_macs: dict[str, deque[float]] = {}  # device id → times of its recent wrong MACs
        self._runner: Optional[web.AppRunner] = None  # running server
        self.host, self.requested_port = "", 0  # where it listens
        self.tls_problem: Optional[str] = None  # last HTTPS self-check: None = passed (or not run yet)
        self.boot = secrets.token_hex(6)  # new each time Sealish starts: apps see a restart in every sync answer
        self.notifier = Notifier(devices)  # notifications through ntfy (experimental): the ntfy server and who is told

    # -- lifecycle ---------------------------------------------------------------------

    def app(self) -> web.Application:
        """The aiohttp application."""
        # aiohttp's limit covers whole bodies; uploads need room for files, JSON calls are capped in _json().
        app = web.Application(client_max_size=MAX_BLOB_BYTES + 64 * 1024, middlewares=[self._auth])
        # The routes come from the API description (openapi.py), so the published spec always matches them.
        for route in ROUTES:
            handler = self._route(route.handler) if route.path.startswith("/v1/p/") else getattr(self, route.handler)
            app.router.add_route(route.method, route.path, handler)
        return app

    async def start(self, host: str, port: int) -> None:
        """Listen on host:port."""
        self.host, self.requested_port = host, port
        self._runner = web.AppRunner(self.app(), access_log=None)
        await self._runner.setup()
        # HTTPS only, with Sealish's own certificate; apps trust exactly that certificate (pinned via the QR).
        await web.TCPSite(self._runner, host, port, ssl_context=self.devices.keyring.tls_context()).start()
        try:
            self.notifier.start()  # in the background: the gateway does not wait for the ntfy server
        except Exception as exc:  # notifications never stop Sealish
            logger.error("[Sealish] notifications could not be started: %s", exc)
        # One real HTTPS request to ourselves: catches anything that breaks TLS here (e.g. a library that replaced
        # Python's ssl for the whole process). Sealish keeps running; the error says what to do.
        passphrase = load_passphrase()
        self.tls_problem = await crypto.https_self_check(host, self.port, self.devices.keyring.tls_path,
                                                         psk=passphrase[1] if passphrase else b"")
        if self.tls_problem:
            logger.error("[Sealish] HTTPS self-check failed: %s. Apps cannot connect. Run `hermes sealish status` to "
                         "check again after a fix.", self.tls_problem)
        else:
            logger.info("[Sealish] HTTPS self-check passed on port %s", self.port)
        if crypto.pq_available():
            logger.info("[Sealish] Post-quantum pairing is on for phones that support it")
            if not ecc_only_allowed():
                logger.info("[Sealish] Phones that support only elliptic-curve cryptography are refused "
                            "(setup setting)")
            else:
                logger.warning("[Sealish] Phones that support only elliptic-curve cryptography may pair (setup "
                               "setting): they pair with P-256 only, without post-quantum protection")
        else:
            logger.warning("[Sealish] Post-quantum pairing is not available: this Hermes's Python cannot do ML-KEM "
                           "and ML-DSA (its `cryptography` needs OpenSSL 3.5 or newer). A phone can pair only with "
                           "P-256, without post-quantum protection, and only when the setup setting allows it")
            if not ecc_only_allowed():
                logger.error("[Sealish] No phone can pair: the setup setting refuses phones with elliptic-curve "
                             "cryptography only, and post-quantum pairing is not available. Run `hermes sealish "
                             "setup --ecc-only-phones`, or update Hermes.")

    @property
    def port(self) -> int:
        """Port actually bound (differs from the requested one only for port 0)."""
        return int(self._runner.addresses[0][1]) if self._runner and self._runner.addresses else 0

    @property
    def running(self) -> bool:
        """True while listening."""
        return self._runner is not None

    async def stop(self) -> None:
        """Stop listening and close the device store."""
        for api in self.profiles.values():
            api.close()
        await self.notifier.stop()
        if self._runner:
            await self._runner.cleanup()
            self._runner = None
        self.devices.close()

    def add(self, api: ProfileApi) -> None:
        """Start serving a profile."""
        api.boot = self.boot
        api.notifier = self.notifier
        api.devices = self.devices
        self.profiles[api.profile] = api

    def remove(self, api: ProfileApi) -> bool:
        """Stop serving a profile; returns True when no profile is left."""
        if self.profiles.get(api.profile) is api:
            del self.profiles[api.profile]
        api.close()
        return not self.profiles

    # -- auth and routing ------------------------------------------------------------------

    @web.middleware
    async def _auth(self, request: web.Request, handler):
        """Check the request's MAC and signature and the app's protocol (health, pq-keys and pair: the passphrase
        token instead, when a passphrase is set; health may also come signed by a paired device). The response is
        signed, and carries its MAC, only when the request's own MAC and signature were valid."""
        # A header byte that is not ASCII reaches Python as a character that cannot be encoded again (for the
        # database, a MAC or a token): refused here, before any check uses the value.
        if not (request.raw_path.isascii() and all(request.headers.get(name, "").isascii() for name in SSMP_HEADERS)):
            return _headers(_error(400, "bad_request", "The path and the SSMP headers must be ASCII."))
        problem = _protocol_problem(request.headers.get(PROTOCOL_HEADER, "")) if request.path != "/v1/health" else None
        signed_health = request.path == "/v1/health" and DEVICE_HEADER in request.headers  # a paired app's check
        if request.path in UNSIGNED_PATHS and not signed_health:
            if problem:
                return _headers(_error(426, *problem))
            refusal = await self._token_refusal(request)
            return _headers(refusal or await _run(handler, request))
        nonce = request.headers.get(NONCE_HEADER, "")
        device, refusal, proven = await self._check(request, nonce, problem)
        if refusal is None:
            self.devices.mark_seen(device["id"])
            request[DEVICE_KEY] = device
        response = refusal or await _run(handler, request)
        if not proven:
            # Not signed: the caller did not show a paired device's key. A signature here would let anyone get
            # "refused" signed for a nonce of their choice and hand it to a phone as the answer to its request.
            return _headers(response)
        # Signed with Sealish's pairing key (its public half is in the QR); a post-quantum device gets both
        # signatures over the ssmp/v2 string.
        body = response.body if isinstance(response.body, bytes) else b""
        keyring = self.devices.keyring
        if device["pq"]:
            text = crypto.pq_response_string(nonce, response.status, body)
            response.headers[PQ_SIGNATURE_HEADER] = crypto.mldsa_sign(keyring.pq_dsa, text)
            response.headers[MAC_HEADER] = crypto.pq_mac(device["request_key"], text)
        else:
            text = crypto.response_string(nonce, response.status, body)
            response.headers[MAC_HEADER] = crypto.mac(device["request_key"], text)
        response.headers[SIGNATURE_HEADER] = crypto.ecdsa_sign(keyring.static, text)
        return _headers(response)

    async def _token_refusal(self, request: web.Request) -> Optional[web.Response]:
        """The refusal of an unsigned call, or None when it may run: Sealish has no passphrase, or the call carries
        the passphrase's token for exactly this call, with a current time and a nonce that was not used before."""
        passphrase = load_passphrase()
        if passphrase is None:
            return None
        h = request.headers
        token, timestamp, nonce = h.get(TOKEN_HEADER, ""), h.get(TIME_HEADER, ""), h.get(NONCE_HEADER, "")
        required = _error(403, "passphrase_required", "This Sealish asks for its pairing passphrase.")
        if not token:
            return required  # not a guess: not counted
        # Before the token is compared: while the limit is reached the answer must not tell right from wrong.
        if self._limit_reached(self._wrong_tokens, TOKEN_LIMIT):
            return _error(429, "rate_limited", "Too many wrong passphrases; wait a minute.")
        # The token covers the body, so it is read here (at most a JSON call's size) and kept for the handler.
        too_big = _error(413, "too_big", "The request is too big.")
        if request.content_length is not None and request.content_length > MAX_BODY_BYTES:
            return too_big
        # Read to the end: one read() returns only what has arrived so far.
        chunks, total = [], 0
        async for chunk in request.content.iter_chunked(64 * 1024):
            total += len(chunk)
            if total > MAX_BODY_BYTES:
                return too_big
            chunks.append(chunk)
        body = request[BODY_KEY] = b"".join(chunks)
        right = (TIME_RE.fullmatch(timestamp) and NONCE_RE.fullmatch(nonce) and hmac.compare_digest(
            token.encode(), crypto.request_token(passphrase[1], request.method, request.raw_path, timestamp, nonce,
                                                 body).encode()))
        if not right:
            # Before any pairing attempt is counted: a caller without the passphrase cannot use those up.
            self._wrong_tokens.append(time.monotonic())
            return required
        now = time.time()
        if abs(now - int(timestamp)) > crypto.REQUEST_WINDOW_S:
            return web.json_response({"error": {"code": "bad_time", "message": "The phone's clock differs from "
                                      "this Sealish's by more than 5 minutes."}, "server_time": int(now)}, status=401)
        # Recorded only after the token was right, so a caller without the passphrase cannot fill the table.
        if not self.devices.use_nonce("", nonce):
            return _error(401, "replayed", "This request was already received.")
        return None

    def _wrong_mac(self, device: dict[str, Any], salt: bytes, mark: str) -> web.Response:
        """The refusal of a call whose MAC is wrong. A device that has not proved the current passphrase gets its
        salt, sealed for that device, so that it can ask for the new passphrase (an empty salt: there is none).
        A device that is up to date never gets the salt: with the device secret and the request key, which a
        stolen phone holds, the salt would allow testing guesses of the passphrase without Sealish."""
        if device["proved"] == mark:
            return _error(401, "bad_mac", "The request's MAC does not match.")
        if device["revoked"]:  # a revoked device learns nothing about a later passphrase
            return _error(401, "unauthorized", "Unknown device; pair it again.")
        sealed = crypto.seal_salt(device["device_secret"], device["id"], salt, device["pq"])
        return web.json_response({"error": {"code": "passphrase_changed", "message": "The pairing passphrase was "
                                            "changed; enter the new one."}, "salt": crypto.b64e(sealed)}, status=401)

    @staticmethod
    def _limit_reached(times: deque[float], limit: tuple[int, float]) -> bool:
        """True while ``limit[0]`` wrong values are counted in ``times`` within ``limit[1]`` seconds; older ones
        are dropped first. Nothing is counted here: a call that is refused for the limit does not prolong it."""
        now = time.monotonic()
        while times and now - times[0] > limit[1]:
            times.popleft()
        return len(times) >= limit[0]

    def _mac_limit_reached(self, device_id: str) -> bool:
        """True while this device's wrong MACs are at ``MAC_LIMIT``. Devices without a recent wrong MAC are
        dropped, so the table holds only the ones being tried."""
        now = time.monotonic()
        for other in [d for d, times in self._wrong_macs.items() if not times or now - times[-1] > MAC_LIMIT[1]]:
            del self._wrong_macs[other]
        times = self._wrong_macs.get(device_id)
        return times is not None and self._limit_reached(times, MAC_LIMIT)

    @staticmethod
    def _signed(device: dict[str, Any], text: str, signature: str, pq_signature: str) -> bool:
        """True when the device's signatures of the request string are valid (both, for a post-quantum device)."""
        if not crypto.ecdsa_ok(device["sign_public"], text, signature):
            return False
        # No downgrade: a post-quantum device is accepted only with both signatures over the ssmp/v2 string.
        return not device["pq"] or crypto.mldsa_ok(device["dsa_public"], text, pq_signature)

    async def _check(self, request: web.Request, nonce: str, problem: Optional[tuple[str, str]] = None
                     ) -> tuple[Optional[dict[str, Any]], Optional[web.Response], bool]:
        """(device, None, True) when the call is signed by a paired device and carries its MAC, speaks a served
        protocol, is fresh, new and not revoked; otherwise (device or None, the refusal, proven). ``proven``: the
        request's MAC and signature were valid, so the refusal is signed. ``problem``: the protocol refusal (code, message), if any."""
        h = request.headers
        device_id, timestamp, signature = h.get(DEVICE_HEADER, ""), h.get(TIME_HEADER, ""), h.get(SIGNATURE_HEADER, "")
        outdated = _error(426, *problem) if problem else None  # said instead of a signature refusal: more useful
        if not (device_id and TIME_RE.fullmatch(timestamp) and NONCE_RE.fullmatch(nonce) and signature):
            return None, outdated or _error(401, "unauthorized", "Calls must be signed by a paired device."), False
        device = self.devices.device(device_id)
        if device is None:
            return None, outdated or _error(401, "unauthorized", "Unknown device; pair it again."), False
        # A revoked device never uploads: its body is read only as far as a JSON call's (enough to check the
        # signature of its other calls), not up to the 25 MB of a file.
        upload = request.method == "POST" and request.path.endswith("/files") and not device["revoked"]
        limit = MAX_BLOB_BYTES if upload else MAX_BODY_BYTES
        too_big = _error(413, "too_big", f"Too big: files can be at most {MAX_FILE_BYTES // (1024 * 1024)} MB.")
        if request.content_length is not None and request.content_length > limit:
            return device, too_big, False
        # Read to the end: one read() returns only what has arrived so far (a large file comes in many chunks).
        chunks, total = [], 0
        async for chunk in request.content.iter_chunked(64 * 1024):
            total += len(chunk)
            if total > limit:
                return device, too_big, False
            chunks.append(chunk)
        body = request[BODY_KEY] = b"".join(chunks)
        mac = h.get(MAC_HEADER, "")
        if device["pq"] and not h.get(PQ_SIGNATURE_HEADER, ""):
            return device, outdated or _error(401, "pq_signature_required", "This device paired in post-quantum "
                                              "mode: every call needs its ML-DSA signature too."), False
        if not mac:
            return device, outdated or _error(401, "mac_required", "Every call needs its MAC."), False
        if device["device_secret"] is None:  # paired before device secrets: it pairs again
            return device, outdated or _error(401, "unauthorized", "Unknown device; pair it again."), False
        # The request key is made for each call from the device secret, the current passphrase key (empty without
        # a passphrase) and the device's id, so a passphrase change replaces it at once and is one write.
        # Before the MAC is compared: while the limit is reached the answer must not tell right from wrong.
        if self._mac_limit_reached(device["id"]):
            return device, outdated or _error(429, "rate_limited", "Too many wrong MACs from this device; wait a "
                                              "minute."), False
        salt, psk = load_passphrase() or (b"", b"")
        mark = crypto.passphrase_mark(salt)
        device["request_key"] = crypto.request_key(device["device_secret"], psk, device["id"], device["pq"])
        text = (crypto.pq_request_string if device["pq"] else crypto.request_string)(
            request.method, request.raw_path, timestamp, nonce, body)
        # The MAC first: it costs the least, and it is the check that no broken public-key algorithm passes.
        pq_signature = h.get(PQ_SIGNATURE_HEADER, "")
        if not crypto.mac_ok(device["request_key"], text, mac, device["pq"]):
            # Counted only with valid signatures: a guess of the passphrase needs the device's keys, and someone
            # who knows only the device's id cannot reach the limit and keep the device out.
            if self._signed(device, text, signature, pq_signature):
                self._wrong_macs.setdefault(device["id"], deque()).append(time.monotonic())
            return device, outdated or self._wrong_mac(device, salt, mark), False
        if not self._signed(device, text, signature, pq_signature):
            return device, outdated or _error(401, "bad_signature", "The request signatures do not match."
                                              if device["pq"] else "The request signature does not match."), False
        # From here on the caller holds this device's keys: every refusal below is signed and carries the MAC.
        # The call also proved the current passphrase: the device is up to date.
        if device["proved"] != mark:
            self.devices.set_proved(device["id"], mark)
        if outdated:
            return device, outdated, True
        if device["revoked"]:
            return device, _revoked_refusal(device["id"]), True
        now = time.time()
        if abs(now - int(timestamp)) > crypto.REQUEST_WINDOW_S:
            return device, web.json_response({"error": {"code": "bad_time", "message": "The phone's clock differs "
                                              "from this Sealish's by more than 5 minutes."}, "server_time": int(now)},
                                             status=401), True
        if not self.devices.use_nonce(device["id"], nonce):
            return device, _error(401, "replayed", "This request was already received."), True
        return device, None, True

    def _route(self, method: str):
        """Handler that forwards to the named method of the requested profile's API."""
        async def handle(request: web.Request) -> web.StreamResponse:
            profile = request.match_info["profile"]
            # A profile that the device is not assigned is to it as one that is not there: the same answer, before
            # anything of the profile is read, so the device cannot tell which profiles exist.
            mine = request[DEVICE_KEY]["profiles"]
            api = self.profiles.get(profile) if mine is None or profile in mine else None
            if api is None:
                return _unknown_profile()
            if not hasattr(api, method):  # that profile runs an older copy of the plugin
                return _error(404, "not_found", "This profile's Sealish is older and cannot do this; update it.")
            return await getattr(api, method)(request)
        return handle

    # -- handlers ----------------------------------------------------------------------------

    async def health(self, request: web.Request) -> web.Response:
        """Liveness, Sealish's version and the protocols it serves (no auth, reveals nothing private)."""
        return web.json_response({"server": "ssmp", "version": SEALISH_VERSION, "protocol": {
            "min": PROTOCOL_MIN, "max": PROTOCOL_VERSION, "deprecated": list(PROTOCOL_DEPRECATED)},
            "post_quantum": crypto.pq_available()})

    async def pq_keys(self, request: web.Request) -> web.Response:
        """Sealish's two post-quantum public keys. Unsigned on purpose: the app hashes them and compares with the
        fingerprint from the QR before it uses them, so a replaced key is refused by the app."""
        if not crypto.pq_available():
            return _error(404, "pq_unavailable", "This Sealish cannot use post-quantum algorithms.")
        kem, dsa = self.devices.keyring.pq_public
        return web.json_response({"kem": crypto.b64e(kem), "dsa": crypto.b64e(dsa)})

    async def pair(self, request: web.Request) -> web.Response:
        """Pairing handshake: {epk, box} → {epk, box} (docs/chapters/encryption-and-pairing-protocol.md#4-pairing).

        The request box (code, device name, the device's two public keys) is sealed to the server's static key
        from the QR, so only this server can read it. The answer box (device id, current KEK id, every KEK
        wrapped to the device's key-agreement key) is sealed with both ECDH secrets. With a pairing passphrase, its
        key is mixed into both box keys, so a request made without it cannot be read.

        Post-quantum mode (the request has ``pq``): the app also seals a secret to Sealish's ML-KEM key and sends a
        one-time ML-KEM key, Sealish seals a secret to that, and all four secrets go into the keys; the box also
        carries the device's ML-KEM and ML-DSA public keys and its capability list (``caps``), which is bound into
        the answer. A request without ``pq`` pairs with P-256, unless its box lists the post-quantum capabilities
        while this Sealish has them: such a phone was pushed down, and is refused.
        """
        now = time.monotonic()
        while self._pair_attempts and now - self._pair_attempts[0] > PAIR_LIMIT[1]:
            self._pair_attempts.popleft()
        if len(self._pair_attempts) >= PAIR_LIMIT[0]:
            return _error(429, "rate_limited", "Too many pairing attempts; wait a minute.")
        self._pair_attempts.append(now)
        body = await _json(request)
        keyring = self.devices.keyring
        app_epk = str(body.get("epk") or "")
        passphrase = load_passphrase()
        psk = passphrase[1] if passphrase else b""  # mixed into both pairing keys; never sent
        available = crypto.pq_available()
        pq = body.get("pq") if isinstance(body.get("pq"), dict) else None  # present = a post-quantum request
        if pq is not None and not available:
            return _error(403, "pq_unavailable", "This Sealish cannot use post-quantum algorithms. Run `hermes sealish "
                                                 "pair` and scan the new code.")
        kem_ct, kem_epk = (str(pq.get("ct") or ""), str(pq.get("epk") or "")) if pq else ("", "")
        ps = b""  # post-quantum mode: the secret the app sealed to Sealish's ML-KEM key
        kem_public = dsa_public = None  # post-quantum mode: the device's ML-KEM-1024 and ML-DSA-87 public keys
        try:
            app_public = crypto.load_public(crypto.b64d(app_epk))
            es = crypto.ecdh(keyring.static, app_public)
            if pq:
                ps = crypto.mlkem_decapsulate(keyring.pq_kem, crypto.b64d(kem_ct))
                req_key, req_aad = crypto.pq_pair_req_key(es, ps, psk), crypto.pq_pair_req_aad(app_epk, kem_ct, kem_epk)
            else:
                req_key, req_aad = crypto.pair_req_key(es, psk), crypto.pair_req_aad(app_epk)
            req = json.loads(crypto.unseal(req_key, crypto.b64d(str(body.get("box") or "")), req_aad))
            code, device_name = str(req["code"]), str(req.get("device_name") or "device")
            # Optional, and a label only: what the device says it is. A field Sealish does not know is ignored.
            device_type = clean_device_type(req.get("device_type"))
            agree_public, sign_public = crypto.b64d(str(req["agree_key"])), crypto.b64d(str(req["sign_key"]))
            crypto.load_public(agree_public), crypto.load_public(sign_public)  # valid P-256 points
            caps = req.get("caps") if isinstance(req.get("caps"), list) else []  # what the app says it supports
            caps = [str(c) for c in caps][:16]
            capable = all(c in caps for c in crypto.PQ_CAPS)
            if pq:
                if not capable:
                    raise ValueError("a post-quantum request lists both capabilities")
                kem_public, dsa_public = crypto.b64d(str(req["kem_key"])), crypto.b64d(str(req["dsa_key"]))
                if len(dsa_public) != crypto.MLDSA_PUBLIC_BYTES:
                    raise ValueError("bad ML-DSA public key")
                pe, server_kem_ct = crypto.mlkem_encapsulate(crypto.b64d(kem_epk))  # to the app's one-time key
                crypto.mlkem_encapsulate(kem_public)  # checks that the device's long-term ML-KEM key is well formed
        except (crypto.CryptoError, ValueError, KeyError, TypeError):
            if passphrase:  # most likely a wrong passphrase: counted like a wrong code
                self.devices.count_failed_guess()
                return _error(403, "bad_passphrase", "Wrong passphrase, or an old code. Check the passphrase, or run "
                                                     "`hermes sealish pair` for a new code.")
            return _error(400, "bad_pairing", "Could not read the pairing request. Run `hermes sealish pair` and "
                                              "scan the new code.")
        if available and not pq and capable:
            # No downgrade: a phone that lists the post-quantum capabilities pairs in post-quantum mode here. A
            # P-256 request from it means its code lost the key fingerprint on the way. The code is not used up.
            return _error(403, "pq_expected", "This phone supports post-quantum pairing, but the pairing code it "
                                              "used had no post-quantum part. Run `hermes sealish pair` and scan "
                                              "the new code.")
        if not pq and not ecc_only_allowed():
            # The setup setting: phones with P-256 only are refused. The code is not used up.
            return _error(403, "pq_required", PQ_REQUIRED)
        device_id = self.devices.redeem_pair_code(code, device_name)
        if device_id is None:
            self.devices.count_failed_guess()
            return _error(403, "bad_code", "Unknown or expired code. Run `hermes sealish pair` for a new one.")
        self.devices.set_device_keys(device_id, agree_public, sign_public, kem_public, dsa_public, ",".join(caps))
        self.devices.set_device_type(device_id, device_type)
        server_eph = ec.generate_private_key(ec.SECP256R1())
        server_epk = crypto.b64e(crypto.public_bytes(server_eph))
        ee = crypto.ecdh(server_eph, app_public)
        answer: dict[str, Any] = {"epk": server_epk}
        if pq:
            answer["pq"] = {"ct": crypto.b64e(server_kem_ct)}
            resp_key = crypto.pq_pair_resp_key(es, ee, ps, pe, psk)
            resp_aad = crypto.pq_pair_resp_aad(app_epk, server_epk, kem_ct, kem_epk, answer["pq"]["ct"], caps)
            device_secret = crypto.pq_device_secret(es, ee, ps, pe, psk)
        else:
            resp_key, resp_aad = crypto.pair_resp_key(es, ee, psk), crypto.pair_resp_aad(app_epk, server_epk)
            device_secret = crypto.device_secret(es, ee, psk)
        # Both sides derive the device secret; it is never sent. Every later call of this device needs the MAC
        # under the request key made from it. The device paired with the current passphrase: it is up to date.
        self.devices.set_device_secret(device_id, device_secret)
        self.devices.set_proved(device_id, crypto.passphrase_mark(passphrase[0] if passphrase else b""))
        # The delivery in this answer uses the device secret of this same pairing (post-quantum mode).
        payload = {"device_id": device_id, **self._wrapped_keys(device_id, agree_public, kem_public, device_secret)}
        answer["box"] = crypto.b64e(crypto.seal(resp_key, json.dumps(payload).encode(), resp_aad))
        # The log has the number of profiles named with the code, never their ids, and nothing of the type.
        named = self.devices.device_profiles(device_id)
        logger.info("sealish: paired device %s (%s, %s, %s)", device_id[:8], clean_name(device_name, 40),
                    "post-quantum" if pq else "P-256",
                    "every profile" if named is None else f"{len(named)} named profile(s)")
        return web.json_response(answer)

    def _wrapped_keys(self, device_id: str, agree_public: bytes, kem_public: Optional[bytes],
                      device_secret: bytes) -> dict[str, Any]:
        """{current, epk, keys: [{id, key}]}: every KEK, locked to one device's key-agreement key; for a
        post-quantum device (``kem_public``) also {pq: {ct}}, locked to both of its key-agreement keys and to a key
        from its device secret. A P-256 device's delivery has no key from the device secret in it."""
        keyring = self.devices.keyring
        keks = [(i, keyring.get(i)) for i in keyring.ids()]
        wrapped = (crypto.pq_wrap_keks_for(agree_public, kem_public, device_id, device_secret, keks) if kem_public
                   else crypto.wrap_keks_for(agree_public, device_id, keks))
        return {"current": keyring.current()[0], **wrapped}

    async def keys(self, request: web.Request) -> web.Response:
        """All KEKs for this device (after a rotation, or for a message with an unknown key id)."""
        device = request[DEVICE_KEY]
        # The stored device secret: a call reaches this point only with a valid MAC, so the device has one.
        return web.json_response(self._wrapped_keys(device["id"], device["agree_public"], device["kem_public"],
                                                    device["device_secret"]))

    async def revoke_self(self, request: web.Request) -> web.Response:
        """This device revokes its own entry (its app paired again, or forgot this Hermes): the entry stops
        working at once. Nothing else changes: no new KEK and no stored item is touched (a revoke never changes a
        key; `hermes sealish rotate-keys` on the Hermes machine does). A device can name no other device here."""
        device_id = request[DEVICE_KEY]["id"]
        await self.notifier.turn_off(device_id)
        self.devices.revoke_devices([device_id])
        return web.json_response({"revoked": True})

    async def list_profiles(self, request: web.Request) -> web.Response:
        """Profiles currently served (Sealish enabled and the gateway running them) that this device is assigned."""
        mine = request[DEVICE_KEY]["profiles"]  # None: every profile
        return web.json_response({"profiles": [a.summary() for a in self._sorted()
                                               if mine is None or a.profile in mine],
                                  "notifications": self.notifier.on})

    async def notifications_on(self, request: web.Request) -> web.Response:
        """This phone turns its notifications on: it gets what its ntfy app subscribes to (its own topic)."""
        body = await _json(request)
        details = await self.notifier.turn_on(request[DEVICE_KEY]["id"], body.get("client"), body.get("platform"))
        if details is None:
            return _error(409, "notifications_off", "This Hermes has no notifications through ntfy (on the Hermes "
                                                    "machine: hermes sealish ntfy on).")
        return web.json_response({"ntfy": details})

    async def notifications_off(self, request: web.Request) -> web.Response:
        """This phone turns its notifications off: nothing is posted to its topic any more."""
        await self.notifier.turn_off(request[DEVICE_KEY]["id"])
        return web.json_response({"ntfy": None})

    async def notifications_test(self, request: web.Request) -> web.Response:
        """Post the normal notification to this phone's own topic now (at most one per minute)."""
        status, sent, problem = await self.notifier.test(request[DEVICE_KEY]["id"])
        if status != 200:
            return _error(status, {409: "notifications_off", 429: "rate_limited"}[status], problem)
        return web.json_response({"sent": sent, "problem": problem})

    def _sorted(self) -> list[ProfileApi]:
        """Profiles with "default" first, then by name."""
        return sorted(self.profiles.values(), key=lambda a: (a.profile != "default", a.name.lower()))


def shared_hub() -> Optional[Any]:
    """The gateway's hub if one runs (shared across this plugin's per-profile copies via sys.modules)."""
    holder = sys.modules.get(HUB_MODULE)
    return getattr(holder, "hub", None) if holder else None


def set_shared_hub(hub: Optional[Hub]) -> None:
    """Publish (or clear) the gateway's hub."""
    holder = sys.modules.setdefault(HUB_MODULE, types.ModuleType(HUB_MODULE))
    holder.hub = hub


def _protocol_problem(header: str) -> Optional[tuple[str, str]]:
    """(error code, message) when the app's protocol is not served here; None when it is."""
    try:
        version = int(header)
    except ValueError:
        return "bad_protocol", f"Send the {PROTOCOL_HEADER} header with the protocol the app speaks."
    if version < PROTOCOL_MIN:
        return "app_outdated", "This app is too old for this Sealish. Update the app."
    if version > PROTOCOL_VERSION:
        return "server_outdated", ("This Sealish is too old for this app. Update Sealish on the Hermes machine: "
                                   "hermes plugins update sealish, then hermes gateway restart.")
    return None


def _user_payload(store: Store, conversation_id: str, mtype: str,
                  plain: dict[str, Any]) -> tuple[dict[str, Any], Optional[tuple[str, str]]]:
    """Check a decrypted user message body; returns (clean body, None) or ({}, (error code, message))."""
    text = plain.get("text") if mtype == "text" else plain.get("caption", "")
    if not isinstance(text, str) or len(text) > MAX_TEXT_CHARS or (mtype == "text" and not text.strip()):
        return {}, ("bad_text", f"text must be 1-{MAX_TEXT_CHARS} characters (it may be empty with a file).")
    if mtype == "text":
        return {"text": text}, None
    file_id, key = str(plain.get("file_id") or ""), str(plain.get("key") or "")
    row = store.file(file_id)
    if row is None or row["conversation_id"] != conversation_id:
        return {}, ("bad_file", "Unknown file_id for this conversation; upload it first.")
    try:
        if len(crypto.b64d(key)) != crypto.KEY_BYTES:
            raise ValueError
    except ValueError:
        return {}, ("bad_file", "key must be a 256-bit base64url key.")
    size = plain.get("size")
    return {"file_id": file_id, "key": key, "name": _safe_name(str(plain.get("name") or "file")),
            "mime": str(plain.get("mime") or "application/octet-stream")[:100],
            "size": size if isinstance(size, int) and size >= 0 else 0, "caption": text,
            "voice": bool(plain.get("voice"))}, None


def _safe_name(name: str) -> str:
    """A file name without folders or control characters (at most 120 characters)."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    return "".join(ch for ch in base if ch.isprintable() and ch not in '<>:"|?*')[:120].strip() or "file"


async def _json(request: web.Request) -> dict[str, Any]:
    """Request body as a JSON object (400 otherwise; 413 above the JSON size limit)."""
    if request.content_length is not None and request.content_length > MAX_BODY_BYTES:
        raise web.HTTPRequestEntityTooLarge(max_size=MAX_BODY_BYTES, actual_size=request.content_length)
    if BODY_KEY in request:  # the bytes the signature check (or the token check) read
        raw = request[BODY_KEY]
    else:  # pairing (unsigned): read here, never more than the JSON limit (a body may come without a length)
        chunks, total = [], 0
        async for chunk in request.content.iter_chunked(64 * 1024):
            total += len(chunk)
            if total > MAX_BODY_BYTES:
                raise web.HTTPRequestEntityTooLarge(max_size=MAX_BODY_BYTES, actual_size=total)
            chunks.append(chunk)
        raw = b"".join(chunks)
    try:
        body = json.loads(raw)
    except Exception:
        raise web.HTTPBadRequest(reason="Body must be JSON.")
    if not isinstance(body, dict):
        raise web.HTTPBadRequest(reason="Body must be a JSON object.")
    return body


def _page_query(request: web.Request) -> "tuple[str, int] | web.Response":
    """(before, limit) from ?before=<id>&limit=<1-200> (default 50), or a 400 answer."""
    before, limit = request.query.get("before", ""), request.query.get("limit", str(PAGE_DEFAULT))
    # fullmatch, not isdigit(): that also accepts digits that int() refuses (such as "²").
    if ((before and not ID_RE.fullmatch(before)) or not re.fullmatch(r"[0-9]{1,3}", limit)
            or not 1 <= int(limit) <= PAGE_MAX):
        return _error(400, "bad_query", f"before must be an id; limit 1-{PAGE_MAX}.")
    return before, int(limit)


async def _run(handler, request: web.Request) -> web.Response:
    """Run a handler; an aiohttp HTTP exception becomes an ordinary JSON error answer."""
    try:
        return await handler(request)
    except web.HTTPException as exc:
        return _error(exc.status, "too_big" if exc.status == 413 else "bad_request", exc.reason)


def _headers(response: web.Response) -> web.Response:
    """Add the headers every answer carries."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def _old_key() -> web.Response:
    """The refusal for a message or title sealed with a KEK that is not the current one (the app fetches the keys
    and sends it again)."""
    return _error(409, "old_key", "This was sealed with an encryption key that is no longer used. Fetch the keys "
                                  "(GET /v1/keys) and send it again.")


def _unknown_profile() -> web.Response:
    """The refusal for a profile that is not served here, and, in the same words, for one that the device is not
    assigned."""
    return _error(404, "unknown_profile", "No such profile here, or it is not running Sealish.")


def _revoked_refusal(device_id: str) -> web.Response:
    """The refusal for a revoked device. It names the device: the app takes "revoked" only for itself, not a
    refusal made for another device."""
    return web.json_response({"error": {"code": "unauthorized", "message": "This device was revoked; pair it again.",
                                        "device": device_id}}, status=401)


def _error(status: int, code: str, message: str) -> web.Response:
    """JSON error response."""
    return web.json_response({"error": {"code": code, "message": message}}, status=status)
