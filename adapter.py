"""Sealish platform adapter: serves Sealish-protocol client apps directly from the Hermes gateway, no backend.

Every profile that enables Sealish gets its own adapter; they share one listener (see server.Hub) whose address and
port are set once per deployment (``hermes sealish setup``; plugin-data/sealish/config.json in the main home).
Per profile .env: SEALISH_ENABLED (true enables the platform), SEALISH_NAME (profile name shown in the app),
SEALISH_ALLOWED_USERS (``owner``: every paired device acts as the profile's owner), SEALISH_HOME_CHANNEL (the home
chat's id: cron ``deliver: sealish`` and ``hermes send --to sealish`` go there), SEALISH_HOME_CHANNEL_NAME (its title),
SEALISH_VOICE (``true``: apps may offer voice messages, when Hermes's speech-to-text is not turned off).
Spec: docs/chapters/api.md and docs/chapters/encryption-and-pairing-protocol.md.
"""

import asyncio
import base64
import contextvars
import io
import logging
import mimetypes
import re
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Optional

from gateway.config import Platform, PlatformConfig
from gateway.platforms._shared import get_scoped_secret, seed_extra_from_env
from gateway.platforms.base import (BasePlatformAdapter, ExecApprovalPrompt, SendResult, cache_audio_from_bytes,
                                    cache_document_from_bytes, cache_image_from_bytes)
from gateway.platforms.event import MessageEvent, MessageType

from .metrics import PLATFORM, TurnMetrics, collector
try:  # aiohttp comes with Hermes's [messaging] extra; without it the CLI still loads and says what to install
    from .server import HUB_MODULE, HUB_VERSION, Hub, ProfileApi, set_shared_hub, shared_hub
except ImportError:
    Hub = ProfileApi = None  # checked by check_requirements()
from . import crypto, keyfile
from .notifications import notifier as notifications
from .store import (CHATS_DB, DEFAULT_HOME_NAME, HOME_ENV, HOME_NAME_ENV, VOICE_ENV, Store, data_dir, deployment_dir,
                    devices_store, load_shared_config, profile_id, stt_ready)

logger = logging.getLogger(__name__)

DEFAULT_HOST = "127.0.0.1"  # loopback only; a tunnel or proxy exposes it
DEFAULT_PORT = 8790  # default listening port
OWNER = "owner"  # user id of every paired device (one owner per profile)
MAX_MESSAGE_LENGTH = 1_000_000  # effectively unlimited: the app shows whole messages
THUMB_PX = 32  # longest side of the blurred image preview
STOP_FLUSH_S = 0.5  # on disconnect, how long ended long-polls get to answer before the listener stops
SESSION_DELETE_RETRY_S = 60  # retry interval for Hermes session deletes refused while a turn ran
_LIVE: dict[str, "SealishAdapter"] = {}  # chat_id → adapter that owns it (routes metrics)


# Hermes's echo of a voice message's transcript (gateway.voice.transcript_echo_short: 🎙️ "…", in one language «…»).
TRANSCRIPT_ECHO = re.compile("^\U0001F399\uFE0F? ?[\"\u00AB](.*)[\"\u00BB]$", re.DOTALL)
VOICE_WAIT_SECONDS = 600  # a voice message waits this long for its transcript; later echoes go to newer ones


def _message_kind(mime: str, voice: bool) -> MessageType:
    """Gateway message type for a file from the app."""
    if mime.startswith("image/"):
        return MessageType.PHOTO
    if mime.startswith("audio/"):
        return MessageType.VOICE if voice else MessageType.AUDIO
    if mime.startswith("video/"):
        return MessageType.VIDEO
    return MessageType.DOCUMENT


def _b64u(data: bytes) -> str:
    """Unpadded base64url."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _thumbnail(data: bytes) -> Optional[str]:
    """Tiny JPEG (b64u) for the app's blurred preview, or None if not decodable."""
    try:
        from PIL import Image
        with Image.open(io.BytesIO(data)) as img:
            img.thumbnail((THUMB_PX, THUMB_PX))
            out = io.BytesIO()
            img.convert("RGB").save(out, "JPEG", quality=60)
            return _b64u(out.getvalue())
    except Exception:
        return None


def _command_list() -> list[dict[str, str]]:
    """Slash commands usable from a messaging platform (core registry + plugin commands).

    Hermes has no public API for this list yet (validator warning, catalog rule 9), so any failure
    only empties the app's autocomplete.
    """
    try:
        from hermes_cli.commands import COMMAND_REGISTRY
        items = [{"name": c.name, "description": c.describe(), "args": c.args_hint}
                 for c in COMMAND_REGISTRY if not c.cli_only]
    except Exception:
        logger.debug("sealish: core command list unavailable", exc_info=True)
        return []
    try:
        from hermes_cli.plugins import get_plugin_commands
        items += [{"name": n, "description": str(m.get("description") or ""),
                   "args": str(m.get("args_hint") or "")}
                  for n, m in (get_plugin_commands() or {}).items() if isinstance(m, dict)]
    except Exception:
        logger.debug("sealish: plugin command list unavailable", exc_info=True)
    return sorted(items, key=lambda i: i["name"])


def _is_index(value: str) -> bool:
    """Whether a card's answer is a plain number. ASCII digits only: int() refuses other digits, such as "²"."""
    return value.isascii() and value.isdigit()


def _delete_hermes_sessions(chat_id: str) -> bool:
    """Delete this profile's Hermes sessions (transcripts) of one Sealish chat; False if one is busy or deleting failed.

    Sessions are found through the public storage interface. Deleting goes through ``hermes_state.SessionDB`` (deprecated
    but supported) because it also clears the session's media and files; the storage interface has no public
    equivalent yet. A session with a running turn is refused rather than cut off.
    """
    from persistence.conversation.sessions import SessionQuery, SessionWindow
    from persistence_assembly import open_persistence, profile_scope
    every = SessionQuery(sources=(PLATFORM,), include_children=True, project_compression_tips=False,
                         include_archived=True, include_hidden=True)  # all of them, also after /new and compression
    store = open_persistence(profile_scope())
    try:
        ids = [e.session.session_id for e in store.sessions.list_sessions(every, SessionWindow(limit=None))
               if str(getattr(e.session, "chat_id", "") or (e.session.origin or {}).get("chat_id") or "") == chat_id]
    finally:
        store.close()
    if not ids:
        return True
    from hermes_state import SessionDB
    db = SessionDB()
    try:
        for session_id in ids:
            try:
                db.delete_session(session_id, include_compression_chain=True, exclude_active_write_guards=True)
            except Exception as exc:  # SessionWriteGuarded while a turn runs; anything else is logged and retried
                if "Guarded" not in type(exc).__name__:
                    logger.warning("sealish: deleting Hermes session %s failed: %s", session_id[:12], exc)
                return False
    finally:
        db.close()
    logger.info("sealish: deleted %d Hermes session(s) of chat %s", len(ids), chat_id[:8])
    return True


def home_chat() -> tuple[str, str]:
    """(home chat id or "" when off, its title) from this profile's env."""
    chat_id = (get_scoped_secret(HOME_ENV, "") or "").strip()
    return chat_id, (get_scoped_secret(HOME_NAME_ENV, "") or "").strip() or DEFAULT_HOME_NAME


def accepts(store: Store, chat_id: str, home: tuple[str, str]) -> bool:
    """Whether a message for ``chat_id`` is kept: the home chat is (re)created when needed; a chat the user
    deleted takes no more messages."""
    if home[0] and chat_id == home[0]:
        store.ensure_conversation(chat_id, home[1])
        return True
    return not store.is_deleted(chat_id)


def file_body(store: Store, chat_id: str, path: str, caption: Optional[str], voice: bool = False,
              file_name: Optional[str] = None) -> dict[str, Any]:
    """Keep an encrypted copy of a local file; returns the message body announcing it (with the file key)."""
    data = Path(path).read_bytes()
    name = file_name or Path(path).name
    mime = mimetypes.guess_type(name)[0] or "application/octet-stream"
    row = store.add_file(chat_id, data)
    body = {"file_id": row["id"], "key": row["key"], "name": name, "mime": mime, "size": len(data),
            "caption": caption or "", "voice": voice}
    if mime.startswith("image/"):
        body["thumb"] = _thumbnail(data)
    return body


def voice_on() -> bool:
    """Apps may offer voice messages: SEALISH_VOICE is on and Hermes's speech-to-text looks set up (stt_ready).
    The models themselves are set in Hermes (``stt.provider``, ``tts.provider``)."""
    if (get_scoped_secret(VOICE_ENV, "") or "").strip().lower() not in ("1", "true", "yes"):
        return False
    try:
        from hermes_cli.config import load_config
        stt = (load_config() or {}).get("stt") or {}
    except Exception:
        return True  # unreadable config: let Hermes decide
    return stt_ready(stt, lambda name: get_scoped_secret(name, ""))


# Hermes's gateway lifecycle notices (its English texts) → their kind: apps show them as passing status, not as
# chat messages ("down": Hermes is stopping or restarting; "online": it is back).
LIFECYCLE_NOTICES = {"⚠️ Hermes is shutting down": "down", "⚠️ Hermes is restarting": "down",
                     "♻️ Gateway online": "online", "♻ Gateway restarted": "online"}


def lifecycle_notice(text: str) -> Optional[str]:
    """The kind of a Hermes restart or shutdown notice ("down" or "online"), or None for any other text."""
    stripped = text.strip()
    return next((kind for prefix, kind in LIFECYCLE_NOTICES.items() if stripped.startswith(prefix)), None)


def server_name() -> str:
    """Profile name shown in the app: SEALISH_NAME, else the profile id ("Hermes" for the main profile)."""
    name = (get_scoped_secret("SEALISH_NAME", "") or "").strip()
    if name:
        return name
    pid = profile_id()
    return "Hermes" if pid == "default" else pid


def _hub_lock() -> asyncio.Lock:
    """One lock for starting or stopping the shared hub (shared across the plugin's per-profile copies)."""
    import sys
    import types
    holder = sys.modules.setdefault(HUB_MODULE, types.ModuleType(HUB_MODULE))
    if getattr(holder, "lock", None) is None:
        holder.lock = asyncio.Lock()
    return holder.lock


class SealishAdapter(BasePlatformAdapter):
    """One profile's Sealish adapter: its conversations, served through the gateway's shared listener."""

    MAX_MESSAGE_LENGTH = MAX_MESSAGE_LENGTH
    # Replies arrive whole (edit_message refuses). Hermes assumes an adapter can edit unless this says no, and
    # with streaming on it would then send the start of a reply and its whole text as two messages.
    SUPPORTS_MESSAGE_EDITING = False

    def __init__(self, config: PlatformConfig):
        super().__init__(config=config, platform=Platform(PLATFORM))
        extra = config.extra or {}
        shared = load_shared_config() or {}  # the deployment's listener settings (`hermes sealish setup`)
        self._host: str = extra.get("host") or shared.get("host") or DEFAULT_HOST  # listen address
        self._port: int = int(extra.get("port") or shared.get("port") or DEFAULT_PORT)  # listen port
        self._data = data_dir()  # this profile's Sealish folder (bound now, while the profile scope is active)
        self._profile = profile_id()  # this profile's id in URLs
        self._name = server_name()  # shown in the app
        self._home = home_chat()  # (home chat id, title), read while the profile scope is active
        self._voice = voice_on()  # apps may offer voice messages for this profile
        self._store: Optional[Store] = None  # this profile's database while connected
        self._keys: Optional[Store] = None  # the deployment database (its Keyring encrypts this profile's data)
        self._server: Optional[ProfileApi] = None  # this profile's API while connected
        self._hub: Optional[Any] = None  # the gateway's shared listener while connected
        self._context: Optional[contextvars.Context] = None  # this profile's scope, for work started by the hub
        self._retry_task: Optional[asyncio.Task] = None  # retries Hermes session deletes that were busy
        self._inbound: dict[str, tuple[str, float]] = {}  # chat_id → (last inbound id, monotonic time)
        self._voice_waiting: dict[str, list[tuple[str, float]]] = {}  # chat_id → voice messages handed to Hermes whose transcript has not come back: (id, monotonic time), oldest first
        self._chat_locks: dict[str, asyncio.Lock] = {}  # chat_id → keeps one chat's messages in order
        self._cards: dict[str, dict[str, Any]] = {}  # card message id → what answering it resolves (open cards)
        self._loop: Optional[asyncio.AbstractEventLoop] = None  # gateway loop (for hook threads)

    @property
    def port(self) -> int:
        """Listening port (tests read the one picked for port 0)."""
        return self._hub.port if self._hub else self._port

    # -- lifecycle ---------------------------------------------------------------

    async def connect(self, *, is_reconnect: bool = False) -> bool:
        """Open this profile's store, join (or start) the gateway's shared listener, deliver leftovers."""
        self._loop = asyncio.get_running_loop()
        self._context = contextvars.copy_context()  # this profile's scope: the hub runs our work inside it
        if not await self._open_key_file():
            return False
        self._keys = devices_store()
        self._store = Store(self._data / CHATS_DB, keyring=self._keys.keyring)
        self._server = ProfileApi(self._profile, self._store, self._name, self._schedule_delivery, _command_list,
                                  self._answer_card_in_scope, self._delete_sessions_in_scope, voice=self._voice,
                                  on_rename=self._rename_in_scope, on_remove=self._remove_in_scope)
        async with _hub_lock():
            hub = shared_hub()
            if hub is not None and getattr(hub, "version", None) != HUB_VERSION:
                logger.error("[%s] another Sealish version already listens in this gateway; update all profiles",
                             self.name)
                return self._abort()
            if hub is None or not hub.running:
                hub = Hub(devices_store())
                try:
                    await hub.start(self._host, self._port)
                except OSError as exc:
                    logger.error("[%s] cannot listen on %s:%s: %s", self.name, self._host, self._port, exc)
                    hub.devices.close()
                    return self._abort()
                set_shared_hub(hub)
            elif (hub.host, hub.requested_port) != (self._host, self._port):
                logger.warning("[%s] Sealish already listens on %s:%s; this profile joins it (its own %s:%s is unused)",
                               self.name, hub.host, hub.requested_port, self._host, self._port)
            if self._profile in hub.profiles:
                logger.error("[%s] profile %s is already served by Sealish", self.name, self._profile)
                return self._abort()
            hub.add(self._server)
            self._hub = hub
        collector.set_sink(_route_metrics)
        self._mark_connected()
        self._wire_plugin_handlers(None)
        logger.info("[%s] serving profile %s (%s) on https://%s:%s/v1/p/%s/", self.name, self._profile, self._name,
                    hub.host, self.port, self._profile)
        for message in self._store.undelivered():
            await self._schedule_delivery(message)
        self._retry_task = self._loop.create_task(self._retry_session_deletes(), context=self._context.copy())
        return True

    async def _open_key_file(self) -> bool:
        """Open the key file before anything is served: the PIN comes from ``SEALISH_PIN`` or
        from the person at the terminal. False: this profile is not served. A refusal is final for this gateway
        (Hermes does not try again); while a person is still awaited, Hermes tries again."""
        try:
            await keyfile.unlock_for_gateway(deployment_dir())
        except keyfile.Pending:
            logger.warning("[%s] sealish_waiting_for_pin: the key file is not opened yet (the PIN is awaited at the "
                           "terminal); Sealish serves nothing until then",
                           self.name)
            return False
        except keyfile.KeyFileError as exc:
            # The fixed word and the refusal's own fixed text: never a PIN, a key or a library's error text.
            logger.error("[%s] %s cause=%s: %s Sealish serves nothing; the rest of Hermes runs. Start the "
                         "gateway again with the PIN.", self.name, keyfile.LOCKED_WORD, exc.code, exc.message)
            self._set_fatal_error(keyfile.LOCKED_WORD, f"{exc.code}: {exc.message}", retryable=False)
            return False
        return True

    def _abort(self) -> bool:
        """Undo a failed connect."""
        for store in (self._store, self._keys):
            if store:
                store.close()
        self._store, self._keys, self._server = None, None, None
        return False

    async def disconnect(self) -> None:
        """Leave the shared listener (stopping it when no profile is left) and close the store."""
        self._running = False
        self._mark_disconnected()
        if self._retry_task:
            self._retry_task.cancel()
            self._retry_task = None
        if self._hub and self._server:
            # End this profile's long-polls first and give them a moment to deliver what they hold, e.g. Hermes's
            # shutdown notice sent just before the gateway stops, so apps learn it is restarting.
            self._server.close()
            await asyncio.sleep(STOP_FLUSH_S)
            async with _hub_lock():
                if self._hub.remove(self._server):
                    await self._hub.stop()
                    if shared_hub() is self._hub:
                        set_shared_hub(None)
        self._hub, self._server = None, None
        for store in (self._store, self._keys):
            if store:
                store.close()
        self._store, self._keys = None, None
        for chat_id in [c for c, a in _LIVE.items() if a is self]:
            _LIVE.pop(chat_id, None)

    async def _schedule_delivery(self, message: dict[str, Any]) -> None:
        """Start handing a message to Hermes inside this profile's scope (returns at once)."""
        asyncio.get_running_loop().create_task(self._deliver(message), context=self._context.copy())

    async def _delete_sessions_in_scope(self, conversation_id: str) -> bool:
        """Delete Hermes's sessions of a deleted chat inside this profile's scope; False = busy, retried later."""
        try:
            done = await asyncio.get_running_loop().create_task(
                asyncio.to_thread(_delete_hermes_sessions, conversation_id), context=self._context.copy())
        except Exception as exc:  # e.g. Hermes's session store cannot be read now: kept as pending, tried again
            logger.warning("sealish: Hermes's sessions of chat %s could not be deleted now: %s",
                           conversation_id[:8], type(exc).__name__)
            done = False
        if self._store:
            self._store.set_hermes_delete_pending(conversation_id, not done)
        return done

    async def _retry_session_deletes(self) -> None:
        """Every minute, retry Hermes session deletes that were refused because a turn was running."""
        while True:
            for conversation_id in (self._store.hermes_delete_pending() if self._store else []):
                await self._delete_sessions_in_scope(conversation_id)
            await asyncio.sleep(SESSION_DELETE_RETRY_S)

    async def _save_settings_in_scope(self, **values: str) -> None:
        """Write values to this profile's .env (as `hermes sealish setup` does) inside this profile's scope."""
        def save() -> None:
            """Imported here so the published function is looked up at call time."""
            from hermes_cli.gateway_setup_wizard import save_env_values
            save_env_values(**values)

        await asyncio.get_running_loop().create_task(asyncio.to_thread(save), context=self._context.copy())

    async def _rename_in_scope(self, name: str) -> None:
        """An app renamed this profile: keep the name for the next start (the API shows it at once)."""
        await self._save_settings_in_scope(SEALISH_NAME=name)
        self._name = name

    async def _remove_in_scope(self) -> bool:
        """An app removed this profile: stop serving it now and after restarts; False when it is the last one."""
        async with _hub_lock():
            if self._hub is None or self._server is None or len(self._hub.profiles) < 2:
                return False
            await self._save_settings_in_scope(SEALISH_ENABLED="false")
            self._hub.remove(self._server)  # others remain, so the listener keeps running
        logger.info("[%s] removed from the app by a paired device; serve it again with `hermes sealish setup`",
                    self.name)
        return True

    async def _answer_card_in_scope(self, message_id: str, value: str) -> tuple[int, str]:
        """Answer a card inside this profile's scope."""
        return await asyncio.get_running_loop().create_task(self._answer_card(message_id, value),
                                                            context=self._context.copy())

    # -- inbound -----------------------------------------------------------------

    async def _deliver(self, message: dict[str, Any]) -> None:
        """Hand one stored user message to the gateway; mark it delivered (or failed)."""
        chat_id, message_id = message["conversation_id"], message["id"]
        async with self._chat_locks.setdefault(chat_id, asyncio.Lock()):
            body = message["body"]
            source = self.build_source(chat_id=chat_id, chat_name="Sealish", chat_type="dm",
                                       user_id=OWNER, user_name=OWNER, message_id=message_id)
            common = {"source": source, "message_id": message_id, "raw_message": None,
                      "timestamp": datetime.now(tz=UTC)}
            if message["type"] == "file":
                try:
                    path, mime = await self._cache_upload(body)
                except Exception:
                    logger.exception("[%s] could not read uploaded file of %s", self.name, message_id[:8])
                    self._status(message_id, "failed")
                    return
                event = MessageEvent(text=str(body.get("caption") or ""),
                                     message_type=_message_kind(mime, bool(body.get("voice"))),
                                     media_urls=[path], media_types=[mime], **common)
            else:
                text = str(body.get("text") or "")
                event = MessageEvent(text=text, message_type=MessageType.COMMAND if text.startswith("/")
                                     else MessageType.TEXT, **common)
            _LIVE[chat_id] = self
            self._inbound[chat_id] = (message_id, time.monotonic())
            if event.message_type == MessageType.VOICE:
                self._voice_waiting.setdefault(chat_id, []).append((message_id, time.monotonic()))
            try:
                await self.handle_message(event)
            except Exception:
                logger.exception("[%s] could not hand message %s to Hermes", self.name, message_id[:8])
                self._status(message_id, "failed")
                return
            self._status(message_id, "delivered")

    async def _cache_upload(self, body: dict[str, Any]) -> tuple[str, str]:
        """Decrypt an uploaded file into Hermes's media cache (where the agent's tools read it); returns (path, mime)."""
        if not self._store:
            raise FileNotFoundError("not connected")
        data = await asyncio.to_thread(self._store.read_file, str(body.get("file_id") or ""),
                                       crypto.b64d(str(body.get("key") or "")))
        mime, name = str(body.get("mime") or "application/octet-stream"), str(body.get("name") or "file")
        ext = Path(name).suffix or mimetypes.guess_extension(mime) or ".bin"
        if mime.startswith("image/"):
            return cache_image_from_bytes(data, ext), mime
        if mime.startswith("audio/"):
            return cache_audio_from_bytes(data, ext), mime
        return cache_document_from_bytes(data, name), mime

    def _status(self, message_id: str, status: str) -> None:
        """Record a status change and wake the apps."""
        if self._store and self._server:
            self._store.set_status(message_id, status)
            self._server.notify()

    # -- outbound ----------------------------------------------------------------

    def _post(self, chat_id: str, mtype: str, body: dict[str, Any]) -> SendResult:
        """Store one Hermes → app message and wake the apps."""
        if not self._store or not self._server:
            return SendResult(success=False, error="not connected", retryable=True)
        message_id = uuid.uuid4().hex
        if not accepts(self._store, chat_id, self._home):  # the user deleted this chat: drop late replies quietly
            return SendResult(success=True, message_id=message_id)
        self._store.add_message(message_id, chat_id, "agent", mtype, body, "sent")
        if mtype != "metrics":
            self._server.stop_typing(chat_id)
            self._unseen()
        self._server.notify()
        _LIVE[chat_id] = self
        return SendResult(success=True, message_id=message_id)

    def _unseen(self) -> None:
        """A message for the user was stored: let the profile's API decide about an ntfy notification."""
        try:
            asyncio.get_running_loop()
            self._server.unseen()
        except RuntimeError:  # called from a hook thread: hand over to the gateway loop
            if self._loop:
                self._loop.call_soon_threadsafe(self._server.unseen)

    async def send(self, chat_id: str, content: str, reply_to: Optional[str] = None,
                   metadata: Optional[dict[str, Any]] = None) -> SendResult:
        """Send a full (never truncated) text message; Hermes's restart notices become one passing notice."""
        if kind := lifecycle_notice(content):
            if not self._store or not self._server:
                return SendResult(success=False, error="not connected", retryable=True)
            self._store.add_notice(content.strip(), kind)
            self._server.notify()
            return SendResult(success=True, message_id=uuid.uuid4().hex)
        if (shown := self._transcript(chat_id, content)) is not None:
            return shown
        return self._post(chat_id, "text", {"text": content})

    def _transcript(self, chat_id: str, content: str) -> Optional[SendResult]:
        """Hermes echoes what it heard in a voice message (``🎙️ "…"``): show it as the user's own message, in
        place of the recording, which is deleted here. None when ``content`` is not such an echo, or no voice
        message of this chat is waiting for one (then it is posted like any text).

        The echo names no message, so it goes to the voice message waiting longest in this chat; one that got no
        echo within VOICE_WAIT_SECONDS (speech-to-text failed) stops waiting and stays a recording."""
        match = TRANSCRIPT_ECHO.match(content.strip())
        if match is None or not self._store or not self._server:
            return None
        now = time.monotonic()
        waiting = [w for w in self._voice_waiting.get(chat_id, []) if now - w[1] <= VOICE_WAIT_SECONDS]
        while waiting:
            message_id = waiting.pop(0)[0]
            self._voice_waiting[chat_id] = waiting
            if self._store.voice_to_transcript(message_id, match.group(1)) is not None:
                self._server.notify()
                return SendResult(success=True, message_id=message_id)
        self._voice_waiting.pop(chat_id, None)
        return None

    async def edit_message(self, chat_id: str, message_id: str, content: str, *,
                           finalize: bool = False) -> SendResult:
        """Edits are not supported: replies arrive whole."""
        return SendResult(success=False, error="Not supported")

    async def send_typing(self, chat_id: str, metadata=None) -> None:
        """Show 'Hermes is typing…' in the app."""
        if self._server:
            self._server.typing(chat_id)

    async def _send_file(self, chat_id: str, path: str, caption: Optional[str], voice: bool = False,
                         file_name: Optional[str] = None) -> SendResult:
        """Keep an encrypted copy of a local file and announce it (the file key is inside the encrypted body)."""
        if not self._store:
            return SendResult(success=False, error="not connected", retryable=True)
        if not accepts(self._store, chat_id, self._home):  # the user deleted this chat: keep no copy
            return SendResult(success=True, message_id=uuid.uuid4().hex)
        body = await asyncio.to_thread(file_body, self._store, chat_id, path, caption, voice, file_name)
        return self._post(chat_id, "file", body)

    async def send_image_file(self, chat_id: str, image_path: str, caption: Optional[str] = None,
                              reply_to: Optional[str] = None, metadata: Optional[dict[str, Any]] = None,
                              **kwargs) -> SendResult:
        """Send a local image (with blurred-preview thumbnail)."""
        return await self._send_file(chat_id, image_path, caption)

    async def send_voice(self, chat_id: str, audio_path: str, caption: Optional[str] = None,
                         reply_to: Optional[str] = None, metadata: Optional[dict[str, Any]] = None,
                         **kwargs) -> SendResult:
        """Send a voice note (e.g. TTS reply)."""
        return await self._send_file(chat_id, audio_path, caption, voice=True)

    async def send_video(self, chat_id: str, video_path: str, caption: Optional[str] = None,
                         reply_to: Optional[str] = None, metadata: Optional[dict[str, Any]] = None,
                         **kwargs) -> SendResult:
        """Send a video file."""
        return await self._send_file(chat_id, video_path, caption)

    async def send_document(self, chat_id: str, file_path: str, caption: Optional[str] = None,
                            file_name: Optional[str] = None, reply_to: Optional[str] = None,
                            metadata: Optional[dict[str, Any]] = None, **kwargs) -> SendResult:
        """Send any file."""
        return await self._send_file(chat_id, file_path, caption, file_name=file_name)

    # -- cards: approvals and clarify questions -------------------------------------

    def _post_card(self, chat_id: str, kind: str, text: str, options: list[dict[str, str]], other: bool,
                   resolves: dict[str, Any]) -> SendResult:
        """Store a card message and remember what answering it resolves."""
        body = {"kind": kind, "text": text, "options": options, "other": other, "state": "open", "answer": ""}
        result = self._post(chat_id, "card", body)
        if result.success:
            self._cards[result.message_id] = {"kind": kind, **resolves}
        return result

    def _close_card(self, message_id: str, state: str, answer: str) -> None:
        """Mark a card answered or expired so the app disables its buttons."""
        self._cards.pop(message_id, None)
        if not self._store:
            return
        message = self._store.message(message_id)
        if message and message["type"] == "card":
            self._store.update_body(message_id, {**message["body"], "state": state, "answer": answer})
            if self._server:
                self._server.notify()

    async def _send_exec_approval_prompt(self, prompt: ExecApprovalPrompt) -> SendResult:
        """Dangerous-command approval as a card with Hermes's own choices (once/session/always/deny)."""
        options = [{"label": label, "value": choice, "style": style} for label, choice, style in prompt.actions]
        return self._post_card(prompt.chat_id, "approval", prompt.text, options, other=False,
                               resolves={"session_key": prompt.session_key, "request_id": prompt.request_id,
                                         "labels": {o["value"]: o["label"] for o in options}})

    async def send_clarify(self, chat_id: str, question: str, choices: Optional[list], clarify_id: str,
                           session_key: str, metadata: Optional[dict[str, Any]] = None) -> SendResult:
        """Multiple-choice question as a card (one button per choice plus Other); otherwise Hermes's text form."""
        try:
            from tools.clarify_gateway import get_pending
            multi = bool(getattr(get_pending(clarify_id), "multi_select", False))
        except Exception:
            multi = False
        if not choices or multi:  # open questions and multi-select keep the text form (numbered reply)
            return await super().send_clarify(chat_id, question, choices, clarify_id, session_key, metadata)
        options = [{"label": str(c), "value": str(i), "style": ""} for i, c in enumerate(choices)]
        return self._post_card(chat_id, "clarify", question, options, other=True,
                               resolves={"clarify_id": clarify_id, "choices": [str(c) for c in choices]})

    async def send_choice_picker(self, chat_id: str, title: str, choices: list, session_key: str,
                                 on_choice_selected, metadata: Optional[dict[str, Any]] = None) -> SendResult:
        """A one-choice setting (e.g. `/reasoning`, `/fast`) as a card; the current value is marked."""
        options = [{"label": str(c.get("label") or c.get("value")), "value": str(i), "style": "",
                    "current": bool(c.get("is_current"))} for i, c in enumerate(choices)]
        return self._post_card(chat_id, "choice", title, options, other=False,
                               resolves={"values": [str(c.get("value")) for c in choices],
                                         "labels": [o["label"] for o in options], "callback": on_choice_selected})

    async def send_model_picker(self, chat_id: str, providers: list, current_model: str, current_provider: str,
                                session_key: str, on_model_selected,
                                metadata: Optional[dict[str, Any]] = None) -> SendResult:
        """`/model` as a card: every model, grouped by provider (``group``), the current one marked."""
        options, picks = [], []
        for provider in providers:
            slug, group = str(provider.get("slug") or ""), str(provider.get("name") or provider.get("slug") or "")
            for model in provider.get("models") or []:
                model_id = str(model)
                options.append({"label": model_id.split("/")[-1], "value": str(len(picks)), "style": "",
                                "group": group, "current": slug == current_provider and model_id == current_model})
                picks.append((model_id, slug))
        if not options:
            return SendResult(success=False, error="no models to show")  # Hermes sends its text list instead
        text = f"Current model: {current_model or 'unknown'}. Pick a model:"
        return self._post_card(chat_id, "model", text, options, other=False,
                               resolves={"picks": picks, "callback": on_model_selected})

    async def send_slash_confirm(self, chat_id: str, title: str, message: str, session_key: str, confirm_id: str,
                                 metadata: Optional[dict[str, Any]] = None) -> SendResult:
        """A slash-command confirmation (e.g. `/reload-mcp`) as a card; an answer is sent to Hermes as the typed
        reply it accepts (`/approve`, `/always`, `/cancel`)."""
        options = [{"label": "Approve once", "value": "once", "style": "primary"},
                   {"label": "Always approve", "value": "always", "style": ""},
                   {"label": "Cancel", "value": "cancel", "style": "danger"}]
        text = f"{title}\n\n{message}" if title and title not in message else message
        return self._post_card(chat_id, "confirm", text, options, other=False,
                               resolves={"chat_id": chat_id, "labels": {o["value"]: o["label"] for o in options}})

    async def retire_clarify_card(self, clarify_id: str, notice: str = "") -> None:
        """The question ended without a tap (timeout, reset): close its card."""
        for message_id, info in list(self._cards.items()):
            if info.get("clarify_id") == clarify_id:
                self._close_card(message_id, "expired", notice or "")

    async def _answer_card(self, message_id: str, value: str) -> tuple[int, str]:
        """Apply the app's answer to a card: (200, "") or (HTTP status, reason)."""
        message = self._store.message(message_id) if self._store else None
        if message is None or message["type"] != "card":
            return 404, "No such card."
        info = self._cards.get(message_id)
        if info is None or message["body"].get("state") != "open":
            if message["body"].get("state") == "open":
                # Stored as open, but nothing waits for it (the gateway restarted since): closed now, so the app
                # stops offering its buttons.
                self._close_card(message_id, "expired", "")
            return 409, "This question is no longer open."
        extra = self.config.extra or {}
        if info["kind"] in ("choice", "model", "confirm"):
            return await self._answer_picker(message_id, message["conversation_id"], info, value, extra)
        if info["kind"] == "approval":
            if value not in info["labels"]:
                return 400, "Unknown choice."
            from gateway.approval_actor import approval_refusal, refusal_text
            from tools.approval import resolve_gateway_approval_card
            if requester := approval_refusal(info["session_key"], OWNER, extra=extra,
                                             request_id=info["request_id"], choice=value):
                return 403, refusal_text(requester)
            count = resolve_gateway_approval_card(info["session_key"], value, info["request_id"], actor_id=OWNER,
                                                  extra=extra)
            if count == 0:
                self._close_card(message_id, "expired", "Already answered or timed out.")
                return 409, "Already answered or timed out."
            self._close_card(message_id, "answered", info["labels"][value])
            return 200, ""
        from gateway.approval_actor import clarify_refusal, refusal_text
        from tools.clarify_gateway import mark_awaiting_text, resolve_gateway_clarify
        if requester := clarify_refusal(info["clarify_id"], OWNER, extra=extra):
            return 403, refusal_text(requester)
        if value == "other":
            if not mark_awaiting_text(info["clarify_id"]):
                self._close_card(message_id, "expired", "")
                return 409, "This question is no longer open."
            self._close_card(message_id, "answered", "Other: type your answer as a message")
            return 200, ""
        if not _is_index(value) or int(value) >= len(info["choices"]):
            return 400, "Unknown choice."
        choice = info["choices"][int(value)]
        if not resolve_gateway_clarify(info["clarify_id"], choice):
            self._close_card(message_id, "expired", "")
            return 409, "This question is no longer open."
        self._close_card(message_id, "answered", choice)
        return 200, ""

    async def _answer_picker(self, message_id: str, chat_id: str, info: dict[str, Any], value: str,
                             extra: dict) -> tuple[int, str]:
        """Answer a choice, model or confirmation card: run Hermes's callback and post what it says."""
        if info["kind"] == "confirm":
            if value not in info["labels"]:
                return 400, "Unknown choice."
            self._close_card(message_id, "answered", info["labels"][value])
            # Hermes resolves a pending confirmation from the typed reply; send it as the user's message.
            text = {"once": "/approve", "always": "/always", "cancel": "/cancel"}[value]
            wire, _ = self._store.add_message(uuid.uuid4().hex, chat_id, "user", "text", {"text": text}, "sent")
            if self._server:
                self._server.notify()
            await self._schedule_delivery(self._store.plain(wire))
            return 200, ""
        count = len(info["picks"] if info["kind"] == "model" else info["values"])
        if not _is_index(value) or int(value) >= count:
            return 400, "Unknown choice."
        from gateway.approval_actor import picker_refusal, refusal_text
        if requester := picker_refusal(info["callback"], OWNER, extra=extra):
            return 403, refusal_text(requester)
        index = int(value)
        self._close_card(message_id, "answered", info["picks"][index][0] if info["kind"] == "model"
                         else info["labels"][index])
        try:
            if info["kind"] == "model":
                model_id, provider = info["picks"][index]
                reply = await info["callback"](chat_id, model_id, provider)
            else:
                reply = await info["callback"](chat_id, info["values"][index])
        except Exception as exc:
            logger.exception("[%s] picker selection failed", self.name)
            reply = f"Could not apply it: {exc}"
        if reply:
            self._post(chat_id, "text", {"text": str(reply)})
        return 200, ""

    async def get_chat_info(self, chat_id: str) -> dict[str, Any]:
        """Every conversation is a DM with the owner."""
        return {"name": "Sealish", "type": "dm", "chat_id": chat_id}

    # -- metrics -----------------------------------------------------------------

    async def send_metrics(self, chat_id: str, turn: TurnMetrics) -> None:
        """Store the finished turn's metrics, tied to the inbound message it answers."""
        inbound = self._inbound.get(chat_id)
        if inbound:
            turn.reply_to = inbound[0]
            turn.turn_seconds = round(time.monotonic() - inbound[1], 2)
        payload = turn.payload()
        payload.pop("type", None)
        self._post(chat_id, "metrics", payload)


def _route_metrics(chat_id: str, turn: TurnMetrics) -> None:
    """Metrics sink: hand a finished turn to the adapter that owns the chat (any thread)."""
    adapter = _LIVE.get(chat_id)
    if adapter and adapter._loop:
        asyncio.run_coroutine_threadsafe(adapter.send_metrics(chat_id, turn), adapter._loop)


# -- registration --------------------------------------------------------------------

def check_requirements() -> bool:
    """Enabled for this profile, and Hermes's messaging libraries (aiohttp) are installed."""
    enabled = (get_scoped_secret("SEALISH_ENABLED", "") or "").strip().lower() in ("1", "true", "yes")
    if enabled and Hub is None:
        from .cli import MESSAGING_HINT
        logger.error("sealish: %s", MESSAGING_HINT)
        return False
    return enabled


def validate_config(config) -> bool:
    """Nothing else to check: the listener settings are shared and have defaults."""
    return True


def is_connected(config) -> bool:
    """Configured when enabled (env or config.yaml)."""
    extra = getattr(config, "extra", {}) or {}
    return check_requirements() or str(extra.get("enabled", "")).lower() in ("1", "true", "yes")


def _env_enablement() -> dict | None:
    """Seed ``extra`` from the profile's env so env-only setups appear in `gateway status`."""
    if not check_requirements():
        return None
    return seed_extra_from_env((("SEALISH_ENABLED", "enabled", None),), home_env=HOME_ENV)  # home: cron, `hermes send`


async def standalone_send(pconfig, chat_id: str, message: str, *, thread_id: Optional[str] = None,
                          media_files: Optional[list] = None, force_document: bool = False) -> dict[str, Any]:
    """Deliver without a gateway in this process (`hermes send`, cron run elsewhere): write the message into this
    profile's store; the running gateway's server sees it within a few seconds (see server.SYNC_RECHECK_S)."""
    def write() -> list[str]:
        """Store the text and files; returns their message ids."""
        keys = devices_store()
        store = Store(data_dir() / CHATS_DB, keyring=keys.keyring)
        try:
            home = home_chat()
            kind = lifecycle_notice(message)
            if kind and not media_files:  # a restart notice: a passing notice, not a message
                store.add_notice(message.strip(), kind)
                return []
            if not accepts(store, chat_id, home):
                return []
            ids = []
            if message.strip():
                ids.append(uuid.uuid4().hex)
                store.add_message(ids[-1], chat_id, "agent", "text", {"text": message}, "sent")
            for item in media_files or []:
                path, voice = (item[0], bool(item[1])) if isinstance(item, (tuple, list)) else (item, False)
                ids.append(uuid.uuid4().hex)
                store.add_message(ids[-1], chat_id, "agent", "file", file_body(store, chat_id, str(path), None, voice),
                                  "sent")
            return ids
        finally:
            store.close()
            keys.close()
    try:
        ids = await asyncio.to_thread(write)
    except keyfile.KeyFileError as exc:  # the key file did not open: its fixed word and text
        return {"error": f"sealish: {keyfile.LOCKED_WORD} ({exc.code}): {exc.message}"}
    except Exception as exc:  # reported to Hermes, which shows it to the caller
        return {"error": f"sealish: {exc}"}
    # No gateway here to see whether a phone is connected: every phone with notifications on that is assigned this
    # profile is told at once.
    if ids:
        keys = devices_store()
        try:
            phones, posted, problem = await notifications.post_all(keys, profile_id())
        finally:
            keys.close()
        if posted < phones:
            logger.warning("[sealish] %s of %s notifications not sent: %s", phones - posted, phones, problem)
    return {"success": True, "message_id": ids[-1] if ids else uuid.uuid4().hex}


def register(ctx) -> None:
    """Plugin entry point: the platform, the metrics hooks and the `hermes sealish` CLI."""
    from .cli import handle as cli_handle, setup as cli_setup
    from .wizard import interactive_setup
    ctx.register_platform(
        name=PLATFORM, label="Sealish", adapter_factory=lambda cfg: SealishAdapter(cfg),
        check_fn=check_requirements, validate_config=validate_config, is_connected=is_connected,
        required_env=["SEALISH_ENABLED"],
        cron_deliver_env_var=HOME_ENV, standalone_sender_fn=standalone_send,
        install_hint="Run `hermes sealish setup <profile>` for each profile, then `hermes sealish pair`.",
        setup_fn=interactive_setup,
        env_enablement_fn=_env_enablement,
        allowed_users_env="SEALISH_ALLOWED_USERS", allow_all_env="SEALISH_ALLOW_ALL_USERS",
        max_message_length=MAX_MESSAGE_LENGTH, emoji="💜",
        dashboard_description="Chat with Hermes from Sealish client apps, served directly by this gateway.",
        platform_hint=(
            "You are talking to the user through a Sealish chat app. It renders full "
            "CommonMark (headings, tables, code blocks with syntax highlighting) and shows whole "
            "messages with no length limit."
        ),
    )
    ctx.register_hook("post_api_request", collector.on_api_request)
    ctx.register_hook("post_llm_call", collector.on_llm_call)
    ctx.register_cli_command("sealish", help="Sealish app protocol: set up, pair devices, list or revoke them",
                             setup_fn=cli_setup, handler_fn=cli_handle,
                             description="Serve Sealish client apps from this Hermes profile.")
