"""Sealish's local store: devices, pairing codes, keys, conversations, messages and the sync event log (SQLite).

Two kinds of database, both opened by the gateway and the ``hermes sealish`` CLI (WAL mode lets them share):
the deployment database ``<main HERMES_HOME>/plugin-data/sealish/deployment.db`` (devices, pairing codes, KEKs)
and one per profile, ``<HERMES_HOME>/plugin-data/sealish/chats.db`` (conversations, messages, files, events).
Message bodies, titles and files are stored encrypted, exactly as apps receive them.
"""

import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional

try:
    import fcntl  # file locks across processes
except ImportError:  # a system without them (Windows): KEKs are then never deleted
    fcntl = None

from . import crypto, keyfile


PAIR_CODE_TTL_S = 300  # a pairing code (and its QR) is valid for 5 minutes
PAIR_CODE_MAX_ATTEMPTS = 5  # wrong guesses allowed per code before it is burned
UPLOAD_WAIT_S = 3600  # an upload whose conversation never got a message is deleted after an hour
REVOKE_MIN_CHARS = 6  # `revoke` needs at least this many characters of a device id
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789"  # no 0/O, 1/I/L, U: easy to read and type
TITLE_LEN = 60  # conversation title = first characters of its first message
DEVICE_TYPE_LEN = 40  # longest device type kept (what a device says it is, at pairing)
DEVICE_TYPE_MARKS = " -_.,()+/"  # kept in a device type besides letters and digits
KEY_LOCK_FILE = "keys.lock"  # lock file for sealing and for retiring KEKs (deployment folder; see KeyUse)
PASSPHRASE_FILE = "passphrase.json"  # pairing passphrase salt and derived key (deployment folder)

# deployment.db: what the whole Hermes shares (the KEKs table is created by crypto.Keyring).
_DEPLOYMENT_SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, created REAL NOT NULL, last_seen REAL,
    revoked INTEGER NOT NULL DEFAULT 0, agree_public BLOB, sign_public BLOB, kem_public BLOB, dsa_public BLOB,
    caps TEXT NOT NULL DEFAULT '', device_secret BLOB, proved TEXT, device_type BLOB, profiles TEXT);
CREATE TABLE IF NOT EXISTS nonces (
    nonce TEXT PRIMARY KEY, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS pair_codes (
    code_hash TEXT PRIMARY KEY, expires REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, profiles TEXT);
CREATE TABLE IF NOT EXISTS notify_topics (
    device_id TEXT PRIMARY KEY, topic TEXT NOT NULL UNIQUE, client TEXT NOT NULL DEFAULT '',
    platform TEXT NOT NULL DEFAULT '', created REAL NOT NULL);
"""
_DEPLOYMENT_TABLES = ("devices", "nonces", "pair_codes", "keks", "notify_topics")  # tables that belong only in deployment.db

# chats.db: one profile's conversations, messages, files and sync log.
_CHATS_SCHEMA = """
CREATE TABLE IF NOT EXISTS conversations (
    id TEXT PRIMARY KEY, title TEXT NOT NULL, created REAL NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL, sender TEXT NOT NULL, type TEXT NOT NULL,
    body TEXT NOT NULL, status TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS files (
    id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL, size INTEGER NOT NULL, path TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS deleted (
    conversation_id TEXT PRIMARY KEY, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS hermes_delete_pending (
    conversation_id TEXT PRIMARY KEY, since REAL NOT NULL);
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, data TEXT NOT NULL, created REAL NOT NULL);
"""
_CHATS_TABLES = ("conversations", "messages", "files", "deleted", "hermes_delete_pending", "events")  # chats.db only


# Keys Hermes's cloud speech-to-text providers read (stt.provider → environment variables).
_STT_KEYS = {"groq": ("GROQ_API_KEY",), "openai": ("VOICE_TOOLS_OPENAI_KEY", "OPENAI_API_KEY"),
             "mistral": ("MISTRAL_API_KEY",), "xai": ("XAI_API_KEY",), "elevenlabs": ("ELEVENLABS_API_KEY",),
             "deepinfra": ("DEEPINFRA_API_KEY",)}


def stt_ready(stt: dict, secret) -> bool:
    """Best-effort: whether Hermes's speech-to-text (the ``stt`` config) looks set up to transcribe. Hermes's own
    check is not in the plugin API, so this reads the same settings: enabled, then a provider with what it needs.
    ``secret(name)`` reads one of the profile's environment values."""
    if str(stt.get("enabled", True)).strip().lower() in ("false", "0", "no", "off"):
        return False
    import importlib.util
    has_key = lambda names: any(str(secret(n) or "").strip() for n in names)  # noqa: E731
    local_ok = (importlib.util.find_spec("faster_whisper") is not None
                or has_key(("HERMES_LOCAL_STT_COMMAND",)))
    provider = str(stt.get("provider") or "").strip().lower()
    if provider in ("", "local"):  # Hermes picks local first, then any cloud provider with a key
        return local_ok or any(has_key(names) for names in _STT_KEYS.values())
    if provider in _STT_KEYS:
        section = stt.get(provider) or {}
        return bool(str(section.get("api_key") or "").strip()) or has_key(_STT_KEYS[provider])
    return True  # "nous", a command provider (stt.providers.<name>) or a plugin: Hermes decides


def sha256_hex(value: str) -> str:
    """Hex SHA-256 of a string (pairing codes are stored only as hashes)."""
    return hashlib.sha256(value.encode()).hexdigest()


def clean_name(name: str, limit: int = 80) -> str:
    """A device name as stored and shown: printable characters only, whitespace joined, at most ``limit`` long. The
    name comes from the phone, and it is printed in the terminal and the log: escape codes must not get there."""
    kept = "".join(ch if ch.isprintable() else " " for ch in str(name))
    return " ".join(kept.split())[:limit] or "device"


def clean_device_type(given: Any) -> str:
    """A device's type as kept and shown: letters, digits, spaces and ``DEVICE_TYPE_MARKS``, cut to
    ``DEVICE_TYPE_LEN`` characters, trimmed; "" for no type. Every other character is left out, so nothing a
    device sends can steer the terminal that lists it."""
    if not isinstance(given, str):
        return ""
    kept = [ch for ch in given if ch.isalnum() or ch in DEVICE_TYPE_MARKS]
    return "".join(kept[:DEVICE_TYPE_LEN]).strip()


def _profile_list(text: Optional[str]) -> Optional[list[str]]:
    """A stored list of profile ids (JSON text) as a list; None (no entry) means every profile. A text that
    cannot be read is an empty list: the device reaches no profile, never more than it was assigned."""
    if text is None:
        return None
    try:
        found = json.loads(text)
    except ValueError:
        return []
    return [str(item) for item in found] if isinstance(found, list) else []


def normalize_code(code: str) -> str:
    """Upper-case code without separators or spaces."""
    return "".join(ch for ch in code.upper() if ch.isalnum())


def data_dir() -> Path:
    """This profile's Sealish folder (created on first use): its conversations, messages and files."""
    from hermes_constants import get_hermes_home, mkdir_under_hermes_home
    return mkdir_under_hermes_home(get_hermes_home() / "plugin-data" / "sealish")


def _root_home(home: Path) -> Path:
    """The deployment's main Hermes home: profiles live in ``<root>/profiles/<name>``."""
    return home.parent.parent if home.parent.name == "profiles" else home


def profile_id() -> str:
    """Id of the active profile in URLs: its folder name, or "default" for the main home."""
    from hermes_constants import get_hermes_home
    home = get_hermes_home()
    return home.name if home.parent.name == "profiles" else "default"


def deployment_dir() -> Path:
    """The deployment-wide Sealish folder (paired devices, pairing codes), shared by all profiles."""
    from hermes_constants import get_hermes_home
    path = _root_home(get_hermes_home()) / "plugin-data" / "sealish"
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o700)
    return path


HOME_ENV = "SEALISH_HOME_CHANNEL"  # per profile .env: the home chat's id (Hermes reads it for cron and `hermes send`)
HOME_NAME_ENV = "SEALISH_HOME_CHANNEL_NAME"  # per profile .env: the home chat's title when it is created
DEFAULT_HOME_NAME = "Hermes updates"  # title when SEALISH_HOME_CHANNEL_NAME is not set
VOICE_ENV = "SEALISH_VOICE"  # per profile .env: "true" lets apps offer voice messages
DEPLOYMENT_DB = "deployment.db"  # devices, pairing codes and KEKs
CHATS_DB = "chats.db"  # one profile's conversations


def announce_new_key(devices: "Store") -> None:
    """Tell the apps of every profile that a new KEK started (one ``keys`` sync event per profile), so they fetch
    it without waiting for their next refused message."""
    for path in profile_databases():
        chats = Store(path, keyring=devices.keyring)
        try:
            chats.announce_keys()
        finally:
            chats.close()


def _device_secret_aad(device_id: str) -> str:
    """AAD of a device's device secret as it is stored."""
    return f"sealish/v1|device-secret|{device_id}"


def _device_type_aad(device_id: str) -> str:
    """AAD of a device's type as it is stored."""
    return f"sealish/v1|device-type|{device_id}"


def devices_store() -> "Store":
    """The deployment's device, pairing-code and key database (with its Keyring)."""
    folder = deployment_dir()
    # Opened before the database is made: a refused key file (no PIN yet) leaves no database without its key.
    keyfile.master_key(folder)
    return Store(folder / DEPLOYMENT_DB, deployment=True)


def chats_store(keyring: "crypto.Keyring") -> "Store":
    """This profile's conversation database, encrypting with the deployment's keys."""
    return Store(data_dir() / CHATS_DB, keyring=keyring)


def profile_databases() -> list[Path]:
    """Every profile's ``chats.db`` of this deployment that exists: the main profile's, then ``profiles/<name>``."""
    from hermes_constants import get_hermes_home
    root = _root_home(get_hermes_home())
    homes = [root] + sorted(p for p in (root / "profiles").glob("*") if p.is_dir())
    found = [h / "plugin-data" / "sealish" / CHATS_DB for h in homes]
    return [db for db in found if db.exists()]


class KeyUse:
    """A lock on the deployment's KEKs across processes (gateway, CLI, `hermes send`): whoever seals an item
    holds it shared from reading the current KEK until the item is written; deleting a KEK needs it alone."""

    def __init__(self, folder: Path) -> None:
        self._path = folder / KEY_LOCK_FILE  # the lock file (empty)
        self.works = fcntl is not None  # False where the system has no file locks: KEKs are then never deleted

    @contextmanager
    def hold(self, alone: bool = False) -> Iterator[None]:
        """Hold the lock (shared, or alone) for the length of the ``with`` block."""
        if fcntl is None:
            yield
            return
        fd = os.open(self._path, os.O_RDWR | os.O_CREAT, 0o600)  # an own handle each time: threads do not share it
        try:
            fcntl.flock(fd, fcntl.LOCK_EX if alone else fcntl.LOCK_SH)
            yield
        finally:
            os.close(fd)  # closing releases the lock


def relock_all(devices: "Store") -> dict[str, int]:
    """Lock every profile's stored items again with the current KEK, then delete each older KEK that nothing
    is locked with any more. Returns {relocked, unreadable, deleted, kept}: ``deleted`` = KEKs deleted by this
    run; ``kept`` = older KEKs kept because items are still locked with them.

    Safe to stop at any point and to run again: each item is replaced in one write, and a KEK is deleted only
    after a count, made while no process can seal, finds nothing locked with it in any profile.
    """
    keyring, out = devices.keyring, {"relocked": 0, "unreadable": 0, "deleted": 0, "kept": 0}

    def sweep(held: bool) -> set[str]:
        """Re-lock each profile's items; returns the KEK ids still named afterwards."""
        used: set[str] = set()
        for path in profile_databases():
            chats = Store(path, keyring=keyring)
            try:
                changed, failed = chats.relock(held=held)
                out["relocked"] += changed
                out["unreadable"] += failed
                used |= chats.kek_ids_in_use()
            finally:
                chats.close()
        return used

    sweep(False)  # the long part, while everything keeps running
    lock = KeyUse(keyring.folder)
    if not lock.works:
        out["kept"] = len(keyring.older())
        return out
    with lock.hold(alone=True):  # nobody is sealing now: what the count finds is all there is
        out["unreadable"] = 0
        used = sweep(True)
        for kek_id in keyring.older():
            # "?" = an envelope whose KEK id cannot be read: which KEK it needs is unknown, so none is deleted.
            if kek_id in used or "?" in used or not keyring.delete(kek_id):
                out["kept"] += 1
            else:
                out["deleted"] += 1
    if out["deleted"]:
        keyring.forget_deleted()
    return out


def load_shared_config() -> Optional[dict[str, Any]]:
    """The deployment-wide settings {host, port, app_address, tls_proxy, allow_ecc_only_phones}, or None if not
    set up yet.
    ``allow_ecc_only_phones``: phones that pair with P-256 only are allowed (refused unless it was set: such a
    phone has no post-quantum protection, and all paired phones share the same keys)."""
    path = deployment_dir() / "config.json"
    try:
        data = json.loads(path.read_text())
        return {"host": str(data["host"]), "port": int(data["port"]),
                "app_address": str(data.get("app_address") or ""), "tls_proxy": bool(data.get("tls_proxy", False)),
                "allow_ecc_only_phones": bool(data.get("allow_ecc_only_phones", False))}
    except (OSError, ValueError, KeyError, TypeError):
        return None


def save_shared_config(host: str, port: int, app_address: Optional[str] = None,
                       tls_proxy: Optional[bool] = None, allow_ecc_only_phones: Optional[bool] = None) -> None:
    """Write the deployment-wide settings (used by every profile); ``app_address``, ``tls_proxy`` or
    ``allow_ecc_only_phones`` None keeps the saved value. ``tls_proxy``: HTTPS ends at a proxy (e.g. Cloudflare Tunnel) that forwards to
    Sealish. ``allow_ecc_only_phones``: phones that pair with P-256 only are allowed."""
    path = deployment_dir() / "config.json"
    saved = load_shared_config() or {}
    if app_address is None:
        app_address = saved.get("app_address", "")
    if tls_proxy is None:
        tls_proxy = saved.get("tls_proxy", False)
    if allow_ecc_only_phones is None:
        allow_ecc_only_phones = saved.get("allow_ecc_only_phones", False)
    crypto.write_private(path, (json.dumps({
        "host": host, "port": port, "app_address": app_address, "tls_proxy": tls_proxy,
        "allow_ecc_only_phones": allow_ecc_only_phones}, indent=2) + "\n").encode())


def ecc_only_allowed() -> bool:
    """Whether phones that support only elliptic-curve cryptography (P-256, no post-quantum part) may pair; the
    setup question, no unless it was answered with yes. Read each time, so a change applies without a restart."""
    return (load_shared_config() or {}).get("allow_ecc_only_phones", False)


def load_passphrase() -> Optional[tuple[bytes, bytes]]:
    """The pairing passphrase as (salt, key) (``crypto.passphrase_key``), or None when none is set."""
    try:
        data = json.loads((deployment_dir() / PASSPHRASE_FILE).read_text())
        return crypto.b64d(data["salt"]), crypto.b64d(data["key"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def save_passphrase(passphrase: Optional[str]) -> None:
    """Set the pairing passphrase (a new salt; only the derived key is kept), or remove it with None. Every
    paired phone's request key is another one from then on: a phone asks for the new passphrase at its next call
    (after a removal it goes on without asking)."""
    path = deployment_dir() / PASSPHRASE_FILE
    if passphrase is None:
        path.unlink(missing_ok=True)
        return
    salt = secrets.token_bytes(crypto.SALT_BYTES)
    key = crypto.passphrase_key(passphrase, salt)
    crypto.write_private(path, (json.dumps({"salt": crypto.b64e(salt), "key": crypto.b64e(key)}) + "\n").encode())


class Store:
    """Thread-safe access to one profile's Sealish database."""

    def __init__(self, path: Path, keyring: Optional["crypto.Keyring"] = None, deployment: bool = False) -> None:
        self.path = path  # database file
        self.files_dir = path.parent / "blobs"  # encrypted attachments (profile databases only)
        if not deployment:
            self.files_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()  # one writer at a time inside this process
        self._key_use = KeyUse(keyring.folder) if keyring is not None else None  # held while sealing (chats only)
        self._nonces_swept = 0.0  # when expired request nonces were last deleted
        if not path.exists():  # created 0600 here: SQLite would create it with the default mode
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600))
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)  # autocommit
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA busy_timeout=5000")
        # Deleted rows are overwritten with zeros in the database file (a deleted chat, a used nonce, the old
        # envelope of a re-locked item): without it SQLite only marks the space as free.
        self._db.execute("PRAGMA secure_delete=ON")
        retired = self._retire_old_devices() if deployment else 0
        self._db.executescript(_DEPLOYMENT_SCHEMA if deployment else _CHATS_SCHEMA)
        if deployment:
            self._add_device_columns()
            self._add_columns("pair_codes", (("profiles", "TEXT"),))
        self._drop_empty(_CHATS_TABLES if deployment else _DEPLOYMENT_TABLES)
        path.chmod(0o600)
        # The deployment database owns the keys; a profile database borrows them.
        try:
            self.keyring = crypto.Keyring(path.parent, self._db, self._lock) if deployment else keyring
        except BaseException:  # the key file did not open (keyfile.KeyFileError): no connection is left behind
            self._db.close()
            raise
        if retired and deployment:
            self.keyring.rotate()  # devices paired the old way are revoked: new messages get a new KEK

    def close(self) -> None:
        """Close the database."""
        self._db.close()

    def _drop_empty(self, tables: tuple[str, ...]) -> None:
        """Drop tables that belong to the other kind of database, but only when they are empty (never loses data)."""
        existing = {r["name"] for r in self._db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        for table in tables:
            if table in existing and self._db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0:
                self._db.execute(f"DROP TABLE {table}")

    def _retire_old_devices(self) -> int:
        """Rebuild a devices table from before hardware-held device keys; its devices are kept as revoked (they
        pair again). Returns how many were revoked."""
        columns = [r["name"] for r in self._db.execute("PRAGMA table_info(devices)")]
        if not columns or "sign_public" in columns:
            return 0
        active = self._db.execute("SELECT COUNT(*) FROM devices WHERE revoked = 0").fetchone()[0]
        self._db.executescript("""
            BEGIN;
            CREATE TABLE devices_new (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, created REAL NOT NULL, last_seen REAL,
                revoked INTEGER NOT NULL DEFAULT 0, agree_public BLOB, sign_public BLOB);
            INSERT INTO devices_new (id, name, created, last_seen, revoked)
                SELECT id, name, created, last_seen, 1 FROM devices;
            DROP TABLE devices;
            ALTER TABLE devices_new RENAME TO devices;
            COMMIT;""")
        return active

    def _add_device_columns(self) -> None:
        """Add the post-quantum columns to a devices table from before them (its devices stay P-256 devices), and
        the columns of the device secret and of the passphrase a device proved (a device from before them has no
        device secret: its calls are refused until it pairs again), and the columns of a device's type and of its
        profiles (a device from before them has no type and reaches every profile, as before)."""
        self._add_columns("devices", (("kem_public", "BLOB"), ("dsa_public", "BLOB"),
                                      ("caps", "TEXT NOT NULL DEFAULT ''"), ("device_secret", "BLOB"),
                                      ("proved", "TEXT"), ("device_type", "BLOB"), ("profiles", "TEXT")))

    def _add_columns(self, table: str, wanted: tuple[tuple[str, str], ...]) -> None:
        """Add the columns (name, SQL type) that a table from an earlier Sealish does not have."""
        columns = {r["name"] for r in self._db.execute(f"PRAGMA table_info({table})")}
        for name, kind in wanted:
            if name not in columns:
                try:
                    self._db.execute(f"ALTER TABLE {table} ADD COLUMN {name} {kind}")
                except sqlite3.OperationalError:  # another process (gateway or CLI) added it at the same moment
                    pass

    # -- pairing and devices -----------------------------------------------------

    def new_pair_code(self, profiles: Optional[list[str]] = None) -> str:
        """Create a single-use pairing code (XXXX-XXXX, about 39 bits) and store only its hash; it ends every
        earlier code, so a QR that someone else saw stops working when a new one is shown. ``profiles``: the
        profiles the device that pairs with it is assigned; None: every profile."""
        raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(8))
        with self._lock:
            self._db.execute("DELETE FROM pair_codes")
            # The list is kept with the code, so a pairing can never get the list of another code.
            self._db.execute("INSERT INTO pair_codes (code_hash, expires, profiles) VALUES (?, ?, ?)",
                             (sha256_hex(raw), time.time() + PAIR_CODE_TTL_S,
                              None if profiles is None else json.dumps(profiles)))
        return f"{raw[:4]}-{raw[4:]}"

    def redeem_pair_code(self, code: str, device_name: str) -> Optional[str]:
        """Use a code: on success delete it and return the new device's id; None if invalid or expired. The new
        device is assigned the profiles named with the code (none named: every profile)."""
        code_hash = sha256_hex(normalize_code(code))
        with self._lock:
            row = self._db.execute("SELECT expires, profiles FROM pair_codes WHERE code_hash = ?",
                                   (code_hash,)).fetchone()
            if row is None or row["expires"] < time.time():
                return None
            self._db.execute("DELETE FROM pair_codes WHERE code_hash = ?", (code_hash,))
            device_id = uuid.uuid4().hex
            # In the same write as the entry: the device's first call finds what it is assigned.
            self._db.execute("INSERT INTO devices (id, name, created, profiles) VALUES (?, ?, ?, ?)",
                             (device_id, clean_name(device_name), time.time(), row["profiles"]))
        return device_id

    def count_failed_guess(self) -> None:
        """A wrong code was tried: every open code loses one attempt; burned codes are deleted."""
        with self._lock:
            self._db.execute("UPDATE pair_codes SET attempts = attempts + 1")
            self._db.execute("DELETE FROM pair_codes WHERE attempts >= ?", (PAIR_CODE_MAX_ATTEMPTS,))

    def set_device_keys(self, device_id: str, agree_public: bytes, sign_public: bytes,
                        kem_public: Optional[bytes] = None, dsa_public: Optional[bytes] = None, caps: str = "") -> None:
        """Keep a device's public keys from pairing: key agreement (KEKs are wrapped to it) and signing (its calls).
        A post-quantum device also has ``kem_public`` (ML-KEM-1024) and ``dsa_public`` (ML-DSA-87); having them
        marks it as post-quantum for good. ``caps``: the capabilities it listed, e.g. "ml-kem-1024,ml-dsa-87"."""
        with self._lock:
            self._db.execute("UPDATE devices SET agree_public = ?, sign_public = ?, kem_public = ?, dsa_public = ?, "
                             "caps = ? WHERE id = ?", (agree_public, sign_public, kem_public, dsa_public, caps[:200],
                                                     device_id))

    def set_device_secret(self, device_id: str, secret: bytes) -> None:
        """Keep a device's device secret from pairing (with the passphrase key it makes the key of the MAC of its
        calls and their answers), sealed with the master key like the KEKs."""
        with self._lock:
            self._db.execute("UPDATE devices SET device_secret = ? WHERE id = ?",
                             (self.keyring.wrap(secret, _device_secret_aad(device_id)), device_id))

    def set_device_type(self, device_id: str, kind: str) -> None:
        """Keep the type a device gave at pairing (already cleaned, ``clean_device_type``), sealed with the master
        key like the device secret; an empty one is kept as no type."""
        sealed = self.keyring.wrap(kind.encode(), _device_type_aad(device_id)) if kind else None
        with self._lock:
            self._db.execute("UPDATE devices SET device_type = ? WHERE id = ?", (sealed, device_id))

    def device_type(self, device_id: str) -> str:
        """The type a device gave at pairing; "" when it gave none (or the stored one does not open). Only the
        listing reads it: no call of an app does."""
        row = self._db.execute("SELECT device_type FROM devices WHERE id = ?", (device_id,)).fetchone()
        if row is None or not row["device_type"]:
            return ""
        try:
            return self.keyring.unwrap(bytes(row["device_type"]), _device_type_aad(device_id)).decode()
        except (crypto.CryptoError, ValueError):
            return ""

    def device_profiles(self, device_id: str) -> Optional[list[str]]:
        """The profiles a device is assigned, by id; None: every profile, also one added later (what a device
        has unless a list was set). An empty list: no profile."""
        row = self._db.execute("SELECT profiles FROM devices WHERE id = ?", (device_id,)).fetchone()
        return _profile_list(row["profiles"]) if row else None

    def set_device_profiles(self, device_id: str, profiles: Optional[list[str]]) -> bool:
        """Assign a device its profiles (None: every profile again); False when no device has this id. Counts
        from the device's next call: the gateway reads the entry at every call."""
        with self._lock:
            return self._db.execute("UPDATE devices SET profiles = ? WHERE id = ?",
                                    (None if profiles is None else json.dumps(profiles), device_id)).rowcount > 0

    def assigned(self, device_id: str, profile: str) -> bool:
        """Whether a device may use a profile: it has every profile, or this one is in its list."""
        profiles = self.device_profiles(device_id)
        return profiles is None or profile in profiles

    def set_proved(self, device_id: str, mark: str) -> None:
        """Record the passphrase a device proved, by pairing or by a valid call, as its mark
        (``crypto.passphrase_mark``)."""
        with self._lock:
            self._db.execute("UPDATE devices SET proved = ? WHERE id = ?", (mark, device_id))

    def device(self, device_id: str) -> Optional[dict[str, Any]]:
        """A paired device {id, name, revoked, agree_public, sign_public, kem_public, dsa_public, pq,
        device_secret, proved, profiles}, or None (unknown, or pairing not finished). ``pq``: it paired in
        post-quantum mode (both extra keys are set). ``device_secret``: None for a device from before device
        secrets, or one whose stored secret does not open. ``proved``: the mark of the passphrase it last proved,
        or None. ``profiles``: the ids of the profiles it is assigned, or None for every profile."""
        row = self._db.execute("SELECT id, name, revoked, agree_public, sign_public, kem_public, dsa_public, "
                               "device_secret, proved, profiles FROM devices WHERE id = ? AND sign_public IS NOT "
                               "NULL", (device_id,)).fetchone()
        if row is None:
            return None
        kem, dsa, device_secret = row["kem_public"], row["dsa_public"], None
        if row["device_secret"]:
            try:
                device_secret = self.keyring.unwrap(bytes(row["device_secret"]), _device_secret_aad(device_id))
            except crypto.CryptoError:
                pass
        return {**dict(row), "revoked": bool(row["revoked"]), "agree_public": bytes(row["agree_public"]),
                "sign_public": bytes(row["sign_public"]), "kem_public": bytes(kem) if kem else None,
                "dsa_public": bytes(dsa) if dsa else None, "pq": bool(kem and dsa), "device_secret": device_secret,
                "profiles": _profile_list(row["profiles"])}

    def mark_seen(self, device_id: str) -> None:
        """Remember when a device last made a valid call."""
        with self._lock:
            self._db.execute("UPDATE devices SET last_seen = ? WHERE id = ?", (time.time(), device_id))

    def use_nonce(self, device_id: str, nonce: str) -> bool:
        """Record a request nonce; False if this device already used it (a replay). Expired ones are dropped."""
        now = time.time()
        with self._lock:
            if now - self._nonces_swept > 60:
                self._db.execute("DELETE FROM nonces WHERE expires < ?", (now,))
                self._nonces_swept = now
            try:
                self._db.execute("INSERT INTO nonces (nonce, expires) VALUES (?, ?)",
                                 (f"{device_id}|{nonce}", now + 2 * crypto.REQUEST_WINDOW_S))
            except sqlite3.IntegrityError:
                return False
        return True

    def devices(self) -> list[dict[str, Any]]:
        """All devices, newest first; ``pq``: paired in post-quantum mode; ``caps``: the capabilities it listed
        when pairing; ``paired``: its pairing finished (it has keys); ``profiles``: the ids of the profiles it is
        assigned, or None for every profile. The type is not here: it is sealed (``device_type``)."""
        rows = self._db.execute("SELECT id, name, created, last_seen, revoked, caps, profiles, kem_public IS NOT "
                                "NULL AND dsa_public IS NOT NULL AS pq, sign_public IS NOT NULL AS paired FROM "
                                "devices ORDER BY created DESC")
        return [{**dict(r), "pq": bool(r["pq"]), "paired": bool(r["paired"]),
                 "profiles": _profile_list(r["profiles"])} for r in rows]

    def ecc_only_devices(self) -> list[dict[str, Any]]:
        """The paired devices that are not revoked and use P-256 only (no post-quantum keys), newest first."""
        return [d for d in self.devices() if not d["revoked"] and not d["pq"] and d["paired"]]

    def revoke_devices(self, device_ids: list[str]) -> int:
        """Revoke the devices with exactly these ids; returns how many were revoked. Only the entries stop
        working: no key changes (a new KEK is a separate decision, `hermes sealish rotate-keys`). A revoked device's
        notification topic is forgotten: nothing is posted to it any more."""
        count = 0
        with self._lock:
            for device_id in device_ids:
                count += self._db.execute("UPDATE devices SET revoked = 1 WHERE id = ? AND revoked = 0",
                                          (device_id,)).rowcount
            self._db.execute("DELETE FROM notify_topics WHERE device_id IN (SELECT id FROM devices WHERE revoked = 1)")
        return count

    def active_devices(self, device_id_prefix: str) -> list[dict[str, Any]]:
        """The devices that are not revoked and whose id starts with the given characters (compared as plain
        text: "%" and "_" mean themselves)."""
        return [d for d in self.devices() if not d["revoked"] and d["id"].startswith(device_id_prefix)]

    # -- notification topics (one per phone that turned its notifications on) -----

    def set_notify_topic(self, device_id: str, topic: str, client: str, platform: str) -> dict[str, Any]:
        """Give a device its notification topic, or update client and platform when it has one; returns its row
        {device_id, topic, client, platform}. The topic of a device never changes while it has one."""
        with self._lock:
            self._db.execute("INSERT INTO notify_topics (device_id, topic, client, platform, created) "
                             "VALUES (?, ?, ?, ?, ?) ON CONFLICT(device_id) DO UPDATE SET client = excluded.client, "
                             "platform = excluded.platform", (device_id, topic, client, platform, time.time()))
        return self.notify_topic(device_id)

    def notify_topic(self, device_id: str) -> Optional[dict[str, Any]]:
        """A device's notification topic row, or None when its notifications are off."""
        row = self._db.execute("SELECT device_id, topic, client, platform FROM notify_topics WHERE device_id = ?",
                               (device_id,)).fetchone()
        return dict(row) if row else None

    def drop_notify_topic(self, device_id: str) -> bool:
        """Forget a device's notification topic; returns whether it had one."""
        with self._lock:
            return self._db.execute("DELETE FROM notify_topics WHERE device_id = ?", (device_id,)).rowcount > 0

    def notify_topics(self) -> list[dict[str, Any]]:
        """The topics of every device that is paired and not revoked: [{device_id, topic, client, platform,
        profiles}]. ``profiles``: the ids of the profiles the device is assigned, or None for every profile."""
        rows = self._db.execute("SELECT t.device_id, t.topic, t.client, t.platform, d.profiles FROM notify_topics t "
                                "JOIN devices d ON d.id = t.device_id WHERE d.revoked = 0 ORDER BY t.created")
        return [{**dict(r), "profiles": _profile_list(r["profiles"])} for r in rows]

    # -- conversations and messages ----------------------------------------------

    def _event(self, kind: str, data: dict[str, Any]) -> int:
        """Append one sync event (caller holds the lock); returns its sequence number."""
        cur = self._db.execute("INSERT INTO events (kind, data, created) VALUES (?, ?, ?)",
                               (kind, json.dumps(data), time.time()))
        return int(cur.lastrowid)

    # -- encryption helpers (the profile database holds only sealed bodies and titles) ----------

    @contextmanager
    def _sealing(self, held: bool = False) -> Iterator[None]:
        """The write lock for a change that seals with the current KEK: also holds the deployment's key lock
        (shared), so the KEK cannot be deleted before the item is written. ``held``: the caller holds it alone."""
        if held:
            with self._lock:
                yield
            return
        with self._key_use.hold(), self._lock:
            yield

    def old_key(self, envelope: Any) -> bool:
        """Whether an envelope from an app names a KEK that is not the current one. After a rotation an older
        KEK may also be held by a revoked device, so nothing new is accepted under it."""
        return isinstance(envelope, dict) and envelope.get("kek") != self.keyring.current()[0]

    def relock(self, held: bool = False) -> tuple[int, int]:
        """Lock every stored title, message body and their copies in the sync log again with the current KEK:
        (changed, unreadable). Each item is opened and sealed again (new DEK, same plain content) and replaced
        in one write, so stopping part-way loses nothing; unreadable items keep their envelope."""
        changed = failed = 0
        for table, key, column, kek_path, where, reseal in (
                ("messages", "id", "body", "$.kek", "1", self._reseal_message),
                ("conversations", "id", "title", "$.kek", "1", self._reseal_title),
                ("events", "seq", "data", "$.enc.kek", "kind = 'message'", self._reseal_message_event),
                ("events", "seq", "data", "$.title.kek", "kind = 'conversation'", self._reseal_title_event)):
            current = self.keyring.current()[0]
            keys = [r[0] for r in self._db.execute(
                f"SELECT {key} FROM {table} WHERE {where} AND json_extract({column}, '{kek_path}') != ?", (current,))]
            for item in keys:
                with self._sealing(held):
                    row = self._db.execute(f"SELECT * FROM {table} WHERE {key} = ?", (item,)).fetchone()
                    if row is None:
                        continue
                    try:
                        sealed = reseal(row)
                    except (crypto.CryptoError, ValueError, KeyError, TypeError):
                        failed += 1
                        continue
                    # Only if nobody (another process) changed the item since it was read.
                    done = self._db.execute(f"UPDATE {table} SET {column} = ? WHERE {key} = ? AND {column} = ?",
                                            (sealed, item, row[column])).rowcount
                    changed += done
        if changed:
            self.announce_keys(held)
        return changed, failed

    def announce_keys(self, held: bool = False) -> None:
        """Tell this profile's apps to fetch the KEKs: one ``keys`` sync event that names the current KEK."""
        with self._sealing(held):
            self._db.execute("DELETE FROM events WHERE kind = 'keys'")
            self._event("keys", {"kek": self.keyring.current()[0]})

    def _reseal_message(self, row: sqlite3.Row) -> str:
        """A message row's body sealed again with the current KEK (JSON text)."""
        body = self.open_body(row["conversation_id"], row["id"], row["sender"], row["type"], json.loads(row["body"]))
        return self._seal_body(row["conversation_id"], row["id"], row["sender"], row["type"], body)

    def _reseal_title(self, row: sqlite3.Row) -> str:
        """A conversation row's title sealed again with the current KEK (JSON text)."""
        return self._seal_title(row["id"], self.open_title(row["id"], json.loads(row["title"])))

    def _reseal_message_event(self, row: sqlite3.Row) -> str:
        """A ``message`` sync event with its body sealed again with the current KEK (JSON text)."""
        data = json.loads(row["data"])
        ids = (data["conversation_id"], data["id"], data["sender"], data["type"])
        data["enc"] = json.loads(self._seal_body(*ids, self.open_body(*ids, data["enc"])))
        return json.dumps(data)

    def _reseal_title_event(self, row: sqlite3.Row) -> str:
        """A ``conversation`` sync event with its title sealed again with the current KEK (JSON text)."""
        data = json.loads(row["data"])
        data["title"] = json.loads(self._seal_title(data["id"], self.open_title(data["id"], data["title"])))
        return json.dumps(data)

    def kek_ids_in_use(self) -> set[str]:
        """The KEK ids named by any stored envelope (titles, message bodies, their copies in the sync log); an
        envelope without a readable id counts as "?" (so no KEK is deleted on its account by mistake)."""
        found: set[str] = set()
        for table, column, kek_path, where in (("messages", "body", "$.kek", "1"), ("conversations", "title", "$.kek", "1"),
                                               ("events", "data", "$.enc.kek", "kind = 'message'"),
                                               ("events", "data", "$.title.kek", "kind = 'conversation'")):
            found |= {str(r[0]) if r[0] is not None else "?" for r in self._db.execute(
                f"SELECT DISTINCT json_extract({column}, '{kek_path}') FROM {table} WHERE {where}")}
        return found

    def _seal_title(self, conversation_id: str, title: str) -> str:
        """A title envelope as stored (JSON text)."""
        kek_id, kek = self.keyring.current()
        env = crypto.seal_envelope(kek_id, kek, title.encode(), lambda k: crypto.title_aad(conversation_id, k))
        return json.dumps(env)

    def open_title(self, conversation_id: str, env: Any) -> str:
        """Plain text of a title envelope."""
        try:
            return crypto.open_envelope(env, self.keyring.get, lambda k: crypto.title_aad(conversation_id, k)).decode()
        except UnicodeDecodeError as exc:  # an app sealed bytes that are no text
            raise crypto.CryptoError("not text") from exc

    def _seal_body(self, conversation_id: str, message_id: str, sender: str, mtype: str, body: dict) -> str:
        """A message body envelope as stored (JSON text)."""
        kek_id, kek = self.keyring.current()
        env = crypto.seal_json(kek_id, kek, body,
                               lambda k: crypto.msg_aad(conversation_id, message_id, sender, mtype, k))
        return json.dumps(env)

    def open_body(self, conversation_id: str, message_id: str, sender: str, mtype: str, env: Any) -> dict:
        """Plain body of a message envelope (CryptoError if it does not belong to this message)."""
        body = crypto.open_json(env, self.keyring.get,
                                lambda k: crypto.msg_aad(conversation_id, message_id, sender, mtype, k))
        if not isinstance(body, dict):
            raise crypto.CryptoError("body is not an object")
        return body

    def _plain(self, message: dict[str, Any]) -> dict[str, Any]:
        """A wire message with its body decrypted (for the adapter; never sent)."""
        body = self.open_body(message["conversation_id"], message["id"], message["sender"], message["type"],
                              message["enc"])
        return {**{k: v for k, v in message.items() if k != "enc"}, "body": body}

    def _conversation_out(self, row: sqlite3.Row) -> dict[str, Any]:
        """Wire form of a conversation row (title as an envelope)."""
        return {"id": row["id"], "title": json.loads(row["title"]), "created": row["created"],
                "updated": row["updated"]}

    def _touch_conversation(self, conversation_id: str, title_hint: str) -> None:
        """Create the conversation on first use or bump its update time (caller holds the lock)."""
        now = time.time()
        row = self._db.execute("SELECT id FROM conversations WHERE id = ?", (conversation_id,)).fetchone()
        if row is None:
            title = " ".join(title_hint.split())[:TITLE_LEN] or "New chat"
            self._db.execute("INSERT INTO conversations (id, title, created, updated) VALUES (?, ?, ?, ?)",
                             (conversation_id, self._seal_title(conversation_id, title), now, now))
        else:
            self._db.execute("UPDATE conversations SET updated = ? WHERE id = ?", (now, conversation_id))
        row = self._db.execute("SELECT * FROM conversations WHERE id = ?", (conversation_id,)).fetchone()
        self._event("conversation", self._conversation_out(row))

    def add_message(self, message_id: str, conversation_id: str, sender: str, mtype: str,
                    body: dict[str, Any], status: str) -> tuple[dict[str, Any], bool]:
        """Store a message once (ids are idempotency keys), encrypted; returns (wire message, created_now)."""
        with self._sealing():
            existing = self._db.execute("SELECT * FROM messages WHERE id = ?", (message_id,)).fetchone()
            if existing is not None:
                return _message_out(existing), False
            self._touch_conversation(conversation_id, str(body.get("text") or body.get("name") or ""))
            now = time.time()
            self._db.execute(
                "INSERT INTO messages (id, conversation_id, sender, type, body, status, created) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (message_id, conversation_id, sender, mtype,
                 self._seal_body(conversation_id, message_id, sender, mtype, body), status, now))
            row = self._db.execute("SELECT * FROM messages WHERE id = ?", (message_id,)).fetchone()
            message = _message_out(row)
            self._event("message", message)
        return message, True

    def set_status(self, message_id: str, status: str) -> None:
        """Change a message's delivery status and log it for sync."""
        with self._lock:
            row = self._db.execute("SELECT conversation_id, status FROM messages WHERE id = ?",
                                   (message_id,)).fetchone()
            if row is None or row["status"] == status:
                return
            self._db.execute("UPDATE messages SET status = ? WHERE id = ?", (status, message_id))
            self._event("status", {"message_id": message_id, "conversation_id": row["conversation_id"],
                                   "status": status})

    def update_body(self, message_id: str, body: dict[str, Any]) -> Optional[dict[str, Any]]:
        """Replace a message's body (e.g. a card was answered), re-encrypted, and log the new version for sync."""
        with self._sealing():
            row = self._db.execute("SELECT * FROM messages WHERE id = ?", (message_id,)).fetchone()
            if row is None:
                return None
            sealed = self._seal_body(row["conversation_id"], message_id, row["sender"], row["type"], body)
            self._db.execute("UPDATE messages SET body = ? WHERE id = ?", (sealed, message_id))
            message = _message_out(self._db.execute("SELECT * FROM messages WHERE id = ?", (message_id,)).fetchone())
            self._event("message", message)
        return message

    def voice_to_transcript(self, message_id: str, text: str) -> Optional[dict[str, Any]]:
        """Turn a user's voice message into its transcript: the message becomes type ``transcript`` with the text
        (same id, sender and time), the new version is logged for sync, and the recording kept here is deleted. A
        chat still titled with the recording's file name gets the text as its title. None if ``message_id`` is not
        a user's voice message (then nothing changes)."""
        with self._sealing():
            row = self._db.execute("SELECT * FROM messages WHERE id = ?", (message_id,)).fetchone()
            if row is None or row["sender"] != "user" or row["type"] != "file":
                return None
            chat_id = row["conversation_id"]
            try:
                old = self.open_body(chat_id, message_id, "user", "file", json.loads(row["body"]))
            except (crypto.CryptoError, ValueError):
                return None
            if not old.get("voice"):
                return None
            sealed = self._seal_body(chat_id, message_id, "user", "transcript", {"text": text})
            self._db.execute("UPDATE messages SET type = 'transcript', body = ? WHERE id = ?", (sealed, message_id))
            message = _message_out(self._db.execute("SELECT * FROM messages WHERE id = ?", (message_id,)).fetchone())
            self._event("message", message)
            # The chat was named after the recording (its first message): name it after the words instead.
            chat = self._db.execute("SELECT * FROM conversations WHERE id = ?", (chat_id,)).fetchone()
            named_after_file = " ".join(str(old.get("name") or "").split())[:TITLE_LEN]
            title = " ".join(text.split())[:TITLE_LEN]
            if chat is not None and title and named_after_file:
                try:
                    current = self.open_title(chat_id, json.loads(chat["title"]))
                except (crypto.CryptoError, ValueError):
                    current = None
                if current == named_after_file:
                    self._db.execute("UPDATE conversations SET title = ? WHERE id = ?",
                                     (self._seal_title(chat_id, title), chat_id))
                    self._event("conversation", self._conversation_out(
                        self._db.execute("SELECT * FROM conversations WHERE id = ?", (chat_id,)).fetchone()))
            file_id = str(old.get("file_id") or "")
            stored = self._db.execute("SELECT path FROM files WHERE id = ?", (file_id,)).fetchone()
            self._db.execute("DELETE FROM files WHERE id = ?", (file_id,))
        if stored is not None:
            Path(stored["path"]).unlink(missing_ok=True)
        return message

    def message_wire(self, message_id: str) -> Optional[dict[str, Any]]:
        """One message as apps receive it (body encrypted), or None."""
        row = self._db.execute("SELECT * FROM messages WHERE id = ?", (message_id,)).fetchone()
        return _message_out(row) if row else None

    def conversations_page(self, before: str = "", limit: int = 50) -> tuple[list[dict[str, Any]], bool]:
        """Conversations by last activity, newest first: (page, more). ``before`` = the last id of the previous
        page; an unknown ``before`` gives the first page. Ordered by (updated, id), so a page is stable."""
        anchor = self._db.execute("SELECT updated, id FROM conversations WHERE id = ?", (before,)).fetchone() \
            if before else None
        if anchor is None:
            rows = self._db.execute("SELECT * FROM conversations ORDER BY updated DESC, id DESC LIMIT ?",
                                    (limit + 1,)).fetchall()
        else:
            rows = self._db.execute("SELECT * FROM conversations WHERE updated < ? OR (updated = ? AND id < ?) "
                                    "ORDER BY updated DESC, id DESC LIMIT ?",
                                    (anchor["updated"], anchor["updated"], anchor["id"], limit + 1)).fetchall()
        return [self._conversation_out(r) for r in rows[:limit]], len(rows) > limit

    def messages_page(self, conversation_id: str, before: str = "",
                      limit: int = 50) -> Optional[tuple[list[dict[str, Any]], bool]]:
        """One conversation's messages, newest first, in the order Sealish stored them: (page, more), or None
        when the conversation does not exist. ``before`` = the oldest message id the app already has."""
        if self._db.execute("SELECT 1 FROM conversations WHERE id = ?", (conversation_id,)).fetchone() is None:
            return None
        start = self._db.execute("SELECT rowid FROM messages WHERE id = ? AND conversation_id = ?",
                                 (before, conversation_id)).fetchone() if before else None
        if before and start is None:
            return [], False  # the app's anchor is unknown here (deleted or another chat): nothing older
        query, args = "SELECT * FROM messages WHERE conversation_id = ?", [conversation_id]
        if start is not None:
            query, args = query + " AND rowid < ?", args + [start["rowid"]]
        rows = self._db.execute(query + " ORDER BY rowid DESC LIMIT ?", (*args, limit + 1)).fetchall()
        return [_message_out(r) for r in rows[:limit]], len(rows) > limit

    def message(self, message_id: str) -> Optional[dict[str, Any]]:
        """One message with its body decrypted, or None."""
        wire = self.message_wire(message_id)
        return self._plain(wire) if wire else None

    def plain(self, wire: dict[str, Any]) -> dict[str, Any]:
        """A wire message with its body decrypted."""
        return self._plain(wire)

    def undelivered(self) -> list[dict[str, Any]]:
        """User messages never handed to Hermes (e.g. the gateway stopped first), oldest first, decrypted."""
        rows = self._db.execute("SELECT * FROM messages WHERE sender = 'user' AND status = 'sent' ORDER BY created")
        return [self._plain(_message_out(r)) for r in rows]

    def delete_conversation(self, conversation_id: str) -> bool:
        """Delete a conversation with its messages, files and sync history; later messages for it are dropped.

        Leaves one ``conversation_deleted`` event so every app removes it. Returns False if it did not exist.
        """
        with self._lock:
            if self._db.execute("SELECT 1 FROM conversations WHERE id = ?", (conversation_id,)).fetchone() is None:
                return False
            paths = [r["path"] for r in self._db.execute("SELECT path FROM files WHERE conversation_id = ?",
                                                          (conversation_id,))]
            self._db.execute("DELETE FROM files WHERE conversation_id = ?", (conversation_id,))
            self._db.execute("DELETE FROM messages WHERE conversation_id = ?", (conversation_id,))
            self._db.execute("DELETE FROM conversations WHERE id = ?", (conversation_id,))
            # Remove its events so a full resync (cursor 0) cannot bring it back.
            self._db.execute("DELETE FROM events WHERE json_extract(data, '$.conversation_id') = ? "
                             "OR (kind = 'conversation' AND json_extract(data, '$.id') = ?)",
                             (conversation_id, conversation_id))
            self._db.execute("INSERT OR IGNORE INTO deleted (conversation_id, at) VALUES (?, ?)",
                             (conversation_id, time.time()))
            self._event("conversation_deleted", {"id": conversation_id})
        for path in paths:
            Path(path).unlink(missing_ok=True)
        try:
            # The write-ahead log still holds the deleted rows: move it into the database file and empty it.
            # Best effort: it waits when another process reads at this moment, and the next one does it then.
            self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.OperationalError:
            pass
        return True

    def set_hermes_delete_pending(self, conversation_id: str, pending: bool) -> None:
        """Remember (or forget) that Hermes's sessions of a deleted conversation still have to be deleted."""
        with self._lock:
            if pending:
                self._db.execute("INSERT OR IGNORE INTO hermes_delete_pending (conversation_id, since) VALUES (?, ?)",
                                 (conversation_id, time.time()))
            else:
                self._db.execute("DELETE FROM hermes_delete_pending WHERE conversation_id = ?", (conversation_id,))

    def hermes_delete_pending(self) -> list[str]:
        """Deleted conversations whose Hermes sessions are still waiting to be deleted."""
        return [r["conversation_id"] for r in self._db.execute("SELECT conversation_id FROM hermes_delete_pending")]

    def rename_conversation(self, conversation_id: str, title: str) -> Optional[dict[str, Any]]:
        """Give a conversation a new title (encrypted, logged for sync); None if it does not exist."""
        clean = " ".join(title.split())[:TITLE_LEN]
        with self._sealing():
            if self._db.execute("SELECT 1 FROM conversations WHERE id = ?", (conversation_id,)).fetchone() is None:
                return None
            self._db.execute("UPDATE conversations SET title = ? WHERE id = ?",
                             (self._seal_title(conversation_id, clean), conversation_id))
            data = self._conversation_out(
                self._db.execute("SELECT * FROM conversations WHERE id = ?", (conversation_id,)).fetchone())
            self._event("conversation", data)
        return data

    def add_notice(self, text: str, kind: str = "", within: float = 120.0) -> None:
        """Log a passing notice for apps (sync event ``notice``). Hermes sends one notice to every active chat: a
        repeat of the latest notice within ``within`` seconds is the same notice and is skipped."""
        now = time.time()
        with self._lock:
            last = self._db.execute("SELECT data, created FROM events WHERE kind = 'notice' ORDER BY seq DESC "
                                    "LIMIT 1").fetchone()
            if last is None or json.loads(last["data"]).get("text") != text or now - last["created"] > within:
                self._event("notice", {"text": text, "kind": kind, "at": now})

    def ensure_conversation(self, conversation_id: str, title: str) -> None:
        """Create the conversation with ``title`` if it does not exist, also after the user deleted it."""
        with self._sealing():
            self._db.execute("DELETE FROM deleted WHERE conversation_id = ?", (conversation_id,))
            if self._db.execute("SELECT 1 FROM conversations WHERE id = ?", (conversation_id,)).fetchone() is None:
                self._touch_conversation(conversation_id, title)

    def has_conversation(self, conversation_id: str) -> bool:
        """True if the conversation exists (it has at least one message)."""
        return self._db.execute("SELECT 1 FROM conversations WHERE id = ?", (conversation_id,)).fetchone() is not None

    def is_deleted(self, conversation_id: str) -> bool:
        """True if the user deleted this conversation (replies still in flight are dropped)."""
        return self._db.execute("SELECT 1 FROM deleted WHERE conversation_id = ?",
                                (conversation_id,)).fetchone() is not None

    def events_after(self, cursor: int, limit: int = 500) -> list[dict[str, Any]]:
        """Sync events with seq > cursor, oldest first."""
        rows = self._db.execute("SELECT seq, kind, data FROM events WHERE seq > ? ORDER BY seq LIMIT ?",
                                (cursor, limit))
        return [{"seq": r["seq"], "kind": r["kind"], "data": json.loads(r["data"])} for r in rows]

    def last_seq(self) -> int:
        """Highest event sequence number (0 when empty)."""
        row = self._db.execute("SELECT COALESCE(MAX(seq), 0) AS s FROM events").fetchone()
        return int(row["s"])

    # -- files ---------------------------------------------------------------------

    def add_file(self, conversation_id: str, data: bytes) -> dict[str, Any]:
        """Encrypt and keep a file from Hermes with a new file key; returns {id, key (base64url), size}.

        The key travels only inside the (encrypted) message body that announces the file.
        """
        file_id, key = uuid.uuid4().hex, crypto.new_key()
        self.put_blob(conversation_id, file_id, crypto.seal_file(key, file_id, data))
        return {"id": file_id, "key": crypto.b64e(key), "size": len(data)}

    def put_blob(self, conversation_id: str, file_id: str, blob: bytes) -> dict[str, Any]:
        """Keep an encrypted file as is (an app's upload, or one sealed by add_file); returns its row."""
        path = self.files_dir / file_id
        crypto.write_private(path, blob)
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO files (id, conversation_id, size, path) VALUES (?, ?, ?, ?)",
                             (file_id, conversation_id, len(blob), str(path)))
        return {"id": file_id, "size": len(blob)}

    def sweep_uploads(self, max_age_s: float = UPLOAD_WAIT_S) -> int:
        """Delete the files of conversations that do not exist and are older than ``max_age_s`` (an upload whose
        message never came); returns the bytes of the ones that stay. A deleted conversation's files go with it,
        but nothing else would ever delete these."""
        rows = self._db.execute("SELECT f.id, f.size, f.path FROM files f LEFT JOIN conversations c "
                                "ON c.id = f.conversation_id WHERE c.id IS NULL").fetchall()
        now, waiting = time.time(), 0
        for row in rows:
            path = Path(row["path"])
            try:
                age = now - path.stat().st_mtime
            except OSError:  # the file is gone: its row goes too
                age = max_age_s + 1
            if age <= max_age_s:
                waiting += row["size"]
                continue
            with self._lock:
                self._db.execute("DELETE FROM files WHERE id = ?", (row["id"],))
            path.unlink(missing_ok=True)
        return waiting

    def file(self, file_id: str) -> Optional[dict[str, Any]]:
        """A stored file's row, or None."""
        row = self._db.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
        return dict(row) if row else None

    def read_file(self, file_id: str, key: bytes) -> bytes:
        """A stored file decrypted with its key (CryptoError if it does not match)."""
        row = self.file(file_id)
        if row is None:
            raise FileNotFoundError(file_id)
        return crypto.unseal_file(key, file_id, Path(row["path"]).read_bytes())


def _message_out(row: sqlite3.Row) -> dict[str, Any]:
    """Wire form of a message row (its body stays an envelope)."""
    return {"id": row["id"], "conversation_id": row["conversation_id"], "sender": row["sender"],
            "type": row["type"], "enc": json.loads(row["body"]), "status": row["status"],
            "created": row["created"]}
