"""Sealish's key file: the master key on disk, sealed under a PIN.

The master key is the file ``master.key.json``: sealed with AES-256-GCM under a key that scrypt derives from the
PIN. It is made in memory and reaches the disk only sealed; Sealish has no master key without a PIN, and serves
nothing until one is set. The file has a version and names its algorithms, so each can be replaced. A change of
the PIN seals the same master key again: nothing else that Sealish stores changes. See
docs/chapters/security.md#4-the-key-file.

Secrets (PIN, derived key, master key during a change) are held in bytearrays and overwritten after use. What
Python copies on its own (the text typed in the terminal, the result of ``hashlib.scrypt``) cannot be overwritten.
"""

import asyncio
import concurrent.futures
import getpass
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import types
import unicodedata
import warnings
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

from . import crypto

try:  # file locks of POSIX systems
    import fcntl
except ImportError:  # Windows
    fcntl = None

PLAIN_FILE = "master.key"  # the plain master key of a Sealish from before the PIN was required: never read
DATA_FILE = "deployment.db"  # what the master key seals (store.DEPLOYMENT_DB): with it there, no new key is made
SEALED_FILE = "master.key.json"  # the master key sealed under the PIN: the only form it has on disk
NEW_SUFFIX = ".new"  # the next sealed file, beside the old one, until it was opened again
LOCK_FILE = "keyfile.lock"  # held alone during a change of the key file (empty)
PIN_ENV = "SEALISH_PIN"  # the PIN, where no person can type it (a service)
NEW_PIN_ENV = "SEALISH_NEW_PIN"  # the new PIN of `hermes sealish setup` and `pin`, where no person can type it
PIN_MIN = 6  # shortest PIN accepted, in characters
VERSION = 1  # version of the key file's format
KDF_SCRYPT = "scrypt"  # the PIN's key derivation
SCRYPT_N = 2 ** 17  # scrypt cost for a new file (128 MiB of memory with r = 8)
SCRYPT_R = 8  # scrypt block size
SCRYPT_P = 1  # scrypt parallelism
SCRYPT_N_MAX = 2 ** 20  # largest cost read from a file: a changed file must not take all memory
CIPHER_AES_GCM = "aes-256-gcm"  # how the master key is sealed
SALT_BYTES = 16  # scrypt salt
LOCKED_WORD = "sealish_locked"  # the fixed word in the log when the gateway cannot open the key file
UNLOCK_WAIT_S = 20.0  # how long one gateway connect waits for the PIN; Hermes then tries again (it allows 30 s)
HOLDER_MODULE = "_sealish_keyfile"  # sys.modules key: the opened master key is shared by the plugin's copies
_AAD = "sealish/key-file/v1"  # prefix of the AAD of the sealed master key


class KeyFileError(Exception):
    """A refusal of the key file: a fixed word (``code``) and a fixed text (``message``). Neither holds a secret
    or a library's own error text."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code  # fixed word, for the log and the tests
        self.message = message  # what the person reads


class Pending(Exception):
    """The gateway's unlock is still waiting for a person (the PIN in the terminal)."""


def wipe(*buffers: Optional[bytearray]) -> None:
    """Overwrite secrets in memory with zeros."""
    for buffer in buffers:
        if buffer is not None:
            buffer[:] = bytes(len(buffer))


def _step(name: str) -> None:
    """A named point of a key file change. Does nothing: the tests end the process at one of them, to show that
    a crash there leaves a key file that opens."""


# -- the file's form --------------------------------------------------------------------------------

def _damaged() -> KeyFileError:
    """The refusal of a key file that cannot be read as one."""
    return KeyFileError("key_file_damaged", f"the key file {SEALED_FILE} is damaged: it cannot be read. Nothing "
                                            "was changed. Put back a copy of it.")


def _unknown(what: str) -> KeyFileError:
    """The refusal of a key file of a version or an algorithm this Sealish does not know."""
    return KeyFileError("key_file_version", f"the key file {SEALED_FILE} has {what} that this Sealish does not "
                                            "know. Nothing was changed. Update Sealish.")


def parse(raw: bytes) -> dict[str, Any]:
    """The key file as a checked dict {version, kdf, cipher, sealed (bytes)}; refuses a damaged
    file and one of an unknown version or algorithm."""
    try:
        data = json.loads(raw)
    except ValueError:
        raise _damaged() from None
    if not isinstance(data, dict):
        raise _damaged()
    # The version is read before anything else: a later version may have other fields.
    if not isinstance(data.get("version"), int) or isinstance(data.get("version"), bool):
        raise _damaged()
    if data["version"] != VERSION:
        raise _unknown("a version")
    try:
        kdf = data["kdf"]
        if kdf["name"] != KDF_SCRYPT:
            raise _unknown("a key derivation")
        if data["cipher"] != CIPHER_AES_GCM:
            raise _unknown("a cipher")
        n, r, p = kdf["n"], kdf["r"], kdf["p"]
        if not all(isinstance(v, int) and not isinstance(v, bool) for v in (n, r, p)):
            raise _damaged()
        if not (2 <= n <= SCRYPT_N_MAX and n & (n - 1) == 0 and 1 <= r <= 16 and 1 <= p <= 4):
            raise _damaged()
        salt, sealed = crypto.b64d(kdf["salt"]), crypto.b64d(data["sealed"])
        if len(salt) != SALT_BYTES or len(sealed) != crypto.IV_BYTES + crypto.KEY_BYTES + crypto.TAG_BYTES:
            raise _damaged()
    except KeyFileError:
        raise
    except Exception:  # a missing field, a wrong type, bad base64
        raise _damaged() from None
    return {"version": VERSION, "kdf": {"name": KDF_SCRYPT, "salt": str(kdf["salt"]), "n": n, "r": r, "p": p},
            "cipher": CIPHER_AES_GCM, "sealed": sealed}


def _aad(header: dict[str, Any]) -> str:
    """AAD of the sealed master key: the whole header, so a file whose header was changed does not open."""
    plain = {k: header[k] for k in ("version", "kdf", "cipher")}
    return f"{_AAD}|" + json.dumps(plain, sort_keys=True, separators=(",", ":"))


def _pin_key(pin: bytearray, kdf: dict[str, Any]) -> bytearray:
    """The PIN's key: scrypt with the file's salt and cost."""
    n, r, p = kdf["n"], kdf["r"], kdf["p"]
    try:
        # maxmem is given: OpenSSL's own limit (32 MiB) is below what the cost of a new file needs.
        return bytearray(hashlib.scrypt(pin, salt=crypto.b64d(kdf["salt"]), n=n, r=r, p=p,
                                        maxmem=128 * r * (n + p + 2) + 2 ** 20, dklen=crypto.KEY_BYTES))
    except Exception as exc:  # too little memory, a library fault. Never the library's text: it can quote a secret
        raise KeyFileError("key_file_failed", f"the PIN's key could not be derived ({type(exc).__name__}). Nothing "
                                              "was changed.") from None


def seal_master(master: bytearray, pin: bytearray) -> bytes:
    """A new key file for the master key under this PIN (a new salt): the file's bytes."""
    header: dict[str, Any] = {
        "version": VERSION,
        "kdf": {"name": KDF_SCRYPT, "salt": crypto.b64e(secrets.token_bytes(SALT_BYTES)), "n": SCRYPT_N,
                "r": SCRYPT_R, "p": SCRYPT_P},
        "cipher": CIPHER_AES_GCM}
    key = _pin_key(pin, header["kdf"])
    try:
        sealed = crypto.seal(key, master, _aad(header))
    finally:
        wipe(key)
    return (json.dumps({**header, "sealed": crypto.b64e(sealed)}, indent=2) + "\n").encode()


def open_sealed(raw: bytes, pin: bytearray) -> bytearray:
    """The master key of a key file's bytes, opened with this PIN."""
    header = parse(raw)
    key = _pin_key(pin, header["kdf"])
    try:
        return bytearray(crypto.unseal(key, header["sealed"], _aad(header)))
    except crypto.CryptoError:
        # AES-GCM does not tell a wrong key from changed bytes, so the message names both.
        raise KeyFileError("bad_pin", "wrong PIN (or the sealed part of the key file was changed). Nothing was "
                                      "changed.") from None
    finally:
        wipe(key)


# -- the person: PINs from the terminal or the environment -------------------------------------------

def in_terminal() -> bool:
    """Whether a person can be asked: the standard input is a terminal and this process is in its foreground
    (a background process that reads the terminal is stopped by the system)."""
    try:
        if not sys.stdin.isatty():
            return False
        if not hasattr(os, "tcgetpgrp"):  # Windows has no process groups of a terminal
            return True
        return os.tcgetpgrp(sys.stdin.fileno()) == os.getpgrp()
    except (OSError, ValueError, AttributeError):  # a closed or replaced standard input
        return False


def _clean(text: str) -> bytearray:
    """A typed PIN as bytes: its NFKC form without surrounding spaces (the pairing passphrase's rule)."""
    return bytearray(unicodedata.normalize("NFKC", text).strip().encode())


def ask_hidden(question: str) -> bytearray:
    """A hidden answer from the terminal. An answer that would be shown on the screen is refused."""
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)  # no fallback that echoes the PIN
        try:
            return _clean(getpass.getpass(f"{question}: "))
        except (EOFError, KeyboardInterrupt, getpass.GetPassWarning):
            raise KeyFileError("pin_required", "no PIN was given. Nothing was changed.") from None


def _from_env(name: str) -> Optional[bytearray]:
    """A PIN from the environment, or None. The variable is taken out of this process's environment, so the
    programs it starts afterwards (the agent's commands among them) do not inherit it."""
    value = os.environ.pop(name, None)
    return _clean(value) if value else None


def current_pin() -> bytearray:
    """The PIN of the key file: from ``SEALISH_PIN``, else typed hidden in a terminal, else refused."""
    pin = _from_env(PIN_ENV)
    if pin is not None:
        return pin
    if in_terminal():
        return ask_hidden("Sealish PIN")
    raise KeyFileError("pin_required", f"the key file is sealed with a PIN and none was given: run this in a "
                                       f"terminal, or put the PIN in the variable {PIN_ENV}.")


def new_pin(old: Optional[bytearray]) -> bytearray:
    """A new PIN: from ``SEALISH_NEW_PIN``, else typed twice in a terminal. Refuses one shorter than PIN_MIN
    characters, two entries that differ, and the old PIN again."""
    pin = _from_env(NEW_PIN_ENV)
    typed = pin is None
    if typed:
        if not in_terminal():
            raise KeyFileError("pin_required", f"no new PIN was given: run this in a terminal, or put it in the "
                                               f"variable {NEW_PIN_ENV}.")
        pin = ask_hidden(f"New PIN ({PIN_MIN} or more characters)")
    try:
        check_new_pin(pin, old)
        if typed:
            again = ask_hidden("Again")
            same = hmac.compare_digest(pin, again)
            wipe(again)
            if not same:
                raise KeyFileError("pin_mismatch", "the two entries differ. Nothing was changed.")
    except KeyFileError:
        wipe(pin)
        raise
    return pin


def check_new_pin(pin: bytearray, old: Optional[bytearray]) -> None:
    """Refuse a new PIN that is too short or the same as the old one."""
    if len(pin.decode(errors="replace")) < PIN_MIN:
        raise KeyFileError("pin_too_short", f"a PIN has {PIN_MIN} or more characters. Nothing was changed.")
    if old is not None and hmac.compare_digest(pin, old):
        raise KeyFileError("pin_same", "the new PIN is the same as the old one. Nothing was changed.")


# -- reading the key file ---------------------------------------------------------------------------

def _holder() -> Any:
    """What this process keeps of opened key files, shared by the plugin's per-profile copies: ``keys`` (folder →
    master key), ``unlocks`` (folder → the gateway's one unlock) and a lock."""
    holder = sys.modules.setdefault(HOLDER_MODULE, types.ModuleType(HOLDER_MODULE))
    if not hasattr(holder, "keys"):
        holder.keys, holder.unlocks, holder.lock = {}, {}, threading.Lock()
    return holder


def forget() -> None:
    """Drop every opened master key and unlock of this process (the tests start each case with none)."""
    sys.modules.pop(HOLDER_MODULE, None)


def _no_key_file(folder: Path) -> KeyFileError:
    """The refusal of a folder without a sealed key file: an older plain key, stored data whose key file is
    gone, or no PIN yet."""
    if (folder / PLAIN_FILE).exists():
        return KeyFileError("key_file_plain", f"this folder has the plain key file {PLAIN_FILE} of a Sealish "
                                              "without a PIN, and Sealish does not read it. Remove Sealish's data "
                                              "(`hermes sealish purge`), set it up again and pair the phones again.")
    if (folder / DATA_FILE).exists():
        return KeyFileError("key_file_missing", f"the key file {SEALED_FILE} is missing, and what this folder "
                                                "stores opens only with it. Put back a copy of it, or remove "
                                                "Sealish's data (`hermes sealish purge`) and set it up again.")
    return KeyFileError("pin_not_set", "no PIN is set, and Sealish serves nothing without one. Set it: "
                                       "`hermes sealish pin`.")


def state(folder: Path) -> str:
    """How the master key is kept: ``pin`` (the sealed file), or why there is none: ``plain`` (an older plain
    key), ``missing`` (stored data without its key file), ``none`` (no PIN yet). Reads the file's header only;
    refuses a damaged file."""
    try:
        parse((folder / SEALED_FILE).read_bytes())
    except FileNotFoundError:
        return {"key_file_plain": "plain", "key_file_missing": "missing"}.get(_no_key_file(folder).code, "none")
    return "pin"


def unlock(folder: Path, pin: bytearray) -> bytearray:
    """Open the sealed key file with this PIN; the master key. The file's bytes are only read."""
    path = folder / SEALED_FILE
    try:
        if path.stat().st_mode & 0o077:  # readable by others (e.g. put back from a copy): set back to 0600
            path.chmod(0o600)
        raw = path.read_bytes()
    except FileNotFoundError:
        raise _no_key_file(folder) from None
    return open_sealed(raw, pin)


def master_key(folder: Path) -> bytes:
    """The master key of this deployment folder: opened once per process, with the PIN from ``SEALISH_PIN`` or
    the terminal. Refused (KeyFileError) when no PIN is set or the file cannot be opened. Never makes a key:
    only `create` does."""
    holder, name = _holder(), str(folder.resolve())
    if not (folder / SEALED_FILE).exists():
        raise _no_key_file(folder)
    with holder.lock:
        if name in holder.keys:
            return holder.keys[name]
        waiting = holder.unlocks.get(name)
    if waiting is not None:
        # The gateway's own unlock is running or was refused: nothing asks the person a second time.
        if not waiting.done():
            raise KeyFileError("pin_required", "the key file is not opened yet: the PIN is awaited.")
        waiting.result()
        with holder.lock:
            if name in holder.keys:
                return holder.keys[name]
    pin = current_pin()
    try:
        master = unlock(folder, pin)
    finally:
        wipe(pin)
    with holder.lock:
        holder.keys[name] = bytes(master)
    wipe(master)
    _drop_leftover_plain(folder)
    return holder.keys[name]


def _drop_leftover_plain(folder: Path) -> None:
    """Remove a plain copy of the master key beside the sealed file (``master.key``, ``master.key.new``): a
    Sealish from before the PIN was required could leave one when it stopped while a PIN was set or removed.
    Called after the sealed file opened, and done only under the folder's lock."""
    names = (PLAIN_FILE, PLAIN_FILE + NEW_SUFFIX)
    if not any((folder / name).exists() for name in names):
        return
    try:
        with _change_lock(folder):
            if not (folder / SEALED_FILE).exists():
                return
            for name in names:
                if (folder / name).exists():
                    _wipe_file(folder / name)
            _sync_folder(folder)
    except (KeyFileError, OSError):  # a change holds the lock, or the file cannot be removed: left for later
        pass


async def unlock_for_gateway(folder: Path, wait_s: Optional[float] = None) -> None:
    """Open the key file for the gateway: once per process, off the event loop, shared by every profile's
    adapter. Raises KeyFileError when no PIN is set or the file was refused (remembered: no adapter asks again)
    and Pending while a person is still awaited."""
    if not (folder / SEALED_FILE).exists():
        raise _no_key_file(folder)
    holder, name = _holder(), str(folder.resolve())
    with holder.lock:
        if name in holder.keys:
            return
        future = holder.unlocks.get(name)
        if future is None:
            future = holder.unlocks[name] = concurrent.futures.Future()

            def run() -> None:
                """Ask and open in a thread of its own; the outcome goes to every waiting adapter."""
                pin: Optional[bytearray] = None
                future.set_running_or_notify_cancel()  # running: a waiter that gives up cannot cancel it
                try:
                    pin = current_pin()
                    master = unlock(folder, pin)
                    with holder.lock:
                        holder.keys[name] = bytes(master)
                    wipe(master)
                    _drop_leftover_plain(folder)
                    future.set_result(None)
                except KeyFileError as exc:
                    future.set_exception(exc)
                except Exception as exc:  # never the library's text: it can quote a secret
                    future.set_exception(KeyFileError("key_file_failed", "the key file could not be opened "
                                                                         f"({type(exc).__name__})."))
                finally:
                    wipe(pin)

            # A daemon thread: a gateway that stops while the PIN is awaited is not held back by it.
            threading.Thread(target=run, name="sealish-unlock", daemon=True).start()
    try:
        # Shielded: Hermes ends a connect that takes too long, and the unlock must go on for the next try.
        await asyncio.wait_for(asyncio.shield(asyncio.wrap_future(future)), wait_s or UNLOCK_WAIT_S)
    except asyncio.TimeoutError:
        raise Pending() from None


# -- changing the key file --------------------------------------------------------------------------

@contextmanager
def _change_lock(folder: Path) -> Iterator[None]:
    """Hold the folder's key file lock alone for the ``with`` block; refused at once when another change holds
    it. The lock ends with the process, so a crash never leaves it held."""
    fd = os.open(folder / LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:  # Windows: lock the file's first byte
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError:
            raise KeyFileError("key_file_busy", "another change of the key file is running. Nothing was "
                                                "changed.") from None
        yield
    finally:
        os.close(fd)  # closing releases the lock


def _sync_folder(folder: Path) -> None:
    """Write the folder's entries to disk, so a rename or a removal is still there after a power loss."""
    try:
        fd = os.open(folder, os.O_RDONLY)
    except OSError:  # Windows cannot open a folder
        return
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_synced(path: Path, data: bytes) -> None:
    """Write a new 0600 file and its bytes to disk; an older file of that name (left by a crash) is replaced."""
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def _wipe_file(path: Path) -> None:
    """Overwrite a file with zeros, write that to disk, then delete it."""
    with open(path, "r+b") as f:
        f.write(bytes(os.fstat(f.fileno()).st_size))
        f.flush()
        os.fsync(f.fileno())
    path.unlink()


def _put_sealed(folder: Path, data: bytes, master: bytearray, check: Callable[[bytes], bytearray]) -> None:
    """Put a new sealed key file in place: written beside the old one, opened again from the disk (``check``),
    renamed over the old one, the folder synced. Until the rename the old file is untouched."""
    new = folder / (SEALED_FILE + NEW_SUFFIX)
    _write_synced(new, data)
    _step("new_written")
    try:
        again = check(new.read_bytes())
    except BaseException:  # refused or interrupted: the old file stays as it is
        new.unlink(missing_ok=True)
        raise
    try:
        if not hmac.compare_digest(again, master):
            new.unlink(missing_ok=True)
            raise KeyFileError("key_file_failed", "the new key file did not open with the same key. Nothing was "
                                                  "changed.")
    finally:
        wipe(again)
    _step("new_checked")
    os.replace(new, folder / SEALED_FILE)
    _step("renamed")
    _sync_folder(folder)
    _step("synced")


def create(folder: Path, fresh: Callable[[Optional[bytearray]], bytearray]) -> None:
    """Make the master key and its key file under a new PIN, which ``fresh`` gives. The key is made in memory
    and reaches the disk only sealed. Refused where a key file, an older plain key or stored data is there. The
    key stays opened in this process: the command that set the PIN goes on without asking for it."""
    with _change_lock(folder):
        if (folder / SEALED_FILE).exists():
            raise KeyFileError("pin_set", "a PIN is set already. Nothing was changed.")
        refusal = _no_key_file(folder)
        if refusal.code != "pin_not_set":
            raise refusal
        master: Optional[bytearray] = None
        chosen: Optional[bytearray] = None
        try:
            chosen = fresh(None)
            master = bytearray(crypto.new_key())
            # A stop before the rename leaves no key file, and nothing was sealed with the key yet.
            _put_sealed(folder, seal_master(master, chosen), master, lambda raw: open_sealed(raw, chosen))
            holder = _holder()
            with holder.lock:
                holder.keys[str(folder.resolve())] = bytes(master)
        finally:
            wipe(master, chosen)


def change(folder: Path, pin: bytearray, fresh: Callable[[Optional[bytearray]], bytearray]) -> None:
    """Change the PIN: seal the same master key again under the PIN that ``fresh`` gives once the old one opened
    the file. Refused, and nothing changed, when anything fails before the new file opened."""
    with _change_lock(folder):
        master: Optional[bytearray] = None
        chosen: Optional[bytearray] = None
        try:
            master = unlock(folder, pin)
            _step("old_opened")
            chosen = fresh(pin)
            # The new file is opened from the disk, the way the next start will, before it replaces the old one.
            _put_sealed(folder, seal_master(master, chosen), master, lambda raw: open_sealed(raw, chosen))
        finally:
            wipe(master, chosen)
