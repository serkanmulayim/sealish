"""Sealish's key file: the master key on disk, plain or sealed under a PIN, with a YubiKey as an optional second factor.

Without a PIN the master key is the plain file ``master.key`` (0600). With a PIN it is ``master.key.json``: the
master key sealed with AES-256-GCM under a key that scrypt derives from the PIN; with a YubiKey on, that key is an
HKDF of the scrypt output and of an ECDH secret that only the YubiKey computes. The file has a version and names
its algorithms, so each can be replaced. A change of the PIN or of the second factor seals the same master key
again: nothing else that Sealish stores changes. See docs/chapters/security.md#4-the-key-file.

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

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import crypto

try:  # file locks of POSIX systems
    import fcntl
except ImportError:  # Windows
    fcntl = None

PLAIN_FILE = "master.key"  # the master key as a plain file (an installation without a PIN)
SEALED_FILE = "master.key.json"  # the master key sealed under the PIN; while it exists, a PIN is set
NEW_SUFFIX = ".new"  # the next sealed file, beside the old one, until it was opened again
LOCK_FILE = "keyfile.lock"  # held alone during a change of the key file (empty)
PIN_ENV = "SEALISH_PIN"  # the PIN, where no person can type it (a service)
NEW_PIN_ENV = "SEALISH_NEW_PIN"  # the new PIN of `hermes sealish pin`, where no person can type it
YUBIKEY_PIN_ENV = "SEALISH_YUBIKEY_PIN"  # the YubiKey's own PIN, where no person can type it
PIN_MIN = 6  # shortest PIN accepted, in characters
VERSION = 1  # version of the key file's format
KDF_SCRYPT = "scrypt"  # the PIN's key derivation
SCRYPT_N = 2 ** 17  # scrypt cost for a new file (128 MiB of memory with r = 8)
SCRYPT_R = 8  # scrypt block size
SCRYPT_P = 1  # scrypt parallelism
SCRYPT_N_MAX = 2 ** 20  # largest cost read from a file: a changed file must not take all memory
CIPHER_AES_GCM = "aes-256-gcm"  # how the master key is sealed
FACTOR_YUBIKEY = "yubikey-piv-ecdh-p256"  # second factor: ECDH with the P-256 key in the YubiKey's PIV slot 9d
COMBINE_HKDF = "hkdf-sha384"  # how the PIN's key and the second factor's secret become the file's key
SALT_BYTES = 16  # scrypt salt
LOCKED_WORD = "sealish_locked"  # the fixed word in the log when the gateway cannot open the key file
UNLOCK_WAIT_S = 20.0  # how long one gateway connect waits for the PIN; Hermes then tries again (it allows 30 s)
HOLDER_MODULE = "_sealish_keyfile"  # sys.modules key: the opened master key is shared by the plugin's copies
_AAD = "sealish/key-file/v1"  # prefix of the AAD and of the HKDF info


class KeyFileError(Exception):
    """A refusal of the key file: a fixed word (``code``) and a fixed text (``message``). Neither holds a secret
    or a library's own error text."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code  # fixed word, for the log and the tests
        self.message = message  # what the person reads


class Pending(Exception):
    """The gateway's unlock is still waiting for a person (the PIN in the terminal, a touch)."""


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
    """The key file as a checked dict {version, kdf, cipher, second_factor, sealed (bytes)}; refuses a damaged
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
        kdf, factor = data["kdf"], data["second_factor"]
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
        if factor is not None:
            if factor["name"] != FACTOR_YUBIKEY or factor["combine"] != COMBINE_HKDF:
                raise _unknown("a second factor")
            if len(crypto.b64d(factor["key_id"])) != 32 or len(crypto.b64d(factor["ephemeral"])) != 65:
                raise _damaged()
            factor = {k: str(factor[k]) for k in ("name", "slot", "key_id", "ephemeral", "combine")}
    except KeyFileError:
        raise
    except Exception:  # a missing field, a wrong type, bad base64
        raise _damaged() from None
    return {"version": VERSION, "kdf": {"name": KDF_SCRYPT, "salt": str(kdf["salt"]), "n": n, "r": r, "p": p},
            "cipher": CIPHER_AES_GCM, "second_factor": factor, "sealed": sealed}


def _aad(header: dict[str, Any]) -> str:
    """AAD of the sealed master key: the whole header, so a file whose header was changed does not open."""
    plain = {k: header[k] for k in ("version", "kdf", "cipher", "second_factor")}
    return f"{_AAD}|" + json.dumps(plain, sort_keys=True, separators=(",", ":"))


def _pin_key(pin: bytearray, kdf: dict[str, Any]) -> bytearray:
    """The PIN's key: scrypt with the file's salt and cost."""
    n, r, p = kdf["n"], kdf["r"], kdf["p"]
    # maxmem is given: OpenSSL's own limit (32 MiB) is below what the cost of a new file needs.
    return bytearray(hashlib.scrypt(pin, salt=crypto.b64d(kdf["salt"]), n=n, r=r, p=p,
                                    maxmem=128 * r * (n + p + 2) + 2 ** 20, dklen=crypto.KEY_BYTES))


def _file_key(pin: bytearray, header: dict[str, Any], secret: Optional[bytearray]) -> bytearray:
    """The key that seals the master key: the PIN's key, or with a second factor an HKDF of it and the secret."""
    base = _pin_key(pin, header["kdf"])
    if header["second_factor"] is None:
        return base
    both = bytearray(base + (secret or b""))
    try:
        info = f"{_AAD}|{header['second_factor']['name']}".encode()
        return bytearray(HKDF(hashes.SHA384(), crypto.KEY_BYTES, salt=crypto.b64d(header["kdf"]["salt"]),
                              info=info).derive(both))
    finally:
        wipe(base, both)


def key_id(public: bytes) -> str:
    """What the key file keeps of a YubiKey's public key: its SHA-256. The public key itself is not stored:
    with it, whoever can break P-256 computes the YubiKey's part of the file's key from the file alone."""
    return crypto.b64e(hashlib.sha256(public).digest())


def seal_master(master: bytearray, pin: bytearray, factor_public: Optional[bytes] = None
                ) -> tuple[bytes, Optional[bytearray]]:
    """A new key file for the master key under this PIN (a new salt). With ``factor_public`` (the YubiKey's P-256
    public point) the file also needs the YubiKey: a one-time key pair is made, its public half goes into the
    file and its private half is dropped. Returns the file's bytes and the second factor's secret (None without
    one), with which the caller opens the file again before it replaces the old one."""
    header: dict[str, Any] = {
        "version": VERSION,
        "kdf": {"name": KDF_SCRYPT, "salt": crypto.b64e(secrets.token_bytes(SALT_BYTES)), "n": SCRYPT_N,
                "r": SCRYPT_R, "p": SCRYPT_P},
        "cipher": CIPHER_AES_GCM, "second_factor": None}
    secret: Optional[bytearray] = None
    if factor_public is not None:
        once = ec.generate_private_key(ec.SECP256R1())
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), factor_public)
        secret = bytearray(once.exchange(ec.ECDH(), peer))
        header["second_factor"] = {"name": FACTOR_YUBIKEY, "slot": "9d", "key_id": key_id(factor_public),
                                   "ephemeral": crypto.b64e(crypto.public_bytes(once)), "combine": COMBINE_HKDF}
    key = _file_key(pin, header, secret)
    try:
        sealed = crypto.seal(key, master, _aad(header))
    finally:
        wipe(key)
    return (json.dumps({**header, "sealed": crypto.b64e(sealed)}, indent=2) + "\n").encode(), secret


def open_sealed(raw: bytes, pin: bytearray, secret: Optional[bytearray] = None) -> bytearray:
    """The master key of a key file's bytes. ``secret``: the second factor's secret when the file needs one."""
    header = parse(raw)
    key = _file_key(pin, header, secret)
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


def yubikey_pin() -> str:
    """The YubiKey's own PIN: from ``SEALISH_YUBIKEY_PIN``, else typed hidden in a terminal. A str: Yubico's
    library takes no other type."""
    pin = _from_env(YUBIKEY_PIN_ENV)
    if pin is None:
        if not in_terminal():
            raise KeyFileError("yubikey_pin_required", f"the key file needs the YubiKey and its PIN was not "
                                                       f"given: run this in a terminal, or put it in the variable "
                                                       f"{YUBIKEY_PIN_ENV}.")
        pin = ask_hidden("YubiKey PIN")
    try:
        return pin.decode()
    finally:
        wipe(pin)


def _device() -> Any:
    """The plugged-in YubiKey (``yubikey.YubiKey``). Imported here only: an installation without a YubiKey
    never loads Yubico's library."""
    from . import yubikey
    return yubikey.YubiKey(yubikey_pin)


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


def state(folder: Path) -> str:
    """How the master key is kept: ``none`` (no key yet), ``plain``, ``pin`` or ``pin+yubikey``. Reads the
    file's header only; refuses a damaged file."""
    try:
        header = parse((folder / SEALED_FILE).read_bytes())
    except FileNotFoundError:
        return "plain" if (folder / PLAIN_FILE).exists() else "none"
    return "pin+yubikey" if header["second_factor"] else "pin"


def _factor_secret(header: dict[str, Any], device: Any) -> Optional[bytearray]:
    """The second factor's secret for a key file, from the device: refuses a YubiKey whose key is not the one
    the file was sealed for, before its PIN is asked or a try is used."""
    factor = header["second_factor"]
    if factor is None:
        return None
    if key_id(device.public_key()) != factor["key_id"]:
        raise KeyFileError("yubikey_wrong", "this is not the YubiKey that the key file was sealed with (the key "
                                            "in its slot 9d is another one). Nothing was changed.")
    return device.secret(crypto.b64d(factor["ephemeral"]))


def unlock(folder: Path, pin: bytearray, device: Any = None) -> bytearray:
    """Open the sealed key file with this PIN (and the YubiKey when the file needs it); the master key. The
    file is only read."""
    raw = (folder / SEALED_FILE).read_bytes()
    header = parse(raw)
    own = device is None and header["second_factor"] is not None
    if own:
        device = _device()
    secret: Optional[bytearray] = None
    try:
        secret = _factor_secret(header, device)
        return open_sealed(raw, pin, secret)
    finally:
        wipe(secret)
        if own:
            device.close()


def _read_plain(folder: Path) -> bytes:
    """The plain ``master.key``, created on first use (0600); one that others can read is set back to 0600."""
    path = folder / PLAIN_FILE
    if not path.exists():
        # Written under another name and linked into place: the file appears complete or not at all, so a
        # second process (another profile's plugin copy) never reads a half-written key.
        temp = folder / f".{PLAIN_FILE}.{secrets.token_hex(8)}"
        crypto.write_private(temp, crypto.new_key())
        try:
            os.link(temp, path)  # fails when the other process was first: its file is used
        except FileExistsError:
            pass
        finally:
            temp.unlink(missing_ok=True)
    if path.stat().st_mode & 0o077:
        path.chmod(0o600)
    return path.read_bytes()


def master_key(folder: Path) -> bytes:
    """The master key of this deployment folder. Without a PIN: the plain file, created on first use. With a
    PIN: opened once per process, with the PIN from ``SEALISH_PIN`` or the terminal; refused (KeyFileError)
    when it cannot be opened. Never creates a key while a sealed file is there."""
    holder, name = _holder(), str(folder.resolve())
    for _ in range(20):  # a change of the key file between two looks: look again
        if (folder / SEALED_FILE).exists():
            with holder.lock:
                if name in holder.keys:
                    return holder.keys[name]
                waiting = holder.unlocks.get(name)
            if waiting is not None:
                # The gateway's own unlock is running or was refused: nothing asks the person a second time.
                if not waiting.done():
                    raise KeyFileError("pin_required", "the key file is not opened yet: the PIN is awaited.")
                waiting.result()
                continue
            pin = current_pin()
            try:
                master = unlock(folder, pin)
            except FileNotFoundError:  # the PIN was removed in this moment
                continue
            finally:
                wipe(pin)
            with holder.lock:
                holder.keys[name] = bytes(master)
            wipe(master)
            _drop_leftover_plain(folder)
            return holder.keys[name]
        try:
            master = _read_plain(folder)
        except FileNotFoundError:  # removed in this moment (a PIN was set)
            continue
        # Looked at again after the read: a PIN that is set at this moment puts the sealed file in place before
        # it overwrites the plain one, so a plain file read while it is overwritten is never used.
        if not (folder / SEALED_FILE).exists() and len(master) == crypto.KEY_BYTES:
            # Remembered (and used only once a sealed file is there): a gateway that runs while a PIN is set
            # goes on with the key it has, also where it opens its store again.
            with holder.lock:
                holder.keys[name] = master
            return master
        if not (folder / SEALED_FILE).exists():
            raise KeyFileError("key_file_damaged", f"the key file {PLAIN_FILE} is damaged: it does not hold a key. "
                                                   "Nothing was changed. Put back a copy of it.")
    raise KeyFileError("key_file_busy", "the key file is changing; try again.")


def _drop_leftover_plain(folder: Path) -> None:
    """Remove a plain copy of the master key left beside the sealed file by a crash while the PIN was set or
    removed (``master.key``, or the ``master.key.new`` of a removal). Called after the sealed file opened, and
    done only under the folder's lock: a change that runs now is left alone."""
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
    adapter. Returns at once without a PIN. Raises KeyFileError when it was refused (remembered: no adapter asks
    again, so a wrong YubiKey PIN uses one try per start) and Pending while a person is still awaited."""
    if not (folder / SEALED_FILE).exists():
        return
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
                except FileNotFoundError:  # the PIN was removed in this moment: nothing to open
                    future.set_result(None)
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
    with holder.lock:
        if name not in holder.keys and future.exception() is None:
            holder.unlocks.pop(name, None)  # the PIN was removed meanwhile: the plain file is read as usual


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
    except BaseException:  # refused (a wrong YubiKey PIN, no touch) or interrupted: the old file stays as it is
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


def _current_master(folder: Path, pin: Optional[bytearray], device: Any) -> bytearray:
    """The master key for a change, from the sealed file (with the PIN) or from the plain one."""
    if (folder / SEALED_FILE).exists():
        if pin is None:
            raise KeyFileError("pin_required", "the key file is sealed with a PIN and none was given.")
        return unlock(folder, pin, device)
    raw = (folder / PLAIN_FILE).read_bytes() if (folder / PLAIN_FILE).exists() else _read_plain(folder)
    if len(raw) != crypto.KEY_BYTES:
        raise KeyFileError("key_file_damaged", f"the key file {PLAIN_FILE} is damaged: it does not hold a key. "
                                               "Nothing was changed. Put back a copy of it.")
    return bytearray(raw)


def change(folder: Path, pin: Optional[bytearray], fresh: Callable[[Optional[bytearray]], bytearray],
           yubikey: Optional[bool] = None, device: Any = None) -> str:
    """Seal the master key again: set the PIN (``pin`` None: none is set yet), change it, or with ``yubikey``
    turn the second factor on or off under the same PIN. ``fresh`` gives the new PIN once the old one opened the
    file (not called when only the second factor changes). The master key stays the same. A file with a YubiKey
    needs it once, to open the old file, and the new file keeps it. Returns the state afterwards
    (``pin`` or ``pin+yubikey``). Refused, and nothing changed, when anything fails before the new file opened."""
    with _change_lock(folder):
        sealed = (folder / SEALED_FILE).exists()
        if not sealed and yubikey:
            raise KeyFileError("no_pin", "a YubiKey is the second factor of a PIN: set a PIN first.")
        master: Optional[bytearray] = None
        secret: Optional[bytearray] = None
        chosen: Optional[bytearray] = None
        own = False
        try:
            had = sealed and parse((folder / SEALED_FILE).read_bytes())["second_factor"] is not None
            wants = had if yubikey is None else yubikey
            if yubikey is not None and yubikey == had:
                raise KeyFileError("yubikey_unchanged", f"the YubiKey is already {'on' if had else 'off'}. "
                                                        "Nothing was changed.")
            if (had or wants) and device is None:
                device, own = _device(), True
            master = _current_master(folder, pin, device)
            _step("old_opened")
            chosen = pin if yubikey is not None else fresh(pin)
            data, secret = seal_master(master, chosen, device.public_key() if wants else None)

            def check(raw: bytes) -> bytearray:
                """Open the new file from the disk, the way the next start will."""
                if not (wants and not had):
                    # No YubiKey, or one that just opened the old file: the secret computed for its public
                    # key is used, so the change needs the YubiKey once.
                    return open_sealed(raw, chosen, secret)
                # Turned on: the YubiKey itself opens the new file (its PIN, a touch) before the old one is
                # replaced, which proves that the device holds the key the file was sealed for.
                proof = _factor_secret(parse(raw), device)
                try:
                    return open_sealed(raw, chosen, proof)
                finally:
                    wipe(proof)

            _put_sealed(folder, data, master, check)
            if (folder / PLAIN_FILE).exists():  # the PIN was set: the plain key is overwritten, then deleted
                _wipe_file(folder / PLAIN_FILE)
                _step("plain_removed")
                _sync_folder(folder)
            return "pin+yubikey" if wants else "pin"
        finally:
            wipe(master, secret)
            if chosen is not pin:
                wipe(chosen)
            if own:
                device.close()


def remove(folder: Path, pin: bytearray, device: Any = None) -> None:
    """Remove the PIN (and the YubiKey): the master key becomes the plain file ``master.key`` again. The plain
    file is in place, complete, before the sealed one is deleted."""
    with _change_lock(folder):
        if not (folder / SEALED_FILE).exists():
            raise KeyFileError("no_pin", "no PIN is set. Nothing was changed.")
        master = unlock(folder, pin, device)
        try:
            _step("old_opened")
            new = folder / (PLAIN_FILE + NEW_SUFFIX)
            try:
                _write_synced(new, bytes(master))
                _step("plain_written")
                if not hmac.compare_digest(new.read_bytes(), master):
                    raise KeyFileError("key_file_failed", "the plain key file was not written whole. Nothing "
                                                          "was changed.")
                os.replace(new, folder / PLAIN_FILE)
            except Exception:  # the PIN stays: no plain copy of the key is left under the other name
                if new.exists():
                    _wipe_file(new)
                raise
            _step("plain_renamed")
            _sync_folder(folder)
            # From here both files hold the key. The sealed one still counts (a PIN is set while it exists), so
            # a crash before the next line leaves the PIN in place and the plain copy is removed at the next open.
            (folder / SEALED_FILE).unlink()
            _step("sealed_removed")
            _sync_folder(folder)
        finally:
            wipe(master)
