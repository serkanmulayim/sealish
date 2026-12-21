"""A YubiKey as the key file's second factor: ECDH with the P-256 key in its PIV slot 9d (key management), which the
YubiKey computes only after its own PIN and a touch.

Yubico's library ``yubikey-manager`` is imported in this module only, and this module is imported only when a
YubiKey is turned on or used (``keyfile._device``): an installation without a YubiKey does not need the library.
Every refusal is a ``keyfile.KeyFileError`` with a fixed word and a fixed text. The library's own error text is
never passed on: it can quote what was sent to the device.
"""

import sys
from typing import Any, Callable, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .keyfile import KeyFileError

LIBRARY = "yubikey-manager>=5.9,<6"  # Yubico's library and the versions this module was written for
SLOT = "9d"  # PIV key management: the slot for key agreement
MIN_TRIES_UNATTENDED = 2  # a PIN from the environment is not tried on the YubiKey's last try: nobody is there


def install_command() -> str:
    """The command that installs Yubico's library into the Python that runs Hermes."""
    return f'uv pip install --python "{sys.executable}" "{LIBRARY}"'


def _refuse(code: str, text: str) -> KeyFileError:
    """A refusal of the YubiKey; the key file is unchanged."""
    return KeyFileError(code, f"{text} Nothing was changed.")


def _library() -> dict[str, Any]:
    """The names used from Yubico's library, imported on first use; a missing library is refused with the
    command that installs it."""
    try:
        from ykman.device import list_all_devices
        from yubikit.core import InvalidPinError, NotSupportedError
        from yubikit.core.smartcard import SW, ApduError, SmartCardConnection
        from yubikit.piv import KEY_TYPE, PIN_POLICY, SLOT as PIV_SLOT, TOUCH_POLICY, PivSession
    except ImportError:
        raise KeyFileError("yubikey_library_missing",
                           "the YubiKey needs Yubico's Python library, which is not installed. Install it with: "
                           f"{install_command()}") from None
    except Exception as exc:  # the library is there but did not load (e.g. no smart card service)
        raise _refuse("yubikey_failed", f"Yubico's library did not load ({type(exc).__name__}).") from None
    return {"list": list_all_devices, "InvalidPinError": InvalidPinError, "NotSupportedError": NotSupportedError,
            "SW": SW, "ApduError": ApduError, "SmartCardConnection": SmartCardConnection, "KEY_TYPE": KEY_TYPE,
            "PIN_POLICY": PIN_POLICY, "SLOT": PIV_SLOT, "TOUCH_POLICY": TOUCH_POLICY, "PivSession": PivSession}


def _gone(exc: BaseException) -> bool:
    """Whether an error says that the device is not reachable any more (pulled out, the connection lost): an
    error of the smart card layer under Yubico's library, or of the system."""
    return type(exc).__module__.split(".")[0] == "smartcard" or isinstance(exc, OSError)


class YubiKey:
    """The one plugged-in YubiKey, opened on first use and kept open for one change or one opening of the key
    file."""

    def __init__(self, pin_source: Callable[[], str], said: Optional[Callable[[str], None]] = None) -> None:
        self._pin_source = pin_source  # gives the YubiKey's own PIN when it is needed (asked once)
        self._say = said or (lambda text: print(text, file=sys.stderr, flush=True))  # tells the person to touch
        self._lib: Optional[dict[str, Any]] = None  # the library's names, after the first use
        self._connection: Any = None  # the smart card connection while open
        self._piv: Any = None  # the PIV session while open
        self._public: Optional[bytes] = None  # the public point of the key in slot 9d, after its checks
        self._verified = False  # the YubiKey's PIN was accepted in this session

    def _open(self) -> None:
        """Connect to the YubiKey's PIV application; exactly one YubiKey must be plugged in."""
        if self._piv is not None:
            return
        self._lib = lib = _library()
        try:
            found = lib["list"]([lib["SmartCardConnection"]])
        except Exception as exc:
            raise _refuse("yubikey_failed", f"the YubiKeys could not be listed ({type(exc).__name__}): is the "
                                            "smart card service running?") from None
        if not found:
            raise _refuse("yubikey_missing", "no YubiKey is plugged in.")
        if len(found) > 1:
            raise _refuse("yubikey_several", f"{len(found)} YubiKeys are plugged in; leave only the one of the "
                                             "key file.")
        try:
            self._connection = found[0][0].open_connection(lib["SmartCardConnection"])
            self._piv = lib["PivSession"](self._connection)
        except Exception as exc:
            self.close()
            if _gone(exc):
                raise _refuse("yubikey_removed", "the YubiKey was removed, or its connection was lost.") from None
            raise _refuse("yubikey_failed", f"the YubiKey did not open ({type(exc).__name__}).") from None

    def public_key(self) -> bytes:
        """The P-256 public point (65 bytes) of the key in slot 9d. Refuses an empty slot, a key of another type
        and a key that the YubiKey uses without its PIN or without a touch."""
        if self._public is not None:
            return self._public
        self._open()
        lib = self._lib
        try:
            meta = self._piv.get_slot_metadata(lib["SLOT"].KEY_MANAGEMENT)
        except lib["NotSupportedError"]:
            raise _refuse("yubikey_firmware", "this YubiKey cannot tell the policy of its key (firmware older "
                                              "than 5.3).") from None
        except lib["ApduError"] as exc:
            if exc.sw == lib["SW"].REFERENCE_DATA_NOT_FOUND:
                raise _refuse("yubikey_no_key", f"the YubiKey has no key in slot {SLOT}. Make one with: ykman piv "
                                                f"keys generate --algorithm ECCP256 --pin-policy ONCE "
                                                f"--touch-policy ALWAYS {SLOT} -") from None
            raise _refuse("yubikey_failed", f"the YubiKey refused to tell its key (status {exc.sw:04x}).") from None
        except Exception as exc:
            raise self._other(exc) from None
        if meta.key_type != lib["KEY_TYPE"].ECCP256:
            raise _refuse("yubikey_key_type", f"the key in the YubiKey's slot {SLOT} is not a P-256 key.")
        # The default PIN policy of slot 9d asks the PIN once; the default touch policy asks no touch.
        pin_asked = meta.pin_policy in (lib["PIN_POLICY"].DEFAULT, lib["PIN_POLICY"].ONCE, lib["PIN_POLICY"].ALWAYS)
        touch_asked = meta.touch_policy in (lib["TOUCH_POLICY"].ALWAYS, lib["TOUCH_POLICY"].CACHED)
        if not (pin_asked and touch_asked):
            raise _refuse("yubikey_policy", f"the key in the YubiKey's slot {SLOT} is used without the YubiKey's "
                                            "PIN or without a touch; Sealish needs a key that asks for both.")
        try:
            self._public = meta.public_key.public_bytes(serialization.Encoding.X962,
                                                        serialization.PublicFormat.UncompressedPoint)
        except Exception as exc:
            raise _refuse("yubikey_failed", f"the YubiKey's public key could not be read ({type(exc).__name__})."
                          ) from None
        return self._public

    def _verify(self) -> None:
        """Give the YubiKey its PIN, once per session."""
        if self._verified:
            return
        lib = self._lib
        import os
        from . import keyfile
        unattended = bool(os.environ.get(keyfile.YUBIKEY_PIN_ENV))  # read before the PIN source takes it out
        if unattended:
            try:
                left = int(self._piv.get_pin_attempts())
            except Exception as exc:
                raise self._other(exc) from None
            if 0 < left < MIN_TRIES_UNATTENDED:
                # Three wrong PINs block the YubiKey. A PIN from the environment is tried at every start, with
                # nobody there to notice: the last try is left to a person.
                raise _refuse("yubikey_pin_last_try", f"the YubiKey has {left} PIN "
                                                      f"{'try' if left == 1 else 'tries'} left; its PIN is not "
                                                      "tried from the environment. Type it in a terminal.")
        pin = self._pin_source()
        try:
            self._piv.verify_pin(pin)
        except lib["InvalidPinError"] as exc:
            left = int(getattr(exc, "attempts_remaining", 0) or 0)
            if left <= 0:
                raise _refuse("yubikey_pin_blocked", "the YubiKey's PIN is blocked after too many wrong ones; "
                                                     "unblock it with its PUK (ykman piv access unblock-pin)."
                              ) from None
            raise _refuse("yubikey_pin_wrong", f"wrong YubiKey PIN; {left} {'try' if left == 1 else 'tries'} "
                                               "left before the YubiKey blocks it.") from None
        except Exception as exc:
            raise self._other(exc) from None
        finally:
            del pin
        self._verified = True

    def secret(self, peer: bytes) -> bytearray:
        """The ECDH secret of the key in slot 9d and ``peer`` (a P-256 public point), computed in the YubiKey
        after its PIN and a touch."""
        self.public_key()  # the slot's key was checked
        lib = self._lib
        self._verify()
        self._say("Touch the YubiKey now.")
        try:
            point = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), peer)
            return bytearray(self._piv.calculate_secret(lib["SLOT"].KEY_MANAGEMENT, point))
        except lib["ApduError"] as exc:
            if exc.sw == lib["SW"].SECURITY_CONDITION_NOT_SATISFIED:
                raise _refuse("yubikey_no_touch", "the YubiKey was not touched in time.") from None
            raise _refuse("yubikey_failed", f"the YubiKey refused the key agreement (status {exc.sw:04x})."
                          ) from None
        except Exception as exc:
            raise self._other(exc) from None

    def _other(self, exc: BaseException) -> KeyFileError:
        """The refusal for an error that is none of the YubiKey's own answers."""
        if isinstance(exc, KeyFileError):
            return exc
        if _gone(exc):
            return _refuse("yubikey_removed", "the YubiKey was removed, or its connection was lost.")
        return _refuse("yubikey_failed", f"the YubiKey failed ({type(exc).__name__}).")

    def close(self) -> None:
        """End the session and the connection."""
        connection, self._connection, self._piv, self._verified = self._connection, None, None, False
        if connection is not None:
            try:
                connection.close()
            except Exception:  # already gone
                pass
