"""A stand-in for Yubico's library (``ykman``, ``yubikit``) and the smart card layer under it: YubiKeys in software.

Only the names Sealish's ``yubikey.py`` uses are here, with the shapes of yubikey-manager 5.9
(``test_stand_in_has_the_shapes_of_yubicos_library`` compares them with the real library when it is installed).
``install(cards)`` puts the modules into ``sys.modules``; each ``Card`` is one plugged-in YubiKey whose PIV
application answers the way the device does: its PIN with three tries, a key in slot 9d with a PIN and a touch
policy, ECDH only after the PIN and a touch.
"""

import sys
import types
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

MODULES = ("ykman", "ykman.device", "yubikit", "yubikit.core", "yubikit.core.smartcard", "yubikit.piv", "smartcard",
           "smartcard.Exceptions")  # every module name the stand-in provides


class SW(IntEnum):
    """Status words of the card (a part of ``yubikit.core.smartcard.SW``)."""
    SECURITY_CONDITION_NOT_SATISFIED = 0x6982
    AUTH_METHOD_BLOCKED = 0x6983
    REFERENCE_DATA_NOT_FOUND = 0x6A88
    OK = 0x9000


class SLOT(IntEnum):
    """PIV slots (a part of ``yubikit.piv.SLOT``)."""
    AUTHENTICATION = 0x9A
    KEY_MANAGEMENT = 0x9D


class KEY_TYPE(IntEnum):
    """Key types (a part of ``yubikit.piv.KEY_TYPE``)."""
    RSA2048 = 0x07
    ECCP256 = 0x11
    ECCP384 = 0x14


class PIN_POLICY(IntEnum):
    """When a key asks for the PIN (``yubikit.piv.PIN_POLICY``)."""
    DEFAULT = 0x0
    NEVER = 0x1
    ONCE = 0x2
    ALWAYS = 0x3
    MATCH_ONCE = 0x4
    MATCH_ALWAYS = 0x5


class TOUCH_POLICY(IntEnum):
    """When a key asks for a touch (``yubikit.piv.TOUCH_POLICY``)."""
    DEFAULT = 0x0
    NEVER = 0x1
    ALWAYS = 0x2
    CACHED = 0x3


class CommandError(Exception):
    """Base of the library's command errors (``yubikit.core.CommandError``)."""


class NotSupportedError(ValueError):
    """The device's firmware cannot do this (``yubikit.core.NotSupportedError``)."""


class InvalidPinError(CommandError, ValueError):
    """A wrong PIN, with the tries left (``yubikit.core.InvalidPinError``)."""

    def __init__(self, attempts_remaining: int, message: Optional[str] = None) -> None:
        super().__init__(message or f"Invalid PIN/PUK, {attempts_remaining} remaining")
        self.attempts_remaining = attempts_remaining  # tries left before the PIN is blocked


class ApduError(CommandError):
    """A command the card refused, with its status word (``yubikit.core.smartcard.ApduError``)."""

    def __init__(self, data: bytes, sw: int) -> None:
        self.data = data  # the response data
        self.sw = sw  # the status word


class SmartCardConnection:
    """The connection type asked for (``yubikit.core.smartcard.SmartCardConnection``)."""


class SmartcardException(Exception):
    """Base of the smart card layer's errors (``smartcard.Exceptions.SmartcardException``)."""


class CardConnectionException(SmartcardException):
    """The card does not answer any more (``smartcard.Exceptions.CardConnectionException``)."""


CardConnectionException.__module__ = "smartcard.Exceptions"  # how Sealish tells a lost device from other errors
SmartcardException.__module__ = "smartcard.Exceptions"


@dataclass
class SlotMetadata:
    """What the card tells about a slot's key (``yubikit.piv.SlotMetadata``)."""
    key_type: KEY_TYPE  # the key's type
    pin_policy: PIN_POLICY  # when it asks for the PIN
    touch_policy: TOUCH_POLICY  # when it asks for a touch
    generated: bool  # made on the device
    public_key_encoded: bytes  # the public key as the device encodes it
    public_key: Any = None  # the public key (a property that parses the encoding, in the real library)


class Card:
    """One YubiKey in software."""

    def __init__(self, pin: str = "123456", key: Optional[ec.EllipticCurvePrivateKey] = None) -> None:
        self.pin = pin  # the device's PIN
        self.tries = 3  # PIN tries left
        self.key: Any = key or ec.generate_private_key(ec.SECP256R1())  # the key in slot 9d; None: an empty slot
        self.key_type = KEY_TYPE.ECCP256  # what the device reports as the key's type
        self.pin_policy = PIN_POLICY.ONCE  # the key's PIN policy
        self.touch_policy = TOUCH_POLICY.ALWAYS  # the key's touch policy
        self.touched = True  # the person touches in time
        self.firmware_ok = True  # firmware 5.3 or newer (can tell a slot's policy)
        self.pull_out_at: Optional[str] = None  # the command at which the device is pulled out
        self.calls: list[str] = []  # every command the card got, in order
        self.pins_seen: list[str] = []  # every PIN given to the card

    def _command(self, name: str) -> None:
        """Count a command; a device that was pulled out answers no command."""
        self.calls.append(name)
        if self.pull_out_at in (name, "gone"):
            self.pull_out_at = "gone"
            raise CardConnectionException("Failed to transmit with protocol T1. Card was removed.")

    @property
    def touches(self) -> int:
        """How many key agreements the device computed (each needed a touch)."""
        return self.calls.count("secret_done")


class _Connection:
    """An open connection to a card."""

    def __init__(self, card: Card) -> None:
        self.card = card  # the card behind it
        self.closed = False  # closed by the caller

    def close(self) -> None:
        """End the connection."""
        self.closed = True

    def __enter__(self) -> "_Connection":
        """Use as a ``with`` block."""
        return self

    def __exit__(self, *_: Any) -> None:
        """Close at the end of the ``with`` block."""
        self.close()


class _Device:
    """A plugged-in device, as ``list_all_devices`` returns it."""

    def __init__(self, card: Card) -> None:
        self.card = card  # the card behind it

    def open_connection(self, connection_type: Any) -> _Connection:
        """Open the smart card connection."""
        assert connection_type is SmartCardConnection
        self.card._command("open")
        return _Connection(self.card)


class PivSession:
    """The card's PIV application (``yubikit.piv.PivSession``)."""

    def __init__(self, connection: _Connection, scp_key_params: Any = None) -> None:
        self._card = connection.card  # the card behind the connection
        self._verified = False  # the PIN was accepted in this session
        self._card._command("select")

    def get_slot_metadata(self, slot: SLOT) -> SlotMetadata:
        """The slot's key and its policy."""
        card = self._card
        card._command("metadata")
        if not card.firmware_ok:
            raise NotSupportedError("This action requires YubiKey 5.3.0 or later")
        if SLOT(slot) != SLOT.KEY_MANAGEMENT or card.key is None:
            raise ApduError(b"", SW.REFERENCE_DATA_NOT_FOUND)
        public = card.key.public_key()
        return SlotMetadata(card.key_type, card.pin_policy, card.touch_policy, True, b"", public)

    def get_pin_attempts(self) -> int:
        """PIN tries left."""
        self._card._command("attempts")
        return self._card.tries

    def verify_pin(self, pin: str) -> None:
        """Check the PIN; a wrong one uses a try, and none left blocks it."""
        card = self._card
        card._command("verify")
        assert isinstance(pin, str), "the library takes the PIN as a str"
        card.pins_seen.append(pin)
        if card.tries <= 0:
            raise InvalidPinError(0)
        if pin != card.pin:
            card.tries -= 1
            raise InvalidPinError(card.tries)
        card.tries = 3
        self._verified = True

    def calculate_secret(self, slot: SLOT, peer_public_key: Any) -> bytes:
        """ECDH with the slot's key: only after the PIN, and only when the device is touched in time."""
        card = self._card
        card._command("secret")
        if SLOT(slot) != SLOT.KEY_MANAGEMENT or card.key is None:
            raise ApduError(b"", SW.REFERENCE_DATA_NOT_FOUND)
        if card.pin_policy != PIN_POLICY.NEVER and not self._verified:
            raise ApduError(b"", SW.SECURITY_CONDITION_NOT_SATISFIED)
        if card.touch_policy in (TOUCH_POLICY.ALWAYS, TOUCH_POLICY.CACHED) and not card.touched:
            raise ApduError(b"", SW.SECURITY_CONDITION_NOT_SATISFIED)  # the device's answer after its wait
        card.calls.append("secret_done")
        return card.key.exchange(ec.ECDH(), peer_public_key)


def point(card: Card) -> bytes:
    """The public point of a card's key, as Sealish reads it."""
    return card.key.public_key().public_bytes(serialization.Encoding.X962,
                                              serialization.PublicFormat.UncompressedPoint)


def install(monkeypatch: Any, cards: list[Card]) -> None:
    """Put the stand-in into ``sys.modules`` for one test: ``cards`` are the plugged-in YubiKeys (the list is
    read at every listing, so a test can plug one in or out)."""
    def module(name: str, **names: Any) -> types.ModuleType:
        """A module with these names."""
        made = types.ModuleType(name)
        made.__dict__.update(names)
        monkeypatch.setitem(sys.modules, name, made)
        return made

    def list_all_devices(connection_types: Any = ()) -> list[tuple[_Device, Any]]:
        """Every plugged-in YubiKey with its info."""
        assert list(connection_types) == [SmartCardConnection]
        return [(_Device(card), types.SimpleNamespace(serial=1000 + i)) for i, card in enumerate(cards)]

    module("ykman")
    module("ykman.device", list_all_devices=list_all_devices)
    module("yubikit")
    module("yubikit.core", InvalidPinError=InvalidPinError, NotSupportedError=NotSupportedError,
           CommandError=CommandError)
    module("yubikit.core.smartcard", SW=SW, ApduError=ApduError, SmartCardConnection=SmartCardConnection)
    module("yubikit.piv", KEY_TYPE=KEY_TYPE, PIN_POLICY=PIN_POLICY, SLOT=SLOT, TOUCH_POLICY=TOUCH_POLICY,
           PivSession=PivSession, SlotMetadata=SlotMetadata)
    module("smartcard")
    module("smartcard.Exceptions", SmartcardException=SmartcardException,
           CardConnectionException=CardConnectionException)


def uninstall(monkeypatch: Any) -> None:
    """Make Yubico's library impossible to import for one test: an installation without it."""
    for name in MODULES:
        monkeypatch.setitem(sys.modules, name, None)  # None: `import name` raises ImportError
