"""The key file: the master key under a PIN, and a YubiKey as its second factor (docs/chapters/security.md#4-the-key-file).

Every case runs the real commands (`hermes sealish pin`, `yubikey`) and the real adapter inside Hermes. The PIN
comes from the variables a service uses, or from a terminal that the test plays (``getpass``). The YubiKey is a
card in software (tests/fake_yubikit.py) under Sealish's own ``yubikey.py``; the test with a real YubiKey is
``test_a_real_yubikey`` and is skipped when none is plugged in.
"""

import asyncio
import base64
import getpass
import json
import logging
import os
import subprocess
import sys
import textwrap
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Optional

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fake_yubikit  # noqa: E402  (the tests folder is not a package)
from app_client import App, Signer  # noqa: E402
from test_sealish import PLUGIN_DIR, _adapter, _cli, _client, _pair_code, _paired, env  # noqa: E402,F401

PIN = "korrekt-PIN-41"  # the test PIN (searched for in logs, outputs and files)
PIN2 = "zweite-PIN-7350"  # the PIN after a change
YK_PIN = "yk-P1N-x"  # the test YubiKey's own PIN (letters: digits alone could be met by chance in a log)
SHORT = "k#rz5"  # a too short PIN (not digits alone: five digits are met by chance in a log's process numbers)
FAST_N = 2 ** 10  # scrypt cost in these tests (the real cost is checked once)


def _module(adapter, name: str):
    """A module of the loaded plugin (the copy this adapter came from), e.g. ``keyfile``."""
    return sys.modules[type(adapter).__module__.rsplit(".", 1)[0] + "." + name]


@pytest.fixture
def kf(env, monkeypatch, caplog):  # noqa: F811
    """A Hermes home with Sealish set up and no PIN. No test reads the real terminal or the real environment's
    PINs; scrypt runs at a low cost."""
    registry, manager, tmp_path = env
    keyfile = _module(_adapter(registry, monkeypatch, []), "keyfile")
    keyfile.forget()
    monkeypatch.setattr(keyfile, "SCRYPT_N", FAST_N)
    monkeypatch.setattr(keyfile, "in_terminal", lambda: False)
    for name in (keyfile.PIN_ENV, keyfile.NEW_PIN_ENV, keyfile.YUBIKEY_PIN_ENV):
        monkeypatch.delenv(name, raising=False)
    caplog.set_level(logging.DEBUG)
    folder = tmp_path / "home" / "plugin-data" / "sealish"
    yield SimpleNamespace(registry=registry, manager=manager, home=tmp_path / "home", folder=folder, keyfile=keyfile,
                          sealed=folder / keyfile.SEALED_FILE, plain=folder / keyfile.PLAIN_FILE)
    keyfile.forget()


def _pins(monkeypatch, kf, pin: Optional[str] = None, new: Optional[str] = None, yk: Optional[str] = None) -> None:
    """Give the PINs the way a service does: in the environment. A new process is played: nothing is opened."""
    kf.keyfile.forget()
    for name, value in ((kf.keyfile.PIN_ENV, pin), (kf.keyfile.NEW_PIN_ENV, new), (kf.keyfile.YUBIKEY_PIN_ENV, yk)):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)


def _terminal(monkeypatch, kf, answers: list[str]) -> list[str]:
    """Play a person at a terminal: each hidden question gets the next answer. Returns the questions asked."""
    kf.keyfile.forget()
    asked: list[str] = []

    def typed(prompt: str = "") -> str:
        """Stand-in for the hidden prompt."""
        asked.append(prompt)
        assert answers, f"asked more than expected: {prompt}"
        return answers.pop(0)

    monkeypatch.setattr(kf.keyfile, "in_terminal", lambda: True)
    monkeypatch.setattr(getpass, "getpass", typed)
    return asked


def _pin_cmd(kf, **args) -> None:
    """`hermes sealish pin`."""
    _cli(kf.manager, **{"sealish_cmd": "pin", "remove": False, "yes": False, **args})


def _yubikey_cmd(kf, state: Optional[str] = None, yes: bool = True) -> None:
    """`hermes sealish yubikey [on|off]`."""
    _cli(kf.manager, sealish_cmd="yubikey", state=state, yes=yes)


def _refused(kf, run) -> str:
    """Run a command that must be refused; its message."""
    with pytest.raises(SystemExit) as stopped:
        run()
    return str(stopped.value)


def _master(kf, pin: Optional[str] = None, yk: Optional[fake_yubikit.Card] = None) -> bytes:
    """The master key as the files give it now (with the PIN when one is set), without the process's memory."""
    if not kf.sealed.exists():
        return kf.plain.read_bytes()
    device = None
    if yk is not None:
        device = _module_of(kf, "yubikey").YubiKey(lambda: yk.pin, said=lambda text: None)
    try:
        return bytes(kf.keyfile.unlock(kf.folder, bytearray(pin.encode()), device))
    finally:
        if device is not None:
            device.close()


def _module_of(kf, name: str):
    """A module of the plugin copy the fixture loaded."""
    return sys.modules[kf.keyfile.__name__.rsplit(".", 1)[0] + "." + name]


def _first_key(kf) -> bytes:
    """Make the installation's master key the way a first use does (a pairing code opens the store)."""
    _cli(kf.manager, sealish_cmd="devices")
    return kf.plain.read_bytes()


def _forms(secret: bytes) -> list[bytes]:
    """The forms in which a secret could be written somewhere: raw, hex, base64, base64url."""
    return [secret, secret.hex().encode(), base64.b64encode(secret).rstrip(b"="),
            base64.urlsafe_b64encode(secret).rstrip(b"=")]


def _assert_no_secret(kf, capsys, caplog, master: bytes, pins: list[str], plain_allowed: bool = False,
                      said: str = "") -> str:
    """No PIN and no master key is in the log, in what was printed, in a refusal's text or in any file of the
    Hermes home (the plain ``master.key`` itself only where no PIN is set). Returns what was printed."""
    out = capsys.readouterr()
    shown = (out.out + out.err + caplog.text + said).encode()
    needles = [n for p in pins for n in _forms(p.encode())] + _forms(master)
    for needle in needles:
        assert needle not in shown, "a secret was printed or logged"
    for path in kf.home.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        if plain_allowed and path == kf.plain:
            continue
        try:
            data = path.read_bytes()
        except FileNotFoundError:  # a temporary file of Hermes's own (its status file) that was renamed meanwhile
            continue
        for needle in needles:
            assert needle not in data, f"a secret is in {path.relative_to(kf.home)}"
    return out.out + out.err


# -- the PIN: set, change, remove -------------------------------------------------------------------

def test_no_pin_works_as_before(kf, capsys):
    """Off by default: without a PIN the master key is the plain file, nothing asks, and status says so."""
    master = _first_key(kf)
    assert len(master) == 32 and kf.plain.stat().st_mode & 0o777 == 0o600 and not kf.sealed.exists()
    assert kf.keyfile.state(kf.folder) == "plain"
    capsys.readouterr()
    _cli(kf.manager, sealish_cmd="status")
    line = next(l for l in capsys.readouterr().out.splitlines() if l.startswith("Key file:"))
    assert "plain" in line and "no PIN" in line
    _yubikey_cmd(kf)
    assert "No PIN is set" in capsys.readouterr().out


def test_set_change_and_remove_the_pin(kf, monkeypatch, capsys, caplog):
    """`hermes sealish pin` sets the PIN, changes it and removes it. The master key stays the same; the plain
    file is gone while a PIN is set and comes back, announced, when it is removed. No secret is printed, logged
    or written anywhere."""
    master = _first_key(kf)
    # Set.
    _pins(monkeypatch, kf, new=PIN)
    _pin_cmd(kf)
    assert kf.sealed.exists() and not kf.plain.exists()
    assert kf.sealed.stat().st_mode & 0o777 == 0o600
    assert kf.keyfile.state(kf.folder) == "pin"
    assert _master(kf, PIN) == master
    said = _assert_no_secret(kf, capsys, caplog, master, [PIN])
    assert "PIN set" in said and "overwritten and deleted" in said and "pin_set" in caplog.text
    # Change: the old PIN, then the new one.
    first_file = kf.sealed.read_bytes()
    _pins(monkeypatch, kf, pin=PIN, new=PIN2)
    _pin_cmd(kf)
    assert kf.sealed.read_bytes() != first_file and not kf.plain.exists()
    assert _master(kf, PIN2) == master
    with pytest.raises(kf.keyfile.KeyFileError) as old:
        _master(kf, PIN)
    assert old.value.code == "bad_pin"
    said = _assert_no_secret(kf, capsys, caplog, master, [PIN, PIN2])
    assert "PIN changed" in said and "pin_changed" in caplog.text
    # Remove: said before it is done.
    _pins(monkeypatch, kf, pin=PIN2)
    _pin_cmd(kf, remove=True, yes=True)
    assert kf.plain.read_bytes() == master and not kf.sealed.exists()
    assert kf.plain.stat().st_mode & 0o777 == 0o600
    said = _assert_no_secret(kf, capsys, caplog, master, [PIN, PIN2], plain_allowed=True)
    assert said.index("plain file master.key again") < said.index("PIN removed") and "pin_removed" in caplog.text
    assert [p.name for p in kf.folder.iterdir() if "master" in p.name] == ["master.key"]


def test_the_key_file_names_its_version_and_algorithms(kf, monkeypatch):
    """The sealed file is JSON with a version, the key derivation with its salt and cost, and the cipher. A new
    file gets the full scrypt cost, and each change a new salt."""
    master = _first_key(kf)
    monkeypatch.setattr(kf.keyfile, "SCRYPT_N", 2 ** 17)  # the cost of a real installation, once
    _pins(monkeypatch, kf, new=PIN)
    _pin_cmd(kf)
    data = json.loads(kf.sealed.read_text())
    assert set(data) == {"version", "kdf", "cipher", "second_factor", "sealed"}
    assert data["version"] == 1 and data["cipher"] == "aes-256-gcm" and data["second_factor"] is None
    assert {k: data["kdf"][k] for k in ("name", "n", "r", "p")} == {"name": "scrypt", "n": 131072, "r": 8, "p": 1}
    assert len(base64.urlsafe_b64decode(data["kdf"]["salt"] + "==")) == 16
    assert len(base64.urlsafe_b64decode(data["sealed"] + "==")) == 12 + 32 + 16  # IV, the key, the tag
    assert _master(kf, PIN) == master
    _pins(monkeypatch, kf, pin=PIN, new=PIN2)
    _pin_cmd(kf)
    assert json.loads(kf.sealed.read_text())["kdf"]["salt"] != data["kdf"]["salt"]


def test_a_changed_header_does_not_open(kf, monkeypatch):
    """The header is bound to the sealed key: a file whose cost or salt was changed does not open, with the
    right PIN."""
    _first_key(kf)
    _pins(monkeypatch, kf, new=PIN)
    _pin_cmd(kf)
    data = json.loads(kf.sealed.read_text())
    lower = {**data, "kdf": {**data["kdf"], "n": data["kdf"]["n"] // 2}}
    with pytest.raises(kf.keyfile.KeyFileError) as refused:
        kf.keyfile.open_sealed(json.dumps(lower).encode(), bytearray(PIN.encode()))
    assert refused.value.code == "bad_pin"


def test_pin_from_the_terminal(kf, monkeypatch, capsys, caplog):
    """In a terminal the PINs are typed hidden: the old PIN first, then the new one twice."""
    master = _first_key(kf)
    asked = _terminal(monkeypatch, kf, [PIN, PIN])
    _pin_cmd(kf)
    assert asked == ["New PIN (6 or more characters): ", "Again: "]
    asked = _terminal(monkeypatch, kf, [PIN, PIN2, PIN2])
    _pin_cmd(kf)
    assert asked == ["Sealish PIN: ", "New PIN (6 or more characters): ", "Again: "]
    assert _master(kf, PIN2) == master
    _assert_no_secret(kf, capsys, caplog, master, [PIN, PIN2])
    # A command that needs the keys asks the same way.
    asked = _terminal(monkeypatch, kf, [PIN2])
    _cli(kf.manager, sealish_cmd="devices")
    assert asked == ["Sealish PIN: "]
    # Removing asks whether to, then the PIN.
    asked = _terminal(monkeypatch, kf, [PIN2])
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    _pin_cmd(kf, remove=True)
    assert asked == [] and kf.sealed.exists() and "Nothing changed" in capsys.readouterr().out
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    _pin_cmd(kf, remove=True)
    assert asked == ["Sealish PIN: "] and kf.plain.read_bytes() == master and not kf.sealed.exists()


@pytest.mark.parametrize("case", ["wrong", "short", "same", "mismatch", "no_pin", "no_new_pin"])
def test_a_refused_pin_changes_nothing(kf, monkeypatch, capsys, caplog, case):
    """A wrong PIN, a too short new one, the same one again, two entries that differ and a PIN that is not given:
    each is refused with its own message, and the key file is the same bytes afterwards."""
    master = _first_key(kf)
    _pins(monkeypatch, kf, new=PIN)
    _pin_cmd(kf)
    before = kf.sealed.read_bytes()
    if case == "wrong":
        _pins(monkeypatch, kf, pin="falsche-PIN-00", new=PIN2)
        expected, code = "wrong PIN", "bad_pin"
    elif case == "short":
        _pins(monkeypatch, kf, pin=PIN, new=SHORT)
        expected, code = "6 or more characters", "pin_too_short"
    elif case == "same":
        _pins(monkeypatch, kf, pin=PIN, new=PIN)
        expected, code = "same as the old one", "pin_same"
    elif case == "mismatch":
        _terminal(monkeypatch, kf, [PIN, PIN2, PIN2 + "x"])
        expected, code = "two entries differ", "pin_mismatch"
    elif case == "no_pin":
        _pins(monkeypatch, kf, new=PIN2)  # no terminal and no SEALISH_PIN
        expected, code = "SEALISH_PIN", "pin_required"
    else:
        _pins(monkeypatch, kf, pin=PIN)  # no terminal and no SEALISH_NEW_PIN
        expected, code = "SEALISH_NEW_PIN", "pin_required"
    message = _refused(kf, lambda: _pin_cmd(kf))
    assert expected in message and f"key file refused: {code}" in caplog.text
    assert kf.sealed.read_bytes() == before and not kf.plain.exists()
    assert sorted(p.name for p in kf.folder.iterdir() if "master" in p.name) == ["master.key.json"]
    assert _master(kf, PIN) == master
    _assert_no_secret(kf, capsys, caplog, master, [PIN, PIN2, "falsche-PIN-00", SHORT], said=message)


def test_a_first_pin_that_is_refused_keeps_the_plain_file(kf, monkeypatch):
    """Setting the first PIN with a too short one, or with two entries that differ, leaves the plain file."""
    master = _first_key(kf)
    _pins(monkeypatch, kf, new="kurz")
    assert "6 or more characters" in _refused(kf, lambda: _pin_cmd(kf))
    _terminal(monkeypatch, kf, [PIN, PIN2])
    assert "two entries differ" in _refused(kf, lambda: _pin_cmd(kf))
    assert kf.plain.read_bytes() == master and not kf.sealed.exists()
    assert "no PIN is set" in _refused(kf, lambda: _pin_cmd(kf, remove=True, yes=True))


def test_a_pin_on_a_new_installation(kf, monkeypatch):
    """A PIN can be set before anything used the keys: the master key is made, sealed, and no plain file stays."""
    assert not kf.plain.exists() and kf.keyfile.state(kf.folder) == "none"
    _pins(monkeypatch, kf, new=PIN)
    _pin_cmd(kf)
    assert kf.sealed.exists() and not kf.plain.exists() and len(_master(kf, PIN)) == 32


@pytest.mark.parametrize("damage", ["cut", "not_json", "no_field", "bad_salt", "huge_cost", "flipped"])
def test_a_damaged_key_file_is_refused_and_left_alone(kf, monkeypatch, capsys, caplog, damage):
    """A key file that cannot be read is refused by its own word, by every command and by the gateway. Nothing
    is written: no new master key takes its place. A flipped bit in the sealed key reads as a wrong PIN."""
    master = _first_key(kf)
    _pins(monkeypatch, kf, new=PIN)
    _pin_cmd(kf)
    good = kf.sealed.read_bytes()
    data = json.loads(good)
    if damage == "cut":
        bad = good[:len(good) // 2]
    elif damage == "not_json":
        bad = b"\x00\x01 not a key file"
    elif damage == "no_field":
        bad = json.dumps({k: v for k, v in data.items() if k != "kdf"}).encode()
    elif damage == "bad_salt":
        bad = json.dumps({**data, "kdf": {**data["kdf"], "salt": "AAAA"}}).encode()
    elif damage == "huge_cost":
        bad = json.dumps({**data, "kdf": {**data["kdf"], "n": 2 ** 30}}).encode()
    else:
        sealed = bytearray(base64.urlsafe_b64decode(data["sealed"] + "=="))
        sealed[20] ^= 1
        bad = json.dumps({**data, "sealed": base64.urlsafe_b64encode(bytes(sealed)).decode().rstrip("=")}).encode()
    kf.sealed.write_bytes(bad)
    code = "bad_pin" if damage == "flipped" else "key_file_damaged"
    _pins(monkeypatch, kf, pin=PIN)
    message = _refused(kf, lambda: _cli(kf.manager, sealish_cmd="devices"))
    assert ("wrong PIN" if damage == "flipped" else "damaged") in message
    assert f"key file refused: {code}" in caplog.text
    _pins(monkeypatch, kf, pin=PIN, new=PIN2)
    _refused(kf, lambda: _pin_cmd(kf))
    _pins(monkeypatch, kf, pin=PIN)
    assert _start_refused(kf, monkeypatch, caplog) == code
    assert kf.sealed.read_bytes() == bad and not kf.plain.exists()
    assert sorted(p.name for p in kf.folder.iterdir() if "master" in p.name) == ["master.key.json"]
    if damage != "flipped":  # `status` names it without asking for the PIN
        assert "cannot be read (key_file_damaged)" in _module_of(kf, "cli").key_file_line()
    # The owner's copy of the file opens again: nothing else was touched.
    kf.sealed.write_bytes(good)
    assert _master(kf, PIN) == master
    _assert_no_secret(kf, capsys, caplog, master, [PIN, PIN2], said=message)


@pytest.mark.parametrize("field", ["version", "kdf", "cipher"])
def test_a_key_file_of_an_unknown_version_is_refused(kf, monkeypatch, caplog, field):
    """A file of a later version, or with an algorithm this Sealish does not know, is refused by its own word
    and left alone."""
    _first_key(kf)
    _pins(monkeypatch, kf, new=PIN)
    _pin_cmd(kf)
    data = json.loads(kf.sealed.read_text())
    if field == "version":
        data = {"version": 2, "kdf": {"name": "argon2id"}, "something": "new"}
    elif field == "kdf":
        data["kdf"]["name"] = "argon2id"
    else:
        data["cipher"] = "xchacha20-poly1305"
    bad = json.dumps(data).encode()
    kf.sealed.write_bytes(bad)
    _pins(monkeypatch, kf, pin=PIN)
    message = _refused(kf, lambda: _cli(kf.manager, sealish_cmd="devices"))
    assert "does not know" in message and "Update Sealish" in message
    assert "key file refused: key_file_version" in caplog.text
    _pins(monkeypatch, kf, pin=PIN, new=PIN2)
    _refused(kf, lambda: _pin_cmd(kf))
    _pins(monkeypatch, kf, pin=PIN)
    _refused(kf, lambda: _pin_cmd(kf, remove=True, yes=True))
    _pins(monkeypatch, kf, pin=PIN)
    assert _start_refused(kf, monkeypatch, caplog) == "key_file_version"
    assert kf.sealed.read_bytes() == bad and not kf.plain.exists()


# -- the gateway ------------------------------------------------------------------------------------

def _start_refused(kf, monkeypatch, caplog) -> str:
    """Start the gateway's adapter where it must not serve: connect is False, no listener runs, the refusal is
    final for Hermes (not tried again) and the log has the fixed word. Returns the refusal's cause."""
    adapter = _adapter(kf.registry, monkeypatch, [])
    server = _module(adapter, "server")
    caplog.clear()

    async def flow() -> None:
        """Connect, and look for a listener."""
        try:
            assert await adapter.connect() is False
            assert server.shared_hub() is None and adapter._hub is None and adapter._store is None
        finally:
            await adapter.disconnect()

    asyncio.run(flow())
    assert adapter.has_fatal_error and adapter.fatal_error_retryable is False
    assert adapter.fatal_error_code == "sealish_locked"
    line = next(r.getMessage() for r in caplog.records if "sealish_locked" in r.getMessage())
    assert "Sealish serves nothing" in line
    return line.split("cause=")[1].split(":")[0]


def test_the_gateway_starts_with_the_pin_from_the_environment(kf, monkeypatch, capsys, caplog):
    """As a service the PIN comes from SEALISH_PIN. It is taken out of the process's environment once read, and
    a second profile's adapter of the same gateway needs it no second time."""
    master = _first_key(kf)
    text = _pair_code(kf.manager, capsys)
    _pins(monkeypatch, kf, new=PIN)
    _pin_cmd(kf)
    _pins(monkeypatch, kf, pin=PIN)
    adapter = _adapter(kf.registry, monkeypatch, [])

    async def flow() -> None:
        """Start, pair a phone, send a message."""
        assert await adapter.connect()
        try:
            assert kf.keyfile.PIN_ENV not in os.environ
            async with _client(adapter) as http:
                app = await _paired(http, adapter, text)
                assert (await app.send("default", uuid.uuid4().hex, "hello")).status_code == 200
            # Opened once per process: the store opens again with no PIN anywhere.
            again = _module(adapter, "store").devices_store()
            assert len(again.devices()) == 1
            again.close()
        finally:
            await adapter.disconnect()

    asyncio.run(flow())
    _assert_no_secret(kf, capsys, caplog, master, [PIN])


def test_the_gateway_starts_with_the_pin_from_the_terminal(kf, monkeypatch, capsys, caplog):
    """In a terminal the start asks for the PIN, hidden, once."""
    master = _first_key(kf)
    _pins(monkeypatch, kf, new=PIN)
    _pin_cmd(kf)
    asked = _terminal(monkeypatch, kf, [PIN])
    adapter = _adapter(kf.registry, monkeypatch, [])

    async def flow() -> None:
        """Start and answer one request."""
        assert await adapter.connect()
        try:
            async with _client(adapter) as http:
                assert (await http.get("/v1/health", headers={"X-SSMP-Protocol": "1"})).status_code == 200
        finally:
            await adapter.disconnect()

    asyncio.run(flow())
    assert asked == ["Sealish PIN: "]
    _assert_no_secret(kf, capsys, caplog, master, [PIN])


def test_without_the_pin_or_with_a_wrong_one_nothing_is_served(kf, monkeypatch, capsys, caplog):
    """A start without the PIN, and one with a wrong PIN: Sealish does not serve (no listener, so no route
    answers), Hermes is told a final refusal, the log has the fixed word, and the key file is untouched. The
    next start with the right PIN serves."""
    master = _first_key(kf)
    _pins(monkeypatch, kf, new=PIN)
    _pin_cmd(kf)
    before = kf.sealed.read_bytes()
    _pins(monkeypatch, kf)  # a service with no SEALISH_PIN
    assert _start_refused(kf, monkeypatch, caplog) == "pin_required"
    _pins(monkeypatch, kf, pin="falsche-PIN-00")
    assert _start_refused(kf, monkeypatch, caplog) == "bad_pin"
    _terminal(monkeypatch, kf, ["falsche-PIN-00"])
    assert _start_refused(kf, monkeypatch, caplog) == "bad_pin"
    assert kf.sealed.read_bytes() == before
    _assert_no_secret(kf, capsys, caplog, master, [PIN, "falsche-PIN-00"])
    _pins(monkeypatch, kf, pin=PIN)
    adapter = _adapter(kf.registry, monkeypatch, [])

    async def flow() -> None:
        """The right PIN serves."""
        assert await adapter.connect()
        await adapter.disconnect()

    asyncio.run(flow())


def test_a_refused_start_is_not_tried_again_in_the_same_gateway(kf, monkeypatch, caplog):
    """After a wrong PIN no other adapter of the same gateway asks again (a second profile, a reconnect): the
    first refusal stands until the gateway is started again. `hermes send` in that process is refused too, and
    nothing is asked in the middle of the run."""
    _first_key(kf)
    _pins(monkeypatch, kf, new=PIN)
    _pin_cmd(kf)
    asked = _terminal(monkeypatch, kf, ["falsche-PIN-00"])
    first = _adapter(kf.registry, monkeypatch, [])
    second = _adapter(kf.registry, monkeypatch, [])

    async def flow() -> None:
        """Two adapters of one gateway, then a send from the same process."""
        assert await first.connect() is False
        assert await second.connect() is False
        sent = await _module(first, "adapter").standalone_send(None, "chat", "hello")
        assert "sealish_locked" in sent["error"] and "bad_pin" in sent["error"]
        await first.disconnect()
        await second.disconnect()

    asyncio.run(flow())
    assert asked == ["Sealish PIN: "]
    assert second.has_fatal_error and second.fatal_error_retryable is False


def test_a_start_waits_for_a_person_without_blocking_hermes(kf, monkeypatch, caplog):
    """While the PIN is not typed yet, a connect gives up after its wait and Hermes tries again (no final
    refusal); the question is asked once, and the try after the answer serves."""
    _first_key(kf)
    _pins(monkeypatch, kf, new=PIN)
    _pin_cmd(kf)
    kf.keyfile.forget()
    typed = __import__("threading").Event()
    asked: list[str] = []

    def slow(prompt: str = "") -> str:
        """A person who answers later."""
        asked.append(prompt)
        assert typed.wait(10)
        return PIN

    monkeypatch.setattr(kf.keyfile, "in_terminal", lambda: True)
    monkeypatch.setattr(getpass, "getpass", slow)
    monkeypatch.setattr(kf.keyfile, "UNLOCK_WAIT_S", 0.2)
    adapter = _adapter(kf.registry, monkeypatch, [])

    async def flow() -> None:
        """Two tries while the question is open, then the answer."""
        assert await adapter.connect() is False
        assert not adapter.has_fatal_error  # Hermes tries again
        assert await adapter.connect() is False
        assert "sealish_waiting_for_pin" in caplog.text and "sealish_locked" not in caplog.text
        typed.set()
        for _ in range(50):
            if await adapter.connect():
                break
            await asyncio.sleep(0.05)
        else:
            raise AssertionError("not served after the PIN was typed")
        await adapter.disconnect()

    asyncio.run(flow())
    assert asked == ["Sealish PIN: "]


def test_hermes_send_needs_the_pin_in_its_own_process(kf, monkeypatch, capsys):
    """`hermes send --to sealish` from another process opens the key file the same way: refused without the PIN,
    delivered with it."""
    _first_key(kf)
    _pins(monkeypatch, kf, new=PIN)
    _pin_cmd(kf)
    monkeypatch.setenv("SEALISH_HOME_CHANNEL", "home-chat")
    adapter_module = _module(_adapter(kf.registry, monkeypatch, []), "adapter")
    _pins(monkeypatch, kf)
    sent = asyncio.run(adapter_module.standalone_send(None, "home-chat", "hello"))
    assert "sealish_locked (pin_required)" in sent["error"]
    _pins(monkeypatch, kf, pin=PIN)
    sent = asyncio.run(adapter_module.standalone_send(None, "home-chat", "hello"))
    assert sent.get("success") is True


# -- after each change the phones, the chats and the settings still work ----------------------------

class _Phone:
    """A paired test app that lives through restarts of the gateway (each start listens on another port)."""

    def __init__(self) -> None:
        self.app: Optional[App] = None  # the paired app, after the first use
        self.conv = uuid.uuid4().hex  # its conversation
        self.sent: list[str] = []  # the texts it sent so far

    async def use(self, adapter, text: Optional[str], word: str) -> None:
        """Pair at the first use; then send a message, read every message back, and change a setting."""
        async with _client(adapter) as http:
            if self.app is None:
                self.app = await _paired(http, adapter, text, "test phone")
            else:
                self.app.http = http
                http.headers["X-SSMP-Protocol"] = "1"
                http.auth = Signer(self.app)
            app = self.app
            assert (await app.send("default", self.conv, word)).status_code == 200
            self.sent.append(word)
            events = (await app.sync("default"))["events"]
            texts = [e["data"]["body"]["text"] for e in events
                     if e["kind"] == "message" and e["data"]["sender"] == "user"]
            assert texts == self.sent  # every stored message opens, the ones from before the change too
            assert (await app.rename("default", self.conv, f"title {word}")).status_code == 200
            assert (await app.conversations("default"))[0]["title"] == f"title {word}"
            profiles = (await http.get("/v1/profiles")).json()["profiles"]
            assert [p["id"] for p in profiles] == ["default"] and profiles[0]["name"] == "Test Hermes"


def _restart_and_use(kf, monkeypatch, phone: _Phone, word: str, text: Optional[str] = None) -> None:
    """A new gateway process (nothing opened yet) that serves the phone."""
    adapter = _adapter(kf.registry, monkeypatch, [])

    async def flow() -> None:
        """Start, use, stop."""
        assert await adapter.connect()
        try:
            await phone.use(adapter, text, word)
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_paired_phones_chats_and_settings_survive_every_change(kf, monkeypatch, capsys, caplog):
    """End to end with a paired test app, before and after each change of the key file: set the PIN, change it,
    turn the YubiKey on, change the PIN with it on, turn it off, remove the PIN. The phone stays paired, its
    stored messages open, new ones are stored, and the settings are as they were."""
    card = fake_yubikit.Card(pin=YK_PIN)
    fake_yubikit.install(monkeypatch, [card])
    phone = _Phone()
    text = _pair_code(kf.manager, capsys)
    master = kf.plain.read_bytes()
    _restart_and_use(kf, monkeypatch, phone, "before", text)
    devices_before = _devices(kf, monkeypatch, capsys, None)

    _pins(monkeypatch, kf, new=PIN)
    _pin_cmd(kf)
    _pins(monkeypatch, kf, pin=PIN)
    _restart_and_use(kf, monkeypatch, phone, "after set")

    _pins(monkeypatch, kf, pin=PIN, new=PIN2)
    _pin_cmd(kf)
    _pins(monkeypatch, kf, pin=PIN2)
    _restart_and_use(kf, monkeypatch, phone, "after change")

    _pins(monkeypatch, kf, pin=PIN2, yk=YK_PIN)
    _yubikey_cmd(kf, "on")
    _pins(monkeypatch, kf, pin=PIN2, yk=YK_PIN)
    _restart_and_use(kf, monkeypatch, phone, "after yubikey on")

    _pins(monkeypatch, kf, pin=PIN2, new=PIN, yk=YK_PIN)
    _pin_cmd(kf)
    _pins(monkeypatch, kf, pin=PIN, yk=YK_PIN)
    _restart_and_use(kf, monkeypatch, phone, "after change with yubikey")
    assert _devices(kf, monkeypatch, capsys, PIN, YK_PIN) == devices_before

    _pins(monkeypatch, kf, pin=PIN, yk=YK_PIN)
    _yubikey_cmd(kf, "off")
    _pins(monkeypatch, kf, pin=PIN)
    _restart_and_use(kf, monkeypatch, phone, "after yubikey off")

    _pins(monkeypatch, kf, pin=PIN)
    _pin_cmd(kf, remove=True, yes=True)
    _pins(monkeypatch, kf)
    _restart_and_use(kf, monkeypatch, phone, "after remove")
    assert kf.plain.read_bytes() == master
    assert _devices(kf, monkeypatch, capsys, None) == devices_before
    assert len(phone.sent) == 7
    _assert_no_secret(kf, capsys, caplog, master, [PIN, PIN2, YK_PIN], plain_allowed=True)


def _devices(kf, monkeypatch, capsys, pin: Optional[str], yk: Optional[str] = None) -> list[str]:
    """What `hermes sealish devices` lists (ids, names, modes, profiles; without the "last seen" times)."""
    _pins(monkeypatch, kf, pin=pin, yk=yk)
    capsys.readouterr()
    _cli(kf.manager, sealish_cmd="devices")
    return [line.split("last seen")[0].rstrip() for line in capsys.readouterr().out.splitlines()
            if not line.startswith("Touch")]


def test_a_running_gateway_goes_on_through_a_pin_change(kf, monkeypatch, capsys):
    """A gateway that runs while the PIN is set and changed keeps serving with the key it has: a phone pairs,
    sends and reads before and after, and the gateway opens its store again without being given the PIN."""
    phone = _Phone()
    text = _pair_code(kf.manager, capsys)
    kf.keyfile.forget()
    adapter = _adapter(kf.registry, monkeypatch, [])

    async def flow() -> None:
        """One running gateway; the commands run beside it."""
        assert await adapter.connect()
        try:
            await phone.use(adapter, text, "one")
            monkeypatch.setenv(kf.keyfile.NEW_PIN_ENV, PIN)
            await asyncio.to_thread(_pin_cmd, kf)
            monkeypatch.setenv(kf.keyfile.PIN_ENV, PIN)
            monkeypatch.setenv(kf.keyfile.NEW_PIN_ENV, PIN2)
            await asyncio.to_thread(_pin_cmd, kf)
            assert kf.keyfile.PIN_ENV not in os.environ and kf.keyfile.NEW_PIN_ENV not in os.environ
            await phone.use(adapter, None, "two")
            again = _module(adapter, "store").devices_store()  # e.g. a reconnect, or `hermes send` in the gateway
            assert len(again.devices()) == 1
            again.close()
        finally:
            await adapter.disconnect()

    asyncio.run(flow())
    assert kf.sealed.exists() and not kf.plain.exists()


# -- a crash at each step, and two changes at once --------------------------------------------------

CRASH_SCRIPT = textwrap.dedent('''
    import os, sys, types
    from pathlib import Path
    plugin, folder, action, step, pin, new = sys.argv[1:7]
    package = types.ModuleType("crashcase")   # the plugin's two modules, without Hermes
    package.__path__ = [plugin]
    sys.modules["crashcase"] = package
    from crashcase import keyfile
    keyfile.SCRYPT_N = 2 ** 10
    reached = []

    def at(name):
        """End the process at the named step, the way a crash or a power loss does: no cleanup runs."""
        reached.append(name)
        if name == step:
            os._exit(42)

    keyfile._step = at
    folder = Path(folder)
    if action == "remove":
        keyfile.remove(folder, bytearray(pin.encode()))
    else:
        keyfile.change(folder, bytearray(pin.encode()) if pin else None, lambda old: bytearray(new.encode()))
    print(",".join(reached))
''')

SET_STEPS = ["old_opened", "new_written", "new_checked", "renamed", "synced", "plain_removed"]
CHANGE_STEPS = ["old_opened", "new_written", "new_checked", "renamed", "synced"]
REMOVE_STEPS = ["old_opened", "plain_written", "plain_renamed", "sealed_removed"]


def _crash(kf, action: str, step: str, pin: str, new: str) -> subprocess.CompletedProcess:
    """Run one change of the key file in a process of its own that ends at ``step`` ("" runs to the end)."""
    return subprocess.run([sys.executable, "-c", CRASH_SCRIPT, str(PLUGIN_DIR), str(kf.folder), action, step, pin,
                           new], capture_output=True, text=True, timeout=120)


def _opens_with(kf, pins: list[Optional[str]]) -> list[Optional[str]]:
    """Which of these PINs (None: no PIN, the plain file) open the key file as it is on disk now, the way the
    next start reads it."""
    opened: list[Optional[str]] = []
    for pin in pins:
        kf.keyfile.forget()
        if pin is None:
            if not kf.sealed.exists() and kf.plain.exists() and len(kf.plain.read_bytes()) == 32:
                opened.append(None)
            continue
        if kf.sealed.exists():
            try:
                kf.keyfile.unlock(kf.folder, bytearray(pin.encode()))
                opened.append(pin)
            except kf.keyfile.KeyFileError:
                pass
    return opened


def test_the_steps_of_a_change_are_the_ones_tested(kf, monkeypatch):
    """The lists of steps below are every step the code has: a step added later fails here until it is tested."""
    _first_key(kf)
    done = _crash(kf, "change", "", "", PIN)
    assert done.returncode == 0 and done.stdout.strip().split(",") == SET_STEPS, done.stderr
    done = _crash(kf, "change", "", PIN, PIN2)
    assert done.returncode == 0 and done.stdout.strip().split(",") == CHANGE_STEPS, done.stderr
    done = _crash(kf, "remove", "", PIN2, "")
    assert done.returncode == 0 and done.stdout.strip().split(",") == REMOVE_STEPS, done.stderr


@pytest.mark.parametrize("step", SET_STEPS)
def test_a_crash_while_the_pin_is_set(kf, monkeypatch, capsys, step):
    """The process ends at each step of setting the PIN: afterwards the plain file or the new PIN opens the
    same master key, never neither; the next start reads it, and a later change works."""
    master = _first_key(kf)
    assert _crash(kf, "change", step, "", PIN).returncode == 42
    opened = _opens_with(kf, [None, PIN])
    assert opened == ([None] if step in ("old_opened", "new_written", "new_checked") else [PIN]), opened
    _check_after_crash(kf, monkeypatch, capsys, master, opened[0], [PIN, PIN2])


@pytest.mark.parametrize("step", CHANGE_STEPS)
def test_a_crash_while_the_pin_is_changed(kf, monkeypatch, capsys, step):
    """The process ends at each step of a PIN change: afterwards the old PIN or the new one opens the same
    master key, never neither and never both."""
    master = _first_key(kf)
    assert _crash(kf, "change", "", "", PIN).returncode == 0
    assert _crash(kf, "change", step, PIN, PIN2).returncode == 42
    opened = _opens_with(kf, [None, PIN, PIN2])
    assert opened == ([PIN] if step in ("old_opened", "new_written", "new_checked") else [PIN2]), opened
    _check_after_crash(kf, monkeypatch, capsys, master, opened[0], [PIN, PIN2])


@pytest.mark.parametrize("step", REMOVE_STEPS)
def test_a_crash_while_the_pin_is_removed(kf, monkeypatch, capsys, step):
    """The process ends at each step of removing the PIN: afterwards the PIN or the plain file opens the same
    master key, never neither. A plain copy that a crash left beside the sealed file is deleted at the next
    open."""
    master = _first_key(kf)
    assert _crash(kf, "change", "", "", PIN).returncode == 0
    assert _crash(kf, "remove", step, PIN, "").returncode == 42
    opened = _opens_with(kf, [None, PIN])
    assert opened == ([None] if step == "sealed_removed" else [PIN]), opened
    _check_after_crash(kf, monkeypatch, capsys, master, opened[0], [PIN, PIN2])


def _check_after_crash(kf, monkeypatch, capsys, master: bytes, pin: Optional[str], known: list[str]) -> None:
    """After a crash: a command that needs the keys works with what opens, the key is the same, no plain copy of
    the key stays beside a sealed file, and the next change runs to its end."""
    _pins(monkeypatch, kf, pin=pin)
    _cli(kf.manager, sealish_cmd="devices")  # the next start: reads the key, and clears what the crash left
    assert _master(kf, pin) == master
    if kf.sealed.exists():
        assert not kf.plain.exists() and not (kf.folder / "master.key.new").exists()
        for path in kf.folder.iterdir():
            if path.is_file() and path.name != "deployment.db":
                assert master not in path.read_bytes(), path.name
    other = next(p for p in known if p != pin)
    _pins(monkeypatch, kf, pin=pin, new=other)
    _pin_cmd(kf)
    assert _master(kf, other) == master and not kf.plain.exists()
    assert sorted(p.name for p in kf.folder.iterdir() if "master" in p.name) == ["master.key.json"]


def test_two_changes_at_once(kf, monkeypatch, capsys):
    """While one change of the key file runs, a second one is refused and changes nothing; afterwards a change
    works again. The lock ends with the process that held it."""
    master = _first_key(kf)
    _pins(monkeypatch, kf, new=PIN)
    _pin_cmd(kf)
    before = kf.sealed.read_bytes()
    holder = subprocess.Popen([sys.executable, "-c", textwrap.dedent('''
        import fcntl, os, sys
        fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)      # what a running change holds
        print("held", flush=True)
        sys.stdin.read()
    '''), str(kf.folder / kf.keyfile.LOCK_FILE)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout.readline().strip() == "held"
        for run in (lambda: _pin_cmd(kf), lambda: _pin_cmd(kf, remove=True, yes=True)):
            _pins(monkeypatch, kf, pin=PIN, new=PIN2)
            assert "another change of the key file is running" in _refused(kf, run)
            assert kf.sealed.read_bytes() == before and not kf.plain.exists()
        # Reading is not held up by a change: a command that needs the keys still opens them.
        _pins(monkeypatch, kf, pin=PIN)
        _cli(kf.manager, sealish_cmd="devices")
    finally:
        holder.kill()  # the holder dies without releasing anything itself
        holder.wait()
    _pins(monkeypatch, kf, pin=PIN, new=PIN2)
    _pin_cmd(kf)
    assert _master(kf, PIN2) == master


def test_two_changes_started_together(kf, monkeypatch):
    """Two processes that change the PIN at the same moment: one wins, the other is refused or finds the PIN
    already changed; the file opens with the winner's PIN."""
    master = _first_key(kf)
    assert _crash(kf, "change", "", "", PIN).returncode == 0
    args = [sys.executable, "-c", CRASH_SCRIPT, str(PLUGIN_DIR), str(kf.folder), "change", ""]
    runs = [subprocess.Popen(args + [PIN, new], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            for new in (PIN2, "dritte-PIN-9912")]
    results = [(run.wait(timeout=120), run.stderr.read()) for run in runs]
    for run in runs:
        run.stdout.close()
        run.stderr.close()
    won = [i for i, (code, _) in enumerate(results) if code == 0]
    assert won, results
    for i, (code, err) in enumerate(results):
        if code != 0:
            assert "key_file_busy" in err or "bad_pin" in err or "another change" in err or "wrong PIN" in err, err
    opened = _opens_with(kf, [PIN, PIN2, "dritte-PIN-9912"])
    assert len(opened) == 1 and opened[0] in (PIN2, "dritte-PIN-9912")
    assert _master(kf, opened[0]) == master


# -- the YubiKey -------------------------------------------------------------------------------------

@pytest.fixture
def yk(kf, monkeypatch):
    """A PIN is set and one YubiKey (in software) is plugged in. ``cards`` is what is plugged in."""
    card = fake_yubikit.Card(pin=YK_PIN)
    cards = [card]
    fake_yubikit.install(monkeypatch, cards)
    kf.master = _first_key(kf)
    _pins(monkeypatch, kf, new=PIN)
    _pin_cmd(kf)
    kf.card, kf.cards = card, cards
    return kf


def _on(yk, monkeypatch) -> None:
    """Turn the YubiKey on."""
    _pins(monkeypatch, yk, pin=PIN, yk=YK_PIN)
    _yubikey_cmd(yk, "on")


def test_yubikey_on_and_off(yk, monkeypatch, capsys, caplog):
    """`hermes sealish yubikey on` seals the key file for the PIN and the YubiKey; `off` for the PIN alone
    again. Each needs the YubiKey once (one PIN, one touch) and keeps the master key. The file names the second
    factor and holds no public key of the YubiKey."""
    _yubikey_cmd(yk)
    assert "YubiKey: off. The key file opens with the PIN alone" in capsys.readouterr().out
    _on(yk, monkeypatch)
    said = capsys.readouterr()
    assert "A lost or broken YubiKey" in said.out and "YubiKey on" in said.out and "Touch the YubiKey" in said.err
    assert said.out.index("A lost or broken YubiKey") < said.out.index("YubiKey on")
    assert yk.card.touches == 1 and yk.card.pins_seen == [YK_PIN] and "yubikey_on" in caplog.text
    data = json.loads(yk.sealed.read_text())
    factor = data["second_factor"]
    assert set(factor) == {"name", "slot", "key_id", "ephemeral", "combine"}
    assert factor["name"] == "yubikey-piv-ecdh-p256" and factor["slot"] == "9d" and factor["combine"] == "hkdf-sha384"
    public = fake_yubikit.point(yk.card)
    for form in (public, public[1:], public[1:33], public.hex().encode(), base64.urlsafe_b64encode(public)[:40]):
        assert form not in yk.sealed.read_bytes()  # only its SHA-256 is kept
    assert yk.keyfile.state(yk.folder) == "pin+yubikey"
    _yubikey_cmd(yk)
    assert "YubiKey: on" in capsys.readouterr().out
    assert "the PIN and a YubiKey" in _module_of(yk, "cli").key_file_line()
    # The PIN alone does not open it any more, and neither does the YubiKey with another PIN.
    with pytest.raises(yk.keyfile.KeyFileError) as alone:
        yk.keyfile.open_sealed(yk.sealed.read_bytes(), bytearray(PIN.encode()), None)
    assert alone.value.code == "bad_pin"
    with pytest.raises(yk.keyfile.KeyFileError) as other_pin:
        _master(yk, PIN2, yk.card)
    assert other_pin.value.code == "bad_pin"
    assert _master(yk, PIN, yk.card) == yk.master
    touches = yk.card.touches
    # Already on.
    _pins(monkeypatch, yk, pin=PIN, yk=YK_PIN)
    assert "already on" in _refused(yk, lambda: _yubikey_cmd(yk, "on"))
    # Off: the YubiKey once more.
    _pins(monkeypatch, yk, pin=PIN, yk=YK_PIN)
    _yubikey_cmd(yk, "off")
    assert yk.card.touches == touches + 1 and "yubikey_off" in caplog.text
    assert json.loads(yk.sealed.read_text())["second_factor"] is None
    assert _master(yk, PIN) == yk.master
    _assert_no_secret(yk, capsys, caplog, yk.master, [PIN, YK_PIN])


def test_yubikey_needs_a_pin_first(kf, monkeypatch):
    """Only with a PIN set: without one, `yubikey on` is refused and the plain file stays."""
    fake_yubikit.install(monkeypatch, [fake_yubikit.Card(pin=YK_PIN)])
    master = _first_key(kf)
    _pins(monkeypatch, kf, yk=YK_PIN)
    assert "set a PIN first" in _refused(kf, lambda: _yubikey_cmd(kf, "on"))
    assert "set a PIN first" in _refused(kf, lambda: _yubikey_cmd(kf, "off"))
    assert kf.plain.read_bytes() == master and not kf.sealed.exists()


def test_yubikey_on_asks_first(yk, monkeypatch, capsys):
    """Turning it on says what a lost YubiKey means and asks; "no" changes nothing and touches no device."""
    before = yk.sealed.read_bytes()
    _pins(monkeypatch, yk, pin=PIN, yk=YK_PIN)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    _yubikey_cmd(yk, "on", yes=False)
    assert "Nothing changed" in capsys.readouterr().out
    assert yk.sealed.read_bytes() == before and yk.card.calls == []


def test_pin_change_with_the_yubikey_on(yk, monkeypatch, capsys, caplog):
    """Changing the PIN with the YubiKey on needs it once (one PIN, one touch) and keeps it: the new file needs
    the new PIN and the same YubiKey, with a new one-time key."""
    _on(yk, monkeypatch)
    first = json.loads(yk.sealed.read_text())["second_factor"]
    touches = yk.card.touches
    _pins(monkeypatch, yk, pin=PIN, new=PIN2, yk=YK_PIN)
    _pin_cmd(yk)
    assert yk.card.touches == touches + 1
    second = json.loads(yk.sealed.read_text())["second_factor"]
    assert second["key_id"] == first["key_id"] and second["ephemeral"] != first["ephemeral"]
    assert _master(yk, PIN2, yk.card) == yk.master
    with pytest.raises(yk.keyfile.KeyFileError):
        _master(yk, PIN, yk.card)
    # Removing the PIN turns the YubiKey off with it, and needs it once more.
    _pins(monkeypatch, yk, pin=PIN2, yk=YK_PIN)
    _pin_cmd(yk, remove=True, yes=True)
    assert "The YubiKey is turned off with it" in capsys.readouterr().out
    assert yk.plain.read_bytes() == yk.master and not yk.sealed.exists()
    _assert_no_secret(yk, capsys, caplog, yk.master, [PIN, PIN2, YK_PIN], plain_allowed=True)


def test_the_gateway_starts_with_the_yubikey(yk, monkeypatch, capsys, caplog):
    """A start with the YubiKey on: the PIN, the YubiKey's PIN and one touch, from the terminal or the
    environment; the listener serves and a second adapter needs no second touch."""
    _on(yk, monkeypatch)
    touches = yk.card.touches
    asked = _terminal(monkeypatch, yk, [PIN, YK_PIN])
    adapter = _adapter(yk.registry, monkeypatch, [])

    async def flow() -> None:
        """Start, answer one request, open the store again."""
        assert await adapter.connect()
        try:
            async with _client(adapter) as http:
                assert (await http.get("/v1/health", headers={"X-SSMP-Protocol": "1"})).status_code == 200
            _module(adapter, "store").devices_store().close()
        finally:
            await adapter.disconnect()

    asyncio.run(flow())
    assert asked == ["Sealish PIN: ", "YubiKey PIN: "] and yk.card.touches == touches + 1
    _pins(monkeypatch, yk, pin=PIN, yk=YK_PIN)
    again = _adapter(yk.registry, monkeypatch, [])

    async def from_environment() -> None:
        """The same with the PINs of a service."""
        assert await again.connect()
        assert yk.keyfile.YUBIKEY_PIN_ENV not in os.environ
        await again.disconnect()

    asyncio.run(from_environment())
    assert yk.card.touches == touches + 2
    _assert_no_secret(yk, capsys, caplog, yk.master, [PIN, YK_PIN])


REFUSALS = {  # case → (the refusal's word, a part of its message)
    "none": ("yubikey_missing", "no YubiKey is plugged in"),
    "several": ("yubikey_several", "2 YubiKeys are plugged in"),
    "wrong_key": ("yubikey_wrong", "not the YubiKey that the key file was sealed with"),
    "wrong_pin": ("yubikey_pin_wrong", "wrong YubiKey PIN; 2 tries left"),
    "blocked": ("yubikey_pin_blocked", "the YubiKey's PIN is blocked"),
    "no_pin": ("yubikey_pin_required", "SEALISH_YUBIKEY_PIN"),
    "no_touch": ("yubikey_no_touch", "not touched in time"),
    "pulled_at_open": ("yubikey_removed", "was removed"),
    "pulled_at_metadata": ("yubikey_removed", "was removed"),
    "pulled_at_verify": ("yubikey_removed", "was removed"),
    "pulled_at_secret": ("yubikey_removed", "was removed"),
    "library": ("yubikey_library_missing", "uv pip install --python"),
}


def _make_refusal(yk, monkeypatch, case: str) -> Optional[str]:
    """Arrange one refusal of the YubiKey; returns the YubiKey PIN to give (None: none is given)."""
    card = yk.card
    if case == "none":
        yk.cards.clear()
    elif case == "several":
        yk.cards.append(fake_yubikit.Card(pin=YK_PIN))
    elif case == "wrong_key":
        yk.cards[0] = fake_yubikit.Card(pin=YK_PIN)  # another YubiKey with the same PIN
    elif case == "wrong_pin":
        return "wrong-yk"
    elif case == "blocked":
        card.tries = 0
    elif case == "no_pin":
        return None
    elif case == "no_touch":
        card.touched = False
    elif case.startswith("pulled_at_"):
        card.pull_out_at = case[len("pulled_at_"):]
    elif case == "library":
        fake_yubikit.uninstall(monkeypatch)
    return YK_PIN


@pytest.mark.parametrize("case", sorted(REFUSALS))
@pytest.mark.parametrize("action", ["open", "pin", "off", "remove", "start"])
def test_each_refusal_of_the_yubikey_with_it_on(yk, monkeypatch, capsys, caplog, case, action):
    """With the YubiKey on: no YubiKey, several, the wrong one, a wrong YubiKey PIN, a blocked one, none given,
    no touch in time, a device pulled out at each command, and a missing library. Each is refused with its own
    message, by a command that needs the keys, a PIN change, `yubikey off`, `pin --remove` and the gateway's
    start, and the key file is the same bytes afterwards."""
    _on(yk, monkeypatch)
    before = yk.sealed.read_bytes()
    capsys.readouterr()
    given = _make_refusal(yk, monkeypatch, case)
    code, part = REFUSALS[case]
    _pins(monkeypatch, yk, pin=PIN, new=PIN2, yk=given)
    if action == "start":
        assert _start_refused(yk, monkeypatch, caplog) == code
        message = caplog.text
    else:
        run = {"open": lambda: _cli(yk.manager, sealish_cmd="devices"), "pin": lambda: _pin_cmd(yk),
               "off": lambda: _yubikey_cmd(yk, "off"), "remove": lambda: _pin_cmd(yk, remove=True, yes=True)}[action]
        message = _refused(yk, run)
        assert f"key file refused: {code}" in caplog.text
    assert part in message
    assert yk.sealed.read_bytes() == before and not yk.plain.exists()
    assert sorted(p.name for p in yk.folder.iterdir() if "master" in p.name) == ["master.key.json"]
    _assert_no_secret(yk, capsys, caplog, yk.master, [PIN, PIN2, YK_PIN], said=message)
    if case == "wrong_key":
        assert yk.cards[0].pins_seen == []  # another YubiKey is refused before its PIN is tried
    if case == "wrong_pin":
        assert yk.card.tries == 2  # one try was used, by one command


@pytest.mark.parametrize("case", sorted(set(REFUSALS) - {"wrong_key"}))
def test_each_refusal_of_the_yubikey_while_it_is_turned_on(yk, monkeypatch, capsys, caplog, case):
    """The same refusals while `yubikey on` runs: the key file stays the PIN-only one, the same bytes, and no
    half-made file is left."""
    before = yk.sealed.read_bytes()
    given = _make_refusal(yk, monkeypatch, case)
    code, part = REFUSALS[case]
    _pins(monkeypatch, yk, pin=PIN, yk=given)
    message = _refused(yk, lambda: _yubikey_cmd(yk, "on"))
    assert part in message and f"key file refused: {code}" in caplog.text
    assert yk.sealed.read_bytes() == before
    assert sorted(p.name for p in yk.folder.iterdir() if "master" in p.name) == ["master.key.json"]
    assert _master(yk, PIN) == yk.master
    _assert_no_secret(yk, capsys, caplog, yk.master, [PIN, YK_PIN], said=message)


@pytest.mark.parametrize("case", ["empty_slot", "rsa_key", "no_pin_policy", "no_touch_policy", "old_firmware"])
def test_a_yubikey_whose_key_does_not_fit_is_refused(yk, monkeypatch, case):
    """`yubikey on` refuses a YubiKey with no key in slot 9d, a key that is not P-256, a key that is used
    without the PIN or without a touch, and a firmware that cannot tell the key's policy. Its PIN is not tried."""
    before = yk.sealed.read_bytes()
    card = yk.card
    if case == "empty_slot":
        card.key, expected = None, ("yubikey_no_key", "ykman piv keys generate")
    elif case == "rsa_key":
        card.key_type, expected = fake_yubikit.KEY_TYPE.RSA2048, ("yubikey_key_type", "not a P-256 key")
    elif case == "no_pin_policy":
        card.pin_policy, expected = fake_yubikit.PIN_POLICY.NEVER, ("yubikey_policy", "without the YubiKey's PIN")
    elif case == "no_touch_policy":
        card.touch_policy, expected = fake_yubikit.TOUCH_POLICY.NEVER, ("yubikey_policy", "without a touch")
    else:
        card.firmware_ok, expected = False, ("yubikey_firmware", "firmware older than 5.3")
    _pins(monkeypatch, yk, pin=PIN, yk=YK_PIN)
    assert expected[1] in _refused(yk, lambda: _yubikey_cmd(yk, "on"))
    assert yk.sealed.read_bytes() == before and card.pins_seen == []


def test_the_last_try_of_the_yubikey_pin_is_left_to_a_person(yk, monkeypatch, capsys):
    """A YubiKey PIN from the environment is not tried on the YubiKey's last try: a service that starts again
    and again with a wrong one cannot block the device. Typed in a terminal, it is tried."""
    _on(yk, monkeypatch)
    yk.card.tries = 1
    _pins(monkeypatch, yk, pin=PIN, yk="wrong-yk")
    message = _refused(yk, lambda: _cli(yk.manager, sealish_cmd="devices"))
    assert "1 PIN try left" in message and yk.card.tries == 1 and yk.card.pins_seen == [YK_PIN]
    _pins(monkeypatch, yk)  # nothing in the environment any more: a person types
    _terminal(monkeypatch, yk, [PIN, YK_PIN])
    _cli(yk.manager, sealish_cmd="devices")
    assert yk.card.tries == 3


def test_a_library_error_is_never_shown(yk, monkeypatch, capsys, caplog):
    """An error of Yubico's library that quotes what was sent is not passed on: the refusal names the kind of
    the error only."""
    _on(yk, monkeypatch)
    piv = sys.modules["yubikit.piv"].PivSession

    def leaky(self, pin):
        """A library error whose text holds the PIN it was given."""
        raise RuntimeError(f"transmit failed for VERIFY {pin} with {PIN}")

    monkeypatch.setattr(piv, "verify_pin", leaky)
    _pins(monkeypatch, yk, pin=PIN, yk=YK_PIN)
    message = _refused(yk, lambda: _cli(yk.manager, sealish_cmd="devices"))
    assert "the YubiKey failed (RuntimeError)" in message
    assert _start_refused(yk, monkeypatch, caplog) == "pin_required"  # the environment's PINs were used up
    _pins(monkeypatch, yk, pin=PIN, yk=YK_PIN)
    assert _start_refused(yk, monkeypatch, caplog) == "yubikey_failed"
    _assert_no_secret(yk, capsys, caplog, yk.master, [PIN, YK_PIN], said=message)


def test_everything_without_a_yubikey_works_without_yubicos_library(kf, monkeypatch, capsys):
    """An installation without `yubikey-manager`: the PIN is set, changed and removed, the gateway starts with
    it and serves a paired phone, and neither Yubico's library nor Sealish's own YubiKey module is ever
    imported. Only `yubikey on` needs the library, and says how to install it."""
    fake_yubikit.uninstall(monkeypatch)
    own = kf.keyfile.__name__.rsplit(".", 1)[0] + ".yubikey"
    monkeypatch.delitem(sys.modules, own, raising=False)
    phone = _Phone()
    text = _pair_code(kf.manager, capsys)
    _restart_and_use(kf, monkeypatch, phone, "no pin", text)
    _pins(monkeypatch, kf, new=PIN)
    _pin_cmd(kf)
    _pins(monkeypatch, kf, pin=PIN)
    _restart_and_use(kf, monkeypatch, phone, "pin")
    _pins(monkeypatch, kf, pin=PIN, new=PIN2)
    _pin_cmd(kf)
    _pins(monkeypatch, kf, pin=PIN2)
    _cli(kf.manager, sealish_cmd="status")
    _yubikey_cmd(kf)
    _pins(monkeypatch, kf, pin=PIN2)
    _restart_and_use(kf, monkeypatch, phone, "changed")
    assert own not in sys.modules  # Sealish's YubiKey module was not even loaded
    assert all(sys.modules.get(name) is None for name in fake_yubikit.MODULES)
    _pins(monkeypatch, kf, pin=PIN2, yk=YK_PIN)
    message = _refused(kf, lambda: _yubikey_cmd(kf, "on"))
    assert "Yubico's Python library, which is not installed" in message
    assert f'uv pip install --python "{sys.executable}" "yubikey-manager>=5.9,<6"' in message
    assert kf.keyfile.state(kf.folder) == "pin"
    _pins(monkeypatch, kf, pin=PIN2)
    _pin_cmd(kf, remove=True, yes=True)
    _pins(monkeypatch, kf)
    _restart_and_use(kf, monkeypatch, phone, "removed")


def test_no_module_of_the_plugin_imports_yubicos_library_at_load():
    """Only `yubikey.py` names Yubico's library, and no module imports `yubikey.py` at its top: it is loaded
    when a YubiKey is turned on or used."""
    for path in PLUGIN_DIR.glob("*.py"):
        text = path.read_text()
        if path.name != "yubikey.py":
            assert "import ykman" not in text and "from ykman" not in text and "yubikit" not in text, path.name
            top = [l for l in text.splitlines() if l.startswith(("import ", "from "))]
            assert not any("yubikey" in l for l in top), path.name
    manifest = (PLUGIN_DIR / "plugin.yaml").read_text()
    assert "\npython_dependencies:" not in manifest and "\npip_dependencies:" not in manifest


def _real_library():
    """Yubico's real library, or None when it is not installed here."""
    try:
        import ykman.device  # noqa: F401
        import yubikit.piv
        import yubikit.core.smartcard
        return yubikit
    except Exception:
        return None


def test_stand_in_has_the_shapes_of_yubicos_library():
    """The stand-in's names, values and signatures are the real library's (skipped where the library is not
    installed)."""
    if _real_library() is None:
        pytest.skip("yubikey-manager is not installed here")
    import inspect
    import smartcard.Exceptions
    import ykman.device
    import yubikit.core
    import yubikit.core.smartcard
    import yubikit.piv
    for fake, real in ((fake_yubikit.SW, yubikit.core.smartcard.SW), (fake_yubikit.SLOT, yubikit.piv.SLOT),
                       (fake_yubikit.KEY_TYPE, yubikit.piv.KEY_TYPE), (fake_yubikit.PIN_POLICY, yubikit.piv.PIN_POLICY),
                       (fake_yubikit.TOUCH_POLICY, yubikit.piv.TOUCH_POLICY)):
        for member in fake:
            assert int(real[member.name]) == int(member), (real, member)
    for name in ("get_slot_metadata", "get_pin_attempts", "verify_pin", "calculate_secret"):
        fake_parameters = list(inspect.signature(getattr(fake_yubikit.PivSession, name)).parameters)
        assert fake_parameters == list(inspect.signature(getattr(yubikit.piv.PivSession, name)).parameters), name
    assert list(inspect.signature(yubikit.piv.PivSession.__init__).parameters)[:2] == ["self", "connection"]
    assert {"key_type", "pin_policy", "touch_policy"} <= set(yubikit.piv.SlotMetadata.__dataclass_fields__)
    assert hasattr(yubikit.piv.SlotMetadata, "public_key")
    assert issubclass(yubikit.core.InvalidPinError, yubikit.core.CommandError)
    assert list(inspect.signature(yubikit.core.InvalidPinError.__init__).parameters)[1] == "attempts_remaining"
    assert list(inspect.signature(yubikit.core.smartcard.ApduError.__init__).parameters)[1:] == ["data", "sw"]
    assert list(inspect.signature(ykman.device.list_all_devices).parameters) == ["connection_types"]
    assert smartcard.Exceptions.CardConnectionException.__module__ == "smartcard.Exceptions"
    assert issubclass(yubikit.core.NotSupportedError, ValueError)


def test_a_real_yubikey(tmp_path):
    """With a real YubiKey plugged in (and SEALISH_TEST_YUBIKEY_PIN set to its PIN; the key in slot 9d made as
    the docs say): the key file is sealed for it and opened by it, which needs two touches. Skipped when
    Yubico's library is not installed, no YubiKey is plugged in, or the variable is not set."""
    if _real_library() is None:
        pytest.skip("yubikey-manager is not installed here")
    from ykman.device import list_all_devices
    from yubikit.core.smartcard import SmartCardConnection
    try:
        found = list_all_devices([SmartCardConnection])
    except Exception:
        found = []
    if not found:
        pytest.skip("no YubiKey is plugged in")
    device_pin = os.environ.get("SEALISH_TEST_YUBIKEY_PIN")
    if not device_pin:
        pytest.skip("a YubiKey is plugged in, but SEALISH_TEST_YUBIKEY_PIN is not set")
    import importlib
    import types
    package = types.ModuleType("realcase")
    package.__path__ = [str(PLUGIN_DIR)]
    sys.modules["realcase"] = package
    keyfile, yubikey = importlib.import_module("realcase.keyfile"), importlib.import_module("realcase.yubikey")
    master = bytearray(os.urandom(32))
    (tmp_path / keyfile.PLAIN_FILE).write_bytes(bytes(master))
    pin = bytearray(PIN.encode())
    keyfile.change(tmp_path, None, lambda old: bytearray(pin))
    device = yubikey.YubiKey(lambda: device_pin)
    try:
        print("Touch the YubiKey when it blinks (twice).", file=sys.stderr)
        assert keyfile.change(tmp_path, bytearray(pin), None, yubikey=True, device=device) == "pin+yubikey"
        assert bytes(keyfile.unlock(tmp_path, bytearray(pin), device)) == bytes(master)
    finally:
        device.close()
