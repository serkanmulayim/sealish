"""The key file: the master key, on disk only sealed under a PIN (docs/chapters/security.md#4-the-key-file).

Every case runs the real commands (`hermes sealish setup`, `pin`) and the real adapter inside Hermes. The PIN
comes from the variables a service uses, or from a terminal that the test plays (``getpass``).
"""

import argparse
import asyncio
import base64
import getpass
import json
import logging
import os
import shutil
import subprocess
import sys
import textwrap
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Optional

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from app_client import App, Signer  # noqa: E402  (the tests folder is not a package)
from test_sealish import PLUGIN_DIR, TEST_PIN, _adapter, _cli, _client, _pair_code, _paired, env  # noqa: E402,F401

PIN = TEST_PIN  # the PIN that the fixture's setup gave (searched for in logs, outputs and files)
PIN2 = "zweite-PIN-7350"  # the PIN after a change
SHORT = "k#rz5"  # a too short PIN (not digits alone: five digits are met by chance in a log's process numbers)
FAST_N = 2 ** 10  # scrypt cost in these tests (the real cost is checked once)


def _module(adapter, name: str):
    """A module of the loaded plugin (the copy this adapter came from), e.g. ``keyfile``."""
    return sys.modules[type(adapter).__module__.rsplit(".", 1)[0] + "." + name]


@pytest.fixture
def kf(env, monkeypatch, caplog):  # noqa: F811
    """A Hermes home in which setup made the key file under PIN, seen from a new process: nothing is opened. No
    test reads the real terminal or the real environment's PINs; scrypt runs at a low cost."""
    registry, manager, tmp_path = env
    keyfile = _module(_adapter(registry, monkeypatch, []), "keyfile")
    folder = tmp_path / "home" / "plugin-data" / "sealish"
    master = bytes(keyfile.unlock(folder, bytearray(PIN.encode())))
    keyfile.forget()
    monkeypatch.setattr(keyfile, "SCRYPT_N", FAST_N)
    monkeypatch.setattr(keyfile, "in_terminal", lambda: False)
    for name in (keyfile.PIN_ENV, keyfile.NEW_PIN_ENV):
        monkeypatch.delenv(name, raising=False)
    caplog.set_level(logging.DEBUG)
    yield SimpleNamespace(registry=registry, manager=manager, home=tmp_path / "home", folder=folder, keyfile=keyfile,
                          sealed=folder / keyfile.SEALED_FILE, plain=folder / keyfile.PLAIN_FILE, master=master)
    keyfile.forget()


def _pins(monkeypatch, kf, pin: Optional[str] = None, new: Optional[str] = None) -> None:
    """Give the PINs the way a service does: in the environment. A new process is played: nothing is opened."""
    kf.keyfile.forget()
    for name, value in ((kf.keyfile.PIN_ENV, pin), (kf.keyfile.NEW_PIN_ENV, new)):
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


def _pin_cmd(kf) -> None:
    """`hermes sealish pin`."""
    _cli(kf.manager, sealish_cmd="pin")


def _setup_cmd(kf) -> None:
    """`hermes sealish setup --name …`, as the fixture ran it."""
    _cli(kf.manager, sealish_cmd="setup", port=None, host=None, name="Test Hermes", yes=False, app_address=None,
         ecc_only_phones=True)


def _refused(kf, run) -> str:
    """Run a command that must be refused; its message."""
    with pytest.raises(SystemExit) as stopped:
        run()
    return str(stopped.value)


def _master(kf, pin: str) -> bytes:
    """The master key as the key file gives it now with this PIN, without the process's memory."""
    return bytes(kf.keyfile.unlock(kf.folder, bytearray(pin.encode())))


def _module_of(kf, name: str):
    """A module of the plugin copy the fixture loaded."""
    return sys.modules[kf.keyfile.__name__.rsplit(".", 1)[0] + "." + name]


def _not_set_up(kf) -> None:
    """Put Sealish's folder back to where no PIN was ever set: no key file, no settings, nothing stored."""
    shutil.rmtree(kf.folder)
    kf.keyfile.forget()


def _key_names(kf) -> list[str]:
    """The files of Sealish's folder that could hold a master key."""
    return sorted(p.name for p in kf.folder.iterdir() if "master" in p.name) if kf.folder.exists() else []


def _forms(secret: bytes) -> list[bytes]:
    """The forms in which a secret could be written somewhere: raw, hex, base64, base64url."""
    return [secret, secret.hex().encode(), base64.b64encode(secret).rstrip(b"="),
            base64.urlsafe_b64encode(secret).rstrip(b"=")]


def _assert_no_secret(kf, capsys, caplog, master: bytes, pins: list[str], said: str = "") -> str:
    """No PIN and no master key is in the log, in what was printed, in a refusal's text or in any file of the
    Hermes home: the master key is on disk only sealed. Returns what was printed."""
    out = capsys.readouterr()
    shown = (out.out + out.err + caplog.text + said).encode()
    needles = [n for p in pins for n in _forms(p.encode())] + _forms(master)
    for needle in needles:
        assert needle not in shown, "a secret was printed or logged"
    for path in kf.home.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            data = path.read_bytes()
        except FileNotFoundError:  # a temporary file of Hermes's own (its status file) that was renamed meanwhile
            continue
        for needle in needles:
            assert needle not in data, f"a secret is in {path.relative_to(kf.home)}"
    return out.out + out.err


# -- the PIN is set at setup: the master key is never a plain file ----------------------------------

def test_setup_makes_the_master_key_sealed(kf, monkeypatch, capsys, caplog):
    """The first setup asks for the PIN before anything else, makes the master key and writes it only sealed
    (0600). The command that set the PIN goes on without asking for it; a new process needs the PIN. No plain
    master key and no PIN is in any file, output or log."""
    _not_set_up(kf)
    assert kf.keyfile.state(kf.folder) == "none"
    _pins(monkeypatch, kf, new=PIN2)
    _setup_cmd(kf)
    assert _key_names(kf) == ["master.key.json"] and kf.sealed.stat().st_mode & 0o777 == 0o600
    assert kf.keyfile.state(kf.folder) == "pin" and kf.keyfile.NEW_PIN_ENV not in os.environ
    master = _master(kf, PIN2)
    assert len(master) == 32 and master != kf.master  # a key of its own, not the earlier one
    _cli(kf.manager, sealish_cmd="pair")  # the same process: the key is opened, nothing is asked
    said = _assert_no_secret(kf, capsys, caplog, master, [PIN2])
    assert said.index("sealed under a PIN") < said.index("PIN set") < said.index("Sealish enabled for profile")
    assert "pin_set" in caplog.text and "SEALISH_PIN in its environment" in said
    # A second setup asks no new PIN, and a new process needs the PIN for what uses the keys.
    _pins(monkeypatch, kf)
    _setup_cmd(kf)
    assert "sealed under a PIN" not in capsys.readouterr().out and _master(kf, PIN2) == master
    assert "SEALISH_PIN" in _refused(kf, lambda: _cli(kf.manager, sealish_cmd="devices"))
    _pins(monkeypatch, kf, pin=PIN2)
    _cli(kf.manager, sealish_cmd="devices")
    line = next(l for l in capsys.readouterr().out.splitlines() if "paired" in l.lower() or "last seen" in l)
    assert line
    _pins(monkeypatch, kf, pin=PIN2)
    _cli(kf.manager, sealish_cmd="status")
    line = next(l for l in capsys.readouterr().out.splitlines() if l.startswith("Key file:"))
    assert "sealed with the PIN (master.key.json)" in line


def test_setup_asks_the_pin_twice_in_a_terminal(kf, monkeypatch, capsys, caplog):
    """In a terminal, setup asks the new PIN hidden, twice, and `hermes sealish pin` does the same where no PIN
    is set."""
    _not_set_up(kf)
    asked = _terminal(monkeypatch, kf, [PIN2, PIN2])
    _setup_cmd(kf)
    assert asked == ["New PIN (6 or more characters): ", "Again: "]
    master = _master(kf, PIN2)
    _assert_no_secret(kf, capsys, caplog, master, [PIN2])
    _not_set_up(kf)
    asked = _terminal(monkeypatch, kf, [PIN, PIN])
    _pin_cmd(kf)
    assert asked == ["New PIN (6 or more characters): ", "Again: "] and len(_master(kf, PIN)) == 32


def test_the_interactive_setup_asks_the_pin_first(kf, monkeypatch, capsys):
    """`hermes sealish setup` in a terminal asks the new PIN, hidden and twice, before its first question. A
    refused PIN ends the setup before anything is asked or saved."""
    cli = _module_of(kf, "cli")
    monkeypatch.setattr(cli, "_profiles", lambda: [("default", True)])
    monkeypatch.setattr(cli.notifications, "ask_in_setup", lambda prompt: None)  # asks about this machine's Tailscale
    before: list[int] = []  # for each setup question: how many PIN questions came before it
    _not_set_up(kf)
    asked = _terminal(monkeypatch, kf, [PIN2, PIN2 + "x"])
    monkeypatch.setattr("builtins.input", lambda question="": before.append(len(asked)) or "")
    with pytest.raises(kf.keyfile.KeyFileError) as refused:
        cli.interactive_setup_all()
    assert refused.value.code == "pin_mismatch" and before == []
    assert _key_names(kf) == [] and not (kf.folder / "config.json").exists()
    asked = _terminal(monkeypatch, kf, [PIN2, PIN2])
    monkeypatch.setattr("builtins.input", lambda question="": before.append(len(asked)) or "")
    cli.interactive_setup_all()
    assert asked == ["New PIN (6 or more characters): ", "Again: "] and before and set(before) == {2}
    assert len(_master(kf, PIN2)) == 32 and (kf.folder / "config.json").exists()
    out = capsys.readouterr().out
    assert out.index("sealed under a PIN") < out.index("How does your phone reach this Hermes?")


def test_the_setup_wizard_of_hermes_sets_the_pin(kf, monkeypatch, capsys):
    """Sealish's step in `hermes gateway setup` asks for the PIN first where none is set; a refused PIN ends the
    step with the refusal's text and saves nothing."""
    import hermes_cli.gateway_setup_wizard as gateway_wizard
    import hermes_cli.setup as hermes_setup
    from importlib import import_module
    wizard = import_module(kf.keyfile.__name__.rsplit(".", 1)[0] + ".wizard")
    monkeypatch.setattr(gateway_wizard, "confirm_reconfigure", lambda *a: True)
    monkeypatch.setattr(hermes_setup, "prompt", lambda question, default="": default)
    monkeypatch.setattr(hermes_setup, "prompt_yes_no", lambda question, default: False)
    _not_set_up(kf)
    _terminal(monkeypatch, kf, [PIN2, PIN2 + "x"])
    wizard.interactive_setup()
    assert "two entries differ" in capsys.readouterr().out
    assert _key_names(kf) == [] and not (kf.folder / "config.json").exists()
    asked = _terminal(monkeypatch, kf, [PIN2, PIN2])
    wizard.interactive_setup()
    assert asked == ["New PIN (6 or more characters): ", "Again: "]
    assert "PIN set" in capsys.readouterr().out and len(_master(kf, PIN2)) == 32
    assert (kf.folder / "config.json").exists()


@pytest.mark.parametrize("case", ["not_given", "short", "mismatch"])
def test_setup_without_a_pin_is_refused_and_saves_nothing(kf, monkeypatch, capsys, caplog, case):
    """Setup without a new PIN, with a too short one, or with two entries that differ: refused before anything
    is saved. No key file and no setting is written, and Sealish stays without a master key."""
    _not_set_up(kf)
    expected, code = {"not_given": ("SEALISH_NEW_PIN", "pin_required"), "short": ("6 or more characters",
                      "pin_too_short"), "mismatch": ("two entries differ", "pin_mismatch")}[case]

    def give() -> None:
        """Give the new PIN of this case (each command uses it up)."""
        if case == "not_given":
            _pins(monkeypatch, kf)  # no terminal and no SEALISH_NEW_PIN
        elif case == "short":
            _pins(monkeypatch, kf, new=SHORT)
        else:
            _terminal(monkeypatch, kf, [PIN, PIN2])

    give()
    message = _refused(kf, lambda: _setup_cmd(kf))
    assert expected in message and f"key file refused: {code}" in caplog.text
    assert _key_names(kf) == [] and not (kf.folder / "config.json").exists()
    assert kf.keyfile.state(kf.folder) == "none"
    give()
    assert expected in _refused(kf, lambda: _pin_cmd(kf))
    assert _key_names(kf) == []


def test_without_a_pin_set_nothing_is_served(kf, monkeypatch, capsys, caplog):
    """Where no PIN was set, Sealish has no master key and makes none: the commands that need the keys are
    refused and say how to set it, the gateway serves nothing (the fixed word in the log, a final refusal for
    Hermes), and no database is made. After `hermes sealish pin` everything works."""
    _not_set_up(kf)
    cli = _module_of(kf, "cli")
    assert "none yet" in cli.key_file_line() and "hermes sealish pin" in cli.key_file_line()
    for command in ("pair", "devices", "rotate-keys"):
        message = _refused(kf, lambda: _cli(kf.manager, sealish_cmd=command, relock=False))
        assert "no PIN is set" in message and "hermes sealish pin" in message
    assert "key file refused: pin_not_set" in caplog.text
    assert _start_refused(kf, monkeypatch, caplog) == "pin_not_set"
    sent = asyncio.run(_module_of(kf, "adapter").standalone_send(None, "chat", "hello"))
    assert "sealish_locked (pin_not_set)" in sent["error"]
    assert _key_names(kf) == [] and not (kf.folder / "deployment.db").exists()
    _cli(kf.manager, sealish_cmd="status")  # reads no key: says that none is there
    assert "Key file:         none yet" in capsys.readouterr().out
    _pins(monkeypatch, kf, new=PIN2)
    _pin_cmd(kf)
    assert "PIN set" in capsys.readouterr().out
    _setup_cmd(kf)  # the settings that were removed with the folder; asks no new PIN
    text = _pair_code(kf.manager, capsys)
    _pins(monkeypatch, kf, pin=PIN2)
    _restart_and_use(kf, monkeypatch, _Phone(), "first", text)


def test_a_plain_key_file_of_an_older_sealish_is_not_read(kf, monkeypatch, capsys, caplog):
    """A folder with the plain master.key of a Sealish without a PIN: nothing reads it, converts it or deletes
    it. Every command that needs the keys, setup, `pin` and the gateway refuse and name `purge`. After the data
    is removed, a new setup makes a new key, sealed."""
    old = os.urandom(32)
    kf.sealed.unlink()
    kf.plain.write_bytes(old)
    kf.keyfile.forget()
    assert kf.keyfile.state(kf.folder) == "plain"
    for run in (lambda: _cli(kf.manager, sealish_cmd="devices"), lambda: _pin_cmd(kf), lambda: _setup_cmd(kf)):
        _pins(monkeypatch, kf, pin=PIN, new=PIN2)
        message = _refused(kf, run)
        assert "does not read it" in message and "hermes sealish purge" in message
    assert "key file refused: key_file_plain" in caplog.text
    _pins(monkeypatch, kf, pin=PIN)
    assert _start_refused(kf, monkeypatch, caplog) == "key_file_plain"
    assert kf.plain.read_bytes() == old and _key_names(kf) == ["master.key"]
    shutil.rmtree(kf.folder)  # what `hermes sealish purge` does to this folder
    _pins(monkeypatch, kf, new=PIN2)
    _setup_cmd(kf)
    master = _master(kf, PIN2)
    assert master != old and _key_names(kf) == ["master.key.json"]
    _assert_no_secret(kf, capsys, caplog, master, [PIN, PIN2])


def test_stored_data_without_its_key_file_gets_no_new_key(kf, monkeypatch, capsys, caplog):
    """The key file is gone and the database is there: no new master key is made (it would open nothing that is
    stored). Commands, `pin`, setup and the gateway refuse; with the file put back everything opens."""
    _pins(monkeypatch, kf, pin=PIN)
    text = _pair_code(kf.manager, capsys)  # the database and its KEK exist now
    good = kf.sealed.read_bytes()
    kf.sealed.unlink()
    kf.keyfile.forget()
    assert kf.keyfile.state(kf.folder) == "missing"
    for run in (lambda: _cli(kf.manager, sealish_cmd="devices"), lambda: _pin_cmd(kf), lambda: _setup_cmd(kf)):
        _pins(monkeypatch, kf, pin=PIN, new=PIN2)
        message = _refused(kf, run)
        assert "master.key.json is missing" in message and "Put back a copy" in message
    _pins(monkeypatch, kf, pin=PIN)
    assert _start_refused(kf, monkeypatch, caplog) == "key_file_missing"
    assert _key_names(kf) == []
    kf.sealed.write_bytes(good)
    _pins(monkeypatch, kf, pin=PIN)
    _restart_and_use(kf, monkeypatch, _Phone(), "back", text)


def test_a_plain_copy_beside_the_key_file_is_deleted(kf, monkeypatch, capsys):
    """A plain copy of the master key beside the sealed file (left by a Sealish from before the PIN was
    required) is overwritten and deleted when the key file is opened; the sealed file is what counts."""
    kf.plain.write_bytes(kf.master)
    (kf.folder / "master.key.new").write_bytes(kf.master)
    _pins(monkeypatch, kf, pin=PIN)
    _cli(kf.manager, sealish_cmd="devices")
    assert _key_names(kf) == ["master.key.json"] and _master(kf, PIN) == kf.master


def test_no_command_removes_the_pin(kf):
    """`hermes sealish pin` has no parameter that removes the PIN."""
    parser = argparse.ArgumentParser()
    _module_of(kf, "cli").setup(parser)
    assert parser.parse_args(["pin"]).sealish_cmd == "pin"
    for refused in (["pin", "--remove"], ["pin", "--yes"], ["pin", "off"]):
        with pytest.raises(SystemExit):
            parser.parse_args(refused)
    assert not hasattr(kf.keyfile, "remove")


# -- changing the PIN -------------------------------------------------------------------------------

def test_change_the_pin(kf, monkeypatch, capsys, caplog):
    """`hermes sealish pin` with a PIN set changes it: the old PIN first, then the new one. The master key
    stays the same and the old PIN opens nothing. No secret is printed, logged or written anywhere."""
    first_file = kf.sealed.read_bytes()
    _pins(monkeypatch, kf, pin=PIN, new=PIN2)
    _pin_cmd(kf)
    assert kf.sealed.read_bytes() != first_file and _key_names(kf) == ["master.key.json"]
    assert kf.sealed.stat().st_mode & 0o777 == 0o600
    assert _master(kf, PIN2) == kf.master
    with pytest.raises(kf.keyfile.KeyFileError) as old:
        _master(kf, PIN)
    assert old.value.code == "bad_pin"
    said = _assert_no_secret(kf, capsys, caplog, kf.master, [PIN, PIN2])
    assert "PIN changed" in said and "pin_changed" in caplog.text


def test_the_key_file_names_its_version_and_algorithms(kf, monkeypatch):
    """The sealed file is JSON with a version, the key derivation with its salt and cost, and the cipher. A new
    file gets the full scrypt cost, and each change a new salt."""
    _not_set_up(kf)
    monkeypatch.setattr(kf.keyfile, "SCRYPT_N", 2 ** 17)  # the cost of a real installation, once
    _pins(monkeypatch, kf, new=PIN)
    _pin_cmd(kf)
    data = json.loads(kf.sealed.read_text())
    assert set(data) == {"version", "kdf", "cipher", "sealed"}
    assert data["version"] == 1 and data["cipher"] == "aes-256-gcm"
    assert {k: data["kdf"][k] for k in ("name", "n", "r", "p")} == {"name": "scrypt", "n": 131072, "r": 8, "p": 1}
    assert len(base64.urlsafe_b64decode(data["kdf"]["salt"] + "==")) == 16
    assert len(base64.urlsafe_b64decode(data["sealed"] + "==")) == 12 + 32 + 16  # IV, the key, the tag
    master = _master(kf, PIN)
    _pins(monkeypatch, kf, pin=PIN, new=PIN2)
    _pin_cmd(kf)
    assert json.loads(kf.sealed.read_text())["kdf"]["salt"] != data["kdf"]["salt"] and _master(kf, PIN2) == master


def test_a_changed_header_does_not_open(kf, monkeypatch):
    """The header is bound to the sealed key: a file whose cost or salt was changed does not open, with the
    right PIN."""
    data = json.loads(kf.sealed.read_text())
    lower = {**data, "kdf": {**data["kdf"], "n": data["kdf"]["n"] // 2}}
    with pytest.raises(kf.keyfile.KeyFileError) as refused:
        kf.keyfile.open_sealed(json.dumps(lower).encode(), bytearray(PIN.encode()))
    assert refused.value.code == "bad_pin"


def test_pin_from_the_terminal(kf, monkeypatch, capsys, caplog):
    """In a terminal the PINs are typed hidden: the old PIN first, then the new one twice. A command that needs
    the keys asks the same way."""
    asked = _terminal(monkeypatch, kf, [PIN, PIN2, PIN2])
    _pin_cmd(kf)
    assert asked == ["Sealish PIN: ", "New PIN (6 or more characters): ", "Again: "]
    assert _master(kf, PIN2) == kf.master
    _assert_no_secret(kf, capsys, caplog, kf.master, [PIN, PIN2])
    asked = _terminal(monkeypatch, kf, [PIN2])
    _cli(kf.manager, sealish_cmd="devices")
    assert asked == ["Sealish PIN: "]


@pytest.mark.parametrize("case", ["wrong", "short", "same", "mismatch", "no_pin", "no_new_pin"])
def test_a_refused_pin_changes_nothing(kf, monkeypatch, capsys, caplog, case):
    """A wrong PIN, a too short new one, the same one again, two entries that differ and a PIN that is not given:
    each is refused with its own message, and the key file is the same bytes afterwards."""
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
    assert kf.sealed.read_bytes() == before and _key_names(kf) == ["master.key.json"]
    assert _master(kf, PIN) == kf.master
    _assert_no_secret(kf, capsys, caplog, kf.master, [PIN, PIN2, "falsche-PIN-00", SHORT], said=message)


@pytest.mark.parametrize("damage", ["cut", "not_json", "no_field", "bad_salt", "huge_cost", "flipped"])
def test_a_damaged_key_file_is_refused_and_left_alone(kf, monkeypatch, capsys, caplog, damage):
    """A key file that cannot be read is refused by its own word, by every command and by the gateway. Nothing
    is written: no new master key takes its place. A flipped bit in the sealed key reads as a wrong PIN."""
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
    if damage != "flipped":  # setup reads the file's header only: one that reads is left to the commands
        _pins(monkeypatch, kf, new=PIN2)
        _refused(kf, lambda: _setup_cmd(kf))
    _pins(monkeypatch, kf, pin=PIN)
    assert _start_refused(kf, monkeypatch, caplog) == code
    assert kf.sealed.read_bytes() == bad and _key_names(kf) == ["master.key.json"]
    if damage != "flipped":  # `status` names it without asking for the PIN
        assert "cannot be read (key_file_damaged)" in _module_of(kf, "cli").key_file_line()
    # The owner's copy of the file opens again: nothing else was touched.
    kf.sealed.write_bytes(good)
    assert _master(kf, PIN) == kf.master
    _assert_no_secret(kf, capsys, caplog, kf.master, [PIN, PIN2], said=message)


@pytest.mark.parametrize("field", ["version", "kdf", "cipher"])
def test_a_key_file_of_an_unknown_version_is_refused(kf, monkeypatch, caplog, field):
    """A file of a later version, or with an algorithm this Sealish does not know, is refused by its own word
    and left alone: no command and no setup makes a new key in its place."""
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
    for run in (lambda: _pin_cmd(kf), lambda: _setup_cmd(kf)):
        _pins(monkeypatch, kf, pin=PIN, new=PIN2)
        _refused(kf, run)
    _pins(monkeypatch, kf, pin=PIN)
    assert _start_refused(kf, monkeypatch, caplog) == "key_file_version"
    assert kf.sealed.read_bytes() == bad and _key_names(kf) == ["master.key.json"]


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
    master = kf.master
    _pins(monkeypatch, kf, pin=PIN)
    text = _pair_code(kf.manager, capsys)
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
    master = kf.master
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
    master = kf.master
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


def test_a_library_error_is_never_shown(kf, monkeypatch, capsys, caplog):
    """An error of the key derivation that quotes what it was given is not passed on: a first PIN, a command
    that needs the keys, a PIN change and the gateway's start are refused with the kind of the error only, and
    the key file stays as it was (none where none was)."""

    def quoting(password, **kwargs):
        """Stand-in for a library that puts its input into its error text."""
        raise RuntimeError(f"scrypt failed for {bytes(password)!r}")

    _not_set_up(kf)
    with monkeypatch.context() as broken:
        broken.setattr(kf.keyfile.hashlib, "scrypt", quoting)
        _pins(monkeypatch, kf, new=PIN)
        first = _refused(kf, lambda: _setup_cmd(kf))
    assert "(RuntimeError)" in first and _key_names(kf) == [] and not (kf.folder / "config.json").exists()
    _pins(monkeypatch, kf, new=PIN)
    _setup_cmd(kf)
    master, before = _master(kf, PIN), kf.sealed.read_bytes()
    monkeypatch.setattr(kf.keyfile.hashlib, "scrypt", quoting)
    said = [first]
    for run in (lambda: _cli(kf.manager, sealish_cmd="devices"), lambda: _pin_cmd(kf)):
        _pins(monkeypatch, kf, pin=PIN, new=PIN2)
        said.append(_refused(kf, run))
        assert "could not be derived (RuntimeError)" in said[-1]
    _pins(monkeypatch, kf, pin=PIN)
    assert _start_refused(kf, monkeypatch, caplog) == "key_file_failed"
    assert kf.sealed.read_bytes() == before and _key_names(kf) == ["master.key.json"]
    _assert_no_secret(kf, capsys, caplog, master, [PIN, PIN2], said=" ".join(said))


def test_a_refused_start_is_not_tried_again_in_the_same_gateway(kf, monkeypatch, caplog):
    """After a wrong PIN no other adapter of the same gateway asks again (a second profile, a reconnect): the
    first refusal stands until the gateway is started again. `hermes send` in that process is refused too, and
    nothing is asked in the middle of the run."""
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


def test_paired_phones_chats_and_settings_survive_a_pin_change(kf, monkeypatch, capsys, caplog):
    """End to end with a paired test app, before and after each change of the PIN. The phone stays paired, its
    stored messages open, new ones are stored, and the settings are as they were."""
    phone = _Phone()
    _pins(monkeypatch, kf, pin=PIN)
    text = _pair_code(kf.manager, capsys)
    _pins(monkeypatch, kf, pin=PIN)
    _restart_and_use(kf, monkeypatch, phone, "before", text)
    devices_before = _devices(kf, monkeypatch, capsys, PIN)

    _pins(monkeypatch, kf, pin=PIN, new=PIN2)
    _pin_cmd(kf)
    _pins(monkeypatch, kf, pin=PIN2)
    _restart_and_use(kf, monkeypatch, phone, "after change")
    assert _devices(kf, monkeypatch, capsys, PIN2) == devices_before

    _pins(monkeypatch, kf, pin=PIN2, new=PIN)
    _pin_cmd(kf)
    _pins(monkeypatch, kf, pin=PIN)
    _restart_and_use(kf, monkeypatch, phone, "after a second change")
    assert _devices(kf, monkeypatch, capsys, PIN) == devices_before
    assert len(phone.sent) == 3 and _master(kf, PIN) == kf.master
    _assert_no_secret(kf, capsys, caplog, kf.master, [PIN, PIN2])


def _devices(kf, monkeypatch, capsys, pin: str) -> list[str]:
    """What `hermes sealish devices` lists (ids, names, modes, profiles; without the "last seen" times)."""
    _pins(monkeypatch, kf, pin=pin)
    capsys.readouterr()
    _cli(kf.manager, sealish_cmd="devices")
    return [line.split("last seen")[0].rstrip() for line in capsys.readouterr().out.splitlines()]


def test_a_running_gateway_goes_on_through_a_pin_change(kf, monkeypatch, capsys):
    """A gateway that runs while the PIN is changed keeps serving with the key it has: a phone pairs, sends and
    reads before and after, and the gateway opens its store again without being given the new PIN."""
    phone = _Phone()
    _pins(monkeypatch, kf, pin=PIN)
    text = _pair_code(kf.manager, capsys)
    _pins(monkeypatch, kf, pin=PIN)
    adapter = _adapter(kf.registry, monkeypatch, [])

    async def flow() -> None:
        """One running gateway; the command runs beside it, in a process of its own."""
        assert await adapter.connect()
        try:
            await phone.use(adapter, text, "one")
            done = await asyncio.to_thread(_crash, kf, "change", "", PIN, PIN2)
            assert done.returncode == 0, done.stderr
            assert kf.keyfile.PIN_ENV not in os.environ
            await phone.use(adapter, None, "two")
            again = _module(adapter, "store").devices_store()  # e.g. a reconnect, or `hermes send` in the gateway
            assert len(again.devices()) == 1
            again.close()
        finally:
            await adapter.disconnect()

    asyncio.run(flow())
    assert _master(kf, PIN2) == kf.master and _key_names(kf) == ["master.key.json"]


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
    if action == "create":
        keyfile.create(folder, lambda old: bytearray(new.encode()))
    else:
        keyfile.change(folder, bytearray(pin.encode()), lambda old: bytearray(new.encode()))
    print(",".join(reached))
''')

CREATE_STEPS = ["new_written", "new_checked", "renamed", "synced"]
CHANGE_STEPS = ["old_opened", "new_written", "new_checked", "renamed", "synced"]


def _crash(kf, action: str, step: str, pin: str, new: str) -> subprocess.CompletedProcess:
    """Run one change of the key file in a process of its own that ends at ``step`` ("" runs to the end)."""
    return subprocess.run([sys.executable, "-c", CRASH_SCRIPT, str(PLUGIN_DIR), str(kf.folder), action, step, pin,
                           new], capture_output=True, text=True, timeout=120)


def _opens_with(kf, pins: list[str]) -> list[str]:
    """Which of these PINs open the key file as it is on disk now, the way the next start reads it."""
    opened: list[str] = []
    for pin in pins:
        kf.keyfile.forget()
        try:
            kf.keyfile.unlock(kf.folder, bytearray(pin.encode()))
            opened.append(pin)
        except kf.keyfile.KeyFileError:
            pass
    return opened


def test_the_steps_of_a_change_are_the_ones_tested(kf, monkeypatch):
    """The lists of steps below are every step the code has: a step added later fails here until it is tested."""
    _not_set_up(kf)
    kf.folder.mkdir()
    done = _crash(kf, "create", "", "", PIN)
    assert done.returncode == 0 and done.stdout.strip().split(",") == CREATE_STEPS, done.stderr
    done = _crash(kf, "change", "", PIN, PIN2)
    assert done.returncode == 0 and done.stdout.strip().split(",") == CHANGE_STEPS, done.stderr


@pytest.mark.parametrize("step", CREATE_STEPS)
def test_a_crash_while_the_first_pin_is_set(kf, monkeypatch, capsys, step):
    """The process ends at each step of making the key file. Before the rename there is no key file, nothing was
    sealed with the lost key, and the PIN is set again from the start; from the rename on, the PIN opens the
    file. At no step is a master key on disk in any form but sealed."""
    _not_set_up(kf)
    kf.folder.mkdir()
    assert _crash(kf, "create", step, "", PIN).returncode == 42
    assert set(p.name for p in kf.folder.iterdir()) <= {"master.key.json", "master.key.json.new", "keyfile.lock"}
    if step in ("new_written", "new_checked"):
        assert _opens_with(kf, [PIN]) == [] and kf.keyfile.state(kf.folder) == "none"
        _pins(monkeypatch, kf, new=PIN2)
        _setup_cmd(kf)  # the next setup asks the PIN again and makes the key file
        pin = PIN2
    else:
        assert _opens_with(kf, [PIN]) == [PIN]
        _pins(monkeypatch, kf)
        _setup_cmd(kf)  # the next setup finds the PIN set and asks no new one
        pin = PIN
    master = _master(kf, pin)
    _pins(monkeypatch, kf, pin=pin)
    _pair_code(kf.manager, capsys)  # a command that needs the keys works
    _check_after_crash(kf, monkeypatch, capsys, master, pin, [PIN, PIN2])


@pytest.mark.parametrize("step", CHANGE_STEPS)
def test_a_crash_while_the_pin_is_changed(kf, monkeypatch, capsys, step):
    """The process ends at each step of a PIN change: afterwards the old PIN or the new one opens the same
    master key, never neither and never both."""
    assert _crash(kf, "change", step, PIN, PIN2).returncode == 42
    opened = _opens_with(kf, [PIN, PIN2])
    assert opened == ([PIN] if step in ("old_opened", "new_written", "new_checked") else [PIN2]), opened
    _check_after_crash(kf, monkeypatch, capsys, kf.master, opened[0], [PIN, PIN2])


def _check_after_crash(kf, monkeypatch, capsys, master: bytes, pin: str, known: list[str]) -> None:
    """After a crash: a command that needs the keys works with the PIN that opens, the key is the same, no file
    of the folder holds it in plain, and the next change runs to its end."""
    _pins(monkeypatch, kf, pin=pin)
    _cli(kf.manager, sealish_cmd="devices")  # the next start: reads the key
    assert _master(kf, pin) == master
    for path in kf.folder.iterdir():
        if path.is_file():
            assert all(form not in path.read_bytes() for form in _forms(master)), path.name
    other = next(p for p in known if p != pin)
    _pins(monkeypatch, kf, pin=pin, new=other)
    _pin_cmd(kf)
    assert _master(kf, other) == master and _key_names(kf) == ["master.key.json"]


def test_two_changes_at_once(kf, monkeypatch, capsys):
    """While one change of the key file runs, a second one is refused and changes nothing; afterwards a change
    works again. The lock ends with the process that held it."""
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
        _pins(monkeypatch, kf, pin=PIN, new=PIN2)
        assert "another change of the key file is running" in _refused(kf, lambda: _pin_cmd(kf))
        assert kf.sealed.read_bytes() == before and _key_names(kf) == ["master.key.json"]
        # Reading is not held up by a change: a command that needs the keys still opens them.
        _pins(monkeypatch, kf, pin=PIN)
        _cli(kf.manager, sealish_cmd="devices")
    finally:
        holder.kill()  # the holder dies without releasing anything itself
        holder.wait()
    _pins(monkeypatch, kf, pin=PIN, new=PIN2)
    _pin_cmd(kf)
    assert _master(kf, PIN2) == kf.master


def _together(kf, action: str, pin: str, new: list[str]) -> list[tuple[int, str]]:
    """Start one process per new PIN at the same moment; each one's exit code and error text."""
    args = [sys.executable, "-c", CRASH_SCRIPT, str(PLUGIN_DIR), str(kf.folder), action, ""]
    runs = [subprocess.Popen(args + [pin, value], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            for value in new]
    results = [(run.wait(timeout=120), run.stderr.read()) for run in runs]
    for run in runs:
        run.stdout.close()
        run.stderr.close()
    return results


def test_two_changes_started_together(kf, monkeypatch):
    """Two processes that change the PIN at the same moment: one wins, the other is refused or finds the PIN
    already changed; the file opens with the winner's PIN."""
    results = _together(kf, "change", PIN, [PIN2, "dritte-PIN-9912"])
    assert [code for code, _ in results].count(0) >= 1, results
    for code, err in results:
        if code != 0:
            assert "key_file_busy" in err or "bad_pin" in err or "another change" in err or "wrong PIN" in err, err
    opened = _opens_with(kf, [PIN, PIN2, "dritte-PIN-9912"])
    assert len(opened) == 1 and opened[0] in (PIN2, "dritte-PIN-9912")
    assert _master(kf, opened[0]) == kf.master


def test_two_first_pins_started_together(kf, monkeypatch):
    """Two processes that set the first PIN at the same moment: one makes the key file, the other is refused and
    makes no second key; the file opens with the winner's PIN only."""
    _not_set_up(kf)
    kf.folder.mkdir()
    results = _together(kf, "create", "", [PIN, PIN2])
    assert [code for code, _ in results].count(0) == 1, results
    for code, err in results:
        if code != 0:
            assert "another change" in err or "a PIN is set already" in err, err
    opened = _opens_with(kf, [PIN, PIN2])
    assert len(opened) == 1 and _key_names(kf) == ["master.key.json"]
