"""The setup commands (what an answer changes and what Enter keeps), requests that are refused instead of ending in
an error of the server, the order of the encryption keys after a clock change, and what the adapter does when
Hermes's side fails.
"""

import argparse
import asyncio
import getpass
import secrets
import sys
import uuid
import warnings
from importlib import import_module
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_sealish import _adapter, _cli, _client, _pair_code, _paired, env  # noqa: E402,F401


def _modules(manager, *names: str) -> list:
    """Modules of the loaded plugin by name, e.g. ``cli`` and ``store``."""
    package = manager._cli_commands["sealish"]["handler_fn"].__module__.rsplit(".", 1)[0]
    return [import_module(f"{package}.{name}") for name in names]


def _quiet_setup(manager, monkeypatch, profiles: list) -> tuple:
    """The interactive setup's surroundings for a test: the profiles of this Hermes, this machine's addresses, no
    Tailscale (so no question about notifications). Returns (cli, store, what was saved to the profile's .env)."""
    cli, store, settings = _modules(manager, "cli", "store", "notifications.settings")
    monkeypatch.setattr(cli, "_profiles", lambda: profiles)
    monkeypatch.setattr(cli, "lan_ip", lambda: "192.168.1.20")
    monkeypatch.setattr(cli, "this_machine", lambda host: ["192.168.1.20"])
    monkeypatch.setattr(settings, "tailscale_name", lambda: ("", "Tailscale is not installed on this machine"))
    saved: dict = {}
    import hermes_cli.gateway_setup_wizard as gateway_wizard
    monkeypatch.setattr(gateway_wizard, "save_env_values", lambda **values: saved.update(values))
    return cli, store, saved


def _answers(monkeypatch, *answers: str) -> None:
    """Type these answers at the terminal's questions, in order."""
    feed = iter(answers)
    monkeypatch.setattr("builtins.input", lambda question: next(feed))


def test_interactive_setup_keeps_the_listen_address(env, monkeypatch, capsys):
    """A listener on one address of this machine stays there when setup is run again with Enter at every question."""
    _, manager, _ = env
    cli, store, _saved = _quiet_setup(manager, monkeypatch, [("default", True)])
    _cli(manager, sealish_cmd="setup", port=None, host="192.168.1.20", name="", yes=True, app_address=None)
    assert store.load_shared_config()["host"] == "192.168.1.20"
    capsys.readouterr()
    _answers(monkeypatch, "", "", "", "", "", "", "")  # route, address, ECC-only, passphrase, profiles, home, voice
    cli.interactive_setup_all()
    out = capsys.readouterr().out
    assert store.load_shared_config()["host"] == "192.168.1.20"
    assert "accepts connections at 192.168.1.20:8790" in out and "all of this machine's networks" not in out
    # Another route is a new choice: it sets the route's own listen address.
    _answers(monkeypatch, "1", "", "", "", "", "", "")
    cli.interactive_setup_all()
    assert store.load_shared_config()["host"] == "127.0.0.1"


def test_the_ecc_only_question_takes_only_y_or_n(env, monkeypatch, capsys):
    """An answer that is neither y nor n is asked again: a slip of the finger never allows ECC-only phones."""
    _, manager, _ = env
    cli, _store, _saved = _quiet_setup(manager, monkeypatch, [("default", True)])
    settled: list = []
    monkeypatch.setattr(cli, "settle_ecc_only", lambda allow, confirm: settled.append(allow))
    capsys.readouterr()
    _answers(monkeypatch, "", "", "m", "0", "n", "", "", "", "")  # the question is asked three times
    cli.interactive_setup_all()
    assert settled == [False] and capsys.readouterr().out.count("Answer y or n.") == 2
    _answers(monkeypatch, "", "", "yes", "", "", "", "")
    cli.interactive_setup_all()
    assert settled == [False, True]


def test_enter_keeps_each_profiles_home_chat_and_voice(env, monkeypatch, capsys):
    """Home chat and voice messages are settings of each profile: Enter changes none of them, an answer sets
    every served profile. A command for the main profile names it."""
    _, manager, _ = env
    cli, store, saved = _quiet_setup(manager, monkeypatch, [("default", True), ("work", True)])
    homes, children = [], []
    monkeypatch.setattr(cli, "set_home", lambda state, name=None: homes.append(state))
    monkeypatch.setattr(cli, "_run_hermes", lambda profile, *args: children.append((profile, *args)))
    _answers(monkeypatch, "", "", "", "", "", "", "")
    cli.interactive_setup_all()
    assert homes == [] and children == [] and store.VOICE_ENV not in saved
    assert capsys.readouterr().out.count("Kept.") == 2
    _answers(monkeypatch, "", "", "", "", "", "y", "n")
    cli.interactive_setup_all()
    assert homes == ["on"] and saved[store.VOICE_ENV] == "false"
    assert children == [("work", "sealish", "home", "on"), ("work", "sealish", "voice", "off")]

    # The child process of a command for the main profile is told the profile: without "-p default" it would run
    # in the profile of this process.
    monkeypatch.undo()
    import hermes_cli.chat_launch as chat_launch
    ran: list = []
    monkeypatch.setattr(chat_launch, "hermes_command", lambda args=(): ["hermes", *args])
    monkeypatch.setattr(cli.subprocess, "run", lambda argv, **kw: ran.append(argv) or argparse.Namespace(
        returncode=0, stdout="", stderr=""))
    cli._run_hermes("default", "sealish", "home", "on")
    assert ran == [["hermes", "-p", "default", "sealish", "home", "on"]]


def test_the_first_interactive_setup_serves_this_profile(env, monkeypatch, capsys):
    """With no profile served yet, Enter at "Profiles to serve" serves this profile."""
    _, manager, _ = env
    cli, _store, saved = _quiet_setup(manager, monkeypatch, [("default", False)])
    capsys.readouterr()
    # route, address, ECC-only, passphrase, profiles, the profile's name in the app, home chat, voice
    _answers(monkeypatch, "", "", "", "", "", "", "", "")
    cli.interactive_setup_all()
    assert saved["SEALISH_ENABLED"] == "true" and "default is served" in capsys.readouterr().out


def test_setup_flags(env, monkeypatch, capsys):
    """An empty --app-address is a flag (no questions are asked); the hint for a listener on every network is
    printed only while Sealish listens on this machine alone; `status` says what happens to the other phones."""
    _, manager, _ = env
    cli, store = _modules(manager, "cli", "store")
    _cli(manager, sealish_cmd="setup", port=None, host=None, name="", yes=False, app_address="my-hermes:8790")
    assert store.load_shared_config()["app_address"] == "my-hermes:8790"
    assert "setup --host 0.0.0.0 --yes" in capsys.readouterr().out  # the listener is on 127.0.0.1

    def no_questions() -> None:
        """The interactive setup must not start."""
        raise AssertionError("an empty --app-address started the questions")

    with monkeypatch.context() as patch:
        patch.setattr(cli, "interactive_setup_all", no_questions)
        patch.setattr(cli.os, "isatty", lambda fd: True)  # a terminal, where a setup without flags asks
        _cli(manager, sealish_cmd="setup", port=None, host=None, name="", yes=False, quiet=False, app_address="",
             tls_proxy=None, ecc_only_phones=None)
    assert store.load_shared_config()["app_address"] == ""
    capsys.readouterr()
    _cli(manager, sealish_cmd="setup", port=None, host="0.0.0.0", name="", yes=True, app_address=None)
    assert "setup --host 0.0.0.0 --yes" not in capsys.readouterr().out  # it is on every network already

    monkeypatch.setattr(cli.crypto, "pq_available", lambda: True)
    assert store.load_shared_config()["allow_ecc_only_phones"] and "others pair with P-256" in cli.post_quantum_line()
    store.save_shared_config("0.0.0.0", 8790, allow_ecc_only_phones=False)
    assert "others are refused" in cli.post_quantum_line() and "P-256" not in cli.post_quantum_line()


def test_setup_of_another_profile(env, monkeypatch, capsys, tmp_path):
    """`setup <profile>` settles the shared settings in this process, where its questions are seen, and applies
    --no-ecc-only-phones. The profile that holds Sealish's copy is not told to remove it."""
    _, manager, _ = env
    cli, store = _modules(manager, "cli", "store")
    children: list = []
    monkeypatch.setattr(cli, "link_into", lambda name: None)
    monkeypatch.setattr(cli, "_run_hermes", lambda profile, *args: children.append((profile, *args)))
    monkeypatch.setattr(cli.crypto, "pq_available", lambda: True)
    assert store.load_shared_config()["allow_ecc_only_phones"]
    cli._setup_other(argparse.Namespace(profile="work", name="Work", host=None, port=None, app_address="work:8790",
                                        yes=True, tls_proxy=None, ecc_only_phones=False))
    shared = store.load_shared_config()
    assert not shared["allow_ecc_only_phones"] and shared["app_address"] == "work:8790"
    # The child only enables the profile: no flag that could make it ask a question.
    assert children == [("work", "plugins", "enable", "sealish"),
                        ("work", "sealish", "setup", "--name", "Work", "--yes", "--quiet")]

    # A profile whose plugins/sealish is this very copy (the main profile, seen from a linked profile).
    monkeypatch.undo()
    copy = tmp_path / "main" / "plugins" / "sealish"
    copy.mkdir(parents=True)
    monkeypatch.setattr(cli, "__file__", str(copy / "cli.py"))
    monkeypatch.setattr(cli, "_profile_home", lambda name: tmp_path / name)
    assert cli.link_into("main") == copy
    own = tmp_path / "other" / "plugins" / "sealish"  # a real copy of its own is still refused
    own.mkdir(parents=True)
    with pytest.raises(SystemExit, match="has its own copy"):
        cli.link_into("other")


def test_the_wizard_refuses_a_port_out_of_range(env, monkeypatch, capsys):
    """A port that is no port ends only Sealish's step of `hermes gateway setup`, or keeps the saved port."""
    _, manager, _ = env
    wizard, store = _modules(manager, "wizard", "store")
    assert [wizard._port(text) for text in ("8790", "1", "65535", "0", "65536", "99999", "²", "", "8790 ")] == [
        8790, 1, 65535, None, None, None, None, None, None]
    import hermes_cli.gateway_setup_wizard as gateway_wizard
    import hermes_cli.setup as hermes_setup
    monkeypatch.setattr(gateway_wizard, "confirm_reconfigure", lambda *a: True)
    monkeypatch.setattr(hermes_setup, "prompt", lambda question, default="": "99999" if "Port" in question else default)
    monkeypatch.setattr(hermes_setup, "prompt_yes_no", lambda question, default: "Change it" in question)
    before = store.load_shared_config()["port"]
    capsys.readouterr()
    wizard.interactive_setup()  # the listener is set up: the answer is asked under "Change it for all profiles?"
    assert "keeping" in capsys.readouterr().out and store.load_shared_config()["port"] == before
    (store.deployment_dir() / "config.json").unlink()  # a first setup
    wizard.interactive_setup()
    assert "Sealish setup skipped" in capsys.readouterr().out and store.load_shared_config() is None


def test_a_passphrase_is_not_asked_where_it_would_be_shown(env, monkeypatch):
    """The passphrase prompt refuses a terminal that would show what is typed, as the PIN prompt does."""
    _, manager, _ = env
    (cli,) = _modules(manager, "cli")

    def shown(prompt: str) -> str:
        """What getpass does when it cannot turn the echo off: it warns and reads the line in the open."""
        warnings.warn("Can not control echo on the terminal.", getpass.GetPassWarning)
        return "typed in the open"

    monkeypatch.setattr(getpass, "getpass", shown)
    with pytest.raises(SystemExit, match="would show what is typed"):
        cli._secret("New passphrase")


def test_a_new_key_is_the_current_one_after_the_clock_was_set_back(env):
    """A KEK made when the machine's clock was ahead does not stay the current one after a rotation."""
    _, manager, _ = env
    (store,) = _modules(manager, "store")
    devices = store.devices_store()
    try:
        first = devices.keyring.current()[0]
        devices._db.execute("UPDATE keks SET created = created + 86400")  # it was made with the clock a day ahead
        second = devices.keyring.rotate()
        assert devices.keyring.current()[0] == second and devices.keyring.older() == [first]
        assert devices.keyring.ids() == [first, second]
        third = devices.keyring.rotate()  # and the next one after it
        assert devices.keyring.current()[0] == third and devices.keyring.ids() == [first, second, third]
    finally:
        devices.close()


def _signed(app, method: str, path: str, timestamp: str) -> dict:
    """The headers of a request without a body that this app signs, with a time of the test's choice (sent as
    bytes: the HTTP client takes only ASCII as text)."""
    c = app.c
    nonce = c.b64e(secrets.token_bytes(c.NONCE_BYTES))
    text = c.request_string(method, path, timestamp, nonce, b"")
    return {"X-SSMP-Protocol": "1", "X-SSMP-Device": app.device_id, "X-SSMP-Time": timestamp.encode(),
            "X-SSMP-Nonce": nonce, "X-SSMP-Signature": c.ecdsa_sign(app.sign_key, text),
            "X-SSMP-Mac": c.mac(app.request_key, text)}


def test_malformed_requests_are_refused(env, monkeypatch, capsys):
    """Header bytes that are no text, a time, a limit or a cursor that is no usable number, a title that is no
    text, a body nested too deep and a pairing body that is too big: each gets its refusal, none an error of the
    server (500)."""
    registry, manager, _ = env
    adapter = _adapter(registry, monkeypatch, [])
    text = _pair_code(manager, capsys)

    async def flow():
        """Send each malformed request to a running Sealish."""
        assert await adapter.connect()
        try:
            async with _client(adapter) as http, _client(adapter) as plain:
                app = await _paired(http, adapter, text)
                conv = uuid.uuid4().hex
                assert (await app.send("default", conv, "hello")).status_code == 200

                # Header bytes that are not ASCII, on a signed route and on the unsigned ones.
                for name in ("X-SSMP-Device", "X-SSMP-Mac", "X-SSMP-Signature", "X-SSMP-Token", "X-SSMP-Time"):
                    for path in ("/v1/profiles", "/v1/health"):
                        r = await plain.get(path, headers={"X-SSMP-Protocol": "1", name: b"\xff\xfe\xb2"})
                        assert r.status_code == 400 and r.json()["error"]["code"] == "bad_request", (name, path, r.text)
                        assert "X-SSMP-Signature" not in r.headers

                # A time that only looks like a number: signed with the device's keys, refused before it is used.
                for timestamp in ("9" * 13, "9" * 5000, "٣" * 10):
                    r = await plain.get("/v1/profiles", headers=_signed(app, "GET", "/v1/profiles", timestamp))
                    assert r.status_code in (400, 401), (timestamp[:13], r.status_code)

                # Query values that are no usable numbers.
                for path, params in (("/v1/p/default/conversations", {"limit": "²"}),
                                     ("/v1/p/default/conversations", {"limit": "9" * 5000}),
                                     (f"/v1/p/default/conversations/{conv}/messages", {"limit": "٣"}),
                                     ("/v1/p/default/sync", {"cursor": str(2 ** 63 + 5)}),
                                     ("/v1/p/default/sync", {"cursor": "9" * 5000}),
                                     ("/v1/p/default/sync", {"cursor": "²"})):
                    r = await http.get(path, params=params)
                    assert r.status_code == 400 and r.json()["error"]["code"] == "bad_query", (path, params, r.text)
                assert (await http.get("/v1/p/default/conversations", params={"limit": "200"})).status_code == 200

                # A title whose sealed bytes are no text.
                sealed = app.c.seal_envelope(app.current, app.keks[app.current], b"\xff\xfe title",
                                             lambda k: app.c.title_aad(conv, k))
                r = await http.patch(f"/v1/p/default/conversations/{conv}", json={"title": sealed})
                assert r.status_code == 400 and r.json()["error"]["code"] == "bad_enc", r.text

                # A message body of JSON nested deeper than the reader goes.
                mid = uuid.uuid4().hex
                deep = app.c.seal_envelope(app.current, app.keks[app.current], b"[" * 60_000 + b"]" * 60_000,
                                           lambda k: app.c.msg_aad(conv, mid, "user", "text", k))
                r = await http.post("/v1/p/default/messages", json={"id": mid, "conversation_id": conv,
                                                                   "type": "text", "enc": deep})
                assert r.status_code == 400, (r.status_code, r.text[:200])

                # A pairing body above the size of a JSON call.
                r = await plain.post("/v1/pair", content=b'{"box": "' + b"A" * (300 * 1024) + b'"}',
                                     headers={"X-SSMP-Protocol": "1", "Content-Type": "application/json"})
                assert r.status_code == 413 and r.json()["error"]["code"] == "too_big", r.text
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_the_adapter_when_hermes_fails_or_restarted(env, monkeypatch, capsys):
    """Hermes is told that Sealish cannot edit a message. A chat is deleted also when Hermes's sessions cannot be
    read: they are deleted later. A card that was open when the gateway restarted is closed by the first tap,
    and an answer that is no number of a choice is refused."""
    registry, manager, _ = env
    adapter = _adapter(registry, monkeypatch, [])
    assert type(adapter).SUPPORTS_MESSAGE_EDITING is False
    adapter_module = sys.modules[type(adapter).__module__]
    text = _pair_code(manager, capsys)
    from tools import approval, clarify_gateway
    try:  # Hermes internals the test fakes a pending approval with (moved in newer Hermes)
        from tools.approval_gateway_wait import _ApprovalEntry
    except ImportError:
        from approval.gateway_wait import _ApprovalEntry
    session = "agent:main:sealish:dm:c7"
    approval._gateway_queues[session] = [_ApprovalEntry({"command": "rm -rf build", "request_id": "req-7"})]

    def broken(chat_id: str) -> bool:
        """Hermes's session store cannot be read."""
        raise RuntimeError("the session store is locked")

    async def flow():
        """Delete a chat while Hermes fails, then tap cards."""
        assert await adapter.connect()
        try:
            async with _client(adapter) as http:
                app = await _paired(http, adapter, text)
                conv, cards = uuid.uuid4().hex, uuid.uuid4().hex
                assert (await app.send("default", conv, "hello")).status_code == 200
                monkeypatch.setattr(adapter_module, "_delete_hermes_sessions", broken)
                r = await http.delete(f"/v1/p/default/conversations/{conv}")
                assert r.status_code == 200 and r.json() == {"agent_session": "pending"}, r.text
                assert adapter._store.hermes_delete_pending() == [conv]
                assert conv not in [c["id"] for c in await app.conversations("default")]

                async def card() -> dict:
                    """The newest card from a full sync."""
                    events = (await app.sync("default"))["events"]
                    return [e["data"] for e in events if e["kind"] == "message" and e["data"]["type"] == "card"][-1]

                async def answer(card_id: str, value: str):
                    """Tap a card button."""
                    return await http.post(f"/v1/p/default/cards/{card_id}/answer", json={"value": value})

                # An answer that str.isdigit() takes for a number and int() does not.
                clarify_gateway.register("cl-7", session, "Which colour?", ["red", "blue"], authority=None)
                await adapter.send_clarify(cards, "Which colour?", ["red", "blue"], "cl-7", session)
                r = await answer((await card())["id"], "²")
                assert r.status_code == 400, r.text
                # A card from before a restart: the adapter no longer knows what it resolves.
                await adapter.send_exec_approval(chat_id=cards, command="rm -rf build", session_key=session,
                                                 request_id="req-7")
                stale = await card()
                assert stale["body"]["kind"] == "approval" and stale["body"]["state"] == "open"
                adapter._cards.clear()
                assert (await answer(stale["id"], "once")).status_code == 409
                assert (await card())["body"]["state"] == "expired"
        finally:
            approval._gateway_queues.pop(session, None)
            await adapter.disconnect()

    asyncio.run(flow())
