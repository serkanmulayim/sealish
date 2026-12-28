"""Sealish end to end inside Hermes: the real plugin loader, adapter, HTTP server, store, CLI and metrics hooks.

Plays the app with the reference client (tests/app_client.py: pairing handshake and encryption) against the
adapter's own server (port 0). The gateway's message handling is replaced by a recorder, so no model is called.
"""

import asyncio
import io
import json
import os
import sys
import time
import uuid
from pathlib import Path
from typing import Optional

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

PLUGIN_DIR = Path(__file__).resolve().parents[1]  # the plugin package (repo root)
sys.path.insert(0, str(Path(__file__).resolve().parent))
from app_client import App  # noqa: E402  (the tests folder is not a package)


def _load_plugin(home: Path):
    """Install the plugin as a user platform plugin, enable it, and let Hermes load it."""
    (home / "plugins" / "platforms").mkdir(parents=True)
    (home / "plugins" / "platforms" / "sealish").symlink_to(PLUGIN_DIR)
    (home / "config.yaml").write_text("plugins:\n  enabled:\n    - sealish\n")
    from hermes_cli.plugins import discover_plugins, get_plugin_manager
    discover_plugins(force=True)
    from gateway.platform_registry import platform_registry
    assert platform_registry.is_registered("sealish"), "plugin did not register its platform"
    return platform_registry, get_plugin_manager()


def _png() -> bytes:
    """A real 64×48 PNG."""
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (64, 48), (120, 60, 200)).save(buf, "PNG")
    return buf.getvalue()


def _cli(manager, **args):
    """Run `hermes sealish <cmd>` through the registered handler."""
    manager._cli_commands["sealish"]["handler_fn"](type("Args", (), args)())


async def _wait_for(predicate, timeout: float = 5.0) -> None:
    """Poll until predicate() is true."""
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "condition not reached in time"
        await asyncio.sleep(0.05)


TEST_PIN = "korrekt-PIN-41"  # the PIN of the key file in every test's Hermes home


@pytest.fixture
def env(monkeypatch, tmp_path):
    """Hermes home with Sealish loaded and enabled (port 0 = any free port)."""
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "home"))
    registry, manager = _load_plugin(tmp_path / "home")
    saved: dict = {}
    import hermes_cli.gateway_setup_wizard as wizard
    monkeypatch.setattr(wizard, "save_env_values", lambda **v: saved.update(v))
    # Setup makes the key file under a PIN, at a low scrypt cost. The opened key stays in this process, so the
    # test's commands and adapters ask for no PIN (a test that plays a new process gives SEALISH_PIN).
    keyfile = sys.modules[manager._cli_commands["sealish"]["handler_fn"].__module__].keyfile
    monkeypatch.setattr(keyfile, "SCRYPT_N", 2 ** 10)
    monkeypatch.setattr(keyfile, "in_terminal", lambda: False)  # no test reads the real terminal
    monkeypatch.delenv(keyfile.PIN_ENV, raising=False)
    monkeypatch.setenv(keyfile.NEW_PIN_ENV, TEST_PIN)
    # ECC-only phones are allowed here (refused by default): most tests pair the P-256 reference client.
    _cli(manager, sealish_cmd="setup", port=None, host=None, name="Test Hermes", yes=False, app_address=None,
         ecc_only_phones=True)
    assert saved == {"SEALISH_ENABLED": "true", "SEALISH_ALLOWED_USERS": "owner", "SEALISH_NAME": "Test Hermes"}
    for key, value in saved.items():  # what the profile's .env would hold after setup
        monkeypatch.setenv(key, value)
    # Adapters in these tests pass port 0 (any free port): 8790 may be in use on a dev machine.
    return registry, manager, tmp_path


def _key_file(store_mod, folder) -> None:
    """A key file for a folder that a test makes by hand (setup makes the one of the Hermes home). Called before
    the folder's database exists: no key is made for data that is there already."""
    store_mod.keyfile.create(folder, lambda old: bytearray(TEST_PIN.encode()))


def _adapter(registry, monkeypatch, received: list):
    """A real adapter on a free port whose gateway hand-off is recorded."""
    from gateway.config import PlatformConfig
    adapter = registry.get("sealish").adapter_factory(PlatformConfig(enabled=True, extra={"port": "0"}))

    async def capture(event):
        """Stand-in for the gateway's message handling."""
        received.append(event)

    monkeypatch.setattr(adapter, "handle_message", capture)
    return adapter


def _pair_code(manager, capsys) -> str:
    """Pairing text (QR content) printed by `hermes sealish pair`."""
    _cli(manager, sealish_cmd="pair")
    line = next(l for l in capsys.readouterr().out.splitlines() if l.strip().startswith("ssmp1."))
    return line.strip()


def _crypto(adapter):
    """The plugin's crypto module (the copy this adapter was loaded from)."""
    return sys.modules[type(adapter).__module__.rsplit(".", 1)[0] + ".crypto"]


async def _paired(http, adapter, text: str, name: str = "device") -> App:
    """An app paired with the pairing text."""
    app = App(http, _crypto(adapter))
    r = await app.pair(text, name)
    assert r.status_code == 200, r.text
    return app


def test_uploads_without_a_message_are_limited_and_deleted(env, monkeypatch, capsys):
    """An upload for a conversation that never gets a message is deleted after an hour, and such uploads are
    limited in total; uploads into an existing conversation are not affected."""
    registry, manager, tmp_path = env
    adapter = _adapter(registry, monkeypatch, [])
    package = type(adapter).__module__.rsplit(".", 1)[0]
    server, store = sys.modules[package + ".server"], sys.modules[package + ".store"]
    monkeypatch.setattr(server, "MAX_WAITING_UPLOAD_BYTES", 800)  # two sealed uploads of 300 bytes fit, not three
    text = _pair_code(manager, capsys)

    async def flow():
        """Upload into conversations that do not exist, then into one that does."""
        assert await adapter.connect()
        try:
            async with _client(adapter) as http:
                app = await _paired(http, adapter, text)
                profile = adapter._hub.profiles["default"].store
                nowhere, real = uuid.uuid4().hex, uuid.uuid4().hex
                r, first, _ = await app.upload("default", nowhere, b"x" * 300)
                assert r.status_code == 200
                r, second, _ = await app.upload("default", uuid.uuid4().hex, b"x" * 300)
                assert r.status_code == 200
                # The third would pass the limit for uploads that wait for a message.
                r, _, _ = await app.upload("default", uuid.uuid4().hex, b"x" * 300)
                assert r.status_code == 429 and r.json()["error"]["code"] == "rate_limited"
                # A conversation that exists takes uploads all the same.
                assert (await app.send("default", real, "hi")).status_code == 200
                r, kept, _ = await app.upload("default", real, b"x" * 300)
                assert r.status_code == 200
                # An hour later the waiting uploads are deleted at the next upload; the conversation's file stays.
                paths = {i: Path(profile.file(i)["path"]) for i in (first, second, kept)}
                old = time.time() - store.UPLOAD_WAIT_S - 5
                for path in paths.values():
                    os.utime(path, (old, old))
                r, fresh, _ = await app.upload("default", uuid.uuid4().hex, b"x" * 300)
                assert r.status_code == 200
                assert profile.file(first) is None and profile.file(second) is None
                assert not paths[first].exists() and not paths[second].exists()
                assert profile.file(kept) is not None and paths[kept].exists() and profile.file(fresh) is not None
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_revoke_names_exactly_one_device(env, monkeypatch, capsys):
    """`hermes sealish revoke` revokes one device, named by at least 6 characters of its id: an empty or short
    argument, a pattern character and an argument that fits two devices revoke nothing."""
    registry, manager, tmp_path = env
    adapter = _adapter(registry, monkeypatch, [])
    store = sys.modules[type(adapter).__module__.rsplit(".", 1)[0] + ".store"]
    devices = store.devices_store()
    try:
        for device_id in ("aaaaaa1111", "aaaaaa2222", "bbbbbb3333"):
            devices._db.execute("INSERT INTO devices (id, name, created, agree_public, sign_public) "
                                "VALUES (?, ?, 1, x'04', x'04')", (device_id, "phone " + device_id[-4:]))
        key_before, keys = devices.keyring.current()[0], len(devices.keyring.ids())

        def revoke(argument: str) -> str:
            """Run the command; returns what it printed."""
            capsys.readouterr()
            _cli(manager, sealish_cmd="revoke", device_id=argument)
            return capsys.readouterr().out

        for argument in ("", "a", "aaaaa", "%", "______", "%%%%%%", "a_aaaa"):
            out = revoke(argument)
            assert "Revoked" not in out and ("at least the first 6 characters" in out or "No active device" in out)
        out = revoke("aaaaaa")
        assert "2 devices start with that" in out and "phone 1111" in out and "phone 2222" in out
        assert len(devices.active_devices("")) == 3  # nothing was revoked so far, and no key was started
        assert len(devices.keyring.ids()) == keys
        out = revoke("aaaaaa1")
        assert "Revoked 1 device(s)" in out and "No encryption key changed" in out
        assert "lost or stolen" in out and "rotate-keys --relock" in out  # what to run when it matters
        assert [d["id"] for d in devices.active_devices("")] and len(devices.active_devices("")) == 2
        assert "No active device" in revoke("aaaaaa1111")  # already revoked
        assert "Revoked 1 device(s)" in revoke("bbbbbb3333")
        # A revoke changes no key: the same KEK is current and no other was made.
        assert devices.keyring.current()[0] == key_before and len(devices.keyring.ids()) == keys
    finally:
        devices.close()


def test_secret_files_are_private_from_the_start(env, monkeypatch, capsys):
    """Key files, settings, the passphrase file, the databases and uploads are created with mode 0600 (not
    created open and closed afterwards); a key file that became readable by others is set back."""
    registry, manager, tmp_path = env
    adapter = _adapter(registry, monkeypatch, [])
    package = type(adapter).__module__.rsplit(".", 1)[0]
    store, keyfile = sys.modules[package + ".store"], sys.modules[package + ".keyfile"]
    modes: list[tuple[str, int]] = []  # (file name, mode asked for) of every file created
    real_open = os.open

    def recording_open(path, flags, mode=0o777, **kwargs):
        """os.open that notes the mode of each file it creates."""
        if flags & os.O_CREAT:
            modes.append((os.path.basename(str(path)), mode))
        return real_open(path, flags, mode, **kwargs)

    old_mask = os.umask(0)  # nothing is hidden by the process's own mask
    monkeypatch.setattr(os, "open", recording_open)
    try:
        folder = store.deployment_dir()
        for name in ("master.key.json", "keyfile.lock", "server_key.pem", "deployment.db"):
            (folder / name).unlink(missing_ok=True)
        keyfile.forget()
        monkeypatch.setenv(keyfile.NEW_PIN_ENV, TEST_PIN)
        keyfile.create(folder, keyfile.new_pin)
        store.save_passphrase("correct horse battery")
        store.save_shared_config("127.0.0.1", 1)
        devices = store.devices_store()
        chats = store.chats_store(devices.keyring)
        chats.put_blob("c" * 12, "f" * 12, b"sealed bytes")
        made = [folder / n for n in ("master.key.json", "keyfile.lock", "server_key.pem", "deployment.db", "config.json",
                                      store.PASSPHRASE_FILE)] + [chats.path, chats.files_dir / ("f" * 12)]
        assert all(p.stat().st_mode & 0o777 == 0o600 for p in made), [oct(p.stat().st_mode) for p in made]
        assert modes and all(mode == 0o600 for _, mode in modes), modes
        assert not [p.name for p in folder.iterdir() if p.name.startswith(".")]  # no temporary file is left
        # A key file that others can read (e.g. restored from a backup) is set back when it is read.
        (folder / "master.key.json").chmod(0o644)
        devices.close()
        keyfile.forget()  # a new process: the key file is read again
        monkeypatch.setenv(keyfile.PIN_ENV, TEST_PIN)
        devices = store.devices_store()
        assert (folder / "master.key.json").stat().st_mode & 0o777 == 0o600
        devices.close()
        chats.close()
    finally:
        os.umask(old_mask)


def test_wrong_passphrase_tokens_are_limited(env, monkeypatch, capsys):
    """With a passphrase set, at most 10 wrong tokens a minute are answered "wrong"; then every token gets 429, the
    right one too, so no answer tells a right guess. A request without a token is never limited."""
    registry, manager, tmp_path = env
    adapter = _adapter(registry, monkeypatch, [])
    package = type(adapter).__module__.rsplit(".", 1)[0]
    store, server, crypto = (sys.modules[f"{package}.{m}"] for m in ("store", "server", "crypto"))
    store.save_passphrase("correct horse battery")
    psk = store.load_passphrase()[1]

    def wrong(i: int = 0) -> dict[str, str]:
        """Well-formed token headers with a made-up token."""
        return {**crypto.token_headers(psk, "GET", "/v1/health", b""), "X-SSMP-Token": f"guess{i}",
                "X-SSMP-Protocol": "1"}

    async def flow():
        """Guess tokens against health, pq-keys and pair."""
        assert await adapter.connect()
        try:
            async with _client(adapter) as http:
                statuses = [(await http.get("/v1/health", headers=wrong(i))).status_code for i in range(25)]
                assert statuses == [403] * 10 + [429] * 15
                limited = await http.get("/v1/pq-keys", headers=wrong())
                assert limited.status_code == 429 and limited.json()["error"]["code"] == "rate_limited"
                pair = await http.post("/v1/pair", json={}, headers=wrong())
                assert pair.status_code == 429
                # No token at all is not a guess: answered as before.
                none = await http.get("/v1/health")
                assert none.status_code == 403 and none.json()["error"]["code"] == "passphrase_required"
                # The right token is refused like a wrong one while the limit is reached, on each of the routes.
                right = crypto.token_headers(psk, "GET", "/v1/health", b"")
                refused = await http.get("/v1/health", headers=right)
                assert refused.status_code == 429 and refused.json() == limited.json()
                keys = crypto.token_headers(psk, "GET", "/v1/pq-keys", b"")
                assert (await http.get("/v1/pq-keys", headers={**keys, "X-SSMP-Protocol": "1"})).status_code == 429
                # A refused request is not counted: the limit ends a minute after the tenth wrong token.
                assert len(adapter._hub._wrong_tokens) == 10
                adapter._hub._wrong_tokens[0] -= 61
                assert (await http.get("/v1/health", headers=right)).status_code == 200
                assert (await http.get("/v1/health", headers=wrong())).status_code == 403
                assert (await http.get("/v1/health", headers=wrong())).status_code == 429
                # After the minute the count starts again.
                adapter._hub._wrong_tokens.clear()
                assert (await http.get("/v1/health", headers=wrong())).status_code == 403
                # A token passes one call. The same headers again: its nonce was used.
                again = await http.get("/v1/health", headers=right)
                assert again.status_code == 401 and again.json()["error"]["code"] == "replayed"
                assert "X-SSMP-Signature" not in again.headers
                # The same token on another call, or with another time or nonce, is a wrong token.
                moved = await http.get("/v1/pq-keys", headers={**right, "X-SSMP-Protocol": "1"})
                assert moved.status_code == 403 and "kem" not in moved.json()
                for name, value in (("X-SSMP-Time", str(int(right["X-SSMP-Time"]) + 1)), ("X-SSMP-Nonce", "B" * 22)):
                    assert (await http.get("/v1/health", headers={**right, name: value})).status_code == 403
                # Without a time or a nonce, or with a malformed one, the token cannot be right.
                for name, value in (("X-SSMP-Time", ""), ("X-SSMP-Nonce", ""), ("X-SSMP-Nonce", "short"),
                                    ("X-SSMP-Time", "soon")):
                    assert (await http.get("/v1/health", headers={**right, name: value})).status_code == 403
                adapter._hub._wrong_tokens.clear()

                def at(timestamp: int, nonce: str, path: str = "/v1/health", body: bytes = b"") -> dict[str, str]:
                    """The right token headers for a given time and nonce."""
                    method = "POST" if body else "GET"
                    return {"X-SSMP-Time": str(timestamp), "X-SSMP-Nonce": nonce, "X-SSMP-Protocol": "1",
                            "X-SSMP-Token": crypto.request_token(psk, method, path, str(timestamp), nonce, body)}

                # A right token with a time outside the window: refused, and the answer tells Sealish's time.
                now = int(time.time())
                for moved_time in (now - 400, now + 400):
                    stale = await http.get("/v1/health", headers=at(moved_time, "C" * 22))
                    assert stale.status_code == 401 and stale.json()["error"]["code"] == "bad_time"
                    assert abs(stale.json()["server_time"] - now) < 5
                # A stale call did not use its nonce up; a wrong token does not either.
                assert (await http.get("/v1/health", headers={**at(now, "D" * 22), "X-SSMP-Token": "x"})).status_code == 403
                assert (await http.get("/v1/health", headers=at(now, "C" * 22))).status_code == 200
                assert (await http.get("/v1/health", headers=at(now, "D" * 22))).status_code == 200
                # A pairing request whose body was changed on the path no longer matches its token.
                sent = b'{"epk": "a", "box": "b"}'
                headers = {**at(now, "E" * 22, "/v1/pair", sent), "Content-Type": "application/json"}
                changed = await http.post("/v1/pair", content=b'{"epk": "a", "box": "c"}', headers=headers)
                assert changed.status_code == 403 and changed.json()["error"]["code"] == "passphrase_required"
                # With the body it was made for, the token passes and the pairing itself is looked at.
                same = await http.post("/v1/pair", content=sent, headers=headers)
                assert same.status_code == 403 and same.json()["error"]["code"] == "bad_passphrase"
        finally:
            await adapter.disconnect()

    asyncio.run(flow())
    assert server.TOKEN_LIMIT == (10, 60.0)


def test_device_names_are_cleaned(env, monkeypatch, capsys):
    """A device name from a phone is stored and printed without control characters: an escape code in it does not
    reach the terminal, also for a name stored before names were cleaned."""
    registry, manager, tmp_path = env
    adapter = _adapter(registry, monkeypatch, [])
    text = _pair_code(manager, capsys)

    async def flow():
        """Pair one phone whose name has escape codes and a line break."""
        assert await adapter.connect()
        try:
            async with _client(adapter) as http:
                await _paired(http, adapter, text, "evil\x1b[31mRED\x1b[0m\nsecond line" + "x" * 200)
        finally:
            await adapter.disconnect()

    asyncio.run(flow())
    store = sys.modules[type(adapter).__module__.rsplit(".", 1)[0] + ".store"]
    assert store.clean_name("  a\tb\x00c  ") == "a b c" and store.clean_name("\x1b\n") == "device"
    devices = store.devices_store()
    try:
        name = devices.devices()[0]["name"]
        assert name.startswith("evil [31mRED [0m second line") and len(name) == 80
        devices._db.execute("UPDATE devices SET name = ?", ("old\x1b[2Jname",))  # as stored by an older Sealish
    finally:
        devices.close()
    capsys.readouterr()
    for command in ("devices", "pair", "status"):
        _cli(manager, sealish_cmd=command)
    out = capsys.readouterr().out
    listing = "\n".join(line for line in out.splitlines() if "name" in line and "ssmp1." not in line)
    assert "old [2Jname" in listing and "\x1b" not in listing


def test_a_new_pairing_code_ends_the_earlier_ones(env, monkeypatch, capsys):
    """Only the newest pairing code works: a QR that someone else saw is worth nothing after the next `pair`."""
    registry, manager, tmp_path = env
    adapter = _adapter(registry, monkeypatch, [])
    seen, newest = _pair_code(manager, capsys), _pair_code(manager, capsys)

    async def flow():
        assert await adapter.connect()
        try:
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10, verify=False) as h:
                c = _crypto(adapter)
                r = await App(h, c).pair(seen, "someone else")
                assert r.status_code == 403 and r.json()["error"]["code"] == "bad_code", r.text
                assert (await App(h, c).pair(newest, "phone")).status_code == 200
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_ids_are_matched_whole(env):
    """A client-chosen id is 8-64 characters of [A-Za-z0-9_-] and nothing after them, also no line break."""
    _, manager, _ = env
    package = manager._cli_commands["sealish"]["handler_fn"].__module__.rsplit(".", 1)[0]
    from importlib import import_module
    server = import_module(package + ".server")
    assert server.ID_RE.fullmatch("abcdefgh") and server.ID_RE.fullmatch("A-b_9" * 12)
    for bad in ("abcdefgh\n", "abcdefg", "a" * 65, "abcd/efgh", "abcdefgh ", ""):
        assert not server.ID_RE.fullmatch(bad), bad
    assert not server.NONCE_RE.fullmatch("A" * 22 + "\n")


def test_pair_send_sync_reply_metrics_files(env, monkeypatch, capsys):
    """The whole app flow against the real adapter and server, with encrypted content."""
    registry, manager, tmp_path = env
    received: list = []
    adapter = _adapter(registry, monkeypatch, received)
    text = _pair_code(manager, capsys)
    from hermes_cli.lifecycle import invoke_hook

    async def flow():
        assert await adapter.connect()
        base = f"https://127.0.0.1:{adapter.port}"
        try:
            async with httpx.AsyncClient(base_url=base, timeout=10, verify=False) as http:
                # HTTPS with the certificate named in the pairing QR (apps pin exactly this one).
                import hashlib
                import ssl
                pem = await asyncio.to_thread(ssl.get_server_certificate, ("127.0.0.1", adapter.port))
                served = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).digest()
                assert served == App(None, _crypto(adapter)).parse(text)["t"]
                health = (await http.get("/v1/health")).json()
                assert health["server"] == "ssmp" and health["protocol"] == {"min": 1, "max": 1, "deprecated": []}
                assert health["version"] and health["version"][0].isdigit()
                # Protocol check before anything else: missing, too old, too new.
                assert (await http.get("/v1/profiles")).json()["error"]["code"] == "bad_protocol"
                old = await http.get("/v1/profiles", headers={"X-SSMP-Protocol": "0"})
                assert old.status_code == 426 and old.json()["error"]["code"] == "app_outdated"
                new = await http.get("/v1/profiles", headers={"X-SSMP-Protocol": "99"})
                assert new.status_code == 426 and new.json()["error"]["code"] == "server_outdated"
                assert (await http.get("/v1/p/default/commands", headers={"X-SSMP-Protocol": "1"})).status_code == 401

                # Pairing: wrong code refused, right code (any spelling) pairs once, a used code is dead.
                stranger = App(http, _crypto(adapter))
                assert (await stranger.pair(text, code="AAAA-AAAA")).status_code == 403
                garbage = await http.post("/v1/pair", json={"epk": "x", "box": "y"},
                                          headers={"X-SSMP-Protocol": "1"})
                assert garbage.status_code == 400
                app = App(http, _crypto(adapter))
                code = app.parse(text)["c"]
                r = await app.pair(text, "Pixel", code=code.lower().replace("-", " "))
                assert r.status_code == 200 and set(app.paired) == {"device_id", "current", "epk", "keys"}
                assert [p["name"] for p in (await http.get("/v1/profiles")).json()["profiles"]] == ["Test Hermes"]
                assert app.current in app.keks and len(app.keks[app.current]) == 32
                assert (await App(http, _crypto(adapter)).pair(text)).status_code == 403  # single use
                info = (await http.get("/v1/p/default/commands")).json()
                assert set(info) == {"commands"} and {"new", "model"} <= {c["name"] for c in info["commands"]}

                # Validation.
                assert (await app.send("default", "y", "hi", mid="x")).status_code == 400  # ids too short
                assert (await http.post("/v1/p/default/messages", content=b"not json")).status_code == 400  # app header set
                conv = uuid.uuid4().hex
                assert (await app.send("default", conv, "x" * 100_001)).status_code == 400
                plain = {"id": uuid.uuid4().hex, "conversation_id": conv, "type": "text", "text": "hi"}
                assert (await http.post("/v1/p/default/messages", json=plain)).status_code == 400  # not encrypted

                # A long-poll that is waiting wakes up when a message arrives.
                cursor = (await app.sync("default"))["cursor"]
                waiting = asyncio.create_task(app.sync("default", cursor, wait=10))
                await asyncio.sleep(0.2)
                mid = uuid.uuid4().hex
                sent = await app.send("default", conv, "/model", mid=mid)
                assert sent.json()["message"]["status"] == "sent" and "body" not in sent.json()["message"]
                woke = await waiting
                assert any(e["kind"] == "message" and e["data"]["id"] == mid for e in woke["events"])

                await _wait_for(lambda: received)
                event = received[0]
                assert event.text == "/model" and event.source.chat_id == conv and event.source.user_id == "owner"
                # Same id again: stored once, delivered once.
                await app.send("default", conv, "/model", mid=mid)
                await asyncio.sleep(0.2)
                assert len(received) == 1

                # Typing, a long reply, metrics and an image from Hermes.
                await adapter.send_typing(conv)
                assert conv in (await app.sync("default", cursor))["typing"]
                long_text = "line of output\n" * 2000
                assert (await adapter.send(conv, long_text)).success
                monkeypatch.setenv("HERMES_SESSION_PLATFORM", "sealish")
                monkeypatch.setenv("HERMES_SESSION_CHAT_ID", conv)
                t0 = time.time()
                invoke_hook("post_api_request", platform="sealish", model="m", context_length=200_000,
                            started_at=t0, first_chunk_at=t0 + 0.4,
                            usage={"prompt_tokens": 1000, "output_tokens": 50, "reasoning_tokens": 10,
                                   "input_tokens": 900})
                invoke_hook("post_api_request", platform="sealish", model="m", context_length=200_000,
                            started_at=t0, usage={"prompt_tokens": 1300, "output_tokens": 70})
                await asyncio.to_thread(invoke_hook, "post_llm_call", platform="sealish")
                png_path = tmp_path / "chart.png"
                png_path.write_bytes(_png())
                assert (await adapter.send_image_file(conv, str(png_path), caption="chart")).success

                for _ in range(50):
                    events = (await app.sync("default"))["events"]
                    if any(e["kind"] == "message" and e["data"]["type"] == "metrics" for e in events):
                        break
                    await asyncio.sleep(0.05)
                messages = {e["data"]["type"]: e["data"] for e in events if e["kind"] == "message"
                            and e["data"]["sender"] == "agent"}
                statuses = [e["data"]["status"] for e in events if e["kind"] == "status"]
                assert "delivered" in statuses
                assert messages["text"]["body"]["text"] == long_text  # never truncated
                metrics = messages["metrics"]["body"]
                assert metrics["reply_to"] == mid and metrics["context_tokens"] == 1300
                assert metrics["output_tokens"] == 120 and metrics["api_calls"] == 2 and metrics["ttft_seconds"] == 0.4
                image = messages["file"]["body"]
                assert image["thumb"] and image["caption"] == "chart" and image["mime"] == "image/png"
                key = _crypto(adapter).b64d(image["key"])
                assert await app.download("default", image["file_id"], key) == _png()
                raw = (await http.get(f"/v1/p/default/files/{image['file_id']}")).content
                assert _png() not in raw  # what travels and what is stored is encrypted
                titles = await app.conversations("default")
                assert titles[0]["id"] == conv and titles[0]["title"] == "/model"
                assert (await http.get("/v1/p/default/sync", params={"cursor": "x"})).status_code == 400
                latest = (await http.get("/v1/p/default/sync", params={"cursor": -1})).json()
                assert latest["events"] == [] and latest["cursor"] == (await app.sync("default"))["cursor"]

                # Nothing readable is stored on the server's disk.
                db_bytes = b"".join(p.read_bytes() for p in adapter._data.iterdir() if p.is_file())
                assert b"line of output" not in db_bytes and b"/model" not in db_bytes

                # A reply relabelled as the user's (sent back to Sealish) does not decrypt.
                agent_reply = messages["text"]
                reflected = {"id": uuid.uuid4().hex, "conversation_id": conv, "type": "text",
                             "enc": agent_reply["enc"]}
                assert (await http.post("/v1/p/default/messages", json=reflected)).status_code == 400

                # Revoking the device locks it out and changes no key; other devices go on as before.
                other = await _paired(http.__class__(base_url=base, timeout=10, verify=False), adapter, _pair_code(manager, capsys))
                old_kek = app.current
                _cli(manager, sealish_cmd="revoke", device_id=app.device_id[:6])
                assert (await http.get("/v1/p/default/commands")).status_code == 401
                await other.refresh_keys()
                assert other.current == old_kek and set(other.keks) == {old_kek}
                assert (await other.send("default", conv, "after revoke")).status_code == 200
                await other.http.aclose()
        finally:
            await adapter.disconnect()

    asyncio.run(flow())
    _cli(manager, sealish_cmd="devices")
    assert "Pixel" in capsys.readouterr().out


def test_pairing_is_rate_limited_and_codes_burn(env, monkeypatch, capsys):
    """Guessing is limited: a code dies after 5 wrong tries, and the endpoint after 10 tries a minute."""
    registry, manager, _ = env
    adapter = _adapter(registry, monkeypatch, [])
    text = _pair_code(manager, capsys)

    async def flow():
        assert await adapter.connect()
        try:
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10, verify=False) as http:
                app = App(http, _crypto(adapter))
                for _ in range(5):
                    assert (await app.pair(text, code="ZZZZ-ZZZZ")).status_code == 403
                assert (await app.pair(text)).status_code == 403  # burned
                # A body without a length is still capped before anyone is known (no 25 MB buffering).
                async def endless():
                    for _ in range(64):
                        yield b"x" * 65536
                big = await http.post("/v1/pair", content=endless(), headers={"X-SSMP-Protocol": "1"})
                assert big.status_code == 413
                for _ in range(3):
                    await app.pair(text, code="ZZZZ-ZZZZ")
                assert (await app.pair(text, code="ZZZZ-ZZZZ")).status_code == 429
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_pairing_passphrase(env, monkeypatch, capsys):
    """With a passphrase, the QR carries only its salt; health and pair answer only with the token derived from it
    (paired apps sign health instead); pairing needs the passphrase key; a paired phone goes on after a change with the new passphrase;
    and setup can keep, change or remove it."""
    registry, manager, _ = env
    adapter = _adapter(registry, monkeypatch, [])
    from importlib import import_module
    package = manager._cli_commands["sealish"]["handler_fn"].__module__.rsplit(".", 1)[0]
    store, cli = (import_module(f"{package}.{m}") for m in ("store", "cli"))
    # No Tailscale on this machine here: setup then asks no notifications question (tests/notifications covers it).
    monkeypatch.setattr(import_module(f"{package}.notifications.settings"), "tailscale_name",
                        lambda: ("", "Tailscale is not installed on this machine"))
    secret = "correct horse battery staple"

    def typed(*answers):
        """Hidden answers for the next passphrase questions."""
        feed = iter(answers)
        monkeypatch.setattr(cli, "_secret", lambda q: next(feed))

    capsys.readouterr()
    typed("short", "short", secret, "something else", secret, secret)  # too short, then a mismatch, then right
    _cli(manager, sealish_cmd="passphrase", remove=False)
    out = capsys.readouterr().out
    assert "at least 8 characters" in out and "differ" in out and "complex and long is stronger" in out
    salt, key = store.load_passphrase()
    assert len(salt) == 16 and key == _crypto(adapter).passphrase_key(f"  {secret} ", salt)  # spaces around ignored
    assert secret not in (store.deployment_dir() / store.PASSPHRASE_FILE).read_text()  # only the derived key
    _cli(manager, sealish_cmd="status")
    assert "Passphrase:       set" in capsys.readouterr().out
    _cli(manager, sealish_cmd="pair")
    out = capsys.readouterr().out
    assert "asks for the pairing passphrase" in out
    text = next(l for l in out.splitlines() if l.strip().startswith("ssmp1.")).strip()

    async def flow():
        assert await adapter.connect()
        base = f"https://127.0.0.1:{adapter.port}"
        try:
            async with httpx.AsyncClient(base_url=base, timeout=10, verify=False) as http, \
                    httpx.AsyncClient(base_url=base, timeout=10, verify=False) as raw:
                app = App(http, _crypto(adapter))
                c = app.c
                parsed = app.parse(text)
                assert parsed["f"] == c.QR_PASSPHRASE | c.QR_POST_QUANTUM and parsed["s"] == salt
                psk = c.passphrase_key(secret, salt)

                def token() -> dict[str, str]:
                    """The right token headers for one health call."""
                    return c.token_headers(psk, "GET", "/v1/health", b"")

                # Strangers: health and pair answer only with the token, before anything is counted.
                P = {"X-SSMP-Protocol": "1"}
                assert (await raw.get("/v1/health")).status_code == 403
                assert (await raw.get("/v1/health", headers={**token(), "X-SSMP-Token": "x" * 64})).status_code == 403
                assert (await raw.get("/v1/health", headers=token())).status_code == 200
                for i in range(15):  # more than the pairing limit and the code's 5 tries: none of them counts
                    r = await app.pair(text)  # no passphrase: no token
                    assert r.status_code == 403 and r.json()["error"]["code"] == "passphrase_required"
                    # A wrong passphrase gives a wrong token: 403, and 429 after ten of them in a minute.
                    assert (await app.pair(text, passphrase="wrong passphrase")).status_code == (403 if i < 9 else 429)
                assert (await raw.post("/v1/pair", json={"epk": "AAAA", "box": "AAAA"}, headers=P)).status_code == 403
                # While the limit of wrong tokens is reached the right passphrase is refused too; a minute later
                # (its token and its key) pairing works.
                assert (await app.pair(text, passphrase=secret)).status_code == 429
                adapter._hub._wrong_tokens.clear()
                ok = await app.pair(text, passphrase=secret)
                assert ok.status_code == 200 and (await http.get("/v1/profiles")).status_code == 200
                # A paired app checks health signed, with no token; the answer is signed too.
                health = await http.get("/v1/health")
                assert health.status_code == 200 and health.headers.get("X-SSMP-Signature")
                forged = {**P, "X-SSMP-Device": app.device_id, "X-SSMP-Time": str(int(time.time())),
                          "X-SSMP-Nonce": "A" * 22, "X-SSMP-Signature": "AAAA"}
                assert (await raw.get("/v1/health", headers=forged)).status_code == 401
                # The right token with a box not made with the passphrase key: counted, and 5 of them burn a code.
                fresh = _pair_code(manager, capsys)
                guesser = App(httpx.AsyncClient(base_url=base, timeout=10, verify=False), c)
                guesser.token_psk = psk
                for _ in range(5):
                    r = await guesser.pair(fresh)
                    assert r.status_code == 403 and r.json()["error"]["code"] == "bad_passphrase"
                assert (await guesser.pair(fresh, passphrase=secret)).status_code == 403  # burned
                await guesser.http.aclose()
                # A new passphrase replaces a paired phone's request key: its next call is refused with the new
                # salt, and with the new passphrase it goes on, without pairing again.
                typed("a brand new passphrase", "a brand new passphrase")
                _cli(manager, sealish_cmd="passphrase", remove=False)
                assert "ask for it at their next call" in capsys.readouterr().out
                changed = await http.get("/v1/profiles")
                assert changed.status_code == 401 and changed.json()["error"]["code"] == "passphrase_changed"
                assert app.open_salt(changed) == store.load_passphrase()[0] != salt
                app.new_passphrase(changed, "a brand new passphrase")
                assert (await http.get("/v1/profiles")).status_code == 200
                assert (await http.get("/v1/health")).status_code == 200
                adapter._hub._wrong_tokens.clear()  # as after a minute without wrong tokens
                assert (await raw.get("/v1/health", headers=token())).status_code == 403  # the old passphrase
                # Removed: health is open again, the QR has no flag and the QR alone pairs.
                _cli(manager, sealish_cmd="passphrase", remove=True)
                assert (await raw.get("/v1/health")).status_code == 200
                plain = _pair_code(manager, capsys)
                other = App(httpx.AsyncClient(base_url=base, timeout=10, verify=False), c)
                assert other.parse(plain)["f"] == c.QR_POST_QUANTUM and (await other.pair(plain)).status_code == 200
                await other.http.aclose()
        finally:
            await adapter.disconnect()

    asyncio.run(flow())
    assert store.load_passphrase() is None
    _cli(manager, sealish_cmd="status")
    assert "Passphrase:       none" in capsys.readouterr().out
    # Interactive setup: add (y), keep (Enter), change (c), remove (r).
    monkeypatch.setattr(cli, "_profiles", lambda: [("default", True)])
    for answer, hidden, expect in (("y", (secret, secret), True), ("", (), True),
                                   ("c", ("another long one", "another long one"), True), ("r", (), False)):
        before = store.load_passphrase()
        feed = iter(["1", "my-hermes:8790", "", answer, "", "", ""])  # …, ECC-only phones, …, profiles, home chat, voice (kept)
        monkeypatch.setattr("builtins.input", lambda q: next(feed))
        monkeypatch.setattr(cli, "this_machine", lambda host: ["100.101.1.2"])
        typed(*hidden)
        cli.interactive_setup_all()
        after = store.load_passphrase()
        assert (after is not None) == expect
        if answer == "":
            assert after == before  # kept
        if answer == "c":
            assert after != before
    assert "Pairing passphrase (optional)" in capsys.readouterr().out


@pytest.mark.parametrize("post_quantum", [False, True])
def test_a_passphrase_change_replaces_every_request_key(env, monkeypatch, capsys, post_quantum):
    """After a passphrase change a paired phone's call is refused with the new salt, sealed for that device alone;
    with the new passphrase it goes on with the same pairing, also after several changes it missed, a removal and
    a passphrase set later. A wrong or an earlier passphrase is refused the same way, and a device that is up to
    date or revoked never gets the salt."""
    registry, manager, _ = env
    adapter = _adapter(registry, monkeypatch, [])
    crypto = _crypto(adapter)
    if post_quantum and not crypto.pq_available():
        pytest.skip("this Python has no ML-KEM or ML-DSA")
    store = sys.modules[type(adapter).__module__.rsplit(".", 1)[0] + ".store"]
    caps = list(crypto.PQ_CAPS) if post_quantum else None
    store.save_passphrase("first passphrase 1")

    async def refused(app, code: str, salt: bool) -> httpx.Response:
        """One call of an app that must be refused with this code, unsigned, with or without a salt."""
        app.verify_answers = False
        try:
            r = await app.http.get("/v1/profiles")
        finally:
            app.verify_answers = True
        assert r.status_code == 401 and r.json()["error"]["code"] == code, r.text
        assert ("salt" in r.json()) == salt
        assert not any(name in r.headers for name in ("X-SSMP-Signature", "X-SSMP-Signature-PQ", "X-SSMP-Mac"))
        return r

    async def flow():
        assert await adapter.connect()
        try:
            async with _client(adapter) as h1, _client(adapter) as h2:
                app, other = App(h1, crypto, caps=caps), App(h2, crypto, caps=caps)
                for one in (app, other):
                    r = await one.pair(_pair_code(manager, capsys), "phone", passphrase="first passphrase 1")
                    assert r.status_code == 200 and one.pq == post_quantum
                    assert (await one.http.get("/v1/profiles")).status_code == 200
                conv = uuid.uuid4().hex
                assert (await app.send("default", conv, "before the change")).status_code == 200
                device_id, secret, keks, first_key = app.device_id, app.device_secret, dict(app.keks), app.request_key
                assert app.request_key != other.request_key  # one request key per device
                devices = adapter._hub.devices
                first_mark = crypto.passphrase_mark(store.load_passphrase()[0])
                assert devices.device(device_id)["proved"] == first_mark

                # 1. The change: the old request key is refused, and the refusal carries the new salt.
                store.save_passphrase("second passphrase 2")
                r = await refused(app, "passphrase_changed", True)
                assert app.open_salt(r) == store.load_passphrase()[0]
                assert store.load_passphrase()[0] not in crypto.b64d(r.json()["salt"])  # sealed, not readable
                with pytest.raises(crypto.CryptoError):  # for this device alone: another device's secret fails
                    crypto.open_salt(other.device_secret, other.device_id, crypto.b64d(r.json()["salt"]), post_quantum)
                with pytest.raises(crypto.CryptoError):  # and it is bound to the device's id
                    crypto.open_salt(app.device_secret, other.device_id, crypto.b64d(r.json()["salt"]), post_quantum)
                assert devices.device(device_id)["proved"] == first_mark  # a refused call proves nothing
                # 2. A wrong passphrase, and the earlier one: the same refusal again.
                for guess in ("not the passphrase", "first passphrase 1"):
                    app.new_passphrase(r, guess)
                    r = await refused(app, "passphrase_changed", True)
                # 3. A second change that the phone also missed: one step with the newest passphrase is enough.
                store.save_passphrase("third passphrase 3")
                app.new_passphrase(r, "second passphrase 2")
                r = await refused(app, "passphrase_changed", True)
                app.new_passphrase(r, "third passphrase 3")
                assert (await app.http.get("/v1/profiles")).status_code == 200  # signed, with this device's MAC
                assert app.request_key != first_key
                assert devices.device(device_id)["proved"] == crypto.passphrase_mark(store.load_passphrase()[0])
                # The pairing is the same one: its id, its device secret and its KEKs; old messages are read.
                assert (app.device_id, app.device_secret, app.keks) == (device_id, secret, keks)
                assert devices.device(device_id)["device_secret"] == secret
                assert (await app.send("default", conv, "after the change")).status_code == 200
                texts = [e["data"]["body"]["text"] for e in (await app.sync("default"))["events"]
                         if e["kind"] == "message" and e["data"]["conversation_id"] == conv]
                assert texts[:2] == ["before the change", "after the change"]
                # 4. Up to date: a wrong MAC is only a wrong MAC, without the salt.
                right, app.request_key = app.request_key, os.urandom(32)
                await refused(app, "bad_mac", False)
                app.request_key = right
                assert (await app.http.get("/v1/profiles")).status_code == 200
                # 5. A revoked device that is behind learns nothing about the passphrase.
                devices.revoke_devices([other.device_id])
                await refused(other, "unauthorized", False)
                # 6. The passphrase is removed: the salt in the refusal is empty and nothing is asked.
                store.save_passphrase(None)
                r = await refused(app, "passphrase_changed", True)
                assert app.open_salt(r) == b""
                app.new_passphrase(r, "")
                assert app.request_key == crypto.request_key(secret, b"", device_id, post_quantum)
                assert (await app.http.get("/v1/profiles")).status_code == 200
                # 7. A passphrase set while a phone is paired without one: asked for at the next call.
                store.save_passphrase("fourth passphrase 4")
                r = await refused(app, "passphrase_changed", True)
                app.new_passphrase(r, "fourth passphrase 4")
                assert (await app.http.get("/v1/health")).status_code == 200
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_wrong_macs_of_a_device_are_limited(env, monkeypatch, capsys):
    """At most 10 wrong MACs of one device a minute are answered; then every call of it gets 429, the right MAC too,
    so a device that holds the salt cannot test guesses of the passphrase through Sealish. A wrong MAC without
    the device's signatures is not counted, and other devices are never limited."""
    registry, manager, _ = env
    adapter = _adapter(registry, monkeypatch, [])
    crypto = _crypto(adapter)
    package = type(adapter).__module__.rsplit(".", 1)[0]
    store, server = sys.modules[package + ".store"], sys.modules[package + ".server"]
    store.save_passphrase("first passphrase 1")

    async def codes(app, count: int) -> list:
        """(status, error code) of this many calls of an app, read without checking a signature."""
        app.verify_answers = False
        try:
            answers = [await app.http.get("/v1/profiles") for _ in range(count)]
        finally:
            app.verify_answers = True
        assert not any("X-SSMP-Signature" in r.headers or "X-SSMP-Mac" in r.headers for r in answers)
        return [(r.status_code, r.json()["error"]["code"], "salt" in r.json()) for r in answers]

    async def flow():
        assert await adapter.connect()
        try:
            async with _client(adapter) as h1, _client(adapter) as h2:
                app, other = App(h1, crypto), App(h2, crypto)
                for one in (app, other):
                    r = await one.pair(_pair_code(manager, capsys), "phone", passphrase="first passphrase 1")
                    assert r.status_code == 200
                # A device that is behind: ten guesses get the salt, the rest get nothing.
                store.save_passphrase("second passphrase 2")
                app.verify_answers = False
                r = await app.http.get("/v1/profiles")
                app.verify_answers = True
                for guess in range(9):
                    app.new_passphrase(r, f"guess number {guess}")
                    assert await codes(app, 1) == [(401, "passphrase_changed", True)]
                assert await codes(app, 5) == [(429, "rate_limited", False)] * 5
                # The limit is per device. The right MAC is refused like a wrong one while the device is limited.
                assert await codes(other, 1) == [(401, "passphrase_changed", True)]
                app.new_passphrase(r, "second passphrase 2")
                assert await codes(app, 1) == [(429, "rate_limited", False)]
                # A refused call is not counted: the limit ends a minute after the tenth wrong MAC.
                times = adapter._hub._wrong_macs[app.device_id]
                assert len(times) == 10 and server.MAC_LIMIT == (10, 60.0)
                times[0] -= 61
                assert (await app.http.get("/v1/profiles")).status_code == 200
                # A device that is up to date is limited the same way, and free again after a minute.
                right, app.request_key = app.request_key, os.urandom(32)
                assert await codes(app, 3) == [(401, "bad_mac", False)] + [(429, "rate_limited", False)] * 2
                times.extend([t - 61 for t in [times.popleft() for _ in range(len(times))]])  # a minute later
                adapter._hub._wrong_macs[other.device_id][0] -= 61
                assert await codes(app, 12) == [(401, "bad_mac", False)] * 10 + [(429, "rate_limited", False)] * 2
                assert list(adapter._hub._wrong_macs) == [app.device_id]  # devices without a recent one are dropped
                app.request_key = right
                assert await codes(app, 1) == [(429, "rate_limited", False)]
                adapter._hub._wrong_macs[app.device_id].clear()
                assert (await app.http.get("/v1/profiles")).status_code == 200
                # Wrong MACs without the device's signatures are not counted: knowing a device's id is not
                # enough to keep the device out.
                async with _client(adapter) as raw:
                    forged = {"X-SSMP-Device": other.device_id, "X-SSMP-Time": str(int(time.time())),
                              "X-SSMP-Signature": "AAAA", "X-SSMP-Signature-PQ": "AAAA", "X-SSMP-Mac": "AAAA",
                              "X-SSMP-Protocol": "1"}
                    for i in range(15):
                        refusal = await raw.get("/v1/profiles", headers={**forged, "X-SSMP-Nonce": f"{i:022d}"})
                        assert refusal.status_code == 401
                assert other.device_id not in adapter._hub._wrong_macs
                other.verify_answers = False
                behind = await other.http.get("/v1/profiles")
                other.verify_answers = True
                other.new_passphrase(behind, "second passphrase 2")
                assert (await other.http.get("/v1/profiles")).status_code == 200
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_undelivered_messages_reach_hermes_after_restart(env, monkeypatch, capsys):
    """A message stored while Hermes could not take it is delivered on the next connect."""
    registry, manager, _ = env
    text = _pair_code(manager, capsys)
    first: list = []
    adapter = _adapter(registry, monkeypatch, first)

    async def never(event):
        """Gateway that never returns (stopped mid-way)."""
        await asyncio.sleep(3600)

    monkeypatch.setattr(adapter, "handle_message", never)
    conv, mid = uuid.uuid4().hex, uuid.uuid4().hex

    async def before_restart():
        assert await adapter.connect()
        try:
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10, verify=False) as http:
                app = await _paired(http, adapter, text)
                await app.send("default", conv, "hello", mid=mid)
                await asyncio.sleep(0.2)
        finally:
            await adapter.disconnect()

    asyncio.run(before_restart())
    second: list = []
    again = _adapter(registry, monkeypatch, second)

    async def after_restart():
        assert await again.connect()
        try:
            await _wait_for(lambda: second)
            assert second[0].message_id == mid and second[0].text == "hello"
        finally:
            await again.disconnect()

    asyncio.run(after_restart())


def test_approval_and_clarify_cards(env, monkeypatch, capsys):
    """Approvals and multiple-choice questions arrive as cards; answers resolve Hermes's pending requests once."""
    registry, manager, _ = env
    adapter = _adapter(registry, monkeypatch, [])
    text = _pair_code(manager, capsys)
    from tools import approval, clarify_gateway
    try:  # Hermes internals the test fakes a pending approval with (moved in newer Hermes)
        from tools.approval_gateway_wait import _ApprovalEntry
    except ImportError:
        from approval.gateway_wait import _ApprovalEntry
    session, conv = "agent:main:sealish:dm:c1", uuid.uuid4().hex
    entry = _ApprovalEntry({"command": "rm -rf build", "request_id": "req-1"})
    approval._gateway_queues[session] = [entry]  # what the agent thread registers while it waits (test setup)

    async def flow():
        assert await adapter.connect()
        try:
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10, verify=False) as http:
                app = await _paired(http, adapter, text)

                async def card(kind: str) -> dict:
                    """Newest card of a kind from a full sync."""
                    events = (await app.sync("default"))["events"]
                    cards = [e["data"] for e in events if e["kind"] == "message" and e["data"]["type"] == "card"
                             and e["data"]["body"]["kind"] == kind]
                    return cards[-1]

                async def answer(card_id: str, value: str):
                    """Tap a card button."""
                    return await http.post(f"/v1/p/default/cards/{card_id}/answer", json={"value": value})

                # Approval: Hermes's own choices, one answer settles the request, a second is refused.
                await adapter.send_exec_approval(chat_id=conv, command="rm -rf build", session_key=session,
                                                 request_id="req-1")
                a = await card("approval")
                values = [o["value"] for o in a["body"]["options"]]
                assert "deny" in values and "once" in values and "rm -rf build" in a["body"]["text"]
                assert (await answer(a["id"], "nope")).status_code == 400
                r = await answer(a["id"], "once")
                assert r.status_code == 200, r.text
                assert app.open_message(r.json()["message"])["body"]["state"] == "answered"
                assert entry.event.is_set() and entry.result == "once"
                assert (await answer(a["id"], "deny")).status_code == 409
                assert (await card("approval"))["body"]["state"] == "answered"  # the update reached sync

                # Clarify with choices: a tap answers with the choice's text.
                clarify_gateway.register("cl-1", session, "Which colour?", ["red", "blue"], authority=None)
                await adapter.send_clarify(conv, "Which colour?", ["red", "blue"], "cl-1", session)
                c = await card("clarify")
                assert [o["label"] for o in c["body"]["options"]] == ["red", "blue"] and c["body"]["other"]
                assert (await answer(c["id"], "1")).status_code == 200
                assert clarify_gateway._entries["cl-1"].response == "blue"

                # "Other": Hermes takes the next typed message as the answer.
                clarify_gateway.register("cl-2", session, "Name?", ["a", "b"], authority=None)
                await adapter.send_clarify(conv, "Name?", ["a", "b"], "cl-2", session)
                c2 = await card("clarify")
                assert (await answer(c2["id"], "other")).status_code == 200
                assert clarify_gateway.get_pending("cl-2").awaiting_text

                # A question that ends without a tap closes its card.
                clarify_gateway.register("cl-3", session, "Size?", ["s", "m"], authority=None)
                await adapter.send_clarify(conv, "Size?", ["s", "m"], "cl-3", session)
                await adapter.retire_clarify_card("cl-3", "timed out")
                c3 = await card("clarify")
                assert c3["body"]["state"] == "expired"
                assert (await answer(c3["id"], "0")).status_code == 409
        finally:
            await adapter.disconnect()
            approval._gateway_queues.pop(session, None)
            clarify_gateway.clear_session(session)

    asyncio.run(flow())


def test_voice_messages_switch(env, monkeypatch, capsys):
    """`hermes sealish voice on` lets apps offer voice messages: /v1/profiles says so unless Hermes's speech-to-text
    is turned off."""
    registry, manager, tmp_path = env
    import hermes_cli.gateway_setup_wizard as wizard
    saved: dict = {}
    monkeypatch.setattr(wizard, "save_env_values", lambda **v: saved.update(v))
    _cli(manager, sealish_cmd="voice", state="on")
    assert saved == {"SEALISH_VOICE": "true"}
    monkeypatch.setenv("SEALISH_VOICE", "true")
    _cli(manager, sealish_cmd="status")
    assert "Voice messages:   on" in capsys.readouterr().out
    config = tmp_path / "home" / "config.yaml"

    async def profiles() -> list:
        """The profile list a paired app reads from a fresh adapter."""
        adapter = _adapter(registry, monkeypatch, [])
        assert await adapter.connect()
        try:
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10, verify=False) as http:
                await _paired(http, adapter, _pair_code(manager, capsys))
                r = await http.get("/v1/profiles")
                return r.json()["profiles"]
        finally:
            await adapter.disconnect()

    base = config.read_text()
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    config.write_text(base + "stt:\n  provider: groq\n")  # a provider without its key: not ready
    assert [p["voice"] for p in asyncio.run(profiles())] == [False]
    _cli(manager, sealish_cmd="status")
    assert "speech-to-text is not set up" in capsys.readouterr().out
    monkeypatch.setenv("GROQ_API_KEY", "test-key")  # now it has what it needs
    assert [p["voice"] for p in asyncio.run(profiles())] == [True]
    config.write_text(base + "stt:\n  enabled: false\n  provider: groq\n")  # speech-to-text turned off in Hermes
    assert [p["voice"] for p in asyncio.run(profiles())] == [False]
    monkeypatch.setenv("SEALISH_VOICE", "false")
    _cli(manager, sealish_cmd="voice", state="off")
    assert saved == {"SEALISH_VOICE": "false"}


def test_restart_notices_are_passing_notices(env, monkeypatch, capsys):
    """Hermes's restart and shutdown notices are not stored as chat messages: apps get one `notice` event each."""
    registry, manager, _ = env
    adapter = _adapter(registry, monkeypatch, [])
    text = _pair_code(manager, capsys)

    async def flow():
        assert await adapter.connect()
        try:
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10, verify=False) as http:
                app = await _paired(http, adapter, text)
                convs = [uuid.uuid4().hex, uuid.uuid4().hex]
                for conv in convs:  # Hermes sends the notice to every active chat
                    await app.send("default", conv, "hi")
                    assert (await adapter.send(conv, "⚠️ Hermes is restarting — your current task will be "
                                                     "interrupted.")).success
                assert (await adapter.send(convs[0], "♻️ Gateway online — Hermes is back and ready.")).success
                assert (await adapter.send(convs[0], "A normal reply")).success
                events = (await app.sync("default"))["events"]
                texts = [e["data"]["body"]["text"] for e in events if e["kind"] == "message" and e["data"]["sender"] == "agent"]
                assert texts == ["A normal reply"]
                assert [e["data"]["kind"] for e in events if e["kind"] == "notice"] == ["down", "online"]
                notices = [e["data"]["text"] for e in events if e["kind"] == "notice"]
                assert notices == ["⚠️ Hermes is restarting — your current task will be interrupted.",
                                   "♻️ Gateway online — Hermes is back and ready."]  # once each
                # A second restart soon after: its notices are new ones, not repeats.
                for notice in ("⚠️ Hermes is restarting — your current task will be interrupted.",
                               "♻️ Gateway online — Hermes is back and ready."):
                    assert (await adapter.send(convs[0], notice)).success
                events = (await app.sync("default"))["events"]
                assert len([e for e in events if e["kind"] == "notice"]) == 4
                boot = (await http.get("/v1/p/default/sync", params={"cursor": -1})).json()["boot"]
                assert boot and (await app.sync("default"))["boot"] == boot  # the same while Sealish runs
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_slash_command_pickers(env, monkeypatch, capsys):
    """`/reasoning`-style choices, `/model` and slash confirmations arrive as cards: a tap runs Hermes's callback and
    its reply follows as text; a confirmation goes back to Hermes as the typed reply it accepts."""
    registry, manager, _ = env
    received: list = []
    adapter = _adapter(registry, monkeypatch, received)
    for hook in ("send_choice_picker", "send_model_picker", "send_slash_confirm"):  # what the gateway checks
        assert getattr(type(adapter), hook, None) is not None
    text = _pair_code(manager, capsys)
    conv = uuid.uuid4().hex
    picked: list = []

    async def on_choice(chat_id, value):
        """Hermes's choice callback (records the call)."""
        picked.append(("choice", chat_id, value))
        return f"Reasoning effort set to {value}."

    async def on_model(chat_id, model_id, provider):
        """Hermes's model callback (records the call)."""
        picked.append(("model", chat_id, model_id, provider))
        return f"Switched to {model_id}."

    async def flow():
        assert await adapter.connect()
        try:
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10, verify=False) as http:
                app = await _paired(http, adapter, text)

                async def card(kind: str) -> dict:
                    """Newest card of a kind."""
                    events = (await app.sync("default"))["events"]
                    return [e["data"] for e in events if e["kind"] == "message" and e["data"]["type"] == "card"
                            and e["data"]["body"]["kind"] == kind][-1]

                async def answer(card_id: str, value: str):
                    """Tap a card button."""
                    return await http.post(f"/v1/p/default/cards/{card_id}/answer", json={"value": value})

                async def last_text() -> str:
                    """Newest text message."""
                    events = (await app.sync("default"))["events"]
                    return [e["data"] for e in events if e["kind"] == "message" and e["data"]["type"] == "text"][-1]

                # A one-choice setting: the current value is marked; a tap runs the callback once.
                choices = [{"value": "low", "label": "Low", "is_current": False},
                           {"value": "high", "label": "High", "is_current": True}]
                assert (await adapter.send_choice_picker(conv, "Reasoning effort", choices, "s1", on_choice)).success
                c = await card("choice")
                assert [(o["label"], o["current"]) for o in c["body"]["options"]] == [("Low", False), ("High", True)]
                assert (await answer(c["id"], "7")).status_code == 400
                assert (await answer(c["id"], "0")).status_code == 200
                assert picked == [("choice", conv, "low")]
                assert (await last_text())["body"]["text"] == "Reasoning effort set to low."
                assert (await card("choice"))["body"] == {**c["body"], "state": "answered", "answer": "Low"}
                assert (await answer(c["id"], "1")).status_code == 409
                # /model: every model grouped by provider, the current one marked.
                providers = [{"slug": "openrouter", "name": "OpenRouter", "models": ["openai/gpt-x", "acme/m1"]},
                             {"slug": "local", "name": "Local", "models": ["qwen-9b"]}]
                assert (await adapter.send_model_picker(conv, providers, "acme/m1", "openrouter", "s1", on_model)).success
                m = await card("model")
                assert [(o["group"], o["label"], o["current"]) for o in m["body"]["options"]] == [
                    ("OpenRouter", "gpt-x", False), ("OpenRouter", "m1", True), ("Local", "qwen-9b", False)]
                assert (await answer(m["id"], "2")).status_code == 200
                assert picked[-1] == ("model", conv, "qwen-9b", "local")
                assert (await last_text())["body"]["text"] == "Switched to qwen-9b."
                assert not (await adapter.send_model_picker(conv, [], "", "", "s1", on_model)).success  # text list
                # A slash confirmation: the tap reaches Hermes as the user's typed /approve.
                assert (await adapter.send_slash_confirm(conv, "Reload MCP?", "Reload all MCP servers?", "s1", "9")).success
                k = await card("confirm")
                assert [o["value"] for o in k["body"]["options"]] == ["once", "always", "cancel"]
                assert (await answer(k["id"], "once")).status_code == 200
                await _wait_for(lambda: any(e.text == "/approve" for e in received))
                assert (await card("confirm"))["body"]["answer"] == "Approve once"
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_profiles_share_one_listener(env, monkeypatch, capsys, tmp_path):
    """Two profiles on one port: one pairing and one set of keys, separate conversations."""
    registry, manager, _ = env
    main_events: list = []
    main = _adapter(registry, monkeypatch, main_events)  # built while HERMES_HOME is the main home
    factory = registry.get("sealish").adapter_factory
    work_home = Path(os.environ["HERMES_HOME"]) / "profiles" / "work"
    work_home.mkdir(parents=True)
    monkeypatch.setenv("HERMES_HOME", str(work_home))
    monkeypatch.setenv("SEALISH_NAME", "Work")
    work_events: list = []
    from gateway.config import PlatformConfig
    work = factory(PlatformConfig(enabled=True, extra={"port": "0"}))  # built in the work profile's home

    async def capture_work(event):
        """Stand-in for the gateway's message handling in the work profile."""
        work_events.append(event)

    monkeypatch.setattr(work, "handle_message", capture_work)
    monkeypatch.setenv("HERMES_HOME", str(work_home.parent.parent))
    text = _pair_code(manager, capsys)  # one code for the whole Hermes

    async def flow():
        assert await main.connect()
        assert await work.connect()
        try:
            assert main.port == work.port  # one listener
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{main.port}", timeout=10, verify=False) as http:
                app = await _paired(http, main, text)
                assert [p["name"] for p in (await http.get("/v1/profiles")).json()["profiles"]] == ["Test Hermes", "Work"]
                conv = uuid.uuid4().hex
                for profile, body in (("default", "to main"), ("work", "to work")):
                    assert (await app.send(profile, conv, body)).status_code == 200
                await _wait_for(lambda: main_events and work_events)
                assert [e.text for e in main_events] == ["to main"] and [e.text for e in work_events] == ["to work"]
                # Each profile only sees its own conversation history.
                work_sync = (await app.sync("work"))["events"]
                texts = [e["data"]["body"].get("text") for e in work_sync if e["kind"] == "message"]
                assert texts == ["to work"]
                assert (await http.get("/v1/p/nobody/sync")).status_code == 404
                # A profile that stops leaves the listener running for the others.
                await work.disconnect()
                assert [p["id"] for p in (await http.get("/v1/profiles")).json()["profiles"]] == ["default"]
                assert (await http.get("/v1/p/work/commands")).status_code == 404
                assert (await http.get("/v1/p/default/commands")).status_code == 200
        finally:
            await work.disconnect()
            port = main.port
            await main.disconnect()
        # No profile left: nothing listens any more.
        with pytest.raises(httpx.ConnectError):
            httpx.get(f"https://127.0.0.1:{port}/v1/health", timeout=2, verify=False)

    asyncio.run(flow())


def test_renaming_and_removing_a_profile_from_the_app(env, monkeypatch, capsys, tmp_path):
    """An app renames a profile and removes one: every device sees it, the settings are saved, the last one stays."""
    registry, manager, _ = env
    main = _adapter(registry, monkeypatch, [])
    factory = registry.get("sealish").adapter_factory
    work_home = Path(os.environ["HERMES_HOME"]) / "profiles" / "work"
    work_home.mkdir(parents=True)
    monkeypatch.setenv("HERMES_HOME", str(work_home))
    monkeypatch.setenv("SEALISH_NAME", "Work")
    from gateway.config import PlatformConfig
    work = factory(PlatformConfig(enabled=True, extra={"port": "0"}))  # built in the work profile's home
    monkeypatch.setenv("HERMES_HOME", str(work_home.parent.parent))
    saved: list = []  # settings written to a profile's .env, in order
    import hermes_cli.gateway_setup_wizard as wizard
    monkeypatch.setattr(wizard, "save_env_values", lambda **v: saved.append(v))
    text = _pair_code(manager, capsys)

    async def flow():
        assert await main.connect()
        assert await work.connect()
        try:
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{main.port}", timeout=10, verify=False) as http:
                app = await _paired(http, main, text)
                other = await _paired(http, main, _pair_code(manager, capsys), "second phone")

                async def names(device) -> list:
                    """Profile names as a device lists them."""
                    return [p["name"] for p in (await device.http.get("/v1/profiles")).json()["profiles"]]

                r = await app.rename_profile("work", "  Office  ")
                assert r.status_code == 200 and r.json() == {"profile": {"id": "work", "name": "Office", "voice": False}}
                assert saved == [{"SEALISH_NAME": "Office"}]
                assert await names(other) == ["Test Hermes", "Office"]  # the other phone sees it
                # Also refused: what Hermes's .env reading would take as a variable, a quote, a comment or an
                # assignment (the name is saved there), e.g. a name that reads another setting of the profile.
                for bad in ("", "   ", "x" * 41, "two\nlines", 7, "${HOME}", "$OPENAI_API_KEY", "a`b", "a\\b",
                            'say "hi"', "it's", "a #b", "A=B"):
                    r = await http.patch("/v1/p/work", json={"name": bad})
                    assert r.status_code == 400 and r.json()["error"]["code"] == "bad_name", bad
                assert "without any of $ `" in r.json()["error"]["message"]
                assert (await app.rename_profile("nobody", "X")).status_code == 404
                assert await names(app) == ["Test Hermes", "Office"] and len(saved) == 1
                # Removing: gone for every device at once, saved for the next start, chats left in place.
                conv = uuid.uuid4().hex
                assert (await app.send("work", conv, "kept")).status_code == 200
                r = await app.remove_profile("work")
                assert r.status_code == 200 and r.json() == {"removed": "work"}
                assert saved[-1] == {"SEALISH_ENABLED": "false"}
                assert await names(other) == ["Test Hermes"]
                assert (await http.get("/v1/p/work/commands")).status_code == 404
                assert (work_home / "plugin-data" / "sealish").exists() or any(work_home.rglob("chats.db"))
                # The last profile cannot be removed from an app (apps would lose the listener).
                r = await app.remove_profile("default")
                assert r.status_code == 409 and r.json()["error"]["code"] == "last_profile"
                assert await names(app) == ["Test Hermes"] and saved[-1] == {"SEALISH_ENABLED": "false"} and len(saved) == 2
        finally:
            await work.disconnect()
            await main.disconnect()

    asyncio.run(flow())


def test_shared_settings_are_kept_unless_a_change_is_confirmed(env, monkeypatch, capsys):
    """The first setup sets the shared listener; later setups keep it unless a change is confirmed."""
    _, manager, tmp_path = env
    from importlib import import_module
    store = import_module(manager._cli_commands["sealish"]["handler_fn"].__module__.rsplit(".", 1)[0] + ".store")
    assert store.load_shared_config() == {"host": "127.0.0.1", "port": 8790, "app_address": "",
                                         "tls_proxy": False, "allow_ecc_only_phones": True}  # from the fixture
    answers: list = []
    monkeypatch.setattr("builtins.input", lambda q: answers.append(q) or "n")
    _cli(manager, sealish_cmd="setup", port=8800, host=None, name="", yes=False, app_address=None)
    assert store.load_shared_config()["port"] == 8790 and "8800" in answers[0]  # asked, declined, kept
    monkeypatch.setattr("builtins.input", lambda q: "y")
    _cli(manager, sealish_cmd="setup", port=8800, host=None, name="", yes=False, app_address=None)
    assert store.load_shared_config()["port"] == 8800  # confirmed
    # No change asked: no question; the app address is saved without one and goes into the pairing text.
    _cli(manager, sealish_cmd="setup", port=None, host=None, name="", yes=False, app_address="192.168.1.30:8790")
    assert store.load_shared_config() == {"host": "127.0.0.1", "port": 8800, "app_address": "192.168.1.30:8790",
                                         "tls_proxy": False, "allow_ecc_only_phones": True}
    _cli(manager, sealish_cmd="status")
    out = capsys.readouterr().out
    assert "127.0.0.1:8800" in out and "192.168.1.30:8790" in out
    text = _pair_code(manager, capsys)
    crypto = import_module(manager._cli_commands["sealish"]["handler_fn"].__module__.rsplit(".", 1)[0] + ".crypto")
    assert App(None, crypto).parse(text)["a"] == "192.168.1.30:8790"


def test_deleting_a_conversation(env, monkeypatch, capsys):
    """A deleted chat disappears from lists and full resyncs, its files go, late replies and new sends are refused."""
    registry, manager, tmp_path = env
    received: list = []
    adapter = _adapter(registry, monkeypatch, received)
    text = _pair_code(manager, capsys)

    async def flow():
        assert await adapter.connect()
        try:
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10, verify=False) as http:
                app = await _paired(http, adapter, text)
                keep, drop = uuid.uuid4().hex, uuid.uuid4().hex
                for conv in (keep, drop):
                    await app.send("default", conv, f"hi {conv[:4]}")
                png = tmp_path / "x.png"
                png.write_bytes(_png())
                await adapter.send_image_file(drop, str(png))
                files = list((adapter._data / "blobs").iterdir())
                assert len(files) == 1
                # Hermes's own sessions for the chat (one for it, one for the kept chat), as the gateway would store them.
                from persistence_assembly import open_persistence, profile_scope
                from persistence.conversation.sessions import NewSession
                store = open_persistence(profile_scope())
                try:
                    for sid, chat in (("sess-drop", drop), ("sess-drop-old", drop), ("sess-keep", keep)):
                        store.sessions.create(NewSession(session_id=sid, source="sealish", chat_id=chat, chat_type="dm",
                                                         origin={"platform": "sealish", "chat_id": chat, "chat_type": "dm"}))
                finally:
                    store.close()
                gone_id = uuid.uuid4().hex  # a message of the chat that will be deleted
                assert (await app.send("default", drop, "to be deleted", mid=gone_id)).status_code == 200

                def on_disk() -> bytes:
                    """The bytes of the profile database and its write-ahead log."""
                    return b"".join(p.read_bytes() for p in adapter._data.glob("chats.db*"))

                assert gone_id.encode() in on_disk()
                r = await http.delete(f"/v1/p/default/conversations/{drop}")
                assert r.status_code == 200 and r.json()["agent_session"] == "deleted"
                # The deleted rows are overwritten, not only marked as free: the message's id is nowhere in the files.
                assert gone_id.encode() not in on_disk()
                store = open_persistence(profile_scope())
                try:
                    assert store.sessions.get("sess-drop") is None  # Hermes's history of the deleted chat is gone,
                    assert store.sessions.get("sess-drop-old") is None  # including an older session of the same chat
                    assert store.sessions.get("sess-keep") is not None  # other chats untouched
                finally:
                    store.close()
                assert not files[0].exists()
                assert [c["id"] for c in await app.conversations("default")] == [keep]
                events = (await http.get("/v1/p/default/sync", params={"cursor": 0})).json()["events"]
                assert not any(drop in str(e["data"]) and e["kind"] != "conversation_deleted" for e in events)
                assert any(e["kind"] == "conversation_deleted" and e["data"]["id"] == drop for e in events)
                assert (await adapter.send(drop, "late reply")).success  # accepted, but dropped
                assert [c["id"] for c in await app.conversations("default")] == [keep]
                assert (await app.send("default", drop, "again")).status_code == 410
                assert (await http.delete(f"/v1/p/default/conversations/{drop}")).status_code == 404
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_home_chat_for_cron_and_hermes_send(env, monkeypatch, capsys):
    """`hermes sealish home on` gives Hermes a home chat: cron in the gateway (live adapter) and `hermes send` from
    another process (standalone sender, picked up by a waiting sync) arrive in "Hermes updates", which comes back
    after the user deletes it."""
    registry, manager, tmp_path = env
    import hermes_cli.gateway_setup_wizard as wizard
    saved: dict = {}
    monkeypatch.setattr(wizard, "save_env_values", lambda **v: saved.update(v))
    _cli(manager, sealish_cmd="status")
    assert "Home chat:        off" in capsys.readouterr().out
    _cli(manager, sealish_cmd="home", state="on", name=None)
    home = saved["SEALISH_HOME_CHANNEL"]
    assert len(home) == 32
    monkeypatch.setenv("SEALISH_HOME_CHANNEL", home)  # what the profile's .env now holds
    _cli(manager, sealish_cmd="home", state="on", name=None)
    assert saved["SEALISH_HOME_CHANNEL"] == home  # turning it on again keeps the same chat
    _cli(manager, sealish_cmd="status")
    assert 'Home chat:        on, "Hermes updates"' in capsys.readouterr().out
    # Hermes now accepts `deliver: sealish` and resolves it to the home chat.
    from cron.scheduler_delivery import _get_home_target_chat_id, _is_known_delivery_platform
    assert _is_known_delivery_platform("sealish") and _get_home_target_chat_id("sealish") == home
    received: list = []
    adapter = _adapter(registry, monkeypatch, received)
    text = _pair_code(manager, capsys)
    png = tmp_path / "chart.png"
    png.write_bytes(_png())

    async def flow():
        assert await adapter.connect()
        try:
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10, verify=False) as http:
                app = await _paired(http, adapter, text)
                # Cron inside the gateway: the live adapter creates the home chat with its title.
                assert (await adapter.send(home, "Daily report")).success
                assert [(c["id"], c["title"]) for c in await app.conversations("default")] == [(home, "Hermes updates")]
                # `hermes send --to sealish` from another process: Hermes finds no live adapter there and uses the
                # standalone sender, which writes to the store; a waiting sync picks it up without a notify.
                cursor = (await app.sync("default"))["cursor"]
                started = time.monotonic()
                waiting = asyncio.create_task(app.sync("default", cursor, wait=10))
                await asyncio.sleep(0.2)
                from gateway.outbound.send import send_message_tool
                result = json.loads(await asyncio.to_thread(
                    send_message_tool, {"action": "send", "target": "sealish", "message": "From hermes send"}))
                assert result.get("success"), result
                events = (await waiting)["events"]
                assert time.monotonic() - started < 5
                assert [e["data"]["body"]["text"] for e in events if e["kind"] == "message"] == ["From hermes send"]
                # Files through the standalone sender too (e.g. a chart a cron job made).
                send = registry.get("sealish").standalone_sender_fn
                sent = await send(None, home, "", media_files=[(str(png), False)])
                assert sent["success"]
                last = [e for e in (await app.sync("default"))["events"] if e["kind"] == "message"][-1]["data"]
                assert last["type"] == "file" and last["body"]["name"] == "chart.png"
                # The user deletes the home chat: the next report brings it back, empty, with its title.
                assert (await http.delete(f"/v1/p/default/conversations/{home}")).status_code == 200
                assert (await adapter.send(home, "Next report")).success
                assert [(c["id"], c["title"]) for c in await app.conversations("default")] == [(home, "Hermes updates")]
                # Other deleted chats still take no messages.
                other = uuid.uuid4().hex
                await app.send("default", other, "hi")
                assert (await http.delete(f"/v1/p/default/conversations/{other}")).status_code == 200
                assert (await registry.get("sealish").standalone_sender_fn(None, other, "late"))["success"]
                assert other not in [c["id"] for c in await app.conversations("default")]
        finally:
            await adapter.disconnect()

    asyncio.run(flow())
    # `/sethome` in another chat saves it in config.yaml too; `home off` clears both, so cron stops for real.
    from gateway.config import HomeChannel, Platform, persist_home_channel
    other = uuid.uuid4().hex
    persist_home_channel(HomeChannel(platform=Platform("sealish"), chat_id=other, name="Sealish"))
    monkeypatch.delenv("SEALISH_HOME_CHANNEL")
    assert cli_home_on(manager)
    _cli(manager, sealish_cmd="home", state="off", name=None)
    assert saved["SEALISH_HOME_CHANNEL"] == "" and not cli_home_on(manager)
    _cli(manager, sealish_cmd="status")
    assert "Home chat:        off" in capsys.readouterr().out
    assert _get_home_target_chat_id("sealish") == ""


def cli_home_on(manager) -> bool:
    """The plugin's own `home_on()` (the copy Hermes loaded)."""
    from importlib import import_module
    package = manager._cli_commands["sealish"]["handler_fn"].__module__.rsplit(".", 1)[0]
    return import_module(f"{package}.cli").home_on()


def test_profile_from_another_plugin_copy(env, monkeypatch, capsys, tmp_path):
    """Each profile loads its own copy of the plugin; the shared listener must serve a profile from another copy."""
    import importlib.util
    import shutil
    import sys
    registry, manager, _ = env
    main = _adapter(registry, monkeypatch, [])
    text = _pair_code(manager, capsys)
    copy_dir = tmp_path / "sealish_copy2"  # what Hermes does per profile: same files, another module name
    shutil.copytree(PLUGIN_DIR, copy_dir, ignore=shutil.ignore_patterns("tests", "tools", "docs", "__pycache__", ".git"))
    spec = importlib.util.spec_from_file_location("sealish_copy2", copy_dir / "__init__.py",
                                                  submodule_search_locations=[str(copy_dir)])
    module = importlib.util.module_from_spec(spec)
    sys.modules["sealish_copy2"] = module
    spec.loader.exec_module(module)
    other = importlib.import_module("sealish_copy2.server")
    other_keys = importlib.import_module("sealish_copy2.store").devices_store()  # same deployment keys, other copy
    other_module = importlib.import_module("sealish_copy2.store")
    other_store = other_module.Store(tmp_path / "other.db", keyring=other_keys.keyring)

    async def no_op(*_args):
        """Stand-in callback."""
        return True

    api = other.ProfileApi("work", other_store, "Work", no_op, lambda: [], no_op, no_op)

    async def flow():
        assert await main.connect()
        try:
            main._hub.add(api)  # a profile served by a different copy of the code
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{main.port}", timeout=10, verify=False) as http:
                app = await _paired(http, main, text)
                r = await http.get("/v1/p/work/commands")
                assert r.status_code == 200, r.text
                assert (await app.send("work", uuid.uuid4().hex, "hello other copy")).status_code == 200
        finally:
            main._hub.remove(api)
            await main.disconnect()
            other_store.close()
            other_keys.close()
            sys.modules.pop("sealish_copy2", None)

    asyncio.run(flow())


def test_files_from_the_app(env, monkeypatch, capsys):
    """An app uploads an encrypted file, sends it with a caption, Hermes gets it decrypted; it downloads again."""
    registry, manager, tmp_path = env
    received: list = []
    adapter = _adapter(registry, monkeypatch, received)
    text = _pair_code(manager, capsys)
    server_module = sys.modules[type(adapter).__module__.rsplit(".", 1)[0] + ".server"]
    monkeypatch.setattr(server_module, "MAX_BLOB_BYTES", 200_000)  # small limit for the "too big" check

    async def flow():
        assert await adapter.connect()
        try:
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10, verify=False) as http:
                app = await _paired(http, adapter, text)
                conv = uuid.uuid4().hex
                png = _png()
                up, file_id, key = await app.upload("default", conv, png)
                assert up.status_code == 200, up.text
                sent = await app.send_file("default", conv, file_id, key, "../chart ü.png", "image/png", len(png),
                                           caption="look")
                assert sent.status_code == 200 and sent.json()["message"]["type"] == "file"
                stored = app.open_message(sent.json()["message"])["body"]
                assert stored["name"] == "chart ü.png"  # folder tricks removed
                await _wait_for(lambda: received)
                event = received[0]
                assert event.text == "look" and event.media_types == ["image/png"]
                assert Path(event.media_urls[0]).read_bytes() == png and event.message_type.name == "PHOTO"
                assert await app.download("default", file_id, key) == png  # download again

                # A large file arrives whole (it comes in many network chunks and many 64 KB crypto chunks).
                big_bytes = os.urandom(3 * 1024 * 1024 + 123)
                monkeypatch.setattr(server_module, "MAX_BLOB_BYTES", 5 * 1024 * 1024)
                up_big, big_id, big_key = await app.upload("default", conv, big_bytes)
                assert up_big.status_code == 200, up_big.text
                assert await app.download("default", big_id, big_key) == big_bytes
                monkeypatch.setattr(server_module, "MAX_BLOB_BYTES", 200_000)

                # A voice note arrives as VOICE.
                ogg = b"OggS" + b"\0" * 100
                _, ogg_id, ogg_key = await app.upload("default", conv, ogg)
                await app.send_file("default", conv, ogg_id, ogg_key, "note.ogg", "audio/ogg", len(ogg), voice=True)
                await _wait_for(lambda: len(received) > 1)
                assert received[1].message_type.name == "VOICE"

                # A file whose key is wrong does not reach Hermes.
                _, bad_id, _ = await app.upload("default", conv, b"secret")
                await app.send_file("default", conv, bad_id, os.urandom(32), "x.txt", "text/plain", 6)
                await asyncio.sleep(0.3)
                assert len(received) == 2

                # Refusals: too big, unknown file, file of another conversation, reused file id.
                # Too big is refused before the body is read, so before the signature is checked: not signed.
                with pytest.raises(app.c.CryptoError, match="HTTP 413"):
                    await http.post("/v1/p/default/files", params={"conversation_id": conv, "id": uuid.uuid4().hex},
                                    content=b"x" * 200_001)
                assert (await app.send_file("default", conv, "nope-nope", key, "x", "x", 1)).status_code == 400
                assert (await app.send_file("default", uuid.uuid4().hex, file_id, key, "x", "x", 1)).status_code == 400
                again = await http.post("/v1/p/default/files", params={"conversation_id": conv, "id": file_id},
                                        content=b"y" * 100)
                assert again.status_code == 409
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_voice_message_becomes_the_users_text(env, monkeypatch, capsys):
    """Hermes's echo of what it heard (🎙️ "…") turns the user's voice message into a message of type transcript
    with the same id; the recording is deleted on Sealish; the chat is named after the words. An echo with no voice
    message waiting, and any other text, stay messages from Hermes."""
    registry, manager, _ = env
    received: list = []
    adapter = _adapter(registry, monkeypatch, received)
    text = _pair_code(manager, capsys)

    async def flow():
        assert await adapter.connect()
        try:
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10, verify=False) as http:
                app = await _paired(http, adapter, text)
                conv, ogg = uuid.uuid4().hex, b"OggS" + b"\0" * 100

                async def voice(name: str) -> tuple[str, str, bytes]:
                    """Send one voice message; returns (message id, file id, file key) once Hermes has it."""
                    count = len(received)
                    _, file_id, key = await app.upload("default", conv, ogg)
                    sent = await app.send_file("default", conv, file_id, key, name, "audio/ogg", len(ogg), voice=True)
                    assert sent.status_code == 200 and sent.json()["message"]["type"] == "file"
                    await _wait_for(lambda: len(received) > count)
                    return sent.json()["message"]["id"], file_id, key

                first, first_file, first_key = await voice("voice-1.ogg")
                second, second_file, second_key = await voice("voice-2.ogg")
                assert (await app.conversations("default"))[0]["title"] == "voice-1.ogg"
                blobs = adapter._store.files_dir
                assert (blobs / first_file).exists() and (blobs / second_file).exists()

                # Another message from Hermes may come first; the echo goes to the voice message waiting longest.
                assert (await adapter.send(conv, "A hint from Hermes")).success
                echo = await adapter.send(conv, '\U0001F399\uFE0F "What is the weather\nin Sealish?"')
                assert echo.success and echo.message_id == first
                events = (await app.sync("default"))["events"]
                versions = [e["data"] for e in events if e["kind"] == "message" and e["data"]["id"] == first]
                assert [v["type"] for v in versions] == ["file", "transcript"]  # the same id, sent again
                assert versions[1]["sender"] == "user" and versions[1]["created"] == versions[0]["created"]
                assert versions[1]["body"] == {"text": "What is the weather\nin Sealish?"}
                page = (await http.get(f"/v1/p/default/conversations/{conv}/messages")).json()["messages"]
                assert {m["id"]: m["type"] for m in page}[first] == "transcript"
                assert not any(e["kind"] == "message" and e["data"]["sender"] == "agent"
                               and "weather" in str(e["data"]["body"]) for e in events)  # no message from Hermes
                assert (await app.conversations("default"))[0]["title"] == "What is the weather in Sealish?"

                # The recording is gone on Sealish; the second one is still there.
                assert not (blobs / first_file).exists() and adapter._store.file(first_file) is None
                assert (await http.get(f"/v1/p/default/files/{first_file}")).status_code == 404
                assert await app.download("default", second_file, second_key) == ogg

                # The next echo (here in the form one language uses) goes to the second voice message.
                assert (await adapter.send(conv, "\U0001F399\uFE0F \u00ABSecond\u00BB")).message_id == second
                assert not (blobs / second_file).exists()
                assert (await app.conversations("default"))[0]["title"] == "What is the weather in Sealish?"  # kept

                # No voice message is waiting: the same form is an ordinary message from Hermes, like any text.
                plain = await adapter.send(conv, '\U0001F399\uFE0F "not a transcript"')
                assert plain.success and plain.message_id not in (first, second)
                events = (await app.sync("default"))["events"]
                texts = [e["data"]["body"]["text"] for e in events if e["kind"] == "message"
                         and e["data"]["sender"] == "agent" and e["data"]["type"] == "text"]
                assert texts == ["A hint from Hermes", '\U0001F399\uFE0F "not a transcript"']

                # A voice message that got no echo in time stays a recording; the echo goes to a newer one.
                stale, stale_file, _ = await voice("voice-3.ogg")
                adapter._voice_waiting[conv] = [(stale, time.monotonic() - 10_000)]
                fresh, _, _ = await voice("voice-4.ogg")
                assert (await adapter.send(conv, '\U0001F399\uFE0F "fresh"')).message_id == fresh
                assert (blobs / stale_file).exists()
                types = {m["id"]: m["type"] for m in
                         (await http.get(f"/v1/p/default/conversations/{conv}/messages")).json()["messages"]}
                assert types[stale] == "file" and types[fresh] == "transcript"
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_renaming_a_conversation(env, monkeypatch, capsys):
    """A conversation can be renamed with an encrypted title; the new title reaches lists and sync."""
    registry, manager, _ = env
    adapter = _adapter(registry, monkeypatch, [])
    text = _pair_code(manager, capsys)

    async def flow():
        assert await adapter.connect()
        try:
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10, verify=False) as http:
                app = await _paired(http, adapter, text)
                conv = uuid.uuid4().hex
                await app.send("default", conv, "first message")
                r = await app.rename("default", conv, "  Home  ")
                assert r.status_code == 200 and app.open_conversation(r.json()["conversation"])["title"] == "Home"
                titles = {c["id"]: c["title"] for c in await app.conversations("default")}
                assert titles[conv] == "Home"
                events = (await app.sync("default"))["events"]
                last = [e["data"] for e in events if e["kind"] == "conversation" and e["data"]["id"] == conv][-1]
                assert last["title"] == "Home"
                assert (await app.rename("default", conv, " ")).status_code == 400
                # 60 characters are taken (spaces around and doubled ones are not counted); 61 are refused.
                assert (await app.rename("default", conv, "  " + "a  b " + "x" * 56 + " ")).status_code == 200
                long = await app.rename("default", conv, "x" * 61)
                assert long.status_code == 400 and long.json()["error"]["code"] == "bad_title"
                assert {c["id"]: c["title"] for c in await app.conversations("default")}[conv] == "a b " + "x" * 56
                assert (await app.rename("default", conv, "Home")).status_code == 200
                assert (await app.rename("default", uuid.uuid4().hex, "x")).status_code == 404
                # A title sealed for another conversation does not fit this one.
                other = uuid.uuid4().hex
                env_other = _crypto(adapter).seal_envelope(app.current, app.keks[app.current], b"Hijack",
                                                           lambda k: _crypto(adapter).title_aad(other, k))
                hijack = await http.patch(f"/v1/p/default/conversations/{conv}", json={"title": env_other})
                assert hijack.status_code == 400
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_requests_are_signed_both_ways(env, monkeypatch, capsys):
    """Only calls signed by a paired device pass; replays, changes and stale clocks are refused; answers are signed."""
    registry, manager, tmp_path = env
    adapter = _adapter(registry, monkeypatch, [])
    text = _pair_code(manager, capsys)

    async def flow():
        assert await adapter.connect()
        base = f"https://127.0.0.1:{adapter.port}"
        try:
            async with httpx.AsyncClient(base_url=base, timeout=10, verify=False) as http, \
                    httpx.AsyncClient(base_url=base, timeout=10, verify=False) as raw:
                app = await _paired(http, adapter, text)
                c = app.c
                assert (await http.get("/v1/profiles")).status_code == 200  # Signer signs and verifies

                def headers(method, path, body=b"", timestamp=None, nonce=None, device=None):
                    """Signature headers as an app makes them (optionally with a chosen time, nonce or device)."""
                    timestamp = timestamp or str(int(time.time()))
                    nonce = nonce or c.b64e(os.urandom(16))
                    signed = c.request_string(method, path, timestamp, nonce, body)
                    return {"X-SSMP-Protocol": "1", "X-SSMP-Device": device or app.device_id,
                            "X-SSMP-Time": timestamp, "X-SSMP-Nonce": nonce,
                            "X-SSMP-Signature": c.ecdsa_sign(app.sign_key, signed),
                            "X-SSMP-Mac": c.mac(app.request_key, signed)}

                def answer_ok(r, h):
                    """True when the answer carries Sealish's signature and this device's MAC for this request."""
                    answer = c.response_string(h["X-SSMP-Nonce"], r.status_code, r.content)
                    return (c.ecdsa_ok(app.server_key, answer, r.headers.get("X-SSMP-Signature", ""))
                            and c.mac_ok(app.request_key, answer, r.headers.get("X-SSMP-Mac", ""), False))

                h = headers("GET", "/v1/profiles")
                first = await raw.get("/v1/profiles", headers=h)
                assert first.status_code == 200 and answer_ok(first, h)
                # A forged or altered answer does not verify.
                assert not c.ecdsa_ok(app.server_key, c.response_string(h["X-SSMP-Nonce"], 200, b"{}"),
                                          first.headers["X-SSMP-Signature"])
                # The same signed request again: a replay.
                again = await raw.get("/v1/profiles", headers=h)
                assert again.status_code == 401 and again.json()["error"]["code"] == "replayed" and answer_ok(again, h)
                # A changed body or path: the MAC (checked first) no longer matches.
                path = "/v1/p/default/cards/" + "x" * 12 + "/answer"
                h = headers("POST", path, b'{"value":"yes"}')
                changed = await raw.post(path, content=b'{"value":"no"}', headers=h)
                assert changed.status_code == 401 and changed.json()["error"]["code"] == "bad_mac"
                # Not signed: this caller did not show the device's keys, so Sealish signs nothing for its nonce.
                assert "X-SSMP-Signature" not in changed.headers and "X-SSMP-Mac" not in changed.headers
                h = headers("GET", "/v1/p/default/commands")
                moved = await raw.get("/v1/profiles", headers=h)
                assert moved.json()["error"]["code"] == "bad_mac"
                # With the right MAC for the call that is sent, a signature made for another call is refused.
                right = headers("GET", "/v1/profiles", timestamp=h["X-SSMP-Time"], nonce=h["X-SSMP-Nonce"])
                moved = await raw.get("/v1/profiles", headers={**h, "X-SSMP-Mac": right["X-SSMP-Mac"]})
                assert moved.json()["error"]["code"] == "bad_signature" and "X-SSMP-Mac" not in moved.headers
                # Without the MAC, although the signature is valid: refused, and nothing is signed.
                h = headers("GET", "/v1/profiles")
                del h["X-SSMP-Mac"]
                missing = await raw.get("/v1/profiles", headers=h)
                assert missing.status_code == 401 and missing.json()["error"]["code"] == "mac_required"
                assert "X-SSMP-Signature" not in missing.headers and "X-SSMP-Mac" not in missing.headers
                # A MAC that is not this call's under this device's key. The last three are made by someone who
                # can sign as the device but does not have its request key.
                other = headers("GET", "/v1/health")["X-SSMP-Mac"]
                for name, forged in (("not base64url", "not a mac!"), ("random", c.b64e(os.urandom(32))),
                                     ("another call's", other), ("cut short", other[:20]),
                                     ("the HMAC-SHA384 form", None), ("another key", None), ("an empty key", None)):
                    h = headers("GET", "/v1/profiles")
                    signed = c.request_string("GET", "/v1/profiles", h["X-SSMP-Time"], h["X-SSMP-Nonce"], b"")
                    forged = forged or {"the HMAC-SHA384 form": c.pq_mac(app.request_key, signed),
                                        "another key": c.mac(os.urandom(32), signed), "an empty key": c.mac(b"", signed)}[name]
                    r = await raw.get("/v1/profiles", headers={**h, "X-SSMP-Mac": forged})
                    assert r.status_code == 401 and r.json()["error"]["code"] == "bad_mac", name
                    assert "X-SSMP-Signature" not in r.headers and "X-SSMP-Mac" not in r.headers
                # A refused MAC used no nonce up, and the answer's MAC is this device's alone.
                h = headers("GET", "/v1/profiles")
                good = await raw.get("/v1/profiles", headers=h)
                assert good.status_code == 200 and answer_ok(good, h)
                answer = c.response_string(h["X-SSMP-Nonce"], 200, good.content)
                assert not c.mac_ok(os.urandom(32), answer, good.headers["X-SSMP-Mac"], False)
                assert good.headers["X-SSMP-Mac"] != h["X-SSMP-Mac"]  # an answer's MAC is not its request's
                # The device secret is kept sealed, the request key is not kept at all, and a device without a
                # device secret (paired before device secrets) is refused.
                store = adapter._hub.devices
                kept = store._db.execute("SELECT device_secret FROM devices WHERE id = ?", (app.device_id,)).fetchone()[0]
                assert store.device(app.device_id)["device_secret"] == app.device_secret
                assert app.device_secret not in bytes(kept) and len(app.device_secret) == 32
                assert "request_key" not in store.device(app.device_id)
                assert app.request_key == c.request_key(app.device_secret, b"", app.device_id)
                store._db.execute("UPDATE devices SET device_secret = NULL WHERE id = ?", (app.device_id,))
                h = headers("GET", "/v1/profiles")
                bare = await raw.get("/v1/profiles", headers=h)
                assert bare.status_code == 401 and bare.json()["error"]["code"] == "unauthorized"
                assert "X-SSMP-Signature" not in bare.headers
                store.set_device_secret(app.device_id, app.device_secret)
                assert (await http.get("/v1/profiles")).status_code == 200
                # A clock more than 5 minutes off: refused, with Sealish's time so the app can adjust.
                h = headers("GET", "/v1/profiles", timestamp=str(int(time.time()) - 1000))
                stale = await raw.get("/v1/profiles", headers=h)
                assert stale.status_code == 401 and stale.json()["error"]["code"] == "bad_time" and answer_ok(stale, h)
                assert abs(stale.json()["server_time"] - time.time()) < 5
                app.clock_offset = -1000
                assert (await http.get("/v1/profiles")).status_code == 401
                app.clock_offset = 0
                # Signed with any other key (e.g. copied app data without the hardware key): refused.
                real, app.sign_key = app.sign_key, ec.generate_private_key(ec.SECP256R1())
                h = headers("GET", "/v1/profiles")
                assert (await raw.get("/v1/profiles", headers=h)).json()["error"]["code"] == "bad_signature"
                app.sign_key = real
                # Unsigned, or signed for an unknown device.
                assert (await raw.get("/v1/profiles", headers={"X-SSMP-Protocol": "1"})).status_code == 401
                h = headers("GET", "/v1/profiles", device="unknown-device")
                unknown = await raw.get("/v1/profiles", headers=h)
                assert unknown.json()["error"]["code"] == "unauthorized" and "X-SSMP-Signature" not in unknown.headers
                # A stranger gets no signature for a nonce of its choice: not with a device id alone, not with a
                # protocol Sealish refuses, not with a signature made by another key.
                nonce = c.b64e(os.urandom(16))
                for extra in ({"X-SSMP-Device": app.device_id}, {"X-SSMP-Protocol": "0"},
                              {"X-SSMP-Protocol": "0", "X-SSMP-Device": app.device_id, "X-SSMP-Time": "1",
                               "X-SSMP-Signature": "AAAA"}):
                    for path in ("/v1/profiles", "/v1/health"):
                        r = await raw.get(path, headers={"X-SSMP-Protocol": "1", "X-SSMP-Nonce": nonce, **extra})
                        signed_health = path == "/v1/health" and "X-SSMP-Device" in extra
                        assert r.status_code in ((401, 426) if path != "/v1/health" or signed_health else (200,))
                        assert "X-SSMP-Signature" not in r.headers and "X-SSMP-Signature-PQ" not in r.headers
                # A nonce is base64url, 16-64 characters: one with the separator of the signed strings, a short
                # one and a long one are refused although the device's signature over them is valid.
                for odd in ("a|200|" + "A" * 20, "A" * 15, "A" * 65, "A" * 20 + "+/"):
                    h = headers("GET", "/v1/profiles", nonce=odd)
                    r = await raw.get("/v1/profiles", headers=h)
                    assert r.status_code == 401 and r.json()["error"]["code"] == "unauthorized", odd
                    assert "X-SSMP-Signature" not in r.headers
                # A paired phone with a refused protocol number: the refusal is signed, its signature was valid.
                h = {**headers("GET", "/v1/profiles"), "X-SSMP-Protocol": "0"}
                old = await raw.get("/v1/profiles", headers=h)
                assert old.status_code == 426 and old.json()["error"]["code"] == "app_outdated" and answer_ok(old, h)
                # Uploads and downloads go through the same signatures (the body included).
                conv = uuid.uuid4().hex
                assert (await app.send("default", conv, "hi")).status_code == 200
                r, file_id, key = await app.upload("default", conv, b"signed bytes")
                assert r.status_code == 200
                assert await app.download("default", file_id, key) == b"signed bytes"
                # A revoked device gets a signed refusal that names it. A sync that was already waiting ends
                # within seconds with the same refusal, not after its full wait and not with events.
                cursor = (await http.get("/v1/p/default/sync", params={"cursor": -1})).json()["cursor"]
                waiting = asyncio.create_task(http.get("/v1/p/default/sync", params={"cursor": cursor, "wait": 60}))
                await asyncio.sleep(0.3)
                started = time.monotonic()
                _cli(manager, sealish_cmd="revoke", device_id=app.device_id[:6])
                ended = await asyncio.wait_for(waiting, timeout=10)
                assert time.monotonic() - started < 8
                assert ended.status_code == 401 and ended.json()["error"] == {
                    "code": "unauthorized", "message": "This device was revoked; pair it again.",
                    "device": app.device_id}
                gone = await http.get("/v1/profiles")
                assert gone.status_code == 401 and gone.json()["error"]["code"] == "unauthorized"
                assert gone.json()["error"]["device"] == app.device_id
                # A revoked device's upload is refused before a large body is read (so without a signature); a
                # small one is read, its signature checked, and refused with the signed "revoked".
                with pytest.raises(c.CryptoError, match="HTTP 413"):
                    await app.upload("default", conv, b"x" * (300 * 1024))
                small, _, _ = await app.upload("default", conv, b"x" * 100)
                assert small.status_code == 401 and small.json()["error"]["device"] == app.device_id
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_old_devices_are_retired(tmp_path, env):
    """Devices paired before hardware-held keys are kept as revoked, and the KEK rotates."""
    import sqlite3
    store_mod = sys.modules[next(m for m in sys.modules if m.endswith("sealish.store"))]
    path = tmp_path / "old" / "deployment.db"
    path.parent.mkdir()
    _key_file(store_mod, path.parent)
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE devices (id TEXT PRIMARY KEY, name TEXT NOT NULL, created REAL NOT NULL, "
               "last_seen REAL, revoked INTEGER NOT NULL DEFAULT 0, device_key BLOB)")
    db.execute("INSERT INTO devices VALUES ('dev-1', 'Pixel', 1.0, NULL, 0, x'00')")
    db.commit()
    db.close()
    store = store_mod.Store(path, deployment=True)
    assert [(d["id"], d["revoked"]) for d in store.devices()] == [("dev-1", 1)]
    assert store.device("dev-1") is None  # cannot sign any call
    assert len(store.keyring.ids()) == 2  # the first KEK, then the rotation
    store.close()


def test_conversation_and_message_pages(env, monkeypatch, capsys):
    """Conversations by last activity and a chat's messages newest first, a page at a time (keyset paging)."""
    registry, manager, tmp_path = env
    adapter = _adapter(registry, monkeypatch, [])
    text = _pair_code(manager, capsys)

    async def flow():
        assert await adapter.connect()
        try:
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10, verify=False) as http:
                app = await _paired(http, adapter, text)
                older, newer = uuid.uuid4().hex, uuid.uuid4().hex
                ids = [uuid.uuid4().hex for _ in range(5)]
                for i, mid in enumerate(ids):
                    assert (await app.send("default", older, f"m{i}", mid=mid)).status_code == 200
                await asyncio.sleep(0.01)
                assert (await app.send("default", newer, "hello")).status_code == 200

                # Conversations: most recent activity first, one per page.
                first = (await http.get("/v1/p/default/conversations", params={"limit": 1})).json()
                assert [c["id"] for c in first["conversations"]] == [newer] and first["more"] is True
                second = (await http.get("/v1/p/default/conversations", params={"limit": 1, "before": newer})).json()
                assert [c["id"] for c in second["conversations"]] == [older] and second["more"] is False
                assert app.open_conversation(second["conversations"][0])["title"]  # titles stay sealed on the wire

                # Messages: newest first, pages continue from the oldest id the app has.
                pages, before = [], ""
                while True:
                    params = {"limit": 2, **({"before": before} if before else {})}
                    page = (await http.get(f"/v1/p/default/conversations/{older}/messages", params=params)).json()
                    pages.append([m["id"] for m in page["messages"]])
                    if not page["more"]:
                        break
                    before = page["messages"][-1]["id"]
                assert pages == [ids[4:2:-1], ids[2:0:-1], ids[0:1]]
                assert app.open_message(page["messages"][0])["body"]["text"] == "m0"

                # Refusals: unknown chat, bad limit, bad cursor.
                assert (await http.get(f"/v1/p/default/conversations/{uuid.uuid4().hex}/messages")).status_code == 404
                assert (await http.get("/v1/p/default/conversations", params={"limit": 0})).status_code == 400
                assert (await http.get("/v1/p/default/conversations", params={"before": "x"})).status_code == 400
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_openapi_spec_is_current_and_bound():
    """docs/openapi.json is generated from openapi.py, and every route's handler exists in the server."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("sealish_openapi_tool", PLUGIN_DIR / "tools" / "openapi.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    assert (PLUGIN_DIR / "docs" / "openapi.json").read_text() == tool.render(), "run: python tools/openapi.py"
    server = sys.modules[next(m for m in sys.modules if m.endswith("sealish.server"))]
    for route in server.ROUTES:
        owner = server.ProfileApi if route.path.startswith("/v1/p/") else server.Hub
        assert hasattr(owner, route.handler), f"{route.method} {route.path}: no handler {route.handler}"


def test_responses_match_the_openapi_schemas(env, monkeypatch, capsys):
    """Real responses validate against the schemas in docs/openapi.json (a contract test)."""
    jsonschema = pytest.importorskip("jsonschema")
    registry, manager, tmp_path = env
    adapter = _adapter(registry, monkeypatch, [])
    text = _pair_code(manager, capsys)
    doc = json.loads((PLUGIN_DIR / "docs" / "openapi.json").read_text())
    defs = json.loads(json.dumps(doc["components"]["schemas"]).replace("#/components/schemas/", "#/$defs/"))

    def check(name, value):
        """Validate one JSON value against a component schema."""
        jsonschema.Draft202012Validator({"$defs": defs, "$ref": f"#/$defs/{name}"}).validate(value)

    async def flow():
        assert await adapter.connect()
        try:
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10, verify=False) as http:
                check("Health", (await http.get("/v1/health")).json())
                bad = await http.post("/v1/pair", json={"epk": "x", "box": "y"}, headers={"X-SSMP-Protocol": "1"})
                check("Error", bad.json())
                app = await _paired(http, adapter, text)
                check("Profiles", (await http.get("/v1/profiles")).json())
                check("Keys", (await http.get("/v1/keys")).json())
                check("Commands", (await http.get("/v1/p/default/commands")).json())
                check("Notifications", (await http.delete("/v1/notifications")).json())
                conv = uuid.uuid4().hex
                check("MessageResponse", (await app.send("default", conv, "hi")).json())
                check("Sync", (await http.get("/v1/p/default/sync", params={"cursor": 0})).json())
                check("ConversationResponse", (await app.rename("default", conv, "Renamed")).json())
                check("ProfileResponse", (await app.rename_profile("default", "Renamed Hermes")).json())
                check("Error", (await app.remove_profile("default")).json())
                r, _, _ = await app.upload("default", conv, b"bytes")
                check("FileResponse", r.json())
                check("ConversationPage", (await http.get("/v1/p/default/conversations")).json())
                check("MessagePage", (await http.get(f"/v1/p/default/conversations/{conv}/messages")).json())
                check("Deleted", (await http.delete(f"/v1/p/default/conversations/{conv}")).json())
                check("Error", (await http.get("/v1/p/default/commands", headers={"X-SSMP-Protocol": "0"})).json())
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def _load_purge():
    """The plugin's purge.py on its own (standard library only)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("sealish_purge_test", PLUGIN_DIR / "purge.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _purge_home(tmp_path):
    """A Hermes root with Sealish data in the main home and two profiles, plus files purge must never touch."""
    root = tmp_path / "hermes"
    for home in (root, root / "profiles" / "work", root / "profiles" / "home"):
        (home / "plugin-data" / "sealish").mkdir(parents=True)
        (home / "plugin-data" / "sealish" / "chats.db").write_bytes(b"x")
        (home / "plugin-data" / "other-plugin").mkdir(parents=True)
        (home / "plugin-data" / "other-plugin" / "keep.json").write_text("{}")
        (home / ".env").write_text("SEALISH_ENABLED=false\nOTHER=1\n")
    (root / "state.db").write_bytes(b"hermes")
    return root


def test_purge_refuses_while_in_use_and_asks_twice(tmp_path, capsys):
    """purge refuses while Sealish is served or listening, changes nothing on a dry run or a wrong answer, and then
    deletes only Sealish's data folders."""
    purge = _load_purge()
    root = _purge_home(tmp_path)
    sealish_dirs = [root / "plugin-data" / "sealish", root / "profiles" / "work" / "plugin-data" / "sealish",
                  root / "profiles" / "home" / "plugin-data" / "sealish"]

    def answers(*replies):
        """An ask() that gives these replies in turn."""
        it = iter(replies)
        return lambda _q: next(it)

    # Still served: an enabled profile, or a profile linked to the shared install.
    (root / "profiles" / "work" / ".env").write_text("SEALISH_ENABLED=true\n")
    with pytest.raises(SystemExit, match="work"):
        purge.run({"HERMES_HOME": str(root)}, None, ask=answers(), interactive=True)
    (root / "profiles" / "work" / ".env").write_text("SEALISH_ENABLED=false\nOTHER=1\n")
    (root / "profiles" / "home" / "plugins").mkdir()
    (root / "profiles" / "home" / "plugins" / "sealish").symlink_to(root)
    with pytest.raises(SystemExit, match="home"):
        purge.run({"HERMES_HOME": str(root)}, None, ask=answers(), interactive=True)
    (root / "profiles" / "home" / "plugins" / "sealish").unlink()

    # Still listening on its port.
    import socket
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()
    try:
        with pytest.raises(SystemExit, match="answers on port"):
            purge.run({"HERMES_HOME": str(root)}, ("127.0.0.1", server.getsockname()[1]), ask=answers(), interactive=True)
    finally:
        server.close()

    # A link where a data folder should be: refused, its target untouched.
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "precious").write_text("keep")
    real = root / "profiles" / "home" / "plugin-data" / "sealish"
    real.rename(tmp_path / "moved")
    real.symlink_to(outside)
    with pytest.raises(SystemExit, match="link"):
        purge.run({"HERMES_HOME": str(root)}, None, ask=answers(), interactive=True)
    assert (outside / "precious").exists()
    real.unlink()
    (tmp_path / "moved").rename(real)

    # Dry run, no terminal, and wrong answers: nothing deleted.
    assert purge.run({"HERMES_HOME": str(root)}, None, dry_run=True) == 0
    with pytest.raises(SystemExit, match="terminal"):
        purge.run({"HERMES_HOME": str(root)}, None, ask=answers(), interactive=False)
    assert purge.run({"HERMES_HOME": str(root)}, None, ask=answers("purge"), interactive=True) == 0
    assert purge.run({"HERMES_HOME": str(root)}, None, ask=answers("purge sealish", "yes"), interactive=True) == 0
    assert all(d.exists() for d in sealish_dirs)

    # Both phrases: only Sealish's folders go.
    assert purge.run({"HERMES_HOME": str(root)}, None, ask=answers("purge sealish", "delete 3 folders"), interactive=True) == 3
    assert not any(d.exists() for d in sealish_dirs)
    assert (root / "state.db").read_bytes() == b"hermes"
    for home in (root, root / "profiles" / "work", root / "profiles" / "home"):
        assert (home / "plugin-data" / "other-plugin" / "keep.json").exists()
        assert "OTHER=1" in (home / ".env").read_text()
    assert purge.run({"HERMES_HOME": str(root)}, None, ask=answers(), interactive=True) == 0  # nothing left to purge
    assert "nothing to purge" in capsys.readouterr().out


def test_purge_verifies_the_folders_are_gone(tmp_path, monkeypatch):
    """A folder that is still there after deleting (or fails to delete) is reported, not counted as purged."""
    purge = _load_purge()
    root = _purge_home(tmp_path)
    kept = root / "profiles" / "work" / "plugin-data" / "sealish"
    real_rmtree = purge.shutil.rmtree

    def flaky(path, *args, **kwargs):
        """Delete every folder except the work profile's, which silently stays."""
        if Path(path) != kept:
            real_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(purge.shutil, "rmtree", flaky)
    answers = iter(["purge sealish", "delete 3 folders"])
    with pytest.raises(SystemExit, match="purged 2 of 3") as err:
        purge.run({"HERMES_HOME": str(root)}, None, ask=lambda _q: next(answers), interactive=True)
    assert str(kept) in str(err.value) and "still there" in str(err.value)
    assert kept.exists() and not (root / "plugin-data" / "sealish").exists()

def test_purge_needs_a_real_hermes_home(tmp_path):
    """purge finds Hermes only through HERMES_HOME, and only when it is an existing Hermes home."""
    purge = _load_purge()
    with pytest.raises(SystemExit, match="not set"):
        purge.root_from_env({})
    with pytest.raises(SystemExit, match="not set"):
        purge.root_from_env({"HERMES_HOME": "  "})
    with pytest.raises(SystemExit, match="not a Hermes home folder"):
        purge.root_from_env({"HERMES_HOME": str(tmp_path / "missing")})
    (tmp_path / "plain").mkdir()
    with pytest.raises(SystemExit, match="does not look like a Hermes home"):
        purge.root_from_env({"HERMES_HOME": str(tmp_path / "plain")})
    root = _purge_home(tmp_path)
    assert purge.root_from_env({"HERMES_HOME": str(root)}) == root
    assert purge.root_from_env({"HERMES_HOME": str(root / "profiles" / "work")}) == root


def test_purge_command_is_wired(env, capsys):
    """`hermes sealish purge --dry-run` runs through the CLI and changes nothing."""
    registry, manager, tmp_path = env
    _cli(manager, sealish_cmd="pair")  # creates the shared data folder
    # A free port: another Sealish may answer on the default one on this machine (e.g. an app's test gateway).
    from importlib import import_module
    import socket
    package = manager._cli_commands["sealish"]["handler_fn"].__module__.rsplit(".", 1)[0]
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        free_port = probe.getsockname()[1]
    import_module(f"{package}.store").save_shared_config("127.0.0.1", free_port)
    capsys.readouterr()
    _cli(manager, sealish_cmd="purge", dry_run=True)
    out = capsys.readouterr().out
    assert "Dry run: nothing was deleted." in out and "plugin-data/sealish" in out
    assert (tmp_path / "home" / "plugin-data" / "sealish").is_dir()


def test_rotate_keys_takes_relock_as_a_parameter_that_is_off_by_default(env):
    """`hermes sealish rotate-keys` re-locks only with `--relock`; there is no `relock` command of its own, and
    `revoke` takes no such parameter (a revoke changes no key)."""
    import argparse
    registry, manager, _ = env
    cli = sys.modules[manager._cli_commands["sealish"]["handler_fn"].__module__.rsplit(".", 1)[0] + ".cli"]
    parser = argparse.ArgumentParser()
    cli.setup(parser)
    assert parser.parse_args(["rotate-keys"]).relock is False
    assert parser.parse_args(["rotate-keys", "--relock"]).relock is True
    for refused in (["relock"], ["revoke", "abcdef", "--relock"], ["revoke", "abcdef", "--rotate"]):
        with pytest.raises(SystemExit):
            parser.parse_args(refused)


def test_profile_choice_takes_numbers_or_names_and_skips_non_profiles(tmp_path):
    """The setup question accepts numbers and names, rejects unknown parts; folders like .deleted are not profiles."""
    import importlib
    cli = sys.modules[next(m for m in sys.modules if m.endswith("sealish.cli"))] if any(
        m.endswith("sealish.cli") for m in sys.modules) else None
    if cli is None:
        pytest.skip("plugin not loaded in this run")
    names = ["default", "devchat_profile", "localhermes", "serkan_hermes"]
    assert cli.choose_profiles("3,4", names) == {"localhermes", "serkan_hermes"}
    assert cli.choose_profiles("localhermes, serkan_hermes", names) == {"localhermes", "serkan_hermes"}
    assert cli.choose_profiles("1, serkan_hermes", names) == {"default", "serkan_hermes"}
    assert cli.choose_profiles("", names) == set()
    assert cli.choose_profiles("9", names) is None and cli.choose_profiles("nope", names) is None
    purge = _load_purge()
    root = _purge_home(tmp_path)
    (root / "profiles" / ".deleted" / "plugin-data" / "sealish").mkdir(parents=True)
    assert ".deleted" not in [name for name, _ in purge.homes(root)]
    assert all(".deleted" not in str(path) for _, path in purge.targets(root))


def test_each_database_has_only_its_own_tables(tmp_path, env):
    """deployment.db holds device tables, chats.db chat tables; tables of the other kind are dropped only if empty."""
    import sqlite3
    store_mod = sys.modules[next(m for m in sys.modules if m.endswith("sealish.store"))]
    tables = lambda db: {r[0] for r in sqlite3.connect(db).execute("SELECT name FROM sqlite_master WHERE type='table' "
                                                                    "AND name NOT LIKE 'sqlite_%'")}
    shared = tmp_path / "shared"
    shared.mkdir()
    _key_file(store_mod, shared)
    deployment = store_mod.Store(shared / "deployment.db", deployment=True)
    (tmp_path / "profile").mkdir()
    chats = store_mod.Store(tmp_path / "profile" / "chats.db", keyring=deployment.keyring)
    assert tables(shared / "deployment.db") == {"devices", "nonces", "pair_codes", "keks", "notify_topics"}
    assert tables(tmp_path / "profile" / "chats.db") == {"conversations", "messages", "files", "deleted",
                                                        "hermes_delete_pending", "events"}
    assert not (shared / "blobs").exists() and (tmp_path / "profile" / "blobs").is_dir()
    deployment.close()
    chats.close()

    # An older database with every table: the empty foreign ones go, one holding rows stays.
    old = tmp_path / "old"
    old.mkdir()
    db = sqlite3.connect(old / "chats.db")
    db.executescript(store_mod._DEPLOYMENT_SCHEMA + store_mod._CHATS_SCHEMA)
    db.execute("INSERT INTO pair_codes (code_hash, expires, attempts) VALUES ('h', 1.0, 0)")
    db.commit()
    db.close()
    store_mod.Store(old / "chats.db", keyring=None).close()
    assert {"pair_codes", "conversations"} <= tables(old / "chats.db")
    assert not {"devices", "nonces"} & tables(old / "chats.db")


def test_https_proxy_route(env, monkeypatch, capsys):
    """Setup's proxy route (e.g. Cloudflare Tunnel): saved, shown, flagged in the QR, and asked again on re-runs."""
    _, manager, _tmp = env
    from importlib import import_module
    package = manager._cli_commands["sealish"]["handler_fn"].__module__.rsplit(".", 1)[0]
    store, crypto, cli = (import_module(f"{package}.{m}") for m in ("store", "crypto", "cli"))
    # No Tailscale on this machine here: setup then asks no notifications question (tests/notifications covers it).
    monkeypatch.setattr(import_module(f"{package}.notifications.settings"), "tailscale_name",
                        lambda: ("", "Tailscale is not installed on this machine"))
    # Without the flag the QR is as before (no flags byte); with it, the app is told to check a public certificate.
    plain = App(None, crypto).parse(_pair_code(manager, capsys))
    assert plain["f"] == crypto.QR_POST_QUANTUM  # only the post-quantum fingerprint, which every QR carries
    _cli(manager, sealish_cmd="setup", port=None, host=None, name="", yes=False, app_address="sealish.example.com:443",
         tls_proxy=True)
    out = capsys.readouterr().out
    assert store.load_shared_config()["tls_proxy"] is True and "pair again" in out
    assert "originServerName: sealish" in out and "hostname: sealish.example.com" in out and "tls.pem" in out
    parsed = App(None, crypto).parse(_pair_code(manager, capsys))
    assert parsed["f"] == crypto.QR_TLS_PROXY | crypto.QR_POST_QUANTUM and parsed["a"] == "sealish.example.com:443" and len(parsed["t"]) == 32
    _cli(manager, sealish_cmd="status")
    assert "public certificate" in capsys.readouterr().out
    # A flag this protocol does not define is refused (an app must not guess how to trust the server).
    text = crypto.pairing_text("h:1", "ABCD-EFGH", crypto.public_bytes(ec.generate_private_key(ec.SECP256R1())), b"\0" * 32, 1)
    raw = crypto.b64d(text[len(crypto.PAIR_PREFIX):])
    with pytest.raises(crypto.CryptoError):
        crypto.parse_pairing(crypto.PAIR_PREFIX + crypto.b64e(raw[:-1] + bytes([0x04])))
    with pytest.raises(ValueError):
        crypto.pairing_text("h:1", "ABCD-EFGH", crypto.public_bytes(ec.generate_private_key(ec.SECP256R1())), b"\0" * 32, 0x04)
    # Interactive re-run: the route is asked again (Enter keeps 3); choosing 1 switches back and warns.
    monkeypatch.setattr(cli, "_profiles", lambda: [("default", True)])
    answers = iter(["", "", "", "", "", "", ""])  # route, address, ECC-only phones, passphrase, profiles, home chat, voice: kept
    monkeypatch.setattr("builtins.input", lambda q: next(answers))
    cli.interactive_setup_all()
    assert store.load_shared_config()["tls_proxy"] is True
    monkeypatch.setattr(cli, "this_machine", lambda host: [])  # 192.168.1.30 is another computer (the tunnel)
    answers = iter(["1", "192.168.1.30:8790", "", "", "", "", ""])
    cli.interactive_setup_all()
    out = capsys.readouterr().out
    assert "must pair again" in out
    assert store.load_shared_config() == {"host": "127.0.0.1", "port": 8790, "app_address": "192.168.1.30:8790",
                                          "tls_proxy": False, "allow_ecc_only_phones": True}


def test_setup_routes(env, monkeypatch, capsys):
    """The three routes: where Sealish listens, the suggested address, how apps trust it, and the address check."""
    _, manager, _tmp = env
    from importlib import import_module
    package = manager._cli_commands["sealish"]["handler_fn"].__module__.rsplit(".", 1)[0]
    store, cli = (import_module(f"{package}.{m}") for m in ("store", "cli"))
    monkeypatch.setattr(cli, "_profiles", lambda: [("default", True)])
    monkeypatch.setattr(cli, "lan_ip", lambda: "192.168.1.20")
    # This machine: LAN 192.168.1.20 and Tailscale 100.101.1.2 (my-hermes); 192.168.1.30 is another computer.
    known = {"192.168.1.20": ["192.168.1.20"], "my-hermes": ["100.101.1.2"], "192.168.1.30": [], "offline": None}
    monkeypatch.setattr(cli, "this_machine", lambda host: known[host])
    # No Tailscale on this machine here: setup then asks no notifications question (tests/notifications covers it).
    monkeypatch.setattr(import_module(f"{package}.notifications.settings"), "tailscale_name",
                        lambda: ("", "Tailscale is not installed on this machine"))

    def run(*answers):
        """Interactive setup with these answers; returns what it printed and the saved settings."""
        feed = iter(answers[:-1] + ("", "") + answers[-1:] + ("", ""))  # Enter at ECC-only phones, passphrase, home chat, voice
        monkeypatch.setattr("builtins.input", lambda q: next(feed))
        cli.interactive_setup_all()
        return capsys.readouterr().out, store.load_shared_config()

    capsys.readouterr()
    # 2) Directly: all interfaces, this machine's LAN IP suggested (Enter takes it), certificate pinning.
    out, shared = run("2", "", "")
    assert shared == {"host": "0.0.0.0", "port": 8790, "app_address": "192.168.1.20:8790", "tls_proxy": False,
                      "allow_ecc_only_phones": True}
    assert "certificate pinning" in out and "all of this machine's networks" in out and "Note:" not in out
    out, shared = run("", "", "")  # a re-run keeps route and address
    assert shared["host"] == "0.0.0.0" and shared["app_address"] == "192.168.1.20:8790"
    # 2) with another computer's address: a note, then the address is asked again.
    out, shared = run("2", "192.168.1.30:8790", "n", "192.168.1.20:8790", "")
    assert "192.168.1.30 is not this machine's address" in out and shared["app_address"] == "192.168.1.20:8790"
    # 2) with this machine's Tailscale name: fine; no `tailscale serve` for this port.
    out, shared = run("2", "my-hermes:8790", "")
    assert "Note:" not in out and shared["host"] == "0.0.0.0"
    # 1) Through a forwarder, with this machine's LAN IP: a note (phones can't reach 127.0.0.1); kept on request.
    out, shared = run("1", "192.168.1.20:8790", "y", "")
    assert "this machine's own address" in out and shared["host"] == "127.0.0.1"
    # 1) with this machine's Tailscale name (tailscale serve) or the tunnel computer: no note, both commands shown.
    for address in ("my-hermes:8790", "192.168.1.30:8790"):
        out, shared = run("1", address, "")
        assert "Note:" not in out and shared == {"host": "127.0.0.1", "port": 8790, "app_address": address,
                                                 "tls_proxy": False, "allow_ecc_only_phones": True}
        assert "tailscale serve --bg --tcp=8790" in out and "ssh -N -g -L 8790:127.0.0.1:8790" in out
    # An address that can't be resolved now is not judged.
    out, shared = run("2", "offline:8790", "")
    assert "Note:" not in out and shared["app_address"] == "offline:8790"
    # In a container: a hint about Docker networks, and no address note (it can't tell the host's addresses).
    monkeypatch.setattr(cli, "in_container", lambda: True)
    out, shared = run("2", "192.168.1.30:8790", "")
    assert "Hermes runs in a container" in out and "Note:" not in out
    assert shared["host"] == "0.0.0.0" and shared["app_address"] == "192.168.1.30:8790"
    monkeypatch.setattr(cli, "in_container", lambda: False)
    out, _ = run("", "", "y", "")  # on the host again, the same address gets the note; kept
    assert "Hermes runs in a container" not in out and "192.168.1.30 is not this machine's address" in out
    # 3) HTTPS proxy: 127.0.0.1, port 443 added, public certificate, re-pairing said.
    out, shared = run("3", "sealish.example.com", "")
    assert shared == {"host": "127.0.0.1", "port": 8790, "app_address": "sealish.example.com:443", "tls_proxy": True, "allow_ecc_only_phones": True}
    assert "public certificate authorities" in out and "must pair again" in out and "originServerName" in out


def test_address_helpers_on_this_machine(env):
    """The real checks behind the address note: what belongs to this machine, and its LAN IP."""
    _, manager, _ = env
    from importlib import import_module
    package = manager._cli_commands["sealish"]["handler_fn"].__module__.rsplit(".", 1)[0]
    namespace = vars(import_module(f"{package}.cli"))  # the plugin's own cli module, as Hermes loaded it
    assert namespace["this_machine"]("127.0.0.1") == ["127.0.0.1"]
    assert namespace["this_machine"]("192.0.2.1") == []  # a documentation address: never a machine's own
    assert namespace["this_machine"]("no-such-host.invalid") is None
    ip = namespace["lan_ip"]()
    assert ip == "" or (namespace["this_machine"](ip) == [ip] and not ip.startswith("127."))
    assert namespace["address_warning"]("3", "sealish.example.com:443") is None
    assert namespace["in_container"]() is False  # tests run on the host
    assert namespace["address_warning"]("2", "192.0.2.1:8790").startswith("192.0.2.1 is not this machine's")


def test_hermes_plugin_scan_allows_install(tmp_path):
    """Hermes scans a community plugin on install and update; a HIGH finding (e.g. `curl … | sh` in a doc) blocks
    it. Sealish's published files must scan as safe."""
    import shutil
    import subprocess
    try:
        from hermes_cli.plugins_install_scan import scan_plugin, should_allow_plugin_install
    except ImportError:
        pytest.skip("this Hermes has no plugin install scan")
    listed = subprocess.run(["git", "-C", str(PLUGIN_DIR), "ls-files", "-z"], capture_output=True, check=True)
    for name in filter(None, listed.stdout.decode().split("\0")):  # what `hermes plugins install` fetches
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(PLUGIN_DIR / name, tmp_path / name)
    result = scan_plugin(tmp_path, source="https://github.com/serkanmulayim/sealish.git")
    blocking = [(f.severity, f.file, f.line) for f in result.findings if f.severity in ("high", "critical")]
    assert result.verdict == "safe" and not blocking, blocking
    assert should_allow_plugin_install(result, force=False)[0] is True


def test_crypto_vectors():
    """The shared test vectors (tests/vectors.json, also checked by apps) still hold."""
    import vectors
    vectors.check(vectors.load_crypto(), json.loads((Path(__file__).parent / "vectors.json").read_text()))


def _vectors():
    """(the vectors module, a new copy of the plugin's crypto module that a test may change, the vectors file)."""
    import vectors
    return vectors, vectors.load_crypto(), json.loads((Path(__file__).parent / "vectors.json").read_text())


def test_argon2_in_python_is_argon2():
    """The Argon2 of tests/vectors.py, which makes the one key of version 0x10 in the vectors: it gives the
    library's keys (version 0x13) for the three kinds, and the reference implementation's answers of version 0x10."""
    import vectors
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2d, Argon2i, Argon2id
    password, salt = b"password", b"somesalt" * 2
    for kind, library in (("id", Argon2id), ("i", Argon2i), ("d", Argon2d)):
        for memory, passes, lanes in ((64, 3, 1), (128, 2, 2), (256, 1, 4)):
            want = library(salt=salt, length=32, iterations=passes, lanes=lanes, memory_cost=memory).derive(password)
            assert vectors.argon2(kind, password, salt, memory, passes, lanes, 32) == want, (kind, memory)
    # Version 0x10: two answers from the tests of Argon2's reference implementation (Argon2i, 2 passes, 256 KiB).
    for lanes, want in ((1, "fd4dd83d762c49bdeaf57c47bdcd0c2f1babf863fdeb490df63ede9975fccf06"),
                        (2, "b6c11560a6a9d61eac706b79a2f97d68b4463aa3ad87e00c07e2b01e90c564fb")):
        assert vectors.argon2("i", password, b"somesalt", 256, 2, lanes, 32, 0x10).hex() == want
    # The version is in the key: the same input gives another key in each version.
    assert (vectors.argon2("id", password, salt, 64, 3, 1, 32, 0x10)
            != vectors.argon2("id", password, salt, 64, 3, 1, 32))


def test_the_passphrase_key_is_argon2id_with_the_protocols_costs():
    """The passphrase key: Argon2id, version 0x13, 64 MiB, 3 passes, 1 lane, 32 bytes, over the NFKC form of the
    passphrase without surrounding spaces. The costs are fixed in the code and no PBKDF2 is left."""
    import inspect
    vectors, c, v = _vectors()
    assert (c.PASSPHRASE_ARGON2_VERSION, c.PASSPHRASE_MEMORY_KIB, c.PASSPHRASE_PASSES, c.PASSPHRASE_LANES,
            c.KEY_BYTES, c.SALT_BYTES) == (0x13, 65536, 3, 1, 32, 16)
    assert v["passphrase"]["argon2id"] == vectors.ARGON2ID
    # Nothing but the passphrase and the salt goes in: no cost can be given, by a caller or by a setting.
    assert list(inspect.signature(c.passphrase_key).parameters) == ["passphrase", "salt"]
    source = (PLUGIN_DIR / "crypto.py").read_text()
    assert "PBKDF2HMAC" not in source and "pbkdf2" not in source and not hasattr(c, "PASSPHRASE_ITERATIONS")
    vectors.check_passphrase_key(c, v)
    pp = v["passphrase"]
    salt = bytes.fromhex(pp["salt"])
    # Another passphrase or another salt gives another key; the letter case counts.
    key = bytes.fromhex(pp["key"])
    assert c.passphrase_key(pp["normalized"].lower(), salt) != key
    assert c.passphrase_key(pp["passphrase"], bytes(16)) != key
    with pytest.raises(c.CryptoError):
        c.passphrase_key(pp["passphrase"], b"")


@pytest.mark.parametrize("why", ["pbkdf2_600000", "argon2i", "argon2d", "memory_19_mib", "memory_32_mib", "passes_2",
                                 "passes_4", "lanes_2", "lanes_4", "not_normalized", "not_trimmed"])
def test_a_passphrase_key_made_another_way_fails_the_vectors(why):
    """A crypto module that makes the passphrase key with PBKDF2, with another kind of Argon2, with another cost, or
    from a passphrase that is not normalized or not trimmed: its key is the one the vectors list as refused for
    that mistake, and the check of the vectors fails and names it."""
    import hashlib
    import unicodedata
    from cryptography.hazmat.primitives.kdf import argon2
    vectors, c, v = _vectors()

    class Untrimmed(str):
        """A text whose surrounding spaces stay."""

        def strip(self, chars=None):
            """The text as it is."""
            return self

    def other_form(normalize):
        """A stand-in for the module's ``unicodedata`` with another ``normalize``."""
        return type("Form", (), {"normalize": staticmethod(normalize)})

    if why == "pbkdf2_600000":
        c.passphrase_key = lambda passphrase, salt: hashlib.pbkdf2_hmac(
            "sha256", unicodedata.normalize("NFKC", passphrase).strip().encode(), salt, 600_000, 32)
    elif why in ("argon2i", "argon2d"):
        c.Argon2id = {"argon2i": argon2.Argon2i, "argon2d": argon2.Argon2d}[why]
    elif why == "not_normalized":
        c.unicodedata = other_form(lambda form, text: text)
    elif why == "not_trimmed":
        c.unicodedata = other_form(lambda form, text: Untrimmed(unicodedata.normalize(form, text)))
    else:
        name, number = why.rsplit("_mib", 1)[0].split("_")
        constant = {"memory": "PASSPHRASE_MEMORY_KIB", "passes": "PASSPHRASE_PASSES", "lanes": "PASSPHRASE_LANES"}
        setattr(c, constant[name], int(number) * (1024 if name == "memory" else 1))
    refused = {bad["why"]: bad["key"] for bad in v["refused"]["passphrase_key"]}
    pp = v["passphrase"]
    assert c.passphrase_key(pp["passphrase"], bytes.fromhex(pp["salt"])).hex() == refused[why] != pp["key"]
    with pytest.raises(AssertionError, match=f"must not come out: {why}"):
        vectors.check_passphrase_key(c, v)


def test_a_passphrase_key_of_argon2_version_0x10_fails_the_vectors():
    """The key of Argon2id version 0x10 is refused like the eleven above. The library has version 0x13 only, so
    the module here is given the key itself: ``python tests/vectors.py`` computes it (half a minute, in Python)
    and writes the same file, and test_argon2_in_python_is_argon2 checks that Argon2."""
    vectors, c, v = _vectors()
    refused = {bad["why"]: bad["key"] for bad in v["refused"]["passphrase_key"]}
    assert len(refused) == 12 and len(set(refused.values()) | {v["passphrase"]["key"]}) == 13
    c.passphrase_key = lambda passphrase, salt: bytes.fromhex(refused["version_0x10"])
    with pytest.raises(AssertionError, match="must not come out: version_0x10"):
        vectors.check_passphrase_key(c, v)


@pytest.mark.parametrize("why", ["no_delivery_key", "device_secret_itself", "another_device_secret"])
def test_a_key_delivery_locked_another_way_fails_the_vectors(why):
    """A crypto module whose lock of a post-quantum key delivery leaves the delivery key out, uses the device secret
    itself in its place, or uses another device's secret: the check of the vectors fails and names the mistake."""
    vectors, c, v = _vectors()
    if not c.pq_available():
        pytest.skip("this Python's cryptography has no ML-KEM")
    right = c.pq_kek_wrap_key
    c.pq_kek_wrap_key = {
        "no_delivery_key": lambda shared, kem, secret: c.pq_hkdf(shared + kem, "kek"),
        "device_secret_itself": lambda shared, kem, secret: c.pq_hkdf(shared + kem + secret, "kek"),
        "another_device_secret": lambda shared, kem, secret: right(shared, kem, vectors._hex(64, 32)),
    }[why]
    with pytest.raises(AssertionError, match=f"must not open it: {why}"):
        vectors.check_delivery(c, v)


def test_the_delivery_key_is_made_from_the_device_secret_and_overwritten():
    """The delivery key is HKDF-SHA384 of the device secret with the label "kek-delivery" (salt "ssmp/v2"), another
    key than the device secret and than its other keys; the lock of a delivery overwrites it after use."""
    import hashlib
    import hmac
    vectors, c, v = _vectors()
    q = v["post_quantum"]
    secret = bytes.fromhex(q["device_secret"])
    # HKDF written out (RFC 5869, one block of output): extract with the salt, expand with the label.
    extracted = hmac.new(b"ssmp/v2", secret, hashlib.sha384).digest()
    want = hmac.new(extracted, b"kek-delivery\x01", hashlib.sha384).digest()[:32]
    key = c.delivery_key(secret)
    assert isinstance(key, bytearray) and bytes(key) == want and want.hex() == q["kek_delivery_key"]
    assert want not in (secret, c.request_key(secret, b"", "dev-1", True), c.pq_hkdf(secret, "salt"))
    assert bytes(c.delivery_key(bytes(32))) != want  # another device secret, another delivery key
    c.wipe(key)
    assert key == bytearray(32)
    # The lock: both agreement secrets, then the delivery key. Its buffer is zero when the lock is made.
    made, make = [], c.delivery_key
    c.delivery_key = lambda secret: made.append(make(secret)) or made[-1]
    shared, kem = bytes.fromhex(v["pairing"]["es"]), bytes.fromhex(q["kek_secret"])
    lock = c.pq_kek_wrap_key(shared, kem, secret)
    assert lock == c.pq_hkdf(shared + kem + want, "kek") and made == [bytearray(32)]
    for other in ((shared, kem, bytes(32)), (shared, bytes(32), secret), (bytes(32), kem, secret)):
        assert c.pq_kek_wrap_key(*other) != lock  # each of the three inputs is in the lock


def test_a_key_delivery_opens_only_with_the_device_secret(env, monkeypatch, capsys):
    """A post-quantum device's key delivery, in the pairing answer and from GET /v1/keys: it opens with both
    agreement secrets and the delivery key of that device's secret, and not without the delivery key, with the
    device secret in its place, or with another device's secret. A P-256 device's delivery is as before. The
    delivery key is in no file."""
    registry, manager, tmp_path = env
    adapter = _adapter(registry, monkeypatch, [])
    c = _crypto(adapter)
    if not c.pq_available():
        pytest.skip("this Python's cryptography has no ML-KEM")

    def opens(app, delivery: dict, lock: bytes, aad) -> bool:
        """True when ``lock`` opens every KEK of a delivery for ``app``."""
        try:
            return all(len(c.unseal(lock, c.b64d(item["key"]), aad(item["id"], app.device_id))) == 32
                       for item in delivery["keys"])
        except c.CryptoError:
            return False

    async def flow():
        assert await adapter.connect()
        base = f"https://127.0.0.1:{adapter.port}"
        try:
            async with httpx.AsyncClient(base_url=base, timeout=10, verify=False) as h1, \
                    httpx.AsyncClient(base_url=base, timeout=10, verify=False) as h2, \
                    httpx.AsyncClient(base_url=base, timeout=10, verify=False) as h3:
                one, two, classic = (App(h, c, caps=caps) for h, caps in ((h1, list(c.PQ_CAPS)), (h2, list(c.PQ_CAPS)),
                                                                           (h3, [])))
                for app in (one, two, classic):
                    assert (await app.pair(_pair_code(manager, capsys), "phone")).status_code == 200
                assert one.pq and two.pq and not classic.pq and one.device_secret != two.device_secret
                # Sealish keeps the device secret of the pairing; the delivery of GET /v1/keys is made from it.
                assert adapter._hub.devices.device(one.device_id)["device_secret"] == one.device_secret
                for delivery in (one.paired, (await h1.get("/v1/keys")).json()):
                    shared = c.ecdh(one.agree_key, c.load_public(c.b64d(delivery["epk"])))
                    kem = c.mlkem_decapsulate(one.kem_key, c.b64d(delivery["pq"]["ct"]))
                    aad = c.pq_device_kek_aad
                    assert opens(one, delivery, c.pq_kek_wrap_key(shared, kem, one.device_secret), aad)
                    assert not opens(one, delivery, c.pq_hkdf(shared + kem, "kek"), aad)  # the lock of before
                    assert not opens(one, delivery, c.pq_hkdf(shared + kem + one.device_secret, "kek"), aad)
                    assert not opens(one, delivery, c.pq_kek_wrap_key(shared, kem, two.device_secret), aad)
                    assert not opens(one, delivery, c.pq_kek_wrap_key(shared, kem, bytes(32)), aad)
                    assert not opens(one, delivery, c.kek_wrap_key(shared), c.device_kek_aad)
                # A P-256 device: the agreement secret alone, as before; no key from its device secret is in it.
                for delivery in (classic.paired, (await h3.get("/v1/keys")).json()):
                    assert "pq" not in delivery
                    shared = c.ecdh(classic.agree_key, c.load_public(c.b64d(delivery["epk"])))
                    assert opens(classic, delivery, c.kek_wrap_key(shared), c.device_kek_aad)
                # After a key rotation the new delivery opens the same way (the app's side: App._take_keys).
                _cli(manager, sealish_cmd="rotate-keys", relock=False)
                for app in (one, two, classic):
                    await app.refresh_keys()
                    assert len(app.keks) == 2
        finally:
            await adapter.disconnect()
        # The delivery key is made for each delivery and never stored: it is in no file of the Hermes home.
        for app in (one, two):
            key = bytes(c.delivery_key(app.device_secret))
            for path in (f for f in tmp_path.rglob("*") if f.is_file()):
                data = path.read_bytes()
                assert not any(form in data for form in (key, key.hex().encode(), c.b64e(key).encode())), path

    asyncio.run(flow())


def test_pairing_qr_is_drawn_without_libraries():
    """The built-in QR encoder gives the expected matrix for a pairing text (byte mode, level L; the encoder was
    checked module for module against the qrcode library)."""
    import hashlib
    import importlib.util
    spec = importlib.util.spec_from_file_location("sealish_qr_test", PLUGIN_DIR / "qr.py")
    qr = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(qr)
    grid = qr.encode("ssmp1.ETE5Mi4xNjguMS4zMDo4NzkwQUJDRC1FRkdIA6YvBI82c1mAnC1GwgSdfXvyaMPAc8RydTyxiiSorSCxyMnKy8zNzs_"
                     "Q0dLT1NXW19jZ2tvc3d7f4OHi4-Tl5uc")
    bits = "".join("1" if c else "0" for row in grid for c in row)
    assert len(grid) == 41  # version 6: a whole pairing text stays small
    assert hashlib.sha256(bits.encode()).hexdigest() == "bc9df1a96d3d54db76ab852c4c4e9bc097028704d164f555c15d20bc2785d71c"
    lines = qr.terminal("hello ssmp").splitlines()
    assert len(lines) == (21 + 4 + 1) // 2 and all(line.endswith("\x1b[0m") for line in lines)


def test_https_works_when_ssl_is_replaced_by_truststore(env, monkeypatch):
    """Hermes injects truststore into ssl (on macOS its contexts fail server handshakes); Sealish must still serve."""
    truststore = pytest.importorskip("truststore")
    registry, _manager, _tmp = env
    adapter = _adapter(registry, monkeypatch, [])

    async def flow():
        truststore.inject_into_ssl()  # as Hermes does at start
        try:
            # On every OS (not only where the handshake breaks): the server context is Python's own class.
            assert _crypto(adapter).plain_ssl_context_class().__module__ == "ssl"
            assert await adapter.connect()
        finally:
            truststore.extract_from_ssl()
        try:
            assert adapter._hub.tls_problem is None  # the start-up self-check passed
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10, verify=False) as http:
                assert (await http.get("/v1/health")).json()["server"] == "ssmp"
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_https_is_tls_1_3_only(env, monkeypatch):
    """Sealish's HTTPS answers TLS 1.3 and refuses a client that offers at most TLS 1.2."""
    import ssl
    registry, _manager, _tmp = env
    adapter = _adapter(registry, monkeypatch, [])

    async def handshake(highest) -> str:
        """The TLS version of one connection to Sealish by a client whose highest version is ``highest``."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        context.maximum_version = highest
        _reader, writer = await asyncio.open_connection("127.0.0.1", adapter.port, ssl=context)
        version = writer.get_extra_info("ssl_object").version()
        writer.close()
        return version

    async def flow():
        assert await adapter.connect()
        try:
            assert await handshake(ssl.TLSVersion.TLSv1_3) == "TLSv1.3"
            with pytest.raises(OSError):  # a TLS alert (ssl.SSLError) or a closed connection, by OpenSSL version
                await handshake(ssl.TLSVersion.TLSv1_2)
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


class PinMismatch(Exception):
    """The certificate that a server presented is not the pinned one: the client stops before any request."""


async def _pinned_get(port: int, pin: bytes) -> tuple[str, str]:
    """(TLS version, status line) of GET /v1/health by a client that pins ``pin``, the SHA-256 of the server's
    whole certificate, as an app does with ``t`` of the QR; PinMismatch when another certificate is presented."""
    import hashlib
    import ssl
    # No certificate authority and no host name: the pin is the only check, so the chain check is off.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=context)
    try:
        tls = writer.get_extra_info("ssl_object")
        if hashlib.sha256(tls.getpeercert(binary_form=True)).digest() != pin:
            raise PinMismatch()
        writer.write(b"GET /v1/health HTTP/1.1\r\nHost: sealish\r\nConnection: close\r\n\r\n")
        await writer.drain()
        return tls.version(), (await reader.readline()).decode().strip()
    finally:
        writer.close()


def _openssl_handshake(port: int, sigalg: str) -> Optional[bool]:
    """Whether a TLS 1.3 handshake passes for a client that accepts only ``sigalg`` as the server's signature;
    None when this machine has no openssl program that can limit the signature (the check is then left out)."""
    import shutil
    import subprocess
    program = shutil.which("openssl")
    if program is None:
        return None
    done = subprocess.run([program, "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3", "-sigalgs", sigalg],
                          input=b"", capture_output=True, timeout=20)
    if b"unknown option" in done.stderr.lower():
        return None
    return done.returncode == 0 and b"New, TLSv1.3" in done.stdout


def _tls_certificate(folder: Path):
    """The certificate in a deployment folder's tls.pem."""
    from cryptography import x509
    return x509.load_pem_x509_certificate((folder / "tls.pem").read_bytes())


def _is_p384_sha384(cert) -> bool:
    """True for a certificate with a P-384 key whose own signature is ECDSA with SHA-384 and checks with that key."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import SignatureAlgorithmOID
    key = cert.public_key()
    if not (isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP384R1)):
        return False
    if cert.signature_algorithm_oid != SignatureAlgorithmOID.ECDSA_WITH_SHA384:
        return False
    key.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA384()))  # raises when it is not
    return True


def test_a_new_tls_certificate_has_a_p384_key(env, monkeypatch, capsys):
    """The certificate that Sealish makes is self-signed with a P-384 key and ECDSA with SHA-384; its name, its
    lifetime, its file and the file's mode are as before, and the QR carries the SHA-256 of that certificate."""
    import hashlib
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import NameOID
    registry, manager, _tmp = env
    adapter = _adapter(registry, monkeypatch, [])
    crypto = _crypto(adapter)
    store = sys.modules[crypto.__name__.replace(".crypto", ".store")]
    folder = store.deployment_dir()
    text = _pair_code(manager, capsys)
    cert = _tls_certificate(folder)
    assert _is_p384_sha384(cert)
    assert cert.issuer == cert.subject
    assert [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)] == [crypto.TLS_NAME]
    assert (cert.not_valid_after_utc - cert.not_valid_before_utc).days == 3651
    assert (folder / "tls.pem").stat().st_mode & 0o777 == 0o600
    # The key in the file is the certificate's.
    private = serialization.load_pem_private_key((folder / "tls.pem").read_bytes(), None)
    assert isinstance(private.curve, ec.SECP384R1)
    assert crypto.public_bytes(private) == cert.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    der = cert.public_bytes(serialization.Encoding.DER)
    pin = hashlib.sha256(der).digest()
    assert crypto.parse_pairing(text)["t"] == pin == store.devices_store().keyring.tls_fingerprint
    assert crypto.parse_pairing(_pair_code(manager, capsys))["t"] == hashlib.sha256(der).digest()  # not made again


def test_a_client_that_pins_the_p384_certificate_connects(env, monkeypatch, capsys):
    """A client that pins the hash of the QR completes a TLS 1.3 handshake and a request; one that pins another
    hash stops. The server's signature of the handshake is ECDSA with P-384 and SHA-384."""
    import hashlib
    from cryptography.hazmat.primitives import serialization
    registry, manager, _tmp = env
    adapter = _adapter(registry, monkeypatch, [])
    crypto = _crypto(adapter)
    store = sys.modules[crypto.__name__.replace(".crypto", ".store")]
    pin = crypto.parse_pairing(_pair_code(manager, capsys))["t"]

    async def flow():
        assert await adapter.connect()
        try:
            assert adapter._hub.tls_problem is None  # Sealish's own check of its HTTPS passed
            assert await _pinned_get(adapter.port, pin) == ("TLSv1.3", "HTTP/1.1 200 OK")
            # The certificate presented is the P-384 one of tls.pem.
            assert pin == hashlib.sha256(_tls_certificate(store.deployment_dir()).public_bytes(
                serialization.Encoding.DER)).digest()
            with pytest.raises(PinMismatch):
                await _pinned_get(adapter.port, hashlib.sha256(b"another certificate").digest())
            with pytest.raises(PinMismatch):
                await _pinned_get(adapter.port, pin[:-1] + bytes([pin[-1] ^ 1]))
            # A client that takes only this signature passes; one that takes only the P-256 one does not.
            accepted = await asyncio.to_thread(_openssl_handshake, adapter.port, "ecdsa_secp384r1_sha384")
            refused = await asyncio.to_thread(_openssl_handshake, adapter.port, "ecdsa_secp256r1_sha256")
            assert accepted is not False and refused is not True
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_an_existing_p256_tls_certificate_is_kept_and_served(env, monkeypatch, capsys):
    """A tls.pem that is there is not made again or changed, whatever its key: a start serves it, and the QR
    carries its hash."""
    import hashlib
    from cryptography.hazmat.primitives import serialization
    registry, manager, tmp_path = env
    adapter = _adapter(registry, monkeypatch, [])
    crypto = _crypto(adapter)
    store = sys.modules[crypto.__name__.replace(".crypto", ".store")]
    path = store.deployment_dir() / "tls.pem"
    path.unlink(missing_ok=True)
    _cert_file(path, crypto.TLS_NAME).chmod(0o600)  # a certificate with a P-256 key, as an earlier Sealish made it
    before = path.read_bytes()
    old = _tls_certificate(path.parent)
    assert isinstance(old.public_key().curve, ec.SECP256R1)
    pin = hashlib.sha256(old.public_bytes(serialization.Encoding.DER)).digest()
    assert crypto.parse_pairing(_pair_code(manager, capsys))["t"] == pin

    async def flow():
        assert await adapter.connect()
        try:
            assert adapter._hub.tls_problem is None
            assert await _pinned_get(adapter.port, pin) == ("TLSv1.3", "HTTP/1.1 200 OK")
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10,
                                         verify=False) as http:
                app = await _paired(http, adapter, _pair_code(manager, capsys))
                assert (await http.get("/v1/profiles")).status_code == 200
        finally:
            await adapter.disconnect()

    asyncio.run(flow())
    assert path.read_bytes() == before and path.stat().st_mode & 0o777 == 0o600


def test_without_tls_pem_the_next_start_makes_a_p384_certificate(env, monkeypatch, capsys):
    """The owner's step to a P-384 certificate: with tls.pem removed, the next start makes one with a P-384 key.
    Its hash is another one, so a phone paired before stops at the certificate and pairs again."""
    registry, manager, tmp_path = env
    first = _adapter(registry, monkeypatch, [])
    crypto = _crypto(first)
    store = sys.modules[crypto.__name__.replace(".crypto", ".store")]
    path = store.deployment_dir() / "tls.pem"
    path.unlink(missing_ok=True)
    _cert_file(path, crypto.TLS_NAME).chmod(0o600)  # the installation has a certificate with a P-256 key
    old_pin = crypto.parse_pairing(_pair_code(manager, capsys))["t"]

    async def before():
        assert await first.connect()
        try:
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{first.port}", timeout=10,
                                         verify=False) as http:
                app = await _paired(http, first, _pair_code(manager, capsys))
                assert (await http.get("/v1/profiles")).status_code == 200
            assert await _pinned_get(first.port, old_pin) == ("TLSv1.3", "HTTP/1.1 200 OK")
            return app.device_id
        finally:
            await first.disconnect()

    device_id = asyncio.run(before())
    path.unlink()  # the owner's step, while Sealish is stopped
    second = _adapter(registry, monkeypatch, [])

    async def after():
        assert await second.connect()
        try:
            assert second._hub.tls_problem is None
            assert _is_p384_sha384(_tls_certificate(path.parent)) and path.stat().st_mode & 0o777 == 0o600
            new_pin = crypto.parse_pairing(_pair_code(manager, capsys))["t"]
            assert new_pin != old_pin
            with pytest.raises(PinMismatch):  # the phone paired before: its pin is the earlier certificate's
                await _pinned_get(second.port, old_pin)
            assert await _pinned_get(second.port, new_pin) == ("TLSv1.3", "HTTP/1.1 200 OK")
            # Nothing else was removed: the device's entry is still there, and a phone that pairs again works.
            assert any(d["id"] == device_id for d in store.devices_store().devices())
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{second.port}", timeout=10,
                                         verify=False) as http:
                app = await _paired(http, second, _pair_code(manager, capsys))
                assert (await http.get("/v1/profiles")).status_code == 200
        finally:
            await second.disconnect()

    asyncio.run(after())


def _cert_file(path: Path, name: str = "sealish") -> Path:
    """A self-signed certificate with its key, as Sealish keeps it (tls.pem), for test servers."""
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
            .sign(key, hashes.SHA256()))
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()) + cert.public_bytes(serialization.Encoding.PEM))
    return path


async def _tls_server(cert: Path, answer: Optional[bytes]):
    """A local HTTPS test server with ``cert``: answers ``answer`` to any request, or closes without answering."""
    import ssl
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert)

    async def handle(reader, writer):
        """Read the request, then answer or just close."""
        await reader.readuntil(b"\r\n\r\n")
        if answer is not None:
            writer.write(answer)
            await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=context)
    return server, server.sockets[0].getsockname()[1]


def test_https_self_check_names_each_failure(tmp_path):
    """The self-check passes only for Sealish's own certificate and a real health answer; each failure is named."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("sealish_crypto_selfcheck",
                                                  Path(__file__).resolve().parents[1] / "crypto.py")
    crypto = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(crypto)
    ours, other = _cert_file(tmp_path / "ours.pem"), _cert_file(tmp_path / "other.pem")
    health = b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"server": "ssmp"}'

    async def check(cert: Path, answer: Optional[bytes], expected: Optional[str], trust: Path = ours):
        """Start a server with ``cert`` and ``answer``; the self-check (trusting ``trust``) must report ``expected``."""
        server, port = await _tls_server(cert, answer)
        try:
            problem = await crypto.https_self_check("127.0.0.1", port, trust, timeout=3)
        finally:
            server.close()
            await server.wait_closed()
        if expected is None:
            assert problem is None, problem
        else:
            assert problem and expected in problem, problem

    async def flow():
        await check(ours, health, None)  # Sealish itself: passes
        await check(other, health, "not Sealish's")  # another server on the port
        await check(ours, None, "closed the connection")  # handshake passes, then dropped (the macOS case)
        await check(ours, b"HTTP/1.1 404 Not Found\r\n\r\n", "unexpected answer")  # not Sealish's health
        await check(ours, health, "cannot be read", trust=tmp_path / "missing.pem")  # no certificate file
        # Nothing listening at all.
        import socket
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            free = s.getsockname()[1]
        problem = await crypto.https_self_check("0.0.0.0", free, ours, timeout=3)  # 0.0.0.0 is checked on 127.0.0.1
        assert problem and "nothing answers on 127.0.0.1" in problem, problem

    asyncio.run(flow())


def test_self_check_at_start_and_in_status(env, monkeypatch, capsys, caplog):
    """The gateway logs the start-up self-check; a failure is logged as an error and Sealish keeps serving;
    `status` runs the check live."""
    import logging
    registry, manager, _tmp = env
    from importlib import import_module
    package = manager._cli_commands["sealish"]["handler_fn"].__module__.rsplit(".", 1)[0]
    store = import_module(f"{package}.store")
    adapter = _adapter(registry, monkeypatch, [])
    caplog.set_level(logging.INFO)

    async def flow():
        assert await adapter.connect()
        try:
            assert adapter._hub.tls_problem is None
            assert "HTTPS self-check passed" in caplog.text
            shared = store.load_shared_config()
            store.save_shared_config(shared["host"], adapter.port)  # status checks the configured port
            await asyncio.to_thread(_cli, manager, sealish_cmd="status")
            assert "HTTPS self-check: passed" in capsys.readouterr().out
        finally:
            await adapter.disconnect()
        # Nothing listens any more: status says so and how to fix it.
        await asyncio.to_thread(_cli, manager, sealish_cmd="status")
        out = capsys.readouterr().out
        assert "HTTPS self-check: failed: nothing answers" in out and "hermes gateway restart" in out

    asyncio.run(flow())
    # A failing check is an error in the log, and Sealish still serves.
    monkeypatch.setattr(_crypto(adapter), "https_self_check", lambda *a, **k: _async_value("TLS is broken"))
    adapter = _adapter(registry, monkeypatch, [])

    async def failing():
        assert await adapter.connect()
        try:
            assert adapter._hub.tls_problem == "TLS is broken"
            errors = [r for r in caplog.records if r.levelno == logging.ERROR]
            assert any("HTTPS self-check failed: TLS is broken" in r.getMessage() for r in errors)
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10, verify=False) as http:
                assert (await http.get("/v1/health")).status_code == 200
        finally:
            await adapter.disconnect()

    asyncio.run(failing())


async def _async_value(value):
    """``value``, as an awaitable (stands in for an async function's result)."""
    return value


def test_self_check_catches_the_replaced_ssl_bug(env, monkeypatch):
    """Regression: with the old server context (built from ssl's replaced class), the self-check reports the
    failure on macOS, where truststore breaks server handshakes; elsewhere that context still works."""
    truststore = pytest.importorskip("truststore")
    import ssl
    registry, _manager, _tmp = env
    adapter = _adapter(registry, monkeypatch, [])

    def old_tls_context(self):
        """Sealish's server context before the fix: whatever class ssl.SSLContext currently is."""
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(self.tls_path)
        return context

    monkeypatch.setattr(_crypto(adapter).Keyring, "tls_context", old_tls_context)

    async def flow():
        truststore.inject_into_ssl()
        try:
            assert await adapter.connect()
        finally:
            truststore.extract_from_ssl()
        try:
            problem = adapter._hub.tls_problem
            if sys.platform == "darwin":
                assert problem and "closed the connection" in problem, problem
            else:
                assert problem is None, problem
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


# -- post-quantum mode -------------------------------------------------------------------------------------------

def _schema_check(name: str, value) -> None:
    """Validate a JSON value against a schema of docs/openapi.json (skipped without jsonschema)."""
    try:
        import jsonschema
    except ImportError:
        return
    doc = json.loads((PLUGIN_DIR / "docs" / "openapi.json").read_text())
    defs = json.loads(json.dumps(doc["components"]["schemas"]).replace("#/components/schemas/", "#/$defs/"))
    jsonschema.Draft202012Validator({"$defs": defs, "$ref": f"#/$defs/{name}"}).validate(value)


def test_post_quantum_qr_keys_and_status(env, monkeypatch, capsys):
    """There is no setting: every pairing QR carries the fingerprint of Sealish's two post-quantum keys next to the
    P-256 key and the certificate hash, the keys are served, and status says so."""
    import importlib.util
    registry, manager, tmp_path = env
    adapter = _adapter(registry, monkeypatch, [])
    crypto = _crypto(adapter)
    store = sys.modules[crypto.__name__.replace(".crypto", ".store")]
    folder = store.deployment_dir()
    assert "post_quantum" not in (folder / "config.json").read_text()  # nothing is saved about it
    assert not (folder / "server_mlkem.key").exists()  # the keys are made on first use, not before
    _cli(manager, sealish_cmd="status")
    assert "Post-quantum:     on for every phone that supports it" in capsys.readouterr().out
    _cli(manager, sealish_cmd="pair")
    out = capsys.readouterr().out
    text = next(l.strip() for l in out.splitlines() if l.strip().startswith("ssmp1."))
    assert "pair in post-quantum mode. Others pair with P-256 only, without post-quantum protection" in out
    on = crypto.parse_pairing(text)
    assert on["f"] == crypto.QR_POST_QUANTUM and len(on["q"]) == 48 and len(on["k"]) == 65 and len(on["t"]) == 32
    assert on["q"] == store.devices_store().keyring.pq_fingerprint
    for name in ("server_mlkem.key", "server_mldsa.key"):
        assert (folder / name).stat().st_mode & 0o777 == 0o600

    # The QR stays small: under 64 terminal columns for a 30-character address, also with a passphrase.
    spec = importlib.util.spec_from_file_location("sealish_qr_pq_test", PLUGIN_DIR / "qr.py")
    qr = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(qr)
    import re
    for salt in (None, b"s" * 16):
        long_text = crypto.pairing_text("my-hermes.tail1234.ts.net:8790", "ABCD-EFGH", on["k"], on["t"], salt=salt,
                                        pq_fingerprint=on["q"])
        assert len(crypto.parse_pairing(long_text)["a"]) == 30
        lines = [re.sub("\x1b\\[[0-9;]*m", "", line) for line in qr.terminal(long_text).splitlines()]
        assert max(len(line) for line in lines) < 64, max(len(line) for line in lines)
    # A text cut short, or with the flag but no fingerprint, is refused.
    raw = crypto.b64d(text[len(crypto.PAIR_PREFIX):])
    with pytest.raises(crypto.CryptoError):
        crypto.parse_pairing(crypto.PAIR_PREFIX + crypto.b64e(raw[:-1]))

    async def flow():
        assert await adapter.connect()
        try:
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10, verify=False) as http:
                health = (await http.get("/v1/health")).json()
                assert health["post_quantum"] is True
                _schema_check("Health", health)
                assert (await http.get("/v1/pq-keys")).json()["error"]["code"] == "bad_protocol"
                keys = (await http.get("/v1/pq-keys", headers={"X-SSMP-Protocol": "1"})).json()
                _schema_check("PqKeys", keys)
                kem, dsa = crypto.b64d(keys["kem"]), crypto.b64d(keys["dsa"])
                assert (len(kem), len(dsa)) == (1568, 2592) and crypto.pq_fingerprint(kem, dsa) == on["q"]
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_hermes_without_post_quantum_algorithms_works_as_before(env, monkeypatch, capsys, caplog):
    """A Hermes whose Python cannot do ML-KEM or ML-DSA: the QR has no fingerprint, every phone pairs with P-256
    (also one that lists the capabilities), and status and the log say why."""
    registry, manager, tmp_path = env
    adapter = _adapter(registry, monkeypatch, [])
    crypto = _crypto(adapter)
    capable_text = _pair_code(manager, capsys)  # a code from before, with the fingerprint
    monkeypatch.setattr(crypto, "pq_available", lambda: False)
    _cli(manager, sealish_cmd="status")
    out = capsys.readouterr().out
    assert "Post-quantum:     not available, every phone pairs with P-256" in out and "OpenSSL 3.5" in out
    _cli(manager, sealish_cmd="pair")
    out = capsys.readouterr().out
    text = next(l.strip() for l in out.splitlines() if l.strip().startswith("ssmp1."))
    assert "Every phone pairs with P-256" in out
    plain = crypto.parse_pairing(text)
    assert plain["f"] == 0 and plain["q"] is None  # exactly the code from before post-quantum existed

    async def flow():
        with caplog.at_level("WARNING"):
            assert await adapter.connect()
        assert any("Post-quantum pairing is not available" in r.getMessage() for r in caplog.records)
        base = f"https://127.0.0.1:{adapter.port}"
        try:
            async with httpx.AsyncClient(base_url=base, timeout=10, verify=False) as h1, \
                    httpx.AsyncClient(base_url=base, timeout=10, verify=False) as h2, \
                    httpx.AsyncClient(base_url=base, timeout=10, verify=False) as h3:
                assert (await h1.get("/v1/health")).json()["post_quantum"] is False
                gone = await h1.get("/v1/pq-keys", headers={"X-SSMP-Protocol": "1"})
                assert gone.status_code == 404 and gone.json()["error"]["code"] == "pq_unavailable"
                # A phone that could do post-quantum and an older one both pair with P-256 and chat.
                new, old = App(h1, crypto, caps=list(crypto.PQ_CAPS)), App(h2, crypto)
                for app, code in ((new, lambda: text), (old, lambda: _pair_code(manager, capsys))):
                    # The second code is made after the first is used: a new code ends the earlier ones.
                    assert (await app.pair(code(), "phone")).status_code == 200 and not app.pq
                    assert (await app.send("default", uuid.uuid4().hex, "hi")).status_code == 200
                # A post-quantum request (made from an older code that still had the fingerprint) is refused.
                r = await App(h3, crypto, caps=list(crypto.PQ_CAPS)).pair(capable_text, "phone")
                assert r.status_code == 404 and r.json()["error"]["code"] == "pq_unavailable"
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_post_quantum_pairing_chat_and_mixed_devices(env, monkeypatch, capsys):
    """A phone that lists the post-quantum capabilities (Android 17+, iOS 26+) pairs in post-quantum mode; one
    that lists none (an older system), or sends no list (an older app version), pairs with P-256 from the same
    kind of QR. All chat, share files and read the same conversation."""
    registry, manager, tmp_path = env
    received: list = []
    adapter = _adapter(registry, monkeypatch, received)
    crypto = _crypto(adapter)
    pq_caps = list(crypto.PQ_CAPS)

    async def flow():
        assert await adapter.connect()
        base = f"https://127.0.0.1:{adapter.port}"
        try:
            async with httpx.AsyncClient(base_url=base, timeout=10, verify=False) as h1, \
                    httpx.AsyncClient(base_url=base, timeout=10, verify=False) as h2, \
                    httpx.AsyncClient(base_url=base, timeout=10, verify=False) as h3, \
                    httpx.AsyncClient(base_url=base, timeout=10, verify=False) as h4:
                apps = {}
                for name, http, caps in (("android17", h1, pq_caps), ("ios26", h2, pq_caps + ["something-newer"]),
                                         ("android16", h3, []), ("old-app", h4, None)):
                    app = apps[name] = App(http, crypto, caps=caps)
                    r = await app.pair(_pair_code(manager, capsys), name)
                    assert r.status_code == 200, r.text
                    _schema_check("PairBoxes", r.json())
                    assert app.pq is (name in ("android17", "ios26")) and ("pq" in r.json()) is app.pq
                    keys = (await http.get("/v1/keys")).json()
                    _schema_check("Keys", keys)
                    assert ("pq" in keys) is app.pq
                new, old = apps["android17"], apps["android16"]
                assert set(new.paired) == {"device_id", "current", "epk", "pq", "keys"}
                assert set(old.paired) == {"device_id", "current", "epk", "keys"}
                # Every device sends and reads in the same conversation.
                conv = uuid.uuid4().hex
                for name, app in apps.items():
                    assert (await app.send("default", conv, f"from {name}")).status_code == 200
                for app in apps.values():
                    texts = [e["data"]["body"]["text"] for e in (await app.sync("default"))["events"]
                             if e["kind"] == "message"]
                    assert texts == [f"from {name}" for name in apps]
                await _wait_for(lambda: len(received) == 4)
                # A file from a post-quantum device is read by a P-256 device, and the other way round.
                for sender, reader in ((new, old), (old, new)):
                    r, file_id, key = await sender.upload("default", conv, b"file bytes " * 7000)
                    assert r.status_code == 200
                    assert await reader.download("default", file_id, key) == b"file bytes " * 7000
                # A key rotation reaches both kinds of device through /v1/keys.
                _cli(manager, sealish_cmd="rotate-keys", relock=False)
                for app in (new, old):
                    await app.refresh_keys()
                    assert len(app.keks) == 2
                assert (await new.send("default", conv, "after rotation")).status_code == 200
                last = [e for e in (await old.sync("default"))["events"] if e["kind"] == "message"][-1]
                assert last["data"]["body"]["text"] == "after rotation"
                # Signed health, as apps call it: says that this Sealish pairs in post-quantum mode.
                assert (await h1.get("/v1/health")).json()["post_quantum"] is True
                assert (await h3.get("/v1/health")).json()["post_quantum"] is True  # the app can say: pair again
                new.send_pq_signature = False
                with pytest.raises(_crypto(adapter).CryptoError, match="unsigned"):  # refused, and not signed
                    await h1.get("/v1/profiles")
                new.send_pq_signature = True
        finally:
            await adapter.disconnect()

    asyncio.run(flow())
    capsys.readouterr()
    _cli(manager, sealish_cmd="devices")
    out = capsys.readouterr().out
    listing, warning = out.split("Warning:")
    rows = {line.split()[1]: line for line in listing.splitlines() if line.strip()}
    assert "post-quantum" in rows["android17"] and "post-quantum" in rows["ios26"]
    assert "P-256" in rows["android16"] and "P-256" in rows["old-app"]
    # The phones with P-256 only are named again under the list, with what to do about them.
    assert "2 paired phone(s) use elliptic-curve cryptography (P-256) only" in warning
    assert "android16" in warning and "old-app" in warning and "android17" not in warning
    assert "setup --no-ecc-only-phones" in warning


def test_post_quantum_is_never_downgraded(env, monkeypatch, capsys):
    """The refusals of post-quantum mode: a call with only the ECDSA signature, a P-256 pairing from a phone that
    lists the post-quantum capabilities, a pairing request changed on the path (capability list or post-quantum
    part removed or changed), downloaded keys that do not match the QR, and an answer with only one signature."""
    registry, manager, tmp_path = env
    adapter = _adapter(registry, monkeypatch, [])
    crypto = _crypto(adapter)
    c = crypto
    server = sys.modules[crypto.__name__.replace(".crypto", ".server")]
    monkeypatch.setattr(server, "PAIR_LIMIT", (1000, 60.0))  # this test makes many pairing attempts on purpose

    async def flow():
        assert await adapter.connect()
        base = f"https://127.0.0.1:{adapter.port}"
        try:
            async with httpx.AsyncClient(base_url=base, timeout=10, verify=False) as http, \
                    httpx.AsyncClient(base_url=base, timeout=10, verify=False) as http2, \
                    httpx.AsyncClient(base_url=base, timeout=10, verify=False) as raw:
                pq_caps = list(c.PQ_CAPS)
                # A phone without the capabilities pairs with P-256 and keeps working that way.
                early = App(http2, crypto, caps=[])
                assert (await early.pair(_pair_code(manager, capsys), "early")).status_code == 200 and not early.pq
                text = _pair_code(manager, capsys)

                # 1. Downloaded keys that do not match the QR: the app stops and sends no pairing request.
                calls: list = []
                http.event_hooks["request"] = [lambda request: _note(calls, request)]
                for swap in (lambda k: {**k, "kem": c.b64e(c.mlkem_public(c.mlkem_private(os.urandom(64))))},
                             lambda k: {**k, "dsa": c.b64e(c.mldsa_public(c.mldsa_private(os.urandom(32))))}):
                    calls.clear()
                    with pytest.raises(c.CryptoError, match="do not match the QR"):
                        await App(http, crypto, caps=pq_caps).pair(text, "tricked", swap_keys=swap)
                    assert calls == ["/v1/pq-keys"]
                http.event_hooks["request"] = []

                # 2. A P-256 pairing request from a phone that lists the post-quantum capabilities (its code lost
                # the fingerprint on the way): refused, and the code is not used up.
                for caps in (pq_caps, pq_caps[::-1] + ["other"]):
                    r = await App(http, crypto, caps=caps).pair(text, "downgrade", force_classic=True)
                    assert r.status_code == 403 and r.json()["error"]["code"] == "pq_expected", (caps, r.text)

                # 2b. A pairing request changed on the path. The capability list is inside the sealed box, so it
                # cannot be removed or changed: any change to the box, or removing or changing the post-quantum
                # part to get a P-256 pairing, makes the request unreadable. The code is not used up.
                def flip(value: str) -> str:
                    """The base64url value with one byte changed."""
                    raw = bytearray(c.b64d(value))
                    raw[len(raw) // 2] ^= 1
                    return c.b64e(bytes(raw))

                other_kem = c.b64e(c.mlkem_public(c.mlkem_private(os.urandom(64))))
                for change in (lambda b: {k: v for k, v in b.items() if k != "pq"},
                               lambda b: {**b, "box": flip(b["box"])},
                               lambda b: {**b, "pq": {**b["pq"], "ct": flip(b["pq"]["ct"])}},
                               lambda b: {**b, "pq": {**b["pq"], "epk": other_kem}}):
                    r = await App(http, crypto, caps=pq_caps).pair(text, "changed", tamper=change)
                    assert r.status_code == 400 and r.json()["error"]["code"] == "bad_pairing", r.text
                # A post-quantum request must list both capabilities itself.
                for caps in ([], ["ml-kem-1024"], None):
                    liar = App(http, crypto, caps=caps)
                    liar.pq_capable = lambda: True
                    r = await liar.pair(text, "no list")
                    assert r.status_code == 400 and r.json()["error"]["code"] == "bad_pairing", (caps, r.text)

                # The same code still pairs in post-quantum mode.
                app = App(http, crypto, caps=pq_caps)
                assert (await app.pair(text, "Pixel 17")).status_code == 200 and app.pq
                assert (await http.get("/v1/profiles")).status_code == 200  # both signatures, both ways

                def headers(pq: bool, text_fn=None, ecdsa: bool = True, dsa_key=None, device=None):
                    """Signature headers for GET /v1/profiles: optionally without or with a wrong part."""
                    stamp, nonce = str(int(time.time())), c.b64e(os.urandom(16))
                    text_ = (text_fn or c.pq_request_string)("GET", "/v1/profiles", stamp, nonce, b"")
                    # The MAC is always the right one, so these cases reach the signature checks.
                    h = {"X-SSMP-Protocol": "1", "X-SSMP-Device": device or app.device_id, "X-SSMP-Time": stamp,
                         "X-SSMP-Nonce": nonce,
                         "X-SSMP-Mac": c.pq_mac(app.request_key, c.pq_request_string("GET", "/v1/profiles", stamp,
                                                                                  nonce, b"")),
                         "X-SSMP-Signature": c.ecdsa_sign(app.sign_key if ecdsa else ec.generate_private_key(
                             ec.SECP256R1()), text_)}
                    if pq:
                        h["X-SSMP-Signature-PQ"] = c.mldsa_sign(dsa_key or app.dsa_key, text_)
                    return h

                def both_ok(r, h) -> bool:
                    """True when the answer carries both of Sealish's signatures over the ssmp/v2 string."""
                    answer = c.pq_response_string(h["X-SSMP-Nonce"], r.status_code, r.content)
                    return (c.ecdsa_ok(app.server_key, answer, r.headers.get("X-SSMP-Signature", ""))
                            and c.mldsa_ok(app.server_dsa, answer, r.headers.get("X-SSMP-Signature-PQ", ""))
                            and c.mac_ok(app.request_key, answer, r.headers.get("X-SSMP-Mac", ""), True))

                def unsigned(r) -> bool:
                    """True when the answer carries neither of Sealish's signatures and no MAC."""
                    return not any(name in r.headers for name in ("X-SSMP-Signature", "X-SSMP-Signature-PQ",
                                                                  "X-SSMP-Mac"))

                h = headers(True)
                good = await raw.get("/v1/profiles", headers=h)
                assert good.status_code == 200 and both_ok(good, h)
                # 3. A post-quantum device's request with only the ECDSA signature (over either string): refused.
                for text_fn in (c.pq_request_string, c.request_string):
                    h = headers(False, text_fn)
                    r = await raw.get("/v1/profiles", headers=h)
                    assert r.status_code == 401 and r.json()["error"]["code"] == "pq_signature_required"
                    assert unsigned(r)  # no valid request signature: Sealish signs nothing for this nonce
                # One of the two signatures wrong, or both over the P-256 string: refused.
                other_dsa = c.mldsa_private(os.urandom(32))
                for h in (headers(True, dsa_key=other_dsa), headers(True, ecdsa=False), headers(True, c.request_string)):
                    r = await raw.get("/v1/profiles", headers=h)
                    assert r.status_code == 401 and r.json()["error"]["code"] == "bad_signature" and unsigned(r)
                # The MAC of a post-quantum device is HMAC-SHA384 over the ssmp/v2 string under its request key:
                # without it, or with any other value, both valid signatures do not pass.
                h = headers(True)
                del h["X-SSMP-Mac"]
                r = await raw.get("/v1/profiles", headers=h)
                assert r.status_code == 401 and r.json()["error"]["code"] == "mac_required" and unsigned(r)
                for name in ("random", "sha256", "v1 string", "another key"):
                    h = headers(True)
                    v2 = c.pq_request_string("GET", "/v1/profiles", h["X-SSMP-Time"], h["X-SSMP-Nonce"], b"")
                    v1 = c.request_string("GET", "/v1/profiles", h["X-SSMP-Time"], h["X-SSMP-Nonce"], b"")
                    h["X-SSMP-Mac"] = {"random": c.b64e(os.urandom(48)), "sha256": c.mac(app.request_key, v2),
                                       "v1 string": c.pq_mac(app.request_key, v1),
                                       "another key": c.pq_mac(os.urandom(32), v2)}[name]
                    r = await raw.get("/v1/profiles", headers=h)
                    assert r.status_code == 401 and r.json()["error"]["code"] == "bad_mac" and unsigned(r), name
                # An unknown device that sends the post-quantum header gets a refusal without any signature.
                h = headers(True, device="unknown-device")
                r = await raw.get("/v1/profiles", headers=h)
                assert r.json()["error"]["code"] == "unauthorized" and unsigned(r)
                # A P-256 device is answered as before: one signature over the ssmp/v1 string.
                assert "X-SSMP-Signature-PQ" not in (await http2.get("/v1/profiles")).headers

                # 4. An answer with only one signature, or without its MAC (removed on the way): the app refuses it.
                for header in ("X-SSMP-Signature-PQ", "X-SSMP-Signature", "X-SSMP-Mac"):
                    http.event_hooks["response"] = [lambda response, header=header: _strip(response, header)]
                    with pytest.raises(c.CryptoError):
                        await http.get("/v1/profiles")
                http.event_hooks["response"] = []
                assert (await http.get("/v1/profiles")).status_code == 200
                # Keys for a post-quantum device always carry the ML-KEM part; without it the app refuses them.
                keys = (await http.get("/v1/keys")).json()
                assert "pq" in keys
                with pytest.raises(c.CryptoError):
                    app._take_keys({k: v for k, v in keys.items() if k != "pq"})
                # The ML-KEM secret is needed: the P-256 secret alone does not open the keys.
                shared = c.ecdh(app.agree_key, c.load_public(c.b64d(keys["epk"])))
                with pytest.raises(c.CryptoError):
                    c.unseal(c.kek_wrap_key(shared), c.b64d(keys["keys"][0]["key"]),
                             c.device_kek_aad(keys["keys"][0]["id"], app.device_id))
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


async def _note(calls: list, request) -> None:
    """httpx request hook: remember the path of every request sent."""
    calls.append(request.url.path)


async def _strip(response, header: str) -> None:
    """httpx response hook: remove one header, as someone on the path could."""
    del response.headers[header]


def test_post_quantum_pairing_modes_cannot_be_mixed(env):
    """A pairing box of one mode does not open in the other: different key derivation and AAD (ssmp/v1, ssmp/v2)."""
    import vectors
    c = vectors.load_crypto()
    v = json.loads((Path(__file__).parent / "vectors.json").read_text())
    p, q = v["pairing"], v["post_quantum"]
    es, ee, ps, pe = (bytes.fromhex(x) for x in (p["es"], p["ee"], q["ps"], q["pe"]))
    assert c.pq_pair_req_key(es, ps).hex() == q["req_key"] != p["req_key"]
    assert c.pq_pair_resp_key(es, ee, ps, pe).hex() == q["resp_key"] != p["resp_key"]
    assert c.pq_pair_req_key(es, b"") != c.pair_req_key(es)  # even without the ML-KEM secret the keys differ
    with pytest.raises(c.CryptoError):  # the right post-quantum key, the P-256 mode's AAD
        c.unseal(bytes.fromhex(q["req_key"]), c.b64d(q["req_box"]), c.pair_req_aad(p["app_epk"]))
    with pytest.raises(c.CryptoError):  # another ML-KEM ciphertext in the AAD
        c.unseal(bytes.fromhex(q["req_key"]), c.b64d(q["req_box"]),
                 c.pq_pair_req_aad(p["app_epk"], q["server_kem_ct"], q["kem_epk"]))
    assert c.pq_request_string("GET", "/x", "1", "n", b"") != c.request_string("GET", "/x", "1", "n", b"")
    assert c.pq_hkdf(bytes(32), "kek") != c.hkdf(bytes(32), "kek")
    # The answer is bound to the capability list Sealish read: with another list in the AAD it does not open.
    aad = lambda caps: c.pq_pair_resp_aad(p["app_epk"], p["server_epk"], q["kem_ct"], q["kem_epk"], q["server_kem_ct"], caps)
    assert aad(q["caps"]) == q["resp_aad"] and q["caps"] == list(c.PQ_CAPS)
    assert c.unseal(bytes.fromhex(q["resp_key"]), c.b64d(q["resp_box"]), aad(q["caps"])).decode() == q["response"]
    for caps in ([], q["caps"][:1], q["caps"][::-1], q["caps"] + ["x"]):
        with pytest.raises(c.CryptoError):
            c.unseal(bytes.fromhex(q["resp_key"]), c.b64d(q["resp_box"]), aad(caps))


def test_rotation_leaves_stored_items_and_relock_seals_them_again(env, monkeypatch, capsys):
    """`rotate-keys` starts a new KEK for what comes after and leaves stored items as they are (same KEK, same
    DEK). `rotate-keys --relock` also seals stored messages, titles and file messages again with the new KEK (a
    new DEK each) and deletes the older KEKs, in both pairing modes. A revoke changes no key."""
    registry, manager, tmp_path = env
    received: list = []
    adapter = _adapter(registry, monkeypatch, received)
    crypto = _crypto(adapter)
    pq_caps = list(crypto.PQ_CAPS)

    async def flow():
        assert await adapter.connect()
        base = f"https://127.0.0.1:{adapter.port}"
        client = lambda: httpx.AsyncClient(base_url=base, timeout=10, verify=False)  # noqa: E731
        try:
            async with client() as h1, client() as h2, client() as h3, client() as h4, client() as h5:
                first = App(h1, crypto, caps=None)  # P-256, paired before the rotation
                assert (await first.pair(_pair_code(manager, capsys), "first")).status_code == 200
                first_pq = App(h2, crypto, caps=pq_caps)  # post-quantum, paired before the rotation
                assert (await first_pq.pair(_pair_code(manager, capsys), "first-pq")).status_code == 200
                assert first_pq.pq
                conv, data = uuid.uuid4().hex, os.urandom(70_000)
                assert (await first.send("default", conv, "before the rotation")).status_code == 200
                up, file_id, file_key = await first.upload("default", conv, data)
                assert up.status_code == 200
                assert (await first.send_file("default", conv, file_id, file_key, "a.bin", "application/octet-stream",
                                              len(data))).status_code == 200
                assert (await first.rename("default", conv, "Old title")).status_code == 200
                await _wait_for(lambda: len(received) == 2)
                old_id, old_kek = first.current, first.keks[first.current]
                page = f"/v1/p/default/conversations/{conv}/messages"
                before = (await h1.get(page)).json()["messages"]
                assert {m["enc"]["kek"] for m in before} == {old_id}
                keyring = adapter._keys.keyring

                def status() -> str:
                    """The `status` line about the encryption keys."""
                    capsys.readouterr()
                    _cli(manager, sealish_cmd="status")
                    return next(l for l in capsys.readouterr().out.splitlines() if l.startswith("Encryption keys:"))

                assert "1 (new and stored messages use it)" in status()

                # 1. A rotation without the parameter: a new KEK, and nothing stored is touched.
                capsys.readouterr()
                _cli(manager, sealish_cmd="rotate-keys", relock=False)
                said = capsys.readouterr().out
                assert "Stored ones keep the key they have" in said and "rotate-keys --relock" in said, said
                assert "encrypted again" not in said and "deleted." not in said
                mid_id = keyring.current()[0]
                # The old KEK is still handed out, because the stored items are locked with it.
                assert mid_id != old_id and keyring.ids() == [old_id, mid_id] and keyring.older() == [old_id]
                assert adapter._store.kek_ids_in_use() == {old_id}
                unchanged = (await h1.get(page)).json()["messages"]
                assert [m["enc"] for m in unchanged] == [m["enc"] for m in before]  # the same KEK id, DEK and content
                told = (await h1.get("/v1/p/default/sync", params={"cursor": 0, "wait": 0})).json()["events"]
                assert [e["data"] for e in told if e["kind"] == "keys"] == [{"kek": mid_id}]  # "fetch the KEKs"
                assert "2: the newest for new messages, 1 older one(s) kept for stored messages" in status()
                # Nothing new is accepted under the older KEK: a device that has not heard of the rotation is told
                # to fetch the keys, for a message and for a title.
                refused = await first.send("default", conv, "after the rotation", follow_keys=False)
                assert first.current == old_id and refused.status_code == 409
                assert refused.json()["error"]["code"] == "old_key" and len(received) == 2
                title = first.c.seal_envelope(old_id, first.keks[old_id], b"New name",
                                              lambda kek: first.c.title_aad(conv, kek))
                renamed = await h1.patch(f"/v1/p/default/conversations/{conv}", json={"title": title})
                assert renamed.status_code == 409 and renamed.json()["error"]["code"] == "old_key"
                # Every sync answer names the current KEK, so the app knows before it sends anything.
                for params in ({"cursor": -1}, {"cursor": 0, "wait": 0}):
                    assert (await h1.get("/v1/p/default/sync", params=params)).json()["kek"] == mid_id
                # The app's send fetches the keys after the refusal and sends once more, under the new KEK.
                sent = await first.send("default", conv, "after the rotation")
                assert sent.status_code == 200 and first.current == mid_id
                assert sent.json()["message"]["enc"]["kek"] == mid_id and set(first.keks) == {old_id, mid_id}
                await _wait_for(lambda: len(received) == 3)
                # Stored items now name two KEKs: the earlier ones theirs, the new one the new KEK.
                assert adapter._store.kek_ids_in_use() == {old_id, mid_id}
                # A device paired after the rotation gets both KEKs and reads everything, old and new.
                between = App(h3, crypto, caps=None)
                assert (await between.pair(_pair_code(manager, capsys), "between")).status_code == 200
                assert set(between.keks) == {old_id, mid_id} and between.current == mid_id
                events = (await between.sync("default"))["events"]
                assert [e["data"]["body"].get("text") for e in events if e["kind"] == "message"
                        and e["data"]["type"] == "text"] == ["before the rotation", "after the rotation"]
                # A device paired before reads the new message once it fetched the keys.
                last = next(m for m in (await h2.get(page)).json()["messages"] if m["enc"]["kek"] == mid_id)
                with pytest.raises(crypto.CryptoError):
                    first_pq.open_message(last)  # this app has not fetched the new KEK yet
                await first_pq.refresh_keys()
                assert first_pq.open_message(last)["body"]["text"] == "after the rotation"

                # 2. A rotation with --relock: a new KEK, everything stored sealed again, the older KEKs deleted.
                with_two = (await h1.get(page)).json()["messages"]
                capsys.readouterr()
                _cli(manager, sealish_cmd="rotate-keys", relock=True)
                said = capsys.readouterr().out
                assert "encrypted again with the new key" in said and "2 older key(s) were deleted" in said, said
                assert "chats.db from before this command no longer opens" in said and "were kept" not in said
                new_id = keyring.current()[0]
                assert new_id not in (old_id, mid_id) and keyring.ids() == [new_id] and keyring.older() == []
                assert keyring.get(old_id) is None and keyring.get(mid_id) is None  # deleted, not only unused
                assert adapter._store.kek_ids_in_use() == {new_id}
                assert "1 (new and stored messages use it)" in status()
                # A message sealed with a deleted KEK is refused like any old one; the app fetches and sends again.
                refused = await first.send("default", conv, "after the relock", follow_keys=False)
                assert refused.status_code == 409 and refused.json()["error"]["code"] == "old_key"
                sent = await first.send("default", conv, "after the relock")
                assert sent.status_code == 200 and sent.json()["message"]["enc"]["kek"] == new_id
                await _wait_for(lambda: len(received) == 4)
                texts = ["before the rotation", "after the rotation", "after the relock"]

                # Devices paired after it hold only the current KEK and read everything old.
                for http, caps in ((h4, None), (h5, pq_caps)):
                    late = App(http, crypto, caps=caps)
                    assert (await late.pair(_pair_code(manager, capsys), "late")).status_code == 200
                    assert set(late.keks) == {new_id}
                    events = (await late.sync("default"))["events"]
                    assert [e["data"]["body"].get("text") for e in events if e["kind"] == "message"
                            and e["data"]["type"] == "text"] == texts
                    assert [e["data"] for e in events if e["kind"] == "keys"] == [{"kek": new_id}]  # "fetch the KEKs"
                    assert [e["data"]["title"] for e in events if e["kind"] == "conversation"][-1] == "Old title"
                    opened = [late.open_message(m) for m in (await http.get(page)).json()["messages"]]
                    file_body = next(m["body"] for m in opened if m["type"] == "file")
                    assert await late.download("default", file_body["file_id"], crypto.b64d(file_body["key"])) == data
                    keys = (await http.get("/v1/keys")).json()
                    assert [k["id"] for k in keys["keys"]] == [new_id] and ("pq" in keys) == late.pq

                # Whoever holds only the older KEKs (a revoked phone, say) cannot unlock what is delivered now.
                after = (await h1.get(page)).json()["messages"]
                assert {m["enc"]["kek"] for m in after} == {new_id}
                for m in after:
                    assert m["enc"]["dek"] not in {b["enc"]["dek"] for b in with_two}  # a new DEK, not the old one
                    for kek_id in (old_id, new_id):
                        body_aad, dek_aad = crypto.msg_aad(m["conversation_id"], m["id"], m["sender"], m["type"], kek_id)
                        with pytest.raises(Exception):
                            crypto.unseal(old_kek, crypto.b64d(m["enc"]["dek"]), dek_aad)
                    with pytest.raises(crypto.CryptoError):
                        first_pq.open_message(m)  # this app has not fetched the new KEK yet
                # Devices paired before fetch the new KEK and go on; they keep the older ones for their own cache.
                for app in (first, first_pq, between):
                    await app.refresh_keys()
                    assert {old_id, new_id} <= set(app.keks) and app.current == new_id
                    assert sorted(app.open_message(m)["body"].get("text") for m in after
                                  if m["type"] == "text") == sorted(texts)  # the page lists the newest first
                    assert app.open_message(before[0])  # an envelope cached before the rotation still opens
                assert [k["id"] for k in (await h1.get("/v1/keys")).json()["keys"]] == [new_id]
                assert [c["title"] for c in await first.conversations("default")] == ["Old title"]

                # 3. Revoking a device changes no key: no new KEK, nothing stored is touched.
                stored = [m["enc"] for m in (await h1.get(page)).json()["messages"]]
                capsys.readouterr()
                _cli(manager, sealish_cmd="revoke", device_id=first_pq.device_id[:8])
                said = capsys.readouterr().out
                assert "Revoked 1 device(s)" in said and "No encryption key changed" in said, said
                assert "rotate-keys --relock" in said
                assert keyring.current()[0] == new_id and keyring.ids() == [new_id]
                assert (await h2.get(page)).status_code == 401
                await first.refresh_keys()
                assert first.current == new_id
                assert [m["enc"] for m in (await h1.get(page)).json()["messages"]] == stored
                assert (await first.send("default", conv, "after the revoke")).status_code == 200
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_interrupted_relock_loses_nothing_and_keys_are_deleted_only_when_unused(env, monkeypatch):
    """A re-lock that stops part-way leaves every item readable and keeps the old KEK; the next run finishes it.
    A KEK that any profile's item still names (here: one that cannot be opened, then one whose KEK id cannot be
    read) is never deleted. Once nothing names it, it is deleted for good."""
    import sqlite3
    store_mod = sys.modules[next(m for m in sys.modules if m.endswith("sealish.store"))]
    home = Path(os.environ["HERMES_HOME"])
    devices = store_mod.devices_store()
    main = store_mod.chats_store(devices.keyring)
    work_dir = home / "profiles" / "work" / "plugin-data" / "sealish"
    work_dir.mkdir(parents=True)
    work = store_mod.Store(work_dir / "chats.db", keyring=devices.keyring)
    try:
        old_id = devices.keyring.current()[0]
        for store, count in ((main, 6), (work, 3)):
            for i in range(count):
                store.add_message(f"m{i}", "c1", "user", "text", {"text": f"text {i}"}, "sent")
            store.rename_conversation("c1", "A title")
        everything = lambda s: ([s.message(f"m{i}")["body"]["text"] for i in range(3)],  # noqa: E731
                                [s.open_title(c["id"], c["title"]) for c in s.conversations_page()[0]],
                                [s.plain(e["data"])["body"]["text"] for e in s.events_after(0) if e["kind"] == "message"],
                                [s.open_title(e["data"]["id"], e["data"]["title"]) for e in s.events_after(0)
                                 if e["kind"] == "conversation"])
        plain_before = [everything(main), everything(work)]
        import shutil
        main._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        backup = home / "backup-chats.db"  # a backup of chats.db from before the rotation
        shutil.copy(main.path, backup)
        new_id = devices.keyring.rotate()
        assert not devices.keyring.delete(new_id) and devices.keyring.current()[0] == new_id  # never the current one

        # The process dies after four items.
        seal, calls = store_mod.Store._seal_body, []

        def dying(self, *args):
            """Seal like the real method, then stop for good at the fifth item."""
            calls.append(1)
            if len(calls) > 4:
                raise KeyboardInterrupt("stopped part-way")
            return seal(self, *args)

        monkeypatch.setattr(store_mod.Store, "_seal_body", dying)
        with pytest.raises(KeyboardInterrupt):
            store_mod.relock_all(devices)
        monkeypatch.setattr(store_mod.Store, "_seal_body", seal)
        assert devices.keyring.ids() == [old_id, new_id]  # both kept: items of both exist
        assert main.kek_ids_in_use() == {old_id, new_id} and work.kek_ids_in_use() == {old_id}
        assert [everything(main), everything(work)] == plain_before

        # One item in the other profile cannot be opened (changed on disk): its KEK must stay.
        raw = sqlite3.connect(work.path)
        env_text = raw.execute("SELECT body FROM messages WHERE id = 'm2'").fetchone()[0]
        broken = json.loads(env_text)
        broken["ct"] = broken["ct"][:-4] + ("AAAA" if not broken["ct"].endswith("AAAA") else "BBBB")
        raw.execute("UPDATE messages SET body = ? WHERE id = 'm2'", (json.dumps(broken),))
        raw.commit()
        done = store_mod.relock_all(devices)
        assert done["unreadable"] == 1 and done["deleted"] == 0 and done["kept"] == 1, done
        assert devices.keyring.ids() == [old_id, new_id]
        assert main.kek_ids_in_use() == {new_id} and work.kek_ids_in_use() == {old_id, new_id}
        assert everything(main) == plain_before[0]

        # The same item names no KEK at all: which KEK it needs is unknown, so again none is deleted.
        nameless = {k: v for k, v in json.loads(env_text).items() if k != "kek"}
        raw.execute("UPDATE messages SET body = ? WHERE id = 'm2'", (json.dumps(nameless),))
        raw.commit()
        done = store_mod.relock_all(devices)
        assert done["deleted"] == 0 and done["kept"] == 1 and devices.keyring.ids() == [old_id, new_id], done
        assert work.kek_ids_in_use() == {"?", new_id} and devices.keyring.get(old_id) is not None

        # The item is whole again: the next run locks it with the current KEK and the old KEK is deleted. So is a
        # KEK that an earlier version had marked as retired (kept, not handed out).
        raw.execute("UPDATE messages SET body = ? WHERE id = 'm2'", (env_text,))
        raw.commit()
        raw.close()
        devices._db.execute("INSERT INTO keks (id, wrapped, created, retired) VALUES ('fromearlier', x'00', 1, 2)")
        assert devices.keyring.ids() == [old_id, new_id] and devices.keyring.older() == ["fromearlier", old_id]
        done = store_mod.relock_all(devices)
        assert done == {"relocked": 1, "unreadable": 0, "deleted": 2, "kept": 0}, done
        assert devices.keyring.ids() == [new_id] and devices.keyring.older() == []
        assert devices.keyring.get(old_id) is None
        assert [r[0] for r in devices._db.execute("SELECT id FROM keks")] == [new_id]  # the rows are gone
        again = store_mod.devices_store()  # another process (the gateway) does not find it either
        try:
            assert again.keyring.get(old_id) is None and again.keyring.current()[0] == new_id
        finally:
            again.close()
        for store in (main, work):  # one event tells apps to fetch the KEKs
            assert [e["data"] for e in store.events_after(0) if e["kind"] == "keys"] == [{"kek": new_id}]
        assert [everything(main), everything(work)] == plain_before
        assert store_mod.relock_all(devices) == {"relocked": 0, "unreadable": 0, "deleted": 0, "kept": 0}
        # The backup from before the re-lock no longer opens: its KEK is deleted (said by the command and the docs).
        (home / "restored").mkdir()
        shutil.copy(backup, home / "restored" / "chats.db")
        restored = store_mod.Store(home / "restored" / "chats.db", keyring=devices.keyring)
        try:
            assert restored.kek_ids_in_use() == {old_id}
            assert restored.relock() == (0, 20) and restored.kek_ids_in_use() == {old_id}  # nothing opens
        finally:
            restored.close()
        # While KEKs are counted and deleted (the key lock held alone), no item can be sealed: a writer waits.
        import threading
        writer = threading.Thread(target=lambda: main.add_message("late", "c1", "user", "text", {"text": "late"}, "sent"))
        with store_mod.KeyUse(devices.keyring.folder).hold(alone=True):
            writer.start()
            writer.join(0.5)
            assert writer.is_alive() and main.message("late") is None
        writer.join(5)
        assert main.message("late")["body"]["text"] == "late" and main.kek_ids_in_use() == {new_id}
    finally:
        for store in (main, work, devices):
            store.close()


def test_setting_that_refuses_ecc_only_phones(env, monkeypatch, capsys, caplog):
    """The setup question "allow phones that only support elliptic-curve cryptography?": yes by default; with no,
    a pairing without the post-quantum capabilities is refused with a clear sentence, the ECC-only phones paired
    are revoked after a confirmation (none without it), and the hybrid pairing itself is unchanged."""
    registry, manager, tmp_path = env
    received: list = []
    adapter = _adapter(registry, monkeypatch, received)
    crypto = _crypto(adapter)
    package = manager._cli_commands["sealish"]["handler_fn"].__module__.rsplit(".", 1)[0]
    cli, store = sys.modules[package + ".cli"], sys.modules[package + ".store"]
    pq_caps = list(crypto.PQ_CAPS)
    setup = dict(sealish_cmd="setup", port=None, host=None, name="", app_address=None)

    def status() -> str:
        """The `status` line about ECC-only phones."""
        capsys.readouterr()
        _cli(manager, sealish_cmd="status")
        return next(l for l in capsys.readouterr().out.splitlines() if l.startswith("ECC-only phones:"))

    def ask(*answers) -> tuple[list, str]:
        """Run the interactive setup with Enter everywhere except the ECC-only question and its confirmation;
        returns (the questions asked, what was printed)."""
        asked, feed = [], iter(answers)

        def answer(question: str) -> str:
            """Answer one terminal question."""
            asked.append(question)
            return next(feed) if "elliptic-curve" in question or "Revoke them" in question else ""

        monkeypatch.setattr("builtins.input", answer)
        monkeypatch.setattr(cli, "_profiles", lambda: [("default", True)])
        monkeypatch.setattr(cli, "this_machine", lambda host: ["127.0.0.1"])
        capsys.readouterr()
        cli.interactive_setup_all()
        return asked, capsys.readouterr().out

    # a. Allowed (by the fixture): the question is asked with "y" as the kept answer, and Enter changes nothing.
    assert store.ecc_only_allowed() and status().startswith("ECC-only phones:  allowed (not recommended)")
    asked, out = ask("")
    question = next(q for q in asked if "elliptic-curve" in q)
    assert question == "Allow phones that only support elliptic-curve cryptography (ECC)? (y/n) [y]: "
    assert "below Android 17 or iOS 26" in out and "still uses P-256 together with ML-KEM and ML-DSA" in out
    assert store.ecc_only_allowed()

    async def flow():
        with caplog.at_level("INFO"):
            assert await adapter.connect()
        base = f"https://127.0.0.1:{adapter.port}"
        client = lambda: httpx.AsyncClient(base_url=base, timeout=10, verify=False)  # noqa: E731
        try:
            async with client() as h1, client() as h2, client() as h3, client() as h4, client() as h5, client() as h6:
                old_app = App(h1, crypto, caps=None)  # an older app version: no capability list
                old_phone = App(h2, crypto, caps=[])  # an older phone: an empty list
                gone = App(h3, crypto, caps=None)  # an ECC-only phone that was revoked before
                modern = App(h4, crypto, caps=pq_caps)
                for app, name in ((old_app, "Old app"), (old_phone, "Old phone"), (gone, "Gone"), (modern, "Modern")):
                    assert (await app.pair(_pair_code(manager, capsys), name)).status_code == 200
                assert modern.pq and not old_app.pq and not old_phone.pq
                _cli(manager, sealish_cmd="revoke", device_id=gone.device_id[:8])
                conv = uuid.uuid4().hex
                assert (await old_app.send("default", conv, "from the old app")).status_code == 200
                await _wait_for(lambda: len(received) == 1)
                kek_before = adapter._keys.keyring.current()[0]

                # c. Switching to "no" without confirming: the phones are listed, nothing changes.
                answers: list = []
                monkeypatch.setattr("builtins.input", lambda q: answers.append(q) or "n")
                capsys.readouterr()
                _cli(manager, **setup, yes=False, ecc_only_phones=False)
                out = capsys.readouterr().out
                assert "2 paired device(s) use elliptic-curve cryptography only and will stop working" in out
                assert old_app.device_id[:12] in out and "Old app" in out and "Old phone" in out
                assert "Gone" not in out and "Modern" not in out  # not the revoked one, not the post-quantum one
                assert len(answers) == 1 and "Revoke them" in answers[0] and "Nothing changed" in out
                assert store.ecc_only_allowed() and adapter._keys.keyring.current()[0] == kek_before
                assert (await h1.get("/v1/profiles")).status_code == 200
                assert (await h2.get("/v1/profiles")).status_code == 200
                # The same through the interactive setup: "n" to the question, "n" to the confirmation.
                asked, out = ask("n", "n")
                assert "will stop working" in out and "Nothing changed" in out and store.ecc_only_allowed()
                assert (await h1.get("/v1/profiles")).status_code == 200

                # c. Confirmed: both ECC-only phones are revoked, no key changes, the post-quantum phone goes on.
                asked, out = ask("n", "y")
                assert "Revoked 2 device(s)" in out and "No encryption key changed" in out
                assert "travelled under P-256 alone" in out and "rotate-keys --relock" in out
                assert "Only phones with post-quantum cryptography (PQC) can pair now" in out
                assert not store.ecc_only_allowed()
                assert json.loads((store.deployment_dir() / "config.json").read_text())["allow_ecc_only_phones"] is False
                assert (await h1.get("/v1/profiles")).status_code == 401
                assert (await h2.get("/v1/profiles")).status_code == 401
                assert adapter._keys.ecc_only_devices() == []
                assert adapter._keys.keyring.current()[0] == kek_before  # a revoke changes no key
                assert adapter._store.kek_ids_in_use() == {kek_before}
                await modern.refresh_keys()
                texts = [e["data"]["body"]["text"] for e in (await modern.sync("default"))["events"]
                         if e["kind"] == "message"]
                assert texts == ["from the old app"]  # what the revoked phone wrote stays readable
                assert (await modern.send("default", conv, "still here")).status_code == 200
                line = status()
                assert line.startswith("ECC-only phones:  refused") and "P-256 together with ML-KEM and ML-DSA" in line
                asked, _ = ask("")  # a re-run shows "n" as the kept answer; Enter keeps it and asks nothing more
                assert any(q.endswith("(ECC)? (y/n) [n]: ") for q in asked) and not store.ecc_only_allowed()
                assert not any("Revoke them" in q for q in asked)

                # b. A pairing without the post-quantum capabilities is refused with a clear sentence; no restart.
                adapter._hub._pair_attempts.clear()  # this test pairs more often than the limit of ten a minute
                text = _pair_code(manager, capsys)
                for caps in (None, [], ["ml-kem-1024"], ["something-else"]):
                    r = await App(h5, crypto, caps=caps).pair(text, "older phone")
                    assert r.status_code == 403 and r.json()["error"]["code"] == "pq_required", r.text
                    sentence = r.json()["error"]["message"]
                    assert sentence.startswith("This Hermes accepts only phones with post-quantum cryptography (PQC).")
                    assert "Android 17 or newer" in sentence and "iOS 26 or newer" in sentence
                # A capable phone whose code lost its post-quantum part gets the more exact answer, as before.
                r = await App(h5, crypto, caps=pq_caps).pair(text, "capable", force_classic=True)
                assert r.status_code == 403 and r.json()["error"]["code"] == "pq_expected"
                # None of these used the code up: a phone with post-quantum cryptography pairs with it, hybrid
                # as always (P-256 keys together with ML-KEM and ML-DSA keys).
                second = App(h5, crypto, caps=pq_caps)
                assert (await second.pair(text, "second modern")).status_code == 200 and second.pq
                device = adapter._keys.device(second.device_id)
                assert device["pq"] and len(device["agree_public"]) == 65 and device["kem_public"] and device["dsa_public"]
                assert (await second.send("default", conv, "from the second")).status_code == 200
                adapter._hub._pair_attempts.clear()
                # The refusal does not tell whether a code is valid: a wrong code gets the same answer.
                r = await App(h6, crypto, caps=None).pair(_pair_code(manager, capsys), "older phone", code="AAAA-AAAA")
                assert r.status_code == 403 and r.json()["error"]["code"] == "pq_required"

                # Allowed again (the flag, no question needed): an older phone pairs with P-256.
                capsys.readouterr()
                _cli(manager, **setup, yes=False, ecc_only_phones=True)
                assert "can pair again" in capsys.readouterr().out and store.ecc_only_allowed()
                back = App(h6, crypto, caps=None)
                assert (await back.pair(_pair_code(manager, capsys), "back")).status_code == 200 and not back.pq
                assert status().startswith("ECC-only phones:  allowed")

                # c. With --yes the revocation needs no question.
                monkeypatch.setattr("builtins.input", lambda q: pytest.fail(f"asked: {q}"))
                capsys.readouterr()
                _cli(manager, **setup, yes=True, ecc_only_phones=False)
                assert "Revoked 1 device(s)" in capsys.readouterr().out and not store.ecc_only_allowed()
                assert (await h6.get("/v1/profiles")).status_code == 401
                # Nothing to revoke: switching off and on again asks nothing and revokes nothing.
                _cli(manager, **setup, yes=False, ecc_only_phones=True)
                _cli(manager, **setup, yes=False, ecc_only_phones=False)
                out = capsys.readouterr().out
                assert "will stop working" not in out and not store.ecc_only_allowed()
                assert (await h4.get("/v1/profiles")).status_code == 200  # the post-quantum phones were never touched
                assert (await h5.get("/v1/profiles")).status_code == 200
        finally:
            await adapter.disconnect()

    asyncio.run(flow())
    assert not any("refused (setup setting)" in r.getMessage() for r in caplog.records)  # it was allowed at start
    # The gateway's log says it at start when such phones are refused.
    second = _adapter(registry, monkeypatch, [])

    async def restart():
        with caplog.at_level("INFO"):
            assert await second.connect()
        await second.disconnect()

    asyncio.run(restart())
    assert any("elliptic-curve cryptography are refused" in r.getMessage() for r in caplog.records)

    # d. A Hermes whose Python lacks the algorithms cannot switch to "no", and says why.
    _cli(manager, **setup, yes=True, ecc_only_phones=True)
    monkeypatch.setattr(crypto, "pq_available", lambda: False)
    capsys.readouterr()
    _cli(manager, **setup, yes=True, ecc_only_phones=False)
    out = capsys.readouterr().out
    assert "Not changed" in out and "no phone could pair then" in out and "OpenSSL 3.5" in out
    assert store.ecc_only_allowed() and status().startswith("ECC-only phones:  allowed")
    asked, out = ask("n")
    assert "Not changed" in out and store.ecc_only_allowed() and not any("Revoke them" in q for q in asked)
    # If the algorithms disappear after the setting was made (a changed Python), status and the log say that
    # no phone can pair and how to get out.
    monkeypatch.setattr(crypto, "pq_available", lambda: True)
    _cli(manager, **setup, yes=True, ecc_only_phones=False)
    text = _pair_code(manager, capsys)  # made while the algorithms were there
    monkeypatch.setattr(crypto, "pq_available", lambda: False)
    line = status()
    assert "no phone can pair now" in line and "--ecc-only-phones" in line
    _cli(manager, sealish_cmd="pair")  # no code is made: nobody could use it
    out = capsys.readouterr().out
    assert "No phone can pair now" in out and "setup --ecc-only-phones" in out and "ssmp1." not in out
    third = _adapter(registry, monkeypatch, [])

    async def broken():
        with caplog.at_level("ERROR"):
            assert await third.connect()
        try:
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{third.port}", timeout=10, verify=False) as http:
                r = await App(http, crypto, caps=None).pair(text, "older phone")
                assert r.status_code == 403 and r.json()["error"]["code"] == "pq_required"
        finally:
            await third.disconnect()

    asyncio.run(broken())
    assert any("No phone can pair" in r.getMessage() for r in caplog.records)


def test_ecc_only_phones_are_refused_by_default(env, monkeypatch, capsys):
    """A setup that never answered the question refuses phones with P-256 only; a phone paired that way before
    keeps working, and `pair`, `devices` and `status` name it with what to do."""
    registry, manager, tmp_path = env
    adapter = _adapter(registry, monkeypatch, [])
    crypto = _crypto(adapter)
    if not crypto.pq_available():
        pytest.skip("this Python has no ML-KEM and ML-DSA")
    store = sys.modules[crypto.__name__.replace(".crypto", ".store")]
    path = store.deployment_dir() / "config.json"
    old_text = _pair_code(manager, capsys)

    async def flow():
        """Pair a P-256 phone while that is allowed, then go back to a setup without an answer."""
        assert await adapter.connect()
        try:
            async with _client(adapter) as h1, _client(adapter) as h2:
                old = await _paired(h1, adapter, old_text, "android16")
                # A config file without the entry (a setup from before the setting, or one that never answered).
                data = json.loads(path.read_text())
                del data["allow_ecc_only_phones"]
                path.write_text(json.dumps(data))
                assert not store.ecc_only_allowed() and store.load_shared_config()["allow_ecc_only_phones"] is False
                store.save_shared_config(data["host"], data["port"], app_address="x:1")  # another setting keeps it
                assert not store.ecc_only_allowed()
                # A new P-256 pairing is refused, with the sentence for the user; the code is not used up.
                capsys.readouterr()
                _cli(manager, sealish_cmd="pair")
                out = capsys.readouterr().out
                text = next(l.strip() for l in out.splitlines() if l.strip().startswith("ssmp1."))
                assert "Only phones with post-quantum cryptography can pair" in out
                assert "Warning: 1 paired phone(s) use elliptic-curve cryptography (P-256) only" in out
                assert "android16" in out
                r = await App(h2, crypto, caps=None).pair(text, "another old phone")
                assert r.status_code == 403 and r.json()["error"]["code"] == "pq_required"
                # The phone paired before goes on, and a phone with post-quantum cryptography pairs with that code.
                assert (await h1.get("/v1/profiles")).status_code == 200 and old.device_id
                new = App(h2, crypto, caps=list(crypto.PQ_CAPS))
                assert (await new.pair(text, "android17")).status_code == 200 and new.pq
        finally:
            await adapter.disconnect()

    asyncio.run(flow())
    capsys.readouterr()
    _cli(manager, sealish_cmd="status")
    out = capsys.readouterr().out
    assert "ECC-only phones:  refused: only phones with post-quantum cryptography pair" in out
    assert "Warning: 1 paired phone(s)" in out and "android16" in out and "android17" not in out.split("Warning:")[1]
    _cli(manager, sealish_cmd="devices")
    assert "Warning: 1 paired phone(s)" in capsys.readouterr().out
    # `setup --no-ecc-only-phones` offers to revoke it although the setting already refuses such phones; two more
    # phones of that kind (entries made directly) go with it, and all three cost one new encryption key.
    devices = store.devices_store()
    try:
        first = devices.ecc_only_devices()[0]
        row = devices._db.execute("SELECT agree_public, sign_public FROM devices WHERE id = ?", (first["id"],)).fetchone()
        for name in ("extra-1", "extra-2"):
            extra = devices.redeem_pair_code(devices.new_pair_code(), name)
            devices.set_device_keys(extra, bytes(row["agree_public"]), bytes(row["sign_public"]))
        key_before, keys_before = devices.keyring.current()[0], len(devices.keyring.ids())
    finally:
        devices.close()
    setup = dict(sealish_cmd="setup", port=None, host=None, name="", app_address=None)
    monkeypatch.setattr("builtins.input", lambda q: "n")
    _cli(manager, **setup, yes=False, ecc_only_phones=False)
    assert "these phones stay paired; new ones are refused" in capsys.readouterr().out
    _cli(manager, **setup, yes=True, ecc_only_phones=False)
    out = capsys.readouterr().out
    assert "Revoked 3 device(s)." in out and "No encryption key changed" in out and "rotate-keys --relock" in out
    devices = store.devices_store()
    try:
        assert devices.ecc_only_devices() == []
        assert devices.keyring.current()[0] == key_before and len(devices.keyring.ids()) == keys_before
    finally:
        devices.close()
    _cli(manager, sealish_cmd="devices")
    assert "Warning:" not in capsys.readouterr().out
    # The first setup of a Hermes saves "refused" unless --ecc-only-phones is given.
    path.unlink()
    _cli(manager, sealish_cmd="setup", port=None, host=None, name="", yes=False, app_address=None)
    assert json.loads(path.read_text())["allow_ecc_only_phones"] is False


def test_gateway_setup_wizard_asks_about_ecc_only_phones(env, monkeypatch, capsys):
    """Sealish's step in `hermes gateway setup` asks the same question, with the saved answer as its default."""
    _, manager, _ = env
    package = manager._cli_commands["sealish"]["handler_fn"].__module__.rsplit(".", 1)[0]
    from importlib import import_module
    wizard, store = import_module(package + ".wizard"), sys.modules[package + ".store"]
    import hermes_cli.gateway_setup_wizard as gateway_wizard
    import hermes_cli.setup as hermes_setup
    monkeypatch.setattr(gateway_wizard, "confirm_reconfigure", lambda *a: True)
    monkeypatch.setattr(hermes_setup, "prompt", lambda question, default="": default)
    asked: list = []

    def run(allow: bool) -> str:
        """One wizard run that answers the ECC-only question with ``allow`` and everything else with no."""
        def yes_no(question: str, default: bool) -> bool:
            """Record the question and its default; answer."""
            asked.append((question.strip(), default))
            return allow if "elliptic-curve" in question else False

        monkeypatch.setattr(hermes_setup, "prompt_yes_no", yes_no)
        asked.clear()
        capsys.readouterr()
        wizard.interactive_setup()
        return capsys.readouterr().out

    out = run(True)
    assert ("Allow phones that only support elliptic-curve cryptography (ECC)?", True) in asked
    assert "below Android 17 or iOS 26" in out and store.ecc_only_allowed()
    out = run(False)  # no ECC-only phone is paired: no confirmation is needed
    assert not store.ecc_only_allowed() and "Only phones with post-quantum cryptography (PQC) can pair now" in out
    assert not any("Revoke them" in q for q, _ in asked)
    run(False)
    assert ("Allow phones that only support elliptic-curve cryptography (ECC)?", False) in asked  # the saved answer
    assert not store.ecc_only_allowed()
    out = run(True)
    assert store.ecc_only_allowed() and "can pair again" in out


def _client(adapter):
    """A new HTTP client for one app (each paired app signs with its own keys)."""
    return httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10, verify=False)


def test_pairing_code_works_once_and_not_after_it_expires(env, monkeypatch, capsys):
    """A pairing code pairs one device: a second use is refused, so is a code past its time, a changed request, and
    a request sealed for another Sealish. A refused try gives the app no device id and no keys."""
    registry, manager, _ = env
    adapter = _adapter(registry, monkeypatch, [])
    crypto = _crypto(adapter)

    async def flow():
        assert await adapter.connect()
        try:
            async with _client(adapter) as h1, _client(adapter) as h2, _client(adapter) as h3, _client(adapter) as h4:
                text = _pair_code(manager, capsys)
                first = await _paired(h1, adapter, text, "first")
                # The same code again, from another phone that saw the QR.
                second = App(h2, crypto)
                r = await second.pair(text, "second")
                assert r.status_code == 403 and r.json()["error"]["code"] == "bad_code"
                assert second.device_id == "" and not second.keks
                assert (await h2.get("/v1/profiles")).status_code == 401  # it is not a device
                assert (await first.send("default", uuid.uuid4().hex, "still paired")).status_code == 200
                # A code past its time (5 minutes) is refused.
                late = _pair_code(manager, capsys)
                store = sys.modules[type(adapter).__module__.rsplit(".", 1)[0] + ".store"].devices_store()
                with store._lock:
                    store._db.execute("UPDATE pair_codes SET expires = ?", (time.time() - 1,))
                    store._db.commit()
                r = await App(h3, crypto).pair(late, "late")
                assert r.status_code == 403 and r.json()["error"]["code"] == "bad_code"
                # A request changed on the way does not open, and neither does one sealed for another Sealish's key.
                fresh = _pair_code(manager, capsys)

                def changed(body: dict) -> dict:
                    """The request with one bit of its sealed part changed."""
                    raw = bytearray(crypto.b64d(body["box"]))
                    raw[20] ^= 1
                    return {**body, "box": crypto.b64e(bytes(raw))}

                r = await App(h3, crypto).pair(fresh, "changed", tamper=changed)
                assert r.status_code == 400 and r.json()["error"]["code"] == "bad_pairing", r.text
                other_sealish = ec.generate_private_key(ec.SECP256R1())
                data = crypto.parse_pairing(_pair_code(manager, capsys))
                forged = crypto.pairing_text(data["a"], data["c"], crypto.public_bytes(other_sealish), data["t"])
                r = await App(h4, crypto).pair(forged, "another Sealish's key")
                assert r.status_code == 400 and r.json()["error"]["code"] == "bad_pairing", r.text
                # None of the refused tries left a device behind.
                _cli(manager, sealish_cmd="devices")
                listed = capsys.readouterr().out
                assert "first" in listed and not any(n in listed for n in ("second", "late", "changed", "another"))
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_a_device_revokes_its_own_entry(env, monkeypatch, capsys):
    """After pairing again, an app revokes its old entry itself: that entry is refused from then on and nothing
    else changes (no new KEK, nothing stored is touched); the new entry reads everything."""
    registry, manager, _ = env
    adapter = _adapter(registry, monkeypatch, [])
    crypto = _crypto(adapter)

    async def flow():
        assert await adapter.connect()
        try:
            async with _client(adapter) as h1, _client(adapter) as h2:
                old = App(h1, crypto)
                assert (await old.pair(_pair_code(manager, capsys), "phone")).status_code == 200
                conv = uuid.uuid4().hex
                assert (await old.send("default", conv, "before pairing again")).status_code == 200
                new = App(h2, crypto)
                assert (await new.pair(_pair_code(manager, capsys), "phone")).status_code == 200
                kek_before = new.current
                r = await h1.delete("/v1/device")  # signed by the old entry; the client checks the signed answer
                assert r.status_code == 200 and r.json() == {"revoked": True}, r.text
                again = await h1.delete("/v1/device")
                assert again.status_code == 401 and again.json()["error"]["device"] == old.device_id
                assert (await h1.get("/v1/profiles")).status_code == 401
                # Only the entry changed: no new KEK, and nothing stored was touched.
                await new.refresh_keys()
                assert new.current == kek_before and adapter._keys.keyring.ids() == [kek_before]
                events = (await new.sync("default"))["events"]
                stored = [e["data"] for e in events if e["kind"] == "message" and e["data"]["type"] == "text"]
                assert [m["body"]["text"] for m in stored] == ["before pairing again"]
                assert (await new.send("default", conv, "after")).status_code == 200
        finally:
            await adapter.disconnect()

    asyncio.run(flow())
    capsys.readouterr()
    _cli(manager, sealish_cmd="devices")
    rows = [l for l in capsys.readouterr().out.splitlines() if l.split()[1:3] == ["phone", "P-256"]]  # the table
    assert len(rows) == 2 and sum("revoked" in l for l in rows) == 1, rows


@pytest.mark.parametrize("post_quantum", [False, True])
def test_pairing_again_and_revoking_the_old_device(env, monkeypatch, capsys, post_quantum):
    """The same phone pairs again: it becomes a new device next to the old one, and both work until the old one is
    revoked. From then on the old device is refused on every route, gets no new keys and cannot read what is
    delivered, while the new device and one paired later read everything, old messages included."""
    registry, manager, _ = env
    adapter = _adapter(registry, monkeypatch, [])
    crypto = _crypto(adapter)
    if post_quantum and not crypto.pq_available():
        pytest.skip("this Python has no ML-KEM or ML-DSA")
    caps = list(crypto.PQ_CAPS) if post_quantum else None

    async def flow():
        assert await adapter.connect()
        try:
            async with _client(adapter) as h1, _client(adapter) as h2, _client(adapter) as h3:
                old = App(h1, crypto, caps=caps)
                assert (await old.pair(_pair_code(manager, capsys), "phone")).status_code == 200
                assert old.pq == post_quantum
                conv = uuid.uuid4().hex
                assert (await old.send("default", conv, "before pairing again")).status_code == 200
                r, file_id, file_key = await old.upload("default", conv, b"an old file")
                assert r.status_code == 200
                # Pairing again: new keys on the phone, a new device id, the same chats.
                new = App(h2, crypto, caps=caps)
                assert (await new.pair(_pair_code(manager, capsys), "phone")).status_code == 200
                assert new.device_id != old.device_id and new.pq == post_quantum
                assert new.current == old.current and new.keks == old.keks  # the same KEKs, delivered to other keys

                async def texts(app) -> list:
                    """The texts of the conversation as this device reads them."""
                    events = (await app.sync("default"))["events"]
                    return [e["data"]["body"]["text"] for e in events
                            if e["kind"] == "message" and e["data"]["conversation_id"] == conv
                            and e["data"]["type"] == "text"]

                assert await texts(new) == ["before pairing again"]
                # Until it is revoked, the old pairing keeps working.
                assert (await old.send("default", conv, "old pairing still works")).status_code == 200
                assert await texts(new) == ["before pairing again", "old pairing still works"]
                # Revoking the old device: every route refuses it, with an answer signed by Sealish.
                kek_before = old.current
                _cli(manager, sealish_cmd="revoke", device_id=old.device_id[:8])
                assert "Revoked 1 device(s)" in capsys.readouterr().out
                refused = [await h1.get("/v1/profiles"), await h1.get("/v1/keys"),
                           await h1.get("/v1/p/default/sync", params={"cursor": 0, "wait": 0}),
                           await h1.get("/v1/p/default/commands"), await h1.get(f"/v1/p/default/files/{file_id}"),
                           await old.send("default", conv, "from a revoked device"),
                           await h1.patch("/v1/p/default", json={"name": "Taken over"}),
                           await h1.delete(f"/v1/p/default/conversations/{conv}")]
                assert [r.status_code for r in refused] == [401] * len(refused)
                assert all(r.json()["error"]["code"] == "unauthorized" for r in refused)
                # The revoke changed no key: the new device goes on with the same KEK, which the revoked device
                # also holds. Nothing stored was touched.
                await new.refresh_keys()
                assert new.current == kek_before and adapter._keys.keyring.ids() == [kek_before]
                assert (await new.send("default", conv, "after the revoke")).status_code == 200

                async def delivered() -> list:
                    """The conversation's messages as Sealish delivers them now (sealed)."""
                    events = (await new.http.get("/v1/p/default/sync", params={"cursor": 0, "wait": 0})).json()["events"]
                    return [e["data"] for e in events if e["kind"] == "message" and e["data"]["conversation_id"] == conv]

                assert {m["enc"]["kek"] for m in await delivered()} == {kek_before}
                # For a lost or stolen phone: `rotate-keys --relock`. Everything stored, also what was written
                # after the revoke, is under a KEK that phone never gets, and the KEK it holds is deleted.
                _cli(manager, sealish_cmd="rotate-keys", relock=True)
                assert "1 older key(s) were deleted" in capsys.readouterr().out
                await new.refresh_keys()
                assert new.current != kek_before and new.current not in old.keks
                assert adapter._keys.keyring.ids() == [new.current] and adapter._keys.keyring.get(kek_before) is None
                sealed = await delivered()
                assert sealed and all(m["enc"]["kek"] == new.current for m in sealed)
                for m in sealed:
                    with pytest.raises(crypto.CryptoError):
                        old.open_message(m)
                assert (await texts(new))[:2] == ["before pairing again", "old pairing still works"]
                assert "after the revoke" in await texts(new) and "from a revoked device" not in await texts(new)
                assert await new.download("default", file_id, file_key) == b"an old file"
                # A device paired after that reads the old messages too, with the current KEK only.
                later = App(h3, crypto, caps=caps)
                assert (await later.pair(_pair_code(manager, capsys), "tablet")).status_code == 200
                assert set(later.keks) == {new.current} and await texts(later) == await texts(new)
                # The revoked phone can come back only with a new code.
                again = App(h1, crypto, caps=caps)
                h1.auth = None
                assert (await again.pair(_pair_code(manager, capsys), "phone")).status_code == 200
                assert again.device_id not in (old.device_id, new.device_id) and await texts(again) == await texts(new)
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_profile_added_and_taken_away_while_devices_are_paired(env, monkeypatch, capsys):
    """A profile that starts later appears for devices that are already paired, with the same pairing and keys;
    when it stops it is gone, and when it starts again it is back with its chats."""
    registry, manager, _ = env
    main = _adapter(registry, monkeypatch, [])
    factory = registry.get("sealish").adapter_factory
    home = Path(os.environ["HERMES_HOME"])
    work_home = home / "profiles" / "work"
    work_home.mkdir(parents=True)
    from gateway.config import PlatformConfig

    def work_adapter():
        """A new adapter of the work profile (built in that profile's home)."""
        monkeypatch.setenv("HERMES_HOME", str(work_home))
        monkeypatch.setenv("SEALISH_NAME", "Work")
        try:
            return factory(PlatformConfig(enabled=True, extra={"port": "0"}))
        finally:
            monkeypatch.setenv("HERMES_HOME", str(home))
            monkeypatch.setenv("SEALISH_NAME", "Test Hermes")

    async def flow():
        assert await main.connect()
        work = None
        try:
            async with _client(main) as h1, _client(main) as h2:
                app = await _paired(h1, main, _pair_code(manager, capsys))

                async def profiles(device) -> list:
                    """Profile ids as a device lists them."""
                    return [p["id"] for p in (await device.http.get("/v1/profiles")).json()["profiles"]]

                assert await profiles(app) == ["default"]
                assert (await h1.get("/v1/p/work/commands")).status_code == 404
                # The profile starts: the paired device sees it and chats there with the keys it already has.
                keks = dict(app.keks)
                work = work_adapter()
                assert await work.connect()
                assert await profiles(app) == ["default", "work"]
                conv = uuid.uuid4().hex
                assert (await app.send("work", conv, "in the new profile")).status_code == 200
                await app.refresh_keys()
                assert app.keks == keks  # one set of keys for every profile
                # Its chats are its own: the other profile does not list them.
                assert [c["id"] for c in await app.conversations("work")] == [conv]
                assert conv not in [c["id"] for c in await app.conversations("default")]
                # A device paired now gets both profiles from one code.
                other = await _paired(h2, main, _pair_code(manager, capsys), "second phone")
                assert await profiles(other) == ["default", "work"]
                assert [c["title"] for c in await other.conversations("work")] == ["in the new profile"]
                # The profile stops: gone for both devices, its routes answer 404, the other profile goes on.
                await work.disconnect()
                assert await profiles(app) == ["default"] and await profiles(other) == ["default"]
                assert (await app.send("work", conv, "to a stopped profile")).status_code == 404
                assert (await app.send("default", uuid.uuid4().hex, "the other one works")).status_code == 200
                # It starts again: back for both, with the chat it had.
                work = work_adapter()
                assert await work.connect()
                assert await profiles(other) == ["default", "work"]
                assert [c["id"] for c in await app.conversations("work")] == [conv]
        finally:
            if work is not None:
                await work.disconnect()
            await main.disconnect()

    asyncio.run(flow())


@pytest.mark.parametrize("post_quantum", [False, True])
def test_every_content_field_is_encrypted_at_rest_and_on_the_wire(env, monkeypatch, capsys, tmp_path, post_quantum):
    """Everything a person or Hermes wrote is sealed wherever it is stored or sent: the body of every message type
    (text of both sides, file details with name, caption, preview and file key, cards, statistics), chat titles and
    file contents. None of it appears in the Hermes home on disk or in any answer; no KEK is stored in the clear;
    and each sealed body opens only as the message it belongs to. Plain by design: ids, sender, type, status,
    times, profile and device names, and the value of a tapped card button."""
    registry, manager, _ = env
    received: list = []
    adapter = _adapter(registry, monkeypatch, received)
    crypto = _crypto(adapter)
    if post_quantum and not crypto.pq_available():
        pytest.skip("this Python has no ML-KEM or ML-DSA")
    from hermes_cli.lifecycle import invoke_hook
    said = {  # what each side wrote, by where it is stored
        "user text": "MARK-user-text-7f3a", "agent text": "MARK-agent-text-91c2", "title": "MARK-title-55d0",
        "file name": "MARK-name-3b7e.txt", "file caption": "MARK-caption-c41f", "file content": "MARK-content-0a9d",
        "card command": "MARK-command-e672", "image caption": "MARK-image-caption-2d18", "model": "MARK-model-b0b4"}

    async def flow():
        assert await adapter.connect()
        try:
            async with _client(adapter) as http:
                app = App(http, crypto, caps=list(crypto.PQ_CAPS) if post_quantum else None)
                assert (await app.pair(_pair_code(manager, capsys), "phone")).status_code == 200
                conv = uuid.uuid4().hex
                first = uuid.uuid4().hex
                assert (await app.send("default", conv, said["user text"], mid=first)).status_code == 200
                await _wait_for(lambda: received)
                assert (await app.rename("default", conv, said["title"])).status_code == 200
                r, file_id, file_key = await app.upload("default", conv, said["file content"].encode() * 50)
                assert r.status_code == 200
                assert (await app.send_file("default", conv, file_id, file_key, said["file name"], "text/plain",
                                            len(said["file content"]) * 50, caption=said["file caption"])).status_code == 200
                assert (await adapter.send(conv, said["agent text"])).success
                await adapter.send_exec_approval(chat_id=conv, command=said["card command"], session_key=f"s:{conv}",
                                                 request_id="req-1")
                png = tmp_path / "picture.png"
                png.write_bytes(_png())
                assert (await adapter.send_image_file(conv, str(png), caption=said["image caption"])).success
                monkeypatch.setenv("HERMES_SESSION_PLATFORM", "sealish")
                monkeypatch.setenv("HERMES_SESSION_CHAT_ID", conv)
                invoke_hook("post_api_request", platform="sealish", model=said["model"], context_length=1000,
                            started_at=time.time(), usage={"prompt_tokens": 10, "output_tokens": 5})
                await asyncio.to_thread(invoke_hook, "post_llm_call", platform="sealish")

                async def messages() -> list:
                    """Every message of the chat as sent to the app (sealed)."""
                    events = (await http.get("/v1/p/default/sync", params={"cursor": 0, "wait": 0})).json()["events"]
                    latest = {e["data"]["id"]: e["data"] for e in events if e["kind"] == "message"}
                    return list(latest.values())

                for _ in range(100):
                    if any(m["type"] == "metrics" for m in await messages()):
                        break
                    await asyncio.sleep(0.05)
                sealed = await messages()
                # Every kind of message is there, and the app reads what was written.
                kinds = {(m["sender"], m["type"]) for m in sealed}
                assert kinds == {("user", "text"), ("user", "file"), ("agent", "text"), ("agent", "card"),
                                 ("agent", "file"), ("agent", "metrics")}, kinds
                opened = {(m["sender"], m["type"]): app.open_message(m)["body"] for m in sealed}
                assert opened[("user", "text")]["text"] == said["user text"]
                assert opened[("agent", "text")]["text"] == said["agent text"]
                assert opened[("user", "file")]["name"] == said["file name"]
                assert opened[("user", "file")]["caption"] == said["file caption"]
                assert said["card command"] in opened[("agent", "card")]["text"]
                assert opened[("agent", "file")]["caption"] == said["image caption"] and opened[("agent", "file")]["thumb"]
                assert opened[("agent", "metrics")]["model"] == said["model"]
                assert (await app.conversations("default"))[0]["title"] == said["title"]
                # 1. On the wire: every message carries only an envelope, and no answer has a readable word of it.
                for m in sealed:
                    assert set(m) == {"id", "conversation_id", "sender", "type", "enc", "status", "created"}, set(m)
                    assert set(m["enc"]) == {"v", "kek", "dek", "ct"}
                answers = [await http.get("/v1/p/default/sync", params={"cursor": 0, "wait": 0}),
                           await http.get("/v1/p/default/conversations"),
                           await http.get(f"/v1/p/default/conversations/{conv}/messages"),
                           await http.get(f"/v1/p/default/files/{file_id}"),
                           await http.get(f"/v1/p/default/files/{opened[('agent', 'file')]['file_id']}"),
                           await http.get("/v1/profiles"), await http.get("/v1/keys")]
                assert all(a.status_code == 200 for a in answers)
                secrets_ = [crypto.b64e(file_key), opened[("agent", "file")]["key"], opened[("agent", "file")]["thumb"]]
                for a in answers:
                    for where, word in said.items():
                        assert word.encode() not in a.content, f"{where} is readable in {a.request.url.path}"
                    for word in secrets_:
                        assert word.encode() not in a.content, f"a file key or preview is readable in {a.request.url.path}"
                    assert _png() not in a.content
                # 2. At rest: nothing readable in Sealish's own storage, and no KEK or file key in the clear. The one
                # readable copy in the Hermes home is the received file that Sealish handed to Hermes for the agent
                # (Hermes's own cache), nothing else.
                home = Path(os.environ["HERMES_HOME"])
                files = [p for p in home.rglob("*") if p.is_file()]
                own = [p for p in files if "sealish" in p.relative_to(home).parts]
                assert any(p.suffix == ".db" for p in own)
                disk = b"".join(p.read_bytes() for p in own)
                for where, word in said.items():
                    assert word.encode() not in disk, f"{where} is readable on disk"
                assert _png() not in disk
                for key in list(app.keks.values()) + [file_key, crypto.b64d(opened[("agent", "file")]["key"])]:
                    for form in (key, key.hex().encode(), crypto.b64e(key).encode()):
                        assert form not in disk, "a key is stored in the clear"
                readable = {p.relative_to(home).parts[:2] for p in files if b"MARK-" in p.read_bytes()}
                assert readable == {("cache", "documents")}, readable
                # 3. Each sealed body belongs to one message: it does not open as any other.
                keks = app.keks.get
                for m in sealed:
                    real = (m["conversation_id"], m["id"], m["sender"], m["type"])
                    other_sender = "agent" if m["sender"] == "user" else "user"
                    others = [(uuid.uuid4().hex, m["id"], m["sender"], m["type"]), (conv, first + "x", m["sender"], m["type"]),
                              (conv, m["id"], other_sender, m["type"]), (conv, m["id"], m["sender"], "other")]
                    assert crypto.open_json(m["enc"], keks, lambda k: crypto.msg_aad(*real, k))
                    for wrong in others:
                        with pytest.raises(crypto.CryptoError):
                            crypto.open_json(m["enc"], keks, lambda k: crypto.msg_aad(*wrong, k))
                    with pytest.raises(crypto.CryptoError):  # not as a title either
                        crypto.open_envelope(m["enc"], keks, lambda k: crypto.title_aad(conv, k))
                title = (await http.get("/v1/p/default/conversations")).json()["conversations"][0]["title"]
                with pytest.raises(crypto.CryptoError):  # a title is bound to its chat
                    crypto.open_envelope(title, keks, lambda k: crypto.title_aad(uuid.uuid4().hex, k))
                # 4. The app can send content only sealed, and a file only as sealed chunks.
                plain = {"id": uuid.uuid4().hex, "conversation_id": conv, "type": "text", "text": "readable"}
                assert (await http.post("/v1/p/default/messages", json=plain)).status_code == 400
                assert (await http.patch(f"/v1/p/default/conversations/{conv}", json={"title": "readable"})).status_code == 400
        finally:
            await adapter.disconnect()

    asyncio.run(flow())
