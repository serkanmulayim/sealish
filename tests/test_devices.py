"""What Sealish keeps about a paired device besides its keys: the type it gave at pairing, and the profiles it is
assigned. A device reaches these and no other: in the list of profiles, in every request of a profile and in a
`sync` that is held open. Same cases as Sealwing's tests of the protocol (its `devices.rs`).
"""

import argparse
import asyncio
import logging
import os
import sys
import time
import uuid
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from app_client import App  # noqa: E402  (the tests folder is not a package)
from test_sealish import _adapter, _cli, _client, _crypto, _key_file, _pair_code, _paired, env  # noqa: E402,F401

UNKNOWN = {"error": {"code": "unknown_profile", "message": "No such profile here, or it is not running Sealish."}}


def _module(adapter, name: str):
    """A module of the loaded plugin (the copy this adapter came from), e.g. ``store``."""
    return sys.modules[type(adapter).__module__.rsplit(".", 1)[0] + "." + name]


def _profile_adapter(registry, monkeypatch, name: str, label: str):
    """A real adapter of another profile of the same Hermes (built in that profile's home); its messages go
    nowhere."""
    from gateway.config import PlatformConfig
    home = Path(os.environ["HERMES_HOME"])
    (home / "profiles" / name).mkdir(parents=True, exist_ok=True)
    factory = registry.get("sealish").adapter_factory  # taken while HERMES_HOME is the main home
    monkeypatch.setenv("HERMES_HOME", str(home / "profiles" / name))
    monkeypatch.setenv("SEALISH_NAME", label)
    try:
        adapter = factory(PlatformConfig(enabled=True, extra={"port": "0"}))
    finally:
        monkeypatch.setenv("HERMES_HOME", str(home))
        monkeypatch.setenv("SEALISH_NAME", "Test Hermes")

    async def nothing(event):
        """Stand-in for the gateway's message handling."""

    monkeypatch.setattr(adapter, "handle_message", nothing)
    return adapter


async def _listed(app: App) -> list[str]:
    """The ids of the profiles that Sealish lists to a device."""
    answer = await app.http.get("/v1/profiles")
    assert answer.status_code == 200, answer.text
    return [profile["id"] for profile in answer.json()["profiles"]]


def _requests(adapter, profile: str) -> list[tuple[str, str]]:
    """One request of every route that a profile serves: (method, path with query). Taken from the route table,
    so a route added later is covered without a change here."""
    found = []
    for route in _module(adapter, "server").ROUTES:
        if not route.path.startswith("/v1/p/"):
            continue
        path = route.path.replace("{profile}", profile).replace("{item_id}", "conv-0001")
        if route.handler == "sync":
            found += [(route.method, path + "?cursor=-1&wait=0"), (route.method, path + "?cursor=0&wait=0")]
        elif route.handler == "upload":
            found.append((route.method, path + "?conversation_id=conv-0001&id=file-0002"))
        else:
            found.append((route.method, path))
    return found


async def _refused_everywhere(adapter, app: App, profile: str) -> None:
    """Check that every request of a profile is refused to a device exactly as a profile that is not there is:
    404 unknown_profile, signed (the client checks the signature and the MAC of every answer), the same body."""
    pairs = list(zip(_requests(adapter, profile), _requests(adapter, "no-such-profile")))
    assert len(pairs) >= 13, pairs  # every kind of request of a profile, and both forms of sync
    for (method, path), (_, absent) in pairs:
        body = {"content": b"{}"} if method in ("POST", "PATCH") else {}
        answer = await app.http.request(method, path, **body)
        assert (answer.status_code, answer.json()) == (404, UNKNOWN), f"{method} {path}: {answer.text}"
        # The same words as for a profile that does not exist: the device cannot tell the two apart.
        unknown = await app.http.request(method, absent, **body)
        assert (unknown.status_code, unknown.content) == (404, answer.content), f"{method} {path}"


def _on_disk(folder: Path, marker: str) -> bool:
    """Whether any file under a folder holds the marker in a readable form."""
    return any(marker.encode() in path.read_bytes() for path in folder.rglob("*") if path.is_file())


def _devices_out(manager, capsys) -> str:
    """What `hermes sealish devices` prints."""
    capsys.readouterr()
    _cli(manager, sealish_cmd="devices")
    return capsys.readouterr().out


def _below(listing: str, device_id: str) -> str:
    """The line of the listing below a device's line: its type and its profiles."""
    lines = listing.splitlines()
    return lines[next(i for i, line in enumerate(lines) if device_id[:12] in line) + 1].strip()


@pytest.mark.parametrize("post_quantum", [False, True])
def test_a_device_gives_its_type_at_pairing_and_it_is_kept_sealed_and_cleaned(env, monkeypatch, capsys, caplog,
                                                                             post_quantum):
    """`device_type` in the box of the pairing request, in both modes: kept sealed with the device's entry, cleaned
    and cut, shown by `hermes sealish devices`, in no answer to an app and not in the log. A request without it
    and one with a field Sealish does not know pair as before."""
    registry, manager, tmp_path = env
    adapter = _adapter(registry, monkeypatch, [])
    crypto, store = _crypto(adapter), _module(adapter, "store")
    if post_quantum and not crypto.pq_available():
        pytest.skip("this Python has no ML-KEM or ML-DSA")
    caps = list(crypto.PQ_CAPS) if post_quantum else None
    caplog.set_level(logging.INFO)
    # (what the device sends as its type, more fields of the box, what is kept)
    cases = [("TYPE-MARKER Samsung SM-S921B", None, "TYPE-MARKER Samsung SM-S921B"),
             ("iPad", {"field_of_a_newer_app": {"x": [1, 2]}, "another": "FUTURE-MARKER"}, "iPad"),
             (None, {"field_of_a_newer_app": 7}, ""),
             (None, None, ""),  # a device from before the field
             ("  iPad\x1b[31m;<b>\nPro‮ $(x) ", None, "iPad31mbPro (x)"),
             ("A" * 60, None, "A" * 40),
             ("\x1b\n;;", None, ""),
             (" " * 45 + "late", None, ""),  # cut to 40 characters first, then trimmed
             (["a", "list"], None, ""), (7, None, "")]  # not a text: no type, and no refusal
    apps: list[App] = []

    async def flow():
        """Pair one device per case and read the profile list with each."""
        assert await adapter.connect()
        try:
            for given, extra, _ in cases:
                app = App(_client(adapter), crypto, caps=caps)
                apps.append(app)
                answer = await app.pair(_pair_code(manager, capsys), "phone", device_type=given, extra=extra)
                assert answer.status_code == 200, answer.text
                assert app.pq == post_quantum
            # Each of them is a paired device like any other, and the type is in no answer to an app.
            for app in apps:
                answer = await app.http.get("/v1/profiles")
                assert answer.status_code == 200 and "TYPE-MARKER" not in answer.text
                assert "TYPE-MARKER" not in (await app.http.get("/v1/keys")).text
        finally:
            for app in apps:
                await app.http.aclose()
            await adapter.disconnect()

    asyncio.run(flow())
    devices = store.devices_store()
    try:
        for app, (given, _, kept) in zip(apps, cases):
            assert devices.device_type(app.device_id) == kept, repr(given)
            assert devices.device_profiles(app.device_id) is None  # the field changes nothing else
        assert len(devices.devices()) == len(cases)
        # Sealed: the stored value is no readable text, and it opens for this device's entry only.
        sealed = bytes(devices._db.execute("SELECT device_type FROM devices WHERE id = ?",
                                           (apps[0].device_id,)).fetchone()[0])
        assert b"TYPE-MARKER" not in sealed and b"Samsung" not in sealed
        devices._db.execute("UPDATE devices SET device_type = ? WHERE id = ?", (sealed, apps[3].device_id))
        assert devices.device_type(apps[3].device_id) == ""
        # No type is kept as no value at all.
        assert devices._db.execute("SELECT device_type FROM devices WHERE id = ?",
                                   (apps[2].device_id,)).fetchone()[0] is None
        # A stored type is cleaned again when it is shown (it is printed in a terminal).
        devices.set_device_type(apps[6].device_id, "old\x1b[2Jtype")
        listing = _devices_out(manager, capsys)
        assert _below(listing, apps[0].device_id) == "type: TYPE-MARKER Samsung SM-S921B; profiles: every profile"
        assert _below(listing, apps[1].device_id) == "type: iPad; profiles: every profile"
        assert _below(listing, apps[2].device_id) == "type: not given; profiles: every profile"
        assert _below(listing, apps[4].device_id) == "type: iPad31mbPro (x); profiles: every profile"
        assert _below(listing, apps[6].device_id) == "type: old2Jtype; profiles: every profile"
        assert "\x1b" not in listing
        # The type goes with the device's entry.
        devices._db.execute("DELETE FROM devices WHERE id = ?", (apps[0].device_id,))
        assert devices.device_type(apps[0].device_id) == ""
    finally:
        devices.close()
    # Neither the data folder nor the log has the type, or a field Sealish does not know, in a readable form.
    assert not _on_disk(tmp_path / "home", "TYPE-MARKER") and not _on_disk(tmp_path / "home", "FUTURE-MARKER")
    assert caplog.text.count("paired device") == len(cases)
    for marker in ("TYPE-MARKER", "Samsung", "iPad", "FUTURE-MARKER"):
        assert marker not in caplog.text


def test_a_device_type_is_cleaned_to_what_can_be_shown(env):
    """The cleaning by itself: letters and digits of any script, spaces and `- _ . , ( ) + /` stay; every other
    character is left out; 40 characters; trimmed."""
    registry, manager, _ = env
    store = sys.modules[manager._cli_commands["sealish"]["handler_fn"].__module__.rsplit(".", 1)[0] + ".store"]
    clean = store.clean_device_type
    assert clean("Samsung SM-S921B") == "Samsung SM-S921B" and clean("iPad") == "iPad"
    assert clean("a-b_c.d,e(f)g+h/i") == "a-b_c.d,e(f)g+h/i"
    assert clean("Xiaomi 小米 14") == "Xiaomi 小米 14" and clean("Żółw 3") == "Żółw 3"
    for left_out in "\x00\x07\x1b\n\r\t‮​;<>[]{}$`'\"\\|&*?!#%^=~:@":
        assert clean(f"a{left_out}b") == "ab", repr(left_out)
    assert clean("   ") == "" and clean("") == "" and clean(None) == "" and clean(b"bytes") == ""
    assert clean("x" * 39 + "  y") == "x" * 39 and len(clean("é" * 100)) == 40


def test_a_device_reaches_only_the_profiles_it_is_assigned(env, monkeypatch, capsys, caplog):
    """A device paired with a plain code reaches every profile, also one added later; one paired with a code that
    names profiles, or assigned a list later, reaches these and no other: the profile list leaves the others out
    and every request of them answers as a profile that is not there."""
    registry, manager, tmp_path = env
    main = _adapter(registry, monkeypatch, [])
    work = _profile_adapter(registry, monkeypatch, "work", "Work")
    store = _module(main, "store")
    caplog.set_level(logging.INFO)

    def assign(app: App, *profiles: str, every: bool = False) -> str:
        """Run `hermes sealish assign` for a device; returns what it printed."""
        capsys.readouterr()
        _cli(manager, sealish_cmd="assign", device_id=app.device_id, profiles=list(profiles), all=every)
        return capsys.readouterr().out

    async def flow():
        assert await main.connect()
        assert await work.connect()
        lab = None
        devices = store.devices_store()  # as the terminal opens it: another connection than the gateway's
        try:
            async with _client(main) as h1, _client(main) as h2:
                every = await _paired(h1, main, _pair_code(manager, capsys), "first phone")
                _cli(manager, sealish_cmd="pair", profiles=["work", "work"])
                out = capsys.readouterr().out
                assert "The paired phone is assigned: work. It reaches no other profile" in out
                text = next(line.strip() for line in out.splitlines() if line.strip().startswith("ssmp1."))
                limited = await _paired(h2, main, text, "second phone")
                assert devices.device_profiles(every.device_id) is None
                assert devices.device_profiles(limited.device_id) == ["work"]
                assert await _listed(every) == ["default", "work"] and await _listed(limited) == ["work"]
                # The log says which of the two a pairing was, with the number of profiles and no id of one.
                paired = [r.getMessage() for r in caplog.records if "paired device" in r.getMessage()]
                assert len(paired) == 2 and "every profile" in paired[0] and "1 named profile(s)" in paired[1]
                assert "work" not in paired[1]

                # The first device writes in the main profile; the other one gets nothing of that profile and can
                # neither rename nor remove it.
                conv = uuid.uuid4().hex
                assert (await every.send("default", conv, "PRIVATE-MARKER")).status_code == 200
                await _refused_everywhere(main, limited, "default")
                assert main._hub.profiles["default"].name == "Test Hermes"
                assert [c["id"] for c in await every.conversations("default")] == [conv]
                assert await _listed(every) == ["default", "work"]
                # In its own profile it works as every device does, with the keys from its pairing.
                own = uuid.uuid4().hex
                assert (await limited.send("work", own, "hello")).status_code == 200
                assert [c["title"] for c in await limited.conversations("work")] == ["hello"]
                assert (await limited.http.get("/v1/p/work/commands")).status_code == 200
                assert (await limited.http.get("/v1/keys")).status_code == 200  # not a request of a profile

                # A change of the assignment counts from the device's next request, without a new pairing.
                out = assign(every, "default")
                assert f"The device {every.device_id[:12]} (first phone) is assigned: default." in out
                assert await _listed(every) == ["default"]
                await _refused_everywhere(main, every, "work")
                assert (await every.http.get("/v1/p/default/conversations")).status_code == 200
                assign(limited, "default", "work")
                assert await _listed(limited) == ["default", "work"]
                assert [c["id"] for c in await limited.conversations("default")] == [conv]

                # Every profile given again; then a profile added later: a device that has every profile gets it,
                # a device with a list does not.
                assert f"The device {every.device_id[:12]} (first phone) reaches every profile again." in assign(
                    every, every=True)
                assert devices.device_profiles(every.device_id) is None
                lab = _profile_adapter(registry, monkeypatch, "lab", "Lab")
                assert await lab.connect()
                assert await _listed(every) == ["default", "lab", "work"]
                assert (await every.send("lab", uuid.uuid4().hex, "in the new profile")).status_code == 200
                assert await _listed(limited) == ["default", "work"]
                await _refused_everywhere(main, limited, "lab")

                # An empty list: the device stays paired and reaches no profile.
                assert devices.set_device_profiles(limited.device_id, [])
                assert await _listed(limited) == []
                for profile in ("default", "work", "lab"):
                    await _refused_everywhere(main, limited, profile)
                assert not devices.device(limited.device_id)["revoked"]
                listing = _devices_out(manager, capsys)
                assert _below(listing, every.device_id) == "type: not given; profiles: every profile"
                assert _below(listing, limited.device_id) == "type: not given; profiles: none"

                # A profile that is not served is not listed to a device that is assigned it, and an id that is
                # no profile changes nothing.
                assert devices.set_device_profiles(limited.device_id, ["lab", "gone"])
                assert await _listed(limited) == ["lab"]
                assert _below(_devices_out(manager, capsys), limited.device_id) == (
                    "type: not given; profiles: lab, gone")
                await lab.disconnect()
                assert await _listed(limited) == []
                await _refused_everywhere(main, limited, "lab")
                # A list that cannot be read gives the device no profile, never every profile.
                devices._db.execute("UPDATE devices SET profiles = 'not json' WHERE id = ?", (limited.device_id,))
                assert devices.device_profiles(limited.device_id) == [] and await _listed(limited) == []
                assert not devices.set_device_profiles("no-such-device", ["work"])
                # The first device was never touched by any of it.
                assert await _listed(every) == ["default", "work"]
        finally:
            devices.close()
            if lab is not None:
                await lab.disconnect()
            await work.disconnect()
            await main.disconnect()

    asyncio.run(flow())
    # An assignment is logged with the device and the number of profiles, never their ids.
    assigned = [r.getMessage() for r in caplog.records if "is assigned" in r.getMessage()]
    assert len(assigned) == 3 and all("work" not in line and "default" not in line for line in assigned)
    assert "1 profile(s)" in assigned[0] and "2 profile(s)" in assigned[1] and "every profile" in assigned[2]
    # Nothing of the first profile's chat reached the data folder in a readable form on the way.
    assert not _on_disk(tmp_path / "home", "PRIVATE-MARKER")


def test_a_sync_that_is_held_open_ends_when_its_profile_is_taken_from_the_device(env, monkeypatch, capsys):
    """A waiting `sync` of a device ends with 404 unknown_profile within the check for a revoke after the profile is
    taken from it in the terminal; another device's wait goes on, and news that arrive are not handed out."""
    registry, manager, _ = env
    adapter = _adapter(registry, monkeypatch, [])
    server = _module(adapter, "server")
    assert server.SYNC_RECHECK_S <= 5  # what a waiting sync is promised: seconds, not its 10 minutes
    (Path(os.environ["HERMES_HOME"]) / "profiles" / "work").mkdir(parents=True)  # a profile to name; not served

    async def flow():
        assert await adapter.connect()
        try:
            async with _client(adapter) as h1, _client(adapter) as h2:
                phone = await _paired(h1, adapter, _pair_code(manager, capsys), "phone")
                other = await _paired(h2, adapter, _pair_code(manager, capsys), "other")
                cursor = (await phone.sync("default"))["cursor"]
                # Both wait for news of the profile: one for up to a minute, one for 4 seconds.
                waiting = asyncio.create_task(phone.http.get("/v1/p/default/sync", params={"cursor": cursor, "wait": 60}))
                staying = asyncio.create_task(other.http.get("/v1/p/default/sync", params={"cursor": cursor, "wait": 4}))
                await asyncio.sleep(0.3)
                started = time.monotonic()
                _cli(manager, sealish_cmd="assign", device_id=phone.device_id, profiles=["work"], all=False)
                ended = await waiting
                # The one whose profile was taken is refused within seconds, as for a profile that is not there
                # (signed: the client checked the answer).
                assert (ended.status_code, ended.json()) == (404, UNKNOWN)
                assert time.monotonic() - started < 5, time.monotonic() - started
                # The other device's wait ran to its end, with nothing new.
                stayed = await staying
                assert stayed.status_code == 200 and stayed.json()["events"] == []

                # News that arrive are not handed to a device that lost the profile just before.
                _cli(manager, sealish_cmd="assign", device_id=phone.device_id, profiles=[], all=True)
                waiting = asyncio.create_task(phone.http.get("/v1/p/default/sync", params={"cursor": cursor, "wait": 60}))
                await asyncio.sleep(0.3)
                _cli(manager, sealish_cmd="assign", device_id=phone.device_id, profiles=["work"], all=False)
                sent = await other.send("default", uuid.uuid4().hex, "LATER-MARKER")
                assert sent.status_code == 200
                ended = await waiting
                assert (ended.status_code, ended.json()) == (404, UNKNOWN)
                assert sent.json()["message"]["id"] not in ended.text
                # With the profile back, the same call gets the news.
                _cli(manager, sealish_cmd="assign", device_id=phone.device_id, profiles=[], all=True)
                events = (await phone.sync("default", cursor))["events"]
                assert [e["data"]["body"]["text"] for e in events if e["kind"] == "message"] == ["LATER-MARKER"]
        finally:
            await adapter.disconnect()

    asyncio.run(flow())


def test_the_commands_refuse_an_unknown_profile_an_unknown_device_and_a_revoked_device(env, monkeypatch, capsys):
    """`hermes sealish pair --profile` and `hermes sealish assign` change nothing when a profile is none of this
    Hermes, when no paired device has the id, when the id fits several devices and when the device is revoked."""
    registry, manager, _ = env
    adapter = _adapter(registry, monkeypatch, [])
    store = _module(adapter, "store")
    cli = _module(adapter, "cli")
    (Path(os.environ["HERMES_HOME"]) / "profiles" / "work").mkdir(parents=True)
    (Path(os.environ["HERMES_HOME"]) / "profiles" / ".deleted").mkdir()  # a folder that is no profile
    # The parameters as the command line takes them.
    parser = argparse.ArgumentParser()
    cli.setup(parser)
    assert parser.parse_args(["pair"]).profiles is None
    assert parser.parse_args(["pair", "--profile", "work", "--profile", "default"]).profiles == ["work", "default"]
    args = parser.parse_args(["assign", "abcdef", "work", "default"])
    assert (args.device_id, args.profiles, args.all) == ("abcdef", ["work", "default"], False)
    args = parser.parse_args(["assign", "abcdef", "--all"])
    assert (args.device_id, args.profiles, args.all) == ("abcdef", [], True)
    with pytest.raises(SystemExit):
        parser.parse_args(["assign"])

    devices = store.devices_store()
    try:
        # A code that names a profile that is not there is not made: the code before it stays the one that works.
        first = _pair_code(manager, capsys)
        codes = devices._db.execute("SELECT code_hash, profiles FROM pair_codes").fetchall()
        for unknown in (["nobody"], ["work", "nobody"], [".deleted"], ["Work"], [""], ["evil\x1b[2J"]):
            with pytest.raises(SystemExit, match="no profile has the id") as refused:
                _cli(manager, sealish_cmd="pair", profiles=unknown)
            assert "\x1b" not in str(refused.value)
        assert "ssmp1." not in capsys.readouterr().out
        assert devices._db.execute("SELECT code_hash, profiles FROM pair_codes").fetchall() == codes
        assert [tuple(row) for row in codes] == [(codes[0]["code_hash"], None)] and first
        # A code for known profiles keeps their ids with it, without repeats, and ends the earlier code.
        _cli(manager, sealish_cmd="pair", profiles=["work", "default", "work"])
        out = capsys.readouterr().out
        assert "The paired phone is assigned: work, default." in out
        assert "Sealish is not enabled in: work, default." in out  # nothing in the .env files of this test home
        named = devices._db.execute("SELECT code_hash, profiles FROM pair_codes").fetchall()
        assert len(named) == 1 and named[0]["profiles"] == '["work", "default"]'
        assert named[0]["code_hash"] != codes[0]["code_hash"]

        for device_id in ("aaaaaa1111", "aaaaaa2222", "bbbbbb3333"):
            devices._db.execute("INSERT INTO devices (id, name, created, agree_public, sign_public) "
                                "VALUES (?, ?, 1, x'04', x'04')", (device_id, "phone " + device_id[-4:]))
        devices._db.execute("INSERT INTO devices (id, name, created) VALUES ('cccccc4444', 'half paired', 1)")
        devices.revoke_devices(["bbbbbb3333"])

        def refused(match: str, device_id: str, *profiles: str, every: bool = False) -> None:
            """Run `assign` and check that it exits with a message that has ``match`` in it."""
            with pytest.raises(SystemExit, match=match):
                _cli(manager, sealish_cmd="assign", device_id=device_id, profiles=list(profiles), all=every)

        refused("no profile has the id", "aaaaaa1111", "nobody")
        refused("no profile has the id", "aaaaaa1111", "work", "nobody")
        refused("no paired device with that id", "dddddd5555", "work")
        refused("no paired device with that id", "cccccc4444", "work")  # its pairing never finished
        refused("at least the first 6 characters", "aaaaa", "work")
        refused("at least the first 6 characters", "", every=True)
        refused("no paired device with that id", "%%%%%%", "work")
        refused("2 devices start with that", "aaaaaa", "work")
        refused("that device is revoked", "bbbbbb3333", "work")
        refused("that device is revoked", "bbbbbb", every=True)
        refused("or give --all", "aaaaaa1111")  # neither profiles nor --all
        refused("or give --all", "aaaaaa1111", "work", every=True)  # both
        assert all(d["profiles"] is None for d in devices.devices())  # nothing was assigned by any of them
        # The beginning of an id is enough when it fits one device; repeats are dropped.
        capsys.readouterr()
        _cli(manager, sealish_cmd="assign", device_id="aaaaaa1", profiles=["work", "work"], all=False)
        out = capsys.readouterr().out
        assert "The device aaaaaa1111 (phone 1111) is assigned: work." in out
        assert devices.device_profiles("aaaaaa1111") == ["work"] and devices.device_profiles("aaaaaa2222") is None
        assert devices.assigned("aaaaaa1111", "work") and not devices.assigned("aaaaaa1111", "default")
        assert devices.assigned("aaaaaa2222", "default") and devices.assigned("aaaaaa2222", "added-later")
        # From the command line to the store: the parsed parameters are the ones the command reads.
        cli.handle(parser.parse_args(["assign", "aaaaaa2222", "work", "default"]))
        assert devices.device_profiles("aaaaaa2222") == ["work", "default"]
        cli.handle(parser.parse_args(["assign", "aaaaaa2", "--all"]))
        assert devices.device_profiles("aaaaaa2222") is None
        cli.handle(parser.parse_args(["pair", "--profile", "work"]))
        assert devices._db.execute("SELECT profiles FROM pair_codes").fetchone()[0] == '["work"]'
        with pytest.raises(SystemExit, match="no profile has the id"):
            cli.handle(parser.parse_args(["pair", "--profile", "nobody"]))
        # A revoke leaves the id and the list as they are.
        devices.revoke_devices(["aaaaaa1111"])
        assert devices.device_profiles("aaaaaa1111") == ["work"]
    finally:
        devices.close()


def test_a_deployment_from_before_types_and_profiles_keeps_its_devices(tmp_path, env):
    """A database from an earlier Sealish gets the new columns: its devices have no type and reach every profile,
    and a pairing code made before the change pairs for every profile."""
    import sqlite3
    registry, manager, _ = env
    store = sys.modules[manager._cli_commands["sealish"]["handler_fn"].__module__.rsplit(".", 1)[0] + ".store"]
    path = tmp_path / "older" / "deployment.db"
    path.parent.mkdir()
    _key_file(store, path.parent)
    db = sqlite3.connect(path)
    db.executescript("""
        CREATE TABLE devices (
            id TEXT PRIMARY KEY, name TEXT NOT NULL, created REAL NOT NULL, last_seen REAL,
            revoked INTEGER NOT NULL DEFAULT 0, agree_public BLOB, sign_public BLOB, kem_public BLOB,
            dsa_public BLOB, caps TEXT NOT NULL DEFAULT '', device_secret BLOB, proved TEXT);
        CREATE TABLE pair_codes (
            code_hash TEXT PRIMARY KEY, expires REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);
        INSERT INTO devices (id, name, created, agree_public, sign_public) VALUES ('dev-1', 'Phone', 1, x'04', x'04');
    """)
    db.execute("INSERT INTO pair_codes (code_hash, expires) VALUES (?, ?)",
               (store.sha256_hex("ABCDEFGH"), time.time() + 60))
    db.commit()
    db.close()
    devices = store.Store(path, deployment=True)
    try:
        assert devices.device_type("dev-1") == "" and devices.device_profiles("dev-1") is None
        assert devices.device("dev-1")["profiles"] is None and devices.devices()[0]["profiles"] is None
        paired = devices.redeem_pair_code("ABCD-EFGH", "new phone")
        assert paired and devices.device_profiles(paired) is None
        assert devices.set_device_profiles("dev-1", ["work"]) and devices.device("dev-1")["profiles"] == ["work"]
    finally:
        devices.close()
