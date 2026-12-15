"""The notification flows end to end: a real gateway adapter, paired phones (the reference client), and the real
ntfy server that Sealish starts. Each phone's topic is read the way its ntfy app reads it.
"""

import asyncio
import os
import time
import uuid
from pathlib import Path

import httpx

from helpers import APP_URL, Recorder, messages, module, ready, script, status, turn_on
from test_sealish import _adapter, _cli, _pair_code, _paired, _schema_check

GRACE = 0.3  # the tests' grace time (the real one is 10 s)
SEALWING = {"title": "Sealwing", "message": "You have messages in Sealwing", "click": "sealwing://open"}  # the fixed notification


def _client(adapter):
    """An HTTPS client for the adapter's own listener."""
    return httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10, verify=False)


async def _connect(adapter) -> None:
    """Connect the adapter and use the tests' grace time."""
    assert await adapter.connect()
    adapter._hub.notifier.grace = GRACE


async def _on(http, client="sealwing", platform="android") -> dict:
    """Turn a phone's notifications on; returns {url, topic}."""
    answer = await http.put("/v1/notifications", json={"client": client, "platform": platform})
    assert answer.status_code == 200, answer.text
    _schema_check("Notifications", answer.json())
    return answer.json()["ntfy"]


def _shown(found: list[dict]) -> list[dict]:
    """Title, text and tap link of each notification a topic holds."""
    return [{key: m.get(key, "") for key in ("title", "message", "click")} for m in found]


def test_who_is_notified_and_what_the_notification_holds(env, monkeypatch, capsys, ntfy_program):
    """One topic per phone; the fixed notification and nothing from a chat; a connected phone gets none; one
    notification until the phone asks again; notices send none; switching off and revoking stop the posts; the test
    button; `hermes send` from another process."""
    registry, manager, _ = env
    cfg = module(manager, "notifications.settings")
    settings = turn_on(manager, ntfy_program)
    adapter = _adapter(registry, monkeypatch, [])
    secret = "TOP-SECRET-REPLY-" + uuid.uuid4().hex  # must never reach the ntfy server

    async def flow():
        await _connect(adapter)
        try:
            async with _client(adapter) as http_a, _client(adapter) as http_b:
                phone_a = await _paired(http_a, adapter, _pair_code(manager, capsys), "phone A")
                phone_b = await _paired(http_b, adapter, _pair_code(manager, capsys), "phone B")
                listed = (await http_a.get("/v1/profiles")).json()
                assert listed["notifications"] is True and "ntfy" not in listed["profiles"][0]
                _schema_check("Profiles", listed)
                await ready(adapter)
                a, b = await _on(http_a), await _on(http_b)
                # Each phone has its own topic of Sealish's form at the Tailscale address; asking again changes nothing.
                assert a["url"] == b["url"] == APP_URL and a["topic"] != b["topic"]
                assert cfg.TOPIC_RE.match(a["topic"]) and cfg.TOPIC_RE.match(b["topic"])
                assert set(a) == {"url", "topic"}  # no account, no password: the topic is what a phone holds
                assert await _on(http_a) == a

                async def held() -> tuple[int, int]:
                    """How many notifications each phone's topic holds after the grace time has passed."""
                    await asyncio.sleep(GRACE + 0.5)
                    return len(await messages(settings.url, a["topic"])), len(await messages(settings.url, b["topic"]))

                conv = uuid.uuid4().hex
                await phone_a.send("default", conv, "hi")
                cursor_a = (await phone_a.sync("default"))["cursor"]
                await phone_b.sync("default")
                # 1. Both phones are away: each gets one notification, the fixed one.
                assert (await adapter.send(conv, secret)).success
                assert await held() == (1, 1)
                for topic in (a["topic"], b["topic"]):
                    found = await messages(settings.url, topic)
                    assert _shown(found) == [SEALWING]
                    assert secret not in repr(found) and conv not in repr(found)
                    assert "icon" not in found[0] and "actions" not in found[0] and "attachment" not in found[0]
                # 2. More messages before a phone comes back: no second notification.
                assert (await adapter.send(conv, "another")).success
                assert await held() == (1, 1)
                # 3. Phone A is connected (it asks again after each message): none for A. B is still away and was
                #    told already: none either.
                waiting = asyncio.create_task(phone_a.sync("default", cursor_a, wait=5))
                await asyncio.sleep(0.05)
                assert (await adapter.send(conv, "while A is connected")).success
                cursor_a = (await waiting)["cursor"]
                await phone_a.sync("default", cursor_a)  # what a connected app does next
                assert await held() == (1, 1)
                # 4. B asks for news and leaves again; A stays connected: the next message notifies B only.
                await phone_b.sync("default")
                waiting = asyncio.create_task(phone_a.sync("default", cursor_a, wait=5))
                await asyncio.sleep(0.05)
                assert (await adapter.send(conv, "B is away again")).success
                cursor_a = (await waiting)["cursor"]
                await phone_a.sync("default", cursor_a)
                assert await held() == (1, 2)
                # 5. Restart notices are not messages: no notification.
                await phone_b.sync("default")
                waiting = asyncio.create_task(phone_a.sync("default", cursor_a, wait=5))
                await asyncio.sleep(0.05)
                assert (await adapter.send(conv, "⚠️ Hermes is restarting — your current task will be interrupted.")).success
                await waiting
                assert await held() == (1, 2)
                # 6. The test button: the normal notification to the phone's own topic only, once per minute.
                tested = await http_a.post("/v1/notifications/test")
                assert tested.status_code == 200 and tested.json() == {"sent": True, "problem": ""}
                _schema_check("NotificationsTest", tested.json())
                assert await held() == (2, 2) and _shown(await messages(settings.url, a["topic"]))[-1] == SEALWING
                again = await http_a.post("/v1/notifications/test")
                assert again.status_code == 429 and again.json()["error"]["code"] == "rate_limited"
                assert await held() == (2, 2)
                # 7. `hermes send` and cron from another process cannot see who is connected: every phone is told.
                assert (await registry.get("sealish").standalone_sender_fn(None, conv, "from cron"))["success"]
                assert await held() == (3, 3)
                # 8. B switches off: Sealish forgets its topic, posts nothing to it, and a test is refused.
                off = await http_b.delete("/v1/notifications")
                assert off.status_code == 200 and off.json() == {"ntfy": None}
                assert (await http_b.post("/v1/notifications/test")).json()["error"]["code"] == "notifications_off"
                await phone_a.sync("default")
                assert (await adapter.send(conv, "after B switched off")).success
                assert await held() == (4, 3)
                # 9. A is revoked on the Hermes machine: nothing is posted to its topic any more, and it is refused.
                _cli(manager, sealish_cmd="revoke", device_id=phone_a.device_id)
                assert (await adapter.send(conv, "after A was revoked")).success
                assert (await registry.get("sealish").standalone_sender_fn(None, conv, "cron after the revoke"))["success"]
                assert await held() == (4, 3)
                assert (await http_a.put("/v1/notifications", json={"client": "sealwing"})).status_code == 401
                assert (await http_a.post("/v1/notifications/test")).status_code == 401
                # B switches on again: a new topic, unknown to the revoked phone, and the old one stays silent.
                b2 = await _on(http_b)
                assert b2["topic"] not in (a["topic"], b["topic"])
                assert (await adapter.send(conv, "for B's new topic")).success
                await asyncio.sleep(GRACE + 0.5)
                assert _shown(await messages(settings.url, b2["topic"])) == [SEALWING]
                assert await held() == (4, 3)
                # Every reply was stored, whatever happened to the notifications.
                await phone_b.refresh_keys()  # the revoke started a new encryption key
                texts = [e["data"]["body"]["text"] for e in (await phone_b.sync("default"))["events"]
                         if e["kind"] == "message" and e["data"]["sender"] == "agent"]
                assert len(texts) == 9 and texts[0] == secret and "after A was revoked" in texts
        finally:
            await adapter.disconnect()

    asyncio.run(flow())
    # Nothing of a chat ever reached ntfy's files either.
    for name in ("cache.db", "ntfy.log"):
        assert secret.encode() not in (cfg.folder() / name).read_bytes()


def test_nothing_a_phone_states_reaches_a_notification(env, monkeypatch, capsys, ntfy_program):
    """A phone only selects an entry of Sealish's fixed list: an unknown client gets the neutral notification without a
    tap link, and whatever else it sends (texts, links, platforms, extra fields) is not kept and not shown."""
    registry, manager, _ = env
    cfg = module(manager, "notifications.settings")
    settings = turn_on(manager, ntfy_program)
    adapter = _adapter(registry, monkeypatch, [])
    evil = "https://evil.example/phish?x=" + uuid.uuid4().hex

    async def flow():
        await _connect(adapter)
        try:
            async with _client(adapter) as http:
                await _paired(http, adapter, _pair_code(manager, capsys))
                await ready(adapter)
                for body in ({"client": evil, "platform": evil, "title": evil, "click": evil, "topic": "sealish-" + "a" * 12,
                              "url": evil}, {"client": ["sealwing"], "platform": {"ios": True}}, {}):
                    answer = await http.put("/v1/notifications", json=body)
                    assert answer.status_code == 200, answer.text
                    details = answer.json()["ntfy"]
                    assert details["url"] == APP_URL and details["topic"] != "sealish-" + "a" * 12
                    row = adapter._hub.devices.notify_topics()[0]
                    assert (row["client"], row["platform"]) == ("", "")  # nothing the phone sent was kept
                    assert not adapter._hub.notifier.server.upstream  # a made-up platform turns nothing on
                assert (await http.put("/v1/notifications", content=b"not json")).status_code == 400
                tested = await http.post("/v1/notifications/test", json={"title": evil, "click": evil})
                assert tested.json()["sent"] is True
                found = await messages(settings.url, details["topic"])
                assert _shown(found) == [{"title": "Hermes", "message": "You have new messages", "click": ""}]
                assert "evil" not in repr(found) and "click" not in found[0]
                # Naming the listed client later selects its entry.
                await http.put("/v1/notifications", json={"client": "sealwing", "platform": "android"})
                assert adapter._hub.devices.notify_topics()[0]["client"] == "sealwing"
        finally:
            await adapter.disconnect()

    asyncio.run(flow())
    assert set(cfg.CLIENTS) == {"sealwing"} and cfg.CLIENTS["sealwing"].click == "sealwing://open"
    assert evil.encode() not in (cfg.folder() / "cache.db").read_bytes()


def test_a_phone_is_judged_per_profile(env, monkeypatch, capsys, ntfy_program):
    """Notifications cover every served profile with one topic per phone: a phone that stays connected to one profile
    is still told about a message in another one it did not ask."""
    registry, manager, _ = env
    settings = turn_on(manager, ntfy_program)
    main = _adapter(registry, monkeypatch, [])
    from gateway.config import PlatformConfig
    factory = registry.get("sealish").adapter_factory  # taken while HERMES_HOME is the main home
    work_home = Path(os.environ["HERMES_HOME"]) / "profiles" / "work"
    work_home.mkdir(parents=True)
    monkeypatch.setenv("HERMES_HOME", str(work_home))
    monkeypatch.setenv("SEALISH_NAME", "Work")
    work = factory(PlatformConfig(enabled=True, extra={"port": "0"}))

    async def nothing(event):
        """Stand-in for the gateway's message handling in the work profile."""

    monkeypatch.setattr(work, "handle_message", nothing)
    monkeypatch.setenv("HERMES_HOME", str(work_home.parent.parent))

    async def flow():
        await _connect(main)
        assert await work.connect()
        try:
            async with _client(main) as http:
                phone = await _paired(http, main, _pair_code(manager, capsys))
                await ready(main)
                details = await _on(http)
                assert main._hub.notifier is work._server.notifier  # one notifier, one ntfy server, for all profiles
                cursor = (await phone.sync("default"))["cursor"]
                await phone.sync("work")
                # Connected to the main profile only: a message in the work profile notifies.
                waiting = asyncio.create_task(phone.sync("default", cursor, wait=3))
                await asyncio.sleep(0.05)
                assert (await work.send(uuid.uuid4().hex, "in the work profile")).success
                await asyncio.sleep(GRACE + 0.5)
                assert _shown(await messages(settings.url, details["topic"])) == [SEALWING]
                # Asking the work profile for news makes the phone due again; connected to both: nothing.
                work_cursor = (await phone.sync("work"))["cursor"]
                waiting_work = asyncio.create_task(phone.sync("work", work_cursor, wait=3))
                await asyncio.sleep(0.05)
                assert (await work.send(uuid.uuid4().hex, "while connected to work")).success
                await phone.sync("work", (await waiting_work)["cursor"])
                await asyncio.sleep(GRACE + 0.5)
                assert len(await messages(settings.url, details["topic"])) == 1
                waiting.cancel()
        finally:
            await work.disconnect()
            await main.disconnect()

    asyncio.run(flow())


def test_a_phone_is_told_nothing_of_a_profile_it_is_not_assigned(env, monkeypatch, capsys, ntfy_program):
    """A message in a profile notifies only the phones that are assigned it, from the gateway and from `hermes send`
    in another process; an assignment made in the terminal counts for the next message."""
    registry, manager, _ = env
    settings = turn_on(manager, ntfy_program)
    main = _adapter(registry, monkeypatch, [])
    from gateway.config import PlatformConfig
    factory = registry.get("sealish").adapter_factory  # taken while HERMES_HOME is the main home
    home = Path(os.environ["HERMES_HOME"])
    work_home = home / "profiles" / "work"
    work_home.mkdir(parents=True)
    monkeypatch.setenv("HERMES_HOME", str(work_home))
    monkeypatch.setenv("SEALISH_NAME", "Work")
    work = factory(PlatformConfig(enabled=True, extra={"port": "0"}))

    async def nothing(event):
        """Stand-in for the gateway's message handling in the work profile."""

    monkeypatch.setattr(work, "handle_message", nothing)
    monkeypatch.setenv("HERMES_HOME", str(home))
    send = registry.get("sealish").standalone_sender_fn  # taken while HERMES_HOME is the main home

    async def from_cron(profile_home: Path, conv: str) -> None:
        """`hermes send` in a profile, from another process than the gateway."""
        monkeypatch.setenv("HERMES_HOME", str(profile_home))
        try:
            assert (await send(None, conv, "from cron"))["success"]
        finally:
            monkeypatch.setenv("HERMES_HOME", str(home))

    async def flow():
        await _connect(main)
        assert await work.connect()
        try:
            async with _client(main) as http_a, _client(main) as http_b:
                phone_a = await _paired(http_a, main, _pair_code(manager, capsys), "phone A")
                _cli(manager, sealish_cmd="pair", profiles=["default"])
                text = next(l.strip() for l in capsys.readouterr().out.splitlines() if l.strip().startswith("ssmp1."))
                phone_b = await _paired(http_b, main, text, "phone B")  # assigned the main profile only
                await ready(main)
                a, b = await _on(http_a), await _on(http_b)

                async def held() -> tuple[int, int]:
                    """How many notifications each phone's topic holds after the grace time has passed."""
                    await asyncio.sleep(GRACE + 0.5)
                    return len(await messages(settings.url, a["topic"])), len(await messages(settings.url, b["topic"]))

                # A message in the work profile: only the phone that is assigned it is told.
                conv = uuid.uuid4().hex
                assert (await work.send(conv, "in the work profile")).success
                assert await held() == (1, 0)
                # `hermes send` in the work profile cannot see who is connected, and still leaves that phone out.
                await from_cron(work_home, conv)
                assert await held() == (2, 0)
                # A message in the profile it is assigned: phone B is told (phone A was told and has not asked).
                main_conv = uuid.uuid4().hex
                assert (await main.send(main_conv, "in the main profile")).success
                assert await held() == (2, 1)
                await from_cron(home, main_conv)
                assert await held() == (3, 2)
                # The profile is taken from phone A in the terminal: the next message there tells it nothing.
                _cli(manager, sealish_cmd="assign", device_id=phone_a.device_id, profiles=["default"], all=False)
                assert (await phone_a.http.get("/v1/p/work/sync")).status_code == 404
                await phone_a.sync("default")  # it asked for news: a message of a profile it has would notify it
                assert (await work.send(conv, "after the profile was taken")).success
                await from_cron(work_home, conv)
                assert await held() == (3, 2)
                # Every profile given to phone B: the next message in the work profile tells it.
                _cli(manager, sealish_cmd="assign", device_id=phone_b.device_id, profiles=[], all=True)
                await phone_b.sync("default")
                assert (await work.send(conv, "after phone B got every profile")).success
                assert await held() == (3, 3)
                assert _shown(await messages(settings.url, b["topic"]))[-1] == SEALWING
        finally:
            await work.disconnect()
            await main.disconnect()

    asyncio.run(flow())


def test_iphones_turn_the_wake_up_on_and_off(env, monkeypatch, capsys, ntfy_program):
    """The first iPhone that turns its switch on makes Sealish restart ntfy with the wake-up; the last one leaving
    (switch off, or revoked) takes it away again. What goes to the wake-up server is a message id and a hash of the
    topic's address: no text, no title, no topic. Android phones' topics keep working through the restarts."""
    registry, manager, _ = env
    cfg = module(manager, "notifications.settings")
    ntfy = module(manager, "notifications.ntfy_server")
    upstream = Recorder()  # stands in for ntfy.sh: a test never sends anything there
    monkeypatch.setattr(ntfy, "UPSTREAM", upstream.url)
    settings = turn_on(manager, ntfy_program)
    adapter = _adapter(registry, monkeypatch, [])

    def configured() -> bool:
        """Whether ntfy's configuration has the wake-up in it."""
        return "upstream-base-url" in (cfg.folder() / "server.yml").read_text()

    async def flow():
        await _connect(adapter)
        try:
            async with _client(adapter) as http_a, _client(adapter) as http_i:
                await _paired(http_a, adapter, _pair_code(manager, capsys), "android")
                iphone = await _paired(http_i, adapter, _pair_code(manager, capsys), "iphone")
                await ready(adapter)
                server = adapter._hub.notifier.server
                android = await _on(http_a, platform="android")
                assert not configured() and not server.upstream
                apple = await _on(http_i, platform="ios")  # the first iPhone: ntfy starts again with the wake-up
                assert configured() and server.upstream and server.ready
                conv = uuid.uuid4().hex
                assert (await adapter.send(conv, "a private text")).success
                await asyncio.sleep(GRACE + 0.8)
                assert _shown(await messages(settings.url, android["topic"])) == [SEALWING]  # Android still works
                assert _shown(await messages(settings.url, apple["topic"])) == [SEALWING]
                # What left for the wake-up server: one request per notification, with nothing readable in it.
                for _ in range(40):
                    if len(upstream.requests) >= 2:
                        break
                    await asyncio.sleep(0.05)
                assert len(upstream.requests) == 2
                for method, path, headers, body in upstream.requests:
                    sent = repr((path, headers, body))
                    assert method == "POST" and "x-poll-id" in headers
                    for hidden in ("a private text", "You have messages", "Sealwing", android["topic"], apple["topic"],
                                   cfg.secret(), "my-hermes"):
                        assert hidden not in sent, hidden
                # The iPhone switches off: the wake-up goes away, nothing more leaves the machine.
                await http_i.delete("/v1/notifications")
                assert not configured() and not server.upstream and server.ready
                assert (await http_a.post("/v1/notifications/test")).json()["sent"] is True
                await asyncio.sleep(0.5)
                assert len(upstream.requests) == 2
                # On again, then revoked from the command line: the next message takes the wake-up away.
                await _on(http_i, platform="ios")
                assert configured()
                seen = len(upstream.requests)
                _cli(manager, sealish_cmd="revoke", device_id=iphone.device_id)
                assert (await adapter.send(conv, "after the revoke")).success
                await asyncio.sleep(GRACE + 1.5)
                assert not configured() and not server.upstream and server.ready
                assert len(upstream.requests) == seen
        finally:
            await adapter.disconnect()

    try:
        asyncio.run(flow())
    finally:
        upstream.close()


def test_notifications_off_for_the_deployment(env, monkeypatch, capsys, ntfy_program):
    """Off (the default): apps are told so, a phone cannot turn them on, no ntfy is started and nothing is posted.
    Turning them off later keeps a phone's topic unused."""
    registry, manager, _ = env
    cfg = module(manager, "notifications.settings")
    assert cfg.load().enabled is False

    async def flow_off():
        adapter = _adapter(registry, monkeypatch, [])
        await _connect(adapter)
        try:
            async with _client(adapter) as http:
                await _paired(http, adapter, _pair_code(manager, capsys))
                assert (await http.get("/v1/profiles")).json()["notifications"] is False
                refused = await http.put("/v1/notifications", json={"client": "sealwing", "platform": "android"})
                assert refused.status_code == 409 and refused.json()["error"]["code"] == "notifications_off"
                assert (await http.post("/v1/notifications/test")).json()["error"]["code"] == "notifications_off"
                assert (await http.delete("/v1/notifications")).json() == {"ntfy": None}
                notifier = adapter._hub.notifier
                assert notifier.server is None and not notifier.ready
                assert (await adapter.send(uuid.uuid4().hex, "nobody is told")).success
                await asyncio.sleep(GRACE + 0.3)
                assert not (cfg.folder() / "ntfy.pid").exists() and not (cfg.folder() / "server.yml").exists()
        finally:
            await adapter.disconnect()

    asyncio.run(flow_off())
    assert cfg.read_state()["state"] == "stopped"


def test_a_broken_ntfy_never_touches_chats_or_the_gateway(env, monkeypatch, capsys, tmp_path):
    """The ntfy program is missing, or hangs while starting: the gateway starts at once, chats and syncs work, the
    phone is told the truth by the test button, and the gateway stops promptly."""
    registry, manager, _ = env
    cfg = module(manager, "notifications.settings")
    hangs = script(tmp_path / "ntfy-hangs", 'case "$2" in --help) echo "ntfy serve - Run the ntfy server";; '
                                            '*) sleep 30;; esac')

    async def flow(program: str, expected: str):
        cfg.save(enabled=True, app_url=APP_URL, port=turn_on(manager, program).port, program=program)
        adapter = _adapter(registry, monkeypatch, [])
        started = time.monotonic()
        await _connect(adapter)
        assert time.monotonic() - started < 3  # the gateway did not wait for ntfy
        try:
            async with _client(adapter) as http:
                phone = await _paired(http, adapter, _pair_code(manager, capsys))
                conv = uuid.uuid4().hex
                assert (await phone.send("default", conv, "hi")).status_code in (200, 201)
                assert (await adapter.send(conv, "a reply")).success
                await asyncio.sleep(GRACE + 0.3)
                texts = [e["data"]["body"]["text"] for e in (await phone.sync("default"))["events"]
                         if e["kind"] == "message" and e["data"]["sender"] == "agent"]
                assert texts[-1] == "a reply"
                # The phone may turn its switch on (the deployment has notifications on); the test says why not.
                details = await _on(http)
                assert details["url"] == APP_URL
                tested = (await http.post("/v1/notifications/test")).json()
                assert tested["sent"] is False and expected in tested["problem"], tested
        finally:
            started = time.monotonic()
            await adapter.disconnect()
            assert time.monotonic() - started < 8

    asyncio.run(flow(str(tmp_path / "no-ntfy-here"), "no ntfy program at"))
    _cli(manager, sealish_cmd="status")
    assert "Notifications:    on (experimental)" in capsys.readouterr().out
    asyncio.run(flow(hangs, "not running yet"))
