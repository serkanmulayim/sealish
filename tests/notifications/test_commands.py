"""`hermes sealish ntfy`, the status line and the setup question: Tailscale is read (never changed), nothing is
asked, and every state is said in words. Tailscale's command line is a stand-in script here.
"""

import asyncio
import json
import os
import re

import httpx

from helpers import APP_URL, messages, module, ready, script, turn_on
from test_sealish import _adapter, _cli, _pair_code, _paired

CONNECTED = {"BackendState": "Running", "Self": {"DNSName": "My-Hermes.Example.ts.net."}}  # what Tailscale answers


def _tailscale(tmp_path, monkeypatch, answer=CONNECTED, code: int = 0) -> None:
    """Put a stand-in `tailscale` first on PATH: it answers `status --json` with this, and records every call."""
    folder = tmp_path / "bin"
    folder.mkdir(exist_ok=True)
    (folder / "answer.json").write_text(json.dumps(answer) if not isinstance(answer, str) else answer)
    script(folder / "tailscale", f'echo "$@" >> "{folder}/calls"\n/bin/cat "{folder}/answer.json"\nexit {code}')
    monkeypatch.setenv("PATH", f"{folder}{os.pathsep}/usr/bin{os.pathsep}/bin")


def _ntfy(manager, state=None, program=None) -> None:
    """Run `hermes sealish ntfy [state]`."""
    _cli(manager, sealish_cmd="ntfy", state=state, program=program)


def test_ntfy_on_off_and_the_status_line(env, monkeypatch, capsys, tmp_path, ntfy_program):
    """`ntfy on` asks nothing: it reads the machine's Tailscale name, saves the phones' HTTPS address, and prints the
    one line the person runs. `ntfy off` turns them off. Both say that a gateway restart applies it."""
    _, manager, _ = env
    cfg = module(manager, "notifications.settings")
    monkeypatch.setattr("builtins.input", lambda q: (_ for _ in ()).throw(AssertionError("nothing may be asked")))
    capsys.readouterr()
    _cli(manager, sealish_cmd="status")
    assert "Notifications:    off (turn on: hermes sealish ntfy on; experimental)" in capsys.readouterr().out
    _tailscale(tmp_path, monkeypatch)
    _ntfy(manager, "on", program=ntfy_program)
    out = capsys.readouterr().out
    settings = cfg.load()
    assert settings == cfg.Settings(True, "https://my-hermes.example.ts.net:8443", 2586, ntfy_program)
    assert f"Push notifications through ntfy (experimental): on, for every profile Sealish serves. Details: {cfg.DOCS_URL}" in out
    assert "tailscale serve --bg --https=8443 http://127.0.0.1:2586" in out
    assert "open it and turn on HTTPS certificates; the command then finishes by itself" in out
    assert "public in certificate logs" in out and "Restart the gateway to apply: hermes gateway restart" in out
    assert "Note:" not in out  # the ntfy program is there
    assert "ntfy starts with the gateway" in out
    # Tailscale was only asked for its status.
    assert (tmp_path / "bin" / "calls").read_text().splitlines() == ["status --json"]
    # Without the ntfy program: turned on all the same, with what to install.
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}")
    _ntfy(manager, "on", program="")
    out = capsys.readouterr().out
    assert "Note: the ntfy program is not installed. Install the ntfy program on this machine" in out
    assert cfg.load().enabled
    _ntfy(manager)  # the bare command shows the state and changes nothing
    assert "Notifications: on (experimental): phones reach ntfy at https://my-hermes.example.ts.net:8443" in capsys.readouterr().out
    _ntfy(manager, "off")
    out = capsys.readouterr().out
    assert "Restart the gateway to apply" in out and "Notifications: off" in out
    assert cfg.load() == settings._replace(enabled=False, program="")
    # The old questions and options are gone.
    parser_help = module(manager, "cli")
    import argparse
    parser = argparse.ArgumentParser()
    parser_help.setup(parser)
    for gone in ("--url", "--topic", "--app-url", "--app-user", "--again"):
        try:
            parser.parse_args(["ntfy", "on", gone, "x"])
        except SystemExit:
            continue
        raise AssertionError(f"{gone} is still accepted")


def test_ntfy_on_needs_tailscale(env, monkeypatch, capsys, tmp_path):
    """Not installed, its service not running, logged out, stopped, no name, an answer that is not JSON: each is said
    in words and nothing is changed."""
    _, manager, _ = env
    cfg = module(manager, "notifications.settings")
    monkeypatch.setattr(cfg, "MAC_TAILSCALE", str(tmp_path / "no-tailscale-app"))
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    capsys.readouterr()
    _ntfy(manager, "on")
    assert "need Tailscale on this machine: Tailscale is not installed" in capsys.readouterr().out
    cases = [(CONNECTED, 1, "Tailscale is not running on this machine"),
             ({"BackendState": "NeedsLogin", "Self": {"DNSName": ""}}, 0, "not connected (state: NeedsLogin)"),
             ({"BackendState": "Stopped", "Self": {"DNSName": "my-hermes.example.ts.net."}}, 0, "not connected (state: Stopped)"),
             ({"BackendState": "Running", "Self": {"DNSName": ""}}, 0, "gave no machine name"),
             ({"BackendState": "Running", "Self": {"DNSName": "evil.example.com/x?."}}, 0, "gave no machine name"),
             ({"BackendState": "Running", "Self": None}, 0, "gave no machine name"),
             ("not json at all", 0, "answer could not be read")]
    for answer, code, said in cases:
        _tailscale(tmp_path, monkeypatch, answer, code)
        _ntfy(manager, "on")
        out = capsys.readouterr().out
        assert said in out and "Nothing was changed." in out, (answer, out)
        assert "Restart the gateway" not in out and not cfg.load().enabled
    assert cfg.tailscale_name()[0] == ""


def test_the_setup_question_follows_the_tailscale_choice(env, monkeypatch, capsys, tmp_path):
    """`hermes sealish setup`: after the choice "Tailscale or an SSH tunnel" the notifications are offered only when
    Tailscale is connected on this machine; the other routes never offer them. One question, yes or no."""
    _, manager, _ = env
    cfg = module(manager, "notifications.settings")
    cli = module(manager, "cli")
    store = module(manager, "store")
    monkeypatch.setattr(cli, "_profiles", lambda: [("default", True)])
    monkeypatch.setattr(cli, "lan_ip", lambda: "192.168.1.20")
    monkeypatch.setattr(cli, "this_machine", lambda host: ["100.101.1.2"] if host == "my-hermes" else ["192.168.1.20"])
    monkeypatch.setattr(cfg, "MAC_TAILSCALE", str(tmp_path / "no-tailscale-app"))
    asked: list[str] = []

    def run(*answers) -> str:
        """Interactive setup with these answers (Enter for whatever is left); returns what it printed."""
        feed = iter(answers)
        asked.clear()

        def answer(question: str) -> str:
            """One answer; the questions are recorded."""
            asked.append(question)
            return next(feed, "")

        monkeypatch.setattr("builtins.input", answer)
        cli.interactive_setup_all()
        return capsys.readouterr().out

    def questions() -> list[str]:
        """The notification questions that were asked."""
        return [q for q in asked if "Turn them on?" in q and "served" not in q]

    capsys.readouterr()
    # Route 1 with Tailscale connected: asked once, default no, with the link to the details; "y" turns them on
    # and names the link again instead of printing the steps.
    _tailscale(tmp_path, monkeypatch)
    out = run("1", "my-hermes:8790", "y")
    assert len(questions()) == 1 and "[n]" in questions()[0]
    assert f"Push notifications through ntfy (experimental), optional" in out and f"See {cfg.DOCS_URL} for details." in out
    assert f"Two steps remain on this machine (the ntfy program, one Tailscale line): {cfg.DOCS_URL}" in out
    assert "tailscale serve" not in out.split("Push notifications through ntfy")[1]  # no steps in setup: the link has them
    assert cfg.load().enabled and cfg.load().app_url == "https://my-hermes.example.ts.net:8443"
    assert store.load_shared_config()["host"] == "127.0.0.1"
    # Again: the default is now yes (Enter keeps it); "n" turns them off.
    out = run("1", "", "")
    assert "[y]" in questions()[0] and cfg.load().enabled
    out = run("1", "", "n")
    assert "Notifications off" in out and not cfg.load().enabled
    # Route 1 without Tailscale (an SSH tunnel): not offered, nothing asked; they are turned off if they were on.
    cfg.save(enabled=True)
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    out = run("1", "", "")
    assert questions() == [] and "Not offered: the notifications need tailscale on this machine" in out
    assert not cfg.load().enabled
    # Routes 2 and 3: never offered.
    _tailscale(tmp_path, monkeypatch)
    for route, address in (("2", "192.168.1.20:8790"), ("3", "sealish.example.com")):
        out = run(route, address)
        assert questions() == [] and "Push notifications through ntfy" not in out, route


def test_ntfy_test_and_status_with_a_running_gateway(env, monkeypatch, capsys, ntfy_program):
    """`hermes sealish ntfy test`: says that the server refuses others, posts to every phone that has notifications on,
    and says when the phones' HTTPS address does not answer. `status` shows what the gateway knows."""
    registry, manager, _ = env
    settings = turn_on(manager, ntfy_program)
    adapter = _adapter(registry, monkeypatch, [])
    capsys.readouterr()

    async def flow():
        assert await adapter.connect()
        try:
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{adapter.port}", timeout=10, verify=False) as http:
                await _paired(http, adapter, _pair_code(manager, capsys))
                await ready(adapter)
                capsys.readouterr()
                await asyncio.to_thread(_ntfy, manager, "test")
                out = capsys.readouterr().out
                assert "The ntfy server refuses posts without Sealish's account." in out
                assert "No phone has its notifications on" in out
                details = (await http.put("/v1/notifications", json={"client": "sealwing", "platform": "android"})).json()["ntfy"]
                await asyncio.to_thread(_ntfy, manager, "test")
                out = capsys.readouterr().out
                assert "Sent the notification to 1 of 1 phone(s)." in out
                assert [m["message"] for m in await messages(settings.url, details["topic"])] == ["You have messages in Sealwing"]
                # The Tailscale address of these tests does not exist: said, with the line to run.
                assert f"{APP_URL} does not answer from this machine" in out and "tailscale serve --bg --https=8443" in out
                await asyncio.to_thread(_cli, manager, sealish_cmd="status")
                assert re.search(r"Notifications:    on \(experimental\): phones reach ntfy at .*; ntfy runs", capsys.readouterr().out)
        finally:
            await adapter.disconnect()

    asyncio.run(flow())
    # The gateway is down: the test says so instead of failing.
    _ntfy(manager, "test")
    out = capsys.readouterr().out
    assert "Not sent: the ntfy server did not answer the access check" in out and "Is the gateway running?" in out
    _cli(manager, sealish_cmd="status")
    assert "ntfy starts with the gateway" in capsys.readouterr().out
    module(manager, "notifications.settings").save(enabled=False)
    _ntfy(manager, "test")
    assert "The notifications are off." in capsys.readouterr().out


def test_settings_topics_and_the_fixed_lists(env):
    """The pieces everything rests on: what counts as a phones' address, how topics look, the account's secret, and
    the fixed lists a phone can select from."""
    _, manager, _ = env
    cfg = module(manager, "notifications.settings")
    ntfy = module(manager, "notifications.ntfy_server")
    good = ["https://my-hermes.example.ts.net:8443", "https://a.b.ts.net", "https://vm-1.tail1234.ts.net:443"]
    bad = ["http://my-hermes.example.ts.net:8443", "https://my-hermes.example.ts.net:8443/", "https://example.com:8443",
           "https://ts.net", "https://user@my-hermes.example.ts.net", "https://my-hermes.example.ts.net:8443?x=1",
           "https://my-hermes.example.ts.net.evil.com", "https://MY-HERMES.example.ts.net", "https://a..ts.net",
           "https://my-hermes.example.ts.net:8443\nX: y", "ntfy://my-hermes.example.ts.net", ""]
    for url in good:
        assert cfg.Settings(True, url, 2586, "").problem == "", url
    for url in bad:
        assert cfg.Settings(True, url, 2586, "").problem, url
    assert cfg.Settings(True, good[0], 0, "").problem and cfg.Settings(True, good[0], 70000, "").problem
    # Topics: Sealish's prefix and random characters, never the same twice, and nothing else counts as one.
    topics = {cfg.new_topic() for _ in range(500)}
    assert len(topics) == 500
    assert all(cfg.TOPIC_RE.match(t) and t.startswith("sealish-") and len(t) == 20 for t in topics)
    for other in ("sealish-", "sealish-short", "sealish-UPPERCASE12", "other-abcdefghijkl", "sealish-abcdefghijkl/x",
                  "sealish-*", "sealish-abcdefghijkl\n"):
        assert not cfg.TOPIC_RE.match(other), other
    # A post to something that is not one of Sealish's topics is never made.
    notifier = module(manager, "notifications.notifier")
    assert asyncio.run(notifier.publish("http://127.0.0.1:9", "other-topic", "sealwing", "x")) == (False, "not a topic of Sealish")
    assert asyncio.run(notifier.publish("http://127.0.0.1:9", "sealish-abcdefghijkl\n", "sealwing", "x")) == (False, "not a topic of Sealish")
    # The account's secret: long, made once, readable by the owner only.
    secret = cfg.secret()
    assert len(secret) >= 32 and cfg.secret() == secret
    assert (cfg.folder() / "account").stat().st_mode & 0o077 == 0
    # The fixed lists: only exact entries select something.
    assert cfg.client_of("sealwing") == ("sealwing", cfg.CLIENTS["sealwing"])
    for other in ("Sealwing", "sealwing ", "", None, 7, ["sealwing"], {"sealwing": 1}, "sealwing://open"):
        assert cfg.client_of(other) == ("", cfg.NEUTRAL), other
    assert [cfg.platform_of(p) for p in ("android", "ios", "iOS", "", None, ["ios"], "windows")] == ["android", "ios", "", "", "", "", ""]
    assert cfg.NEUTRAL.click == "" and all(c.click in ("", "sealwing://open") for c in cfg.CLIENTS.values())
    headers = notifier.headers(cfg.CLIENTS["sealwing"], "pw")
    assert set(headers) == {"Title", "Content-Type", "Authorization", "Click"} and "Icon" not in headers
    assert "Click" not in notifier.headers(cfg.NEUTRAL, "pw")
    # ntfy's configuration never opens it up.
    text = ntfy.config_text(cfg.folder(), cfg.Settings(True, good[0], 2586, ""), upstream=False)
    assert 'auth-default-access: "deny-all"' in text and 'listen-http: "127.0.0.1:2586"' in text
    assert "0.0.0.0" not in text and "upstream" not in text and "exempt" not in text
    assert 'upstream-base-url: "https://ntfy.sh"' in ntfy.config_text(cfg.folder(), cfg.Settings(True, good[0], 2586, ""), True)
