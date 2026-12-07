"""The ntfy server as Sealish runs it: the real ntfy program with Sealish's configuration, its rules, and every failure.

What must hold: only Sealish posts, only to its own topics; a phone reads its topic without an account and nothing
else; and whatever goes wrong with ntfy ends in a stated problem, never in an exception.
"""

import asyncio
import os
import signal
import socket

from helpers import APP_URL, Recorder, free_port, messages, module, script, status, turn_on


def _server(manager, settings):
    """An NtfyServer of the loaded plugin for these settings."""
    return module(manager, "notifications.ntfy_server").NtfyServer(settings)


def test_sealish_runs_ntfy_closed_to_everyone_but_itself(env, ntfy_program):
    """ntfy starts as an ordinary user from Sealish's folder, on this machine only; a post needs Sealish's account and
    goes only to Sealish's topics; a topic is read without an account; nothing else is allowed. Stop leaves nothing."""
    _, manager, _ = env
    cfg = module(manager, "notifications.settings")
    settings = turn_on(manager, ntfy_program)
    server = _server(manager, settings)
    sealish = (cfg.ACCOUNT, cfg.secret())
    topic = cfg.new_topic()

    async def flow():
        assert await server.start(), server.problem
        try:
            config = (cfg.folder() / "server.yml").read_text()
            assert 'auth-default-access: "deny-all"' in config and f'listen-http: "127.0.0.1:{settings.port}"' in config
            assert f'base-url: "{APP_URL}"' in config and "upstream-base-url" not in config
            assert "enable-signup: false" in config and 'web-root: "disable"' in config
            assert str(cfg.folder()) in config  # its data stays in Sealish's folder
            assert cfg.read_state() == {"state": "running", "problem": "", "upstream": False}
            url = settings.url
            # Posting: nobody without Sealish's account, and Sealish only to its own topics.
            assert await status(url, "POST", f"/{topic}", content=b"x") == 403
            assert await status(url, "POST", f"/{topic}", auth=("sealish", "wrong-password"), content=b"x") == 401
            assert await status(url, "POST", "/other-topic", auth=sealish, content=b"x") == 403
            assert await status(url, "POST", f"/{topic}", auth=sealish, content=b"hello") == 200
            # Reading: a phone reads its topic without an account; no other topic; Sealish's account reads nothing.
            assert [m["message"] for m in await messages(url, topic)] == ["hello"]
            assert await status(url, "GET", "/other-topic/json?poll=1") == 403
            assert await status(url, "GET", f"/{topic}/json?poll=1", auth=sealish) == 403
            assert await status(url, "GET", f"/{topic}/auth") == 200  # what the ntfy app asks when subscribing
            # No web app, no sign-up, and the health check answers.
            assert await status(url, "GET", "/") == 404
            assert await status(url, "POST", "/v1/account", json={"username": "x", "password": "y" * 12}) in (400, 403, 404)
            assert await status(url, "GET", "/v1/health") == 200
            assert await server.check_closed() == ""
            pid = int((cfg.folder() / "ntfy.pid").read_text())
            os.kill(pid, 0)  # it runs
        finally:
            await server.stop()
        assert not (cfg.folder() / "ntfy.pid").exists() and cfg.read_state()["state"] == "stopped"
        with socket.socket() as probe:  # the port is free again
            probe.bind(("127.0.0.1", settings.port))

    asyncio.run(flow())
    for name in ("server.yml", "account", "settings.json", "user.db"):  # only the owner reads Sealish's ntfy files
        assert (cfg.folder() / name).stat().st_mode & 0o077 == 0, name
    assert cfg.folder().stat().st_mode & 0o077 == 0


def test_notifications_survive_a_restart_of_ntfy_and_keep_their_rules(env, ntfy_program):
    """A restart (as for the iPhone setting) loses no notification and no rule; the setting appears and goes."""
    _, manager, _ = env
    cfg = module(manager, "notifications.settings")
    ntfy = module(manager, "notifications.ntfy_server")
    settings = turn_on(manager, ntfy_program)
    server = _server(manager, settings)
    sealish = (cfg.ACCOUNT, cfg.secret())
    topic = cfg.new_topic()

    async def flow():
        assert await server.start()
        try:
            assert await status(settings.url, "POST", f"/{topic}", auth=sealish, content=b"before") == 200
            first = int((cfg.folder() / "ntfy.pid").read_text())
            await server.set_upstream(True)
            assert server.ready and server.upstream and cfg.read_state()["upstream"] is True
            assert f'upstream-base-url: "{ntfy.UPSTREAM}"' in (cfg.folder() / "server.yml").read_text()
            assert int((cfg.folder() / "ntfy.pid").read_text()) != first  # it is another process now
            # Nothing is posted while the wake-up is on: a test never sends a request to ntfy.sh.
            assert [m["message"] for m in await messages(settings.url, topic)] == ["before"]
            assert await status(settings.url, "POST", f"/{topic}", content=b"x") == 403
            await server.set_upstream(False)
            assert server.ready and not server.upstream
            assert "upstream-base-url" not in (cfg.folder() / "server.yml").read_text()
            assert await status(settings.url, "POST", f"/{topic}", auth=sealish, content=b"after") == 200
            assert [m["message"] for m in await messages(settings.url, topic)] == ["before", "after"]
        finally:
            await server.stop()

    asyncio.run(flow())


def test_a_missing_or_unusable_ntfy_program_is_a_stated_problem(env, tmp_path, monkeypatch):
    """No program, a program without a server, a program that stops at once: each is said, nothing is raised."""
    _, manager, _ = env
    cfg = module(manager, "notifications.settings")
    ntfy = module(manager, "notifications.ntfy_server")

    async def problem_of(program: str) -> str:
        """Start with this program and return the problem."""
        server = ntfy.NtfyServer(cfg.save(enabled=True, app_url=APP_URL, port=free_port(), program=program))
        assert not await server.start() and not server.ready
        await server.stop()
        return server.problem

    missing = asyncio.run(problem_of(str(tmp_path / "nothing-here")))
    assert "no ntfy program at" in missing and "Install the ntfy program" in missing
    assert cfg.read_state()["state"] == "stopped"  # after stop(); the problem was noted before
    client_only = script(tmp_path / "ntfy-client", 'echo "No help topic for \'serve\'"; exit 3')
    assert "has no server in it" in asyncio.run(problem_of(client_only))
    stops = script(tmp_path / "ntfy-stops", 'case "$2" in --help) echo "ntfy serve - Run the ntfy server";; '
                                            '*) echo "cannot open database"; exit 1;; esac')
    said = asyncio.run(problem_of(stops))
    assert "ntfy did not start" in said and "cannot open database" in said
    # Not on PATH and no path given: said the same way.
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    assert ntfy.find_program("") == ("", "the ntfy program is not installed")
    # Settings that are not a Tailscale HTTPS address are refused before anything is started.
    for bad in ("http://my-hermes.example.ts.net:8443", "https://example.com:8443", "https://my-hermes.example.ts.net/x", ""):
        server = ntfy.NtfyServer(cfg.save(enabled=True, app_url=bad, port=free_port(), program=client_only))
        assert not asyncio.run(server.start()) and "Tailscale name" in server.problem, bad


def test_a_port_in_use_is_a_stated_problem(env, ntfy_program):
    """Another program on ntfy's port: Sealish says so and starts nothing."""
    _, manager, _ = env
    cfg = module(manager, "notifications.settings")
    other = Recorder()
    try:
        server = _server(manager, turn_on(manager, ntfy_program, port=other.port))
        assert not asyncio.run(server.start())
        assert f"port {other.port} on this machine is in use" in server.problem
        assert cfg.read_state()["state"] == "problem" and not (cfg.folder() / "ntfy.pid").exists()
        assert other.requests == []  # the other program was not touched
    finally:
        other.close()


def test_a_server_that_accepts_posts_from_anyone_is_not_used(env, ntfy_program):
    """The check after every start: a server that takes a post without Sealish's account is refused by Sealish."""
    _, manager, _ = env
    cfg = module(manager, "notifications.settings")
    for answer, refused in ((200, False), (403, True), (401, True)):
        other = Recorder(answer)
        try:
            server = _server(manager, turn_on(manager, ntfy_program, port=other.port))
            problem = asyncio.run(server.check_closed())
            assert (problem == "") is refused, (answer, problem)
            if not refused:
                assert "accepts posts without Sealish's account" in problem
            method, path, headers, _ = other.requests[-1]
            assert (method, path) == ("POST", f"/{cfg.CHECK_TOPIC}") and "authorization" not in headers
        finally:
            other.close()
    # Nothing answers at all: also a problem, never an exception.
    server = _server(manager, turn_on(manager, ntfy_program, port=free_port()))
    assert "did not answer the access check" in asyncio.run(server.check_closed())


def test_ntfy_that_stops_is_started_again_but_not_forever(env, ntfy_program, monkeypatch):
    """ntfy killed while the gateway runs: Sealish starts it again; when it keeps stopping, it gives up and says so."""
    _, manager, _ = env
    cfg = module(manager, "notifications.settings")
    ntfy = module(manager, "notifications.ntfy_server")
    monkeypatch.setattr(ntfy, "RESTARTS", (2, 600.0))
    settings = turn_on(manager, ntfy_program)
    server = ntfy.NtfyServer(settings)
    sealish = (cfg.ACCOUNT, cfg.secret())

    async def kill_and_wait(expect_ready: bool) -> None:
        """Kill the running ntfy and wait until Sealish reacted."""
        pid = server._process.pid
        os.kill(pid, signal.SIGKILL)
        for _ in range(400):
            await asyncio.sleep(0.05)
            if expect_ready and server.ready and server._process and server._process.pid != pid:
                return
            if not expect_ready and server.problem:
                return
        raise AssertionError("Sealish did not react to the stopped ntfy")

    async def flow():
        assert await server.start()
        try:
            for _ in range(2):  # the allowed restarts
                await kill_and_wait(expect_ready=True)
                assert await status(settings.url, "POST", f"/{cfg.new_topic()}", auth=sealish, content=b"x") == 200
                assert await server.check_closed() == ""
            await kill_and_wait(expect_ready=False)  # one more: Sealish gives up
            assert "stopped 3 times" in server.problem and not server.ready
            assert cfg.read_state()["state"] == "problem"
        finally:
            await server.stop()

    asyncio.run(flow())


def test_an_ntfy_left_by_a_crashed_gateway_is_replaced(env, ntfy_program):
    """The gateway died without stopping ntfy: the next start finds it through its pid file and replaces it. A pid
    file that names some other process is ignored: Sealish never stops a program that is not its ntfy."""
    _, manager, _ = env
    cfg = module(manager, "notifications.settings")
    ntfy = module(manager, "notifications.ntfy_server")
    settings = turn_on(manager, ntfy_program)

    async def flow():
        crashed = ntfy.NtfyServer(settings)
        assert await crashed.start()
        left = crashed._process.pid
        crashed._stopping = True  # the gateway is gone: nothing watches or stops this ntfy any more
        crashed._watch.cancel()
        fresh = ntfy.NtfyServer(settings)
        assert await fresh.start(), fresh.problem
        try:
            assert fresh._process.pid != left
            await asyncio.wait_for(crashed._process.wait(), timeout=5)  # the old one was stopped
            assert await fresh.check_closed() == ""
        finally:
            await fresh.stop()

    asyncio.run(flow())
    # A pid file naming this test process: not ntfy, so it is left alone and only the file goes.
    (cfg.folder() / "ntfy.pid").write_text(str(os.getpid()))
    assert ntfy.stop_leftover(cfg.folder()) is False
    assert not (cfg.folder() / "ntfy.pid").exists()
    (cfg.folder() / "ntfy.pid").write_text("not a number")
    assert ntfy.stop_leftover(cfg.folder()) is False
