"""Dev tool: run the real Sealish adapter and server with an echo instead of a model, to test apps without an LLM.

Loads the plugin through Hermes's own plugin loader in a throwaway Hermes home, prints a pairing QR and text, and
answers every message with typing, an echo reply and made-up statistics. Send "approve" for an approval
card or "choose" for a multiple-choice card. Run it with a Python that has
Hermes and aiohttp, from a hermes-agent checkout:

    python ../sealish/tools/echo_gateway.py --port 8790 [--home /tmp/sealish-echo]

Sealish serves nothing without the PIN of its key file. This gateway takes it from SEALISH_PIN, else it uses the
fixed test PIN below, and sets it in a new home. Another process that opens the same home (one that makes pairing
codes, for example) needs the same PIN in SEALISH_PIN.
"""

import argparse
import asyncio
import json
import os
import sys
import tempfile
import time
import uuid
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parents[1]  # the plugin package (repo root)
ECHO_PIN = "sealish-echo-PIN"  # the key file's PIN where SEALISH_PIN is not set: this home holds test data only


def main() -> None:
    """Load the plugin, start the adapter and echo forever."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8790, help="listening port (default 8790)")
    parser.add_argument("--host", default="127.0.0.1", help="listening address (default 127.0.0.1)")
    parser.add_argument("--home", default="", help="Hermes home to use (default: a new temp folder)")
    parser.add_argument("--delay", type=float, default=1.5, help="seconds of 'typing' before each reply")
    parser.add_argument("--pair-limit", type=int, default=0,
                        help="pairing attempts allowed per minute (default: Sealish's own; test runs pair more often)")
    parser.add_argument("--notifications", default="", metavar="URL",
                        help="turn the ntfy notifications on with this address for phones (https://<name>.ts.net:8443) "
                             "and no ntfy program: phones get their topic, nothing is ever posted")
    parser.add_argument("--ecc-only-phones", action="store_true",
                        help="allow phones that pair with P-256 only, as `hermes sealish setup --ecc-only-phones` "
                             "(refused by default; test runs pair such a phone too)")
    args = parser.parse_args()

    home = Path(args.home or tempfile.mkdtemp(prefix="sealish-echo-"))
    (home / "plugins" / "platforms").mkdir(parents=True, exist_ok=True)
    link = home / "plugins" / "platforms" / "sealish"
    if not link.exists():
        link.symlink_to(PLUGIN_DIR)
    (home / "config.yaml").write_text("plugins:\n  enabled:\n    - sealish\n")
    os.environ.update(HERMES_HOME=str(home), SEALISH_ENABLED="true", SEALISH_NAME="Echo Hermes")
    if args.notifications:
        # Sealish's notification settings as `hermes sealish ntfy on` saves them, with a program that does not exist:
        # the switch, the topics and the test's "not sent" answer work, and no ntfy server is started.
        ntfy = home / "plugin-data" / "sealish" / "ntfy"
        ntfy.mkdir(parents=True, exist_ok=True)
        (ntfy / "settings.json").write_text(json.dumps(
            {"enabled": True, "app_url": args.notifications, "port": 2586, "program": str(ntfy / "no-ntfy-program")}))

    from hermes_cli.plugins import discover_plugins, get_plugin_manager
    discover_plugins(force=True)
    from gateway.config import PlatformConfig
    from gateway.platform_registry import platform_registry
    from hermes_cli.lifecycle import invoke_hook

    manager = get_plugin_manager()
    adapter = platform_registry.get("sealish").adapter_factory(
        PlatformConfig(enabled=True, extra={"host": args.host, "port": str(args.port)}))

    # Sealish's store module, whatever name the loader gave the package.
    store = next(m for m in list(sys.modules.values()) if hasattr(m, "devices_store") and hasattr(m, "Store"))
    # The key file: made under the PIN in a new home, as `hermes sealish setup` does, else opened with it at connect.
    pin = os.environ.pop("SEALISH_PIN", "") or ECHO_PIN
    if store.keyfile.state(store.deployment_dir()) == "none":
        os.environ["SEALISH_NEW_PIN"] = pin
        store.keyfile.create(store.deployment_dir(), store.keyfile.new_pin)
    else:
        os.environ["SEALISH_PIN"] = pin
    if args.ecc_only_phones:
        shared = store.load_shared_config() or {}
        store.save_shared_config(shared.get("host", args.host), int(shared.get("port", args.port)),
                                 allow_ecc_only_phones=True)

    if args.pair_limit:
        # Sealish's server module as the plugin loader named it: raise its limit on pairing attempts.
        servers = [m for m in list(sys.modules.values()) if getattr(m, "__file__", None)
                   and Path(m.__file__).resolve() == PLUGIN_DIR / "server.py"]
        if not servers:
            raise SystemExit("--pair-limit: Sealish's server module is not loaded.")
        for module in servers:
            module.PAIR_LIMIT = (args.pair_limit, module.PAIR_LIMIT[1])

    async def echo(event) -> None:
        """Answer like a quick agent: typing, reply, statistics."""
        chat = event.source.chat_id

        async def ask(word: str) -> bool:
            """'approve' → an approval card, 'choose' → a clarify card; reply with what was picked."""
            from tools import approval, clarify_gateway
            from tools.approval_gateway_wait import _ApprovalEntry
            session = f"echo:{chat}"
            if word == "approve":
                request_id = uuid.uuid4().hex
                entry = _ApprovalEntry({"command": "rm -rf ./build", "request_id": request_id})
                approval._gateway_queues.setdefault(session, []).append(entry)  # what a waiting agent registers
                await adapter.send_exec_approval(chat_id=chat, command="rm -rf ./build", session_key=session,
                                                 description="delete a folder", request_id=request_id)
                await asyncio.to_thread(entry.event.wait, 300)
                await adapter.send(chat, f"Approval answer: `{entry.result or 'timed out'}`")
                return True
            if word == "choose":
                clarify_id = uuid.uuid4().hex
                clarify_gateway.register(clarify_id, session, "Which colour?", ["Purple", "Green", "Blue"],
                                         authority=None)
                await adapter.send_clarify(chat, "Which colour?", ["Purple", "Green", "Blue"], clarify_id, session)
                answer = await asyncio.to_thread(clarify_gateway.wait_for_response, clarify_id, 300)
                await adapter.send(chat, f"Clarify answer: **{answer}**")
                return True
            return False

        async def reply() -> None:
            """Reply after a short 'typing' pause (the gateway also answers asynchronously)."""
            await adapter.send_typing(chat)
            await asyncio.sleep(args.delay)
            text = event.text or ""
            if await ask(text.strip().lower()):
                return
            answer = (f"**Echo:** {text}\n\n| words | characters |\n|---|---|\n| {len(text.split())} | {len(text)} |"
                      if not text.startswith("/") else f"`{text.split()[0]}` would run on a real Hermes.")
            await adapter.send(chat, answer)
            os.environ.update(HERMES_SESSION_PLATFORM="sealish", HERMES_SESSION_CHAT_ID=chat)
            t0 = time.time()
            invoke_hook("post_api_request", platform="sealish", model="echo-1", context_length=128_000,
                        started_at=t0 - args.delay, first_chunk_at=t0 - args.delay + 0.3,
                        usage={"prompt_tokens": 1200 + len(text), "output_tokens": 40, "input_tokens": 200,
                               "cache_read_tokens": 1000})
            await asyncio.to_thread(invoke_hook, "post_llm_call", platform="sealish")

        asyncio.get_running_loop().create_task(reply())

    adapter.handle_message = echo

    async def run() -> None:
        """Connect, show a pairing code, serve until interrupted."""
        if not await adapter.connect():
            sys.exit(f"could not listen on {args.host}:{args.port}")
        print(f"Echo Hermes (Sealish) on https://{args.host}:{adapter.port}  home={home}", flush=True)
        print(f"Key file PIN (test data): {pin}  (other processes that open this home: SEALISH_PIN={pin})", flush=True)
        # A new pairing code ends the earlier ones. A test run made its codes before a restart of this gateway,
        # so the open codes are put back after this start's own code, each with the profiles it names.
        codes = store.devices_store()
        try:
            open_codes = [tuple(r) for r in codes._db.execute("SELECT code_hash, expires, attempts, profiles FROM "
                                                              "pair_codes")]
            manager._cli_commands["sealish"]["handler_fn"](type("Args", (), {"sealish_cmd": "pair"})())
            with codes._lock:
                codes._db.executemany("INSERT OR IGNORE INTO pair_codes (code_hash, expires, attempts, profiles) "
                                      "VALUES (?, ?, ?, ?)", open_codes)
                codes._db.commit()
        finally:
            codes.close()
        sys.stdout.flush()
        try:
            await asyncio.Event().wait()
        finally:
            await adapter.disconnect()

    asyncio.run(run())


if __name__ == "__main__":
    main()
