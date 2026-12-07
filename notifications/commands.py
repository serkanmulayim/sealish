"""The command line of the notifications: `hermes sealish ntfy [on|off|test]`, the status line, the setup question."""

import asyncio
from typing import Any, Callable, Optional

from . import settings as cfg
from .notifier import post_all
from .ntfy_server import NtfyServer, find_program

LABEL = f"Push notifications through ntfy ({cfg.EXPERIMENTAL})"  # how the feature is named to the person
NEEDS_TAILSCALE = "The notifications need Tailscale on this machine"  # said when Tailscale cannot be read


def line(cmd: str) -> str:
    """Status of the notifications, for `hermes sealish status` and `hermes sealish ntfy`."""
    settings = cfg.load()
    if not settings.enabled:
        return f"off (turn on: {cmd} ntfy on; {cfg.EXPERIMENTAL})"
    if settings.problem:
        return f"on ({cfg.EXPERIMENTAL}), but not sent: {settings.problem} (run: {cmd} ntfy on)"
    state = cfg.read_state()
    if state.get("state") == "running":
        running = "ntfy runs" + (", with the wake-up for iPhones through ntfy.sh" if state.get("upstream") else "")
    elif state.get("state") == "problem":
        running = f"not sent: {state.get('problem')}"
    else:
        running = "ntfy starts with the gateway (hermes gateway restart)"
    return f"on ({cfg.EXPERIMENTAL}): phones reach ntfy at {settings.app_url}; {running}"


def print_steps(settings: cfg.Settings, out: Callable[[str], None] = print) -> None:
    """Say what the person does once by hand: install ntfy if it is missing, and the `tailscale serve` line."""
    _, problem = find_program(settings.program)
    if problem:
        out(f"  Note: {problem}. {cfg.INSTALL_HINT}")
    out("  Run this once, as an administrator (skip it if it is in place):")
    out(f"    {cfg.serve_line(settings)}")
    out(f"  {cfg.HTTPS_HINT}")
    out("  Turning on HTTPS certificates makes this machine's Tailscale name public in certificate logs; it stays "
        "reachable only inside your tailnet.")


def turn_on(program: Optional[str] = None, out: Callable[[str], None] = print, brief: bool = False) -> bool:
    """Turn the notifications on for the deployment: reads this machine's Tailscale name and saves the phones'
    address; returns whether they are on. Asks nothing. ``brief`` (the setup question): one line with the link to
    the steps instead of the steps themselves."""
    name, problem = cfg.tailscale_name()
    if not name:
        out(f"{NEEDS_TAILSCALE}: {problem}. Nothing was changed.")
        return False
    settings = cfg.save(enabled=True, app_url=cfg.app_url_for(name), program=program)
    if brief:
        out(f"✓ Notifications on. Two steps remain on this machine (the ntfy program, one Tailscale line): {cfg.DOCS_URL}")
        return True
    out(f"{LABEL}: on, for every profile Sealish serves. Details: {cfg.DOCS_URL}")
    print_steps(settings, out)
    return True


def turn_off() -> None:
    """Turn the notifications off for the deployment (phones' topics are kept for turning them on again)."""
    cfg.save(enabled=False)


def ask_in_setup(prompt: Callable[[str, str], str], out: Callable[[str], None] = print) -> None:
    """The setup question, asked after the Tailscale choice and only when Tailscale is connected here."""
    settings = cfg.load()
    name, problem = cfg.tailscale_name()
    out(f"\n{LABEL}, optional: \"You have messages\" on the phone while the app is closed. Most setups do not "
        f"need it. See {cfg.DOCS_URL} for details.")
    if not name:
        out(f"  Not offered: {NEEDS_TAILSCALE.lower()} ({problem}).")
        if settings.enabled:
            turn_off()
            out("  ✓ Notifications off.")
        return
    if prompt("Turn them on? (y/n)", "y" if settings.enabled else "n").lower().startswith("y"):
        turn_on(out=lambda text: out("  " + text), brief=True)
    else:
        turn_off()
        out("  ✓ Notifications off.")


async def _test(devices: Any) -> list[str]:
    """Check the running ntfy server and post one notification to every phone that has them on."""
    import aiohttp
    settings = cfg.load()
    lines = []
    closed = await NtfyServer(settings).check_closed()
    if closed:
        return [f"Not sent: {closed}. Is the gateway running? (hermes gateway restart)"]
    lines.append("The ntfy server refuses posts without Sealish's account.")
    phones, posted, problem = await post_all(devices)
    if not phones:
        lines.append("No phone has its notifications on (in the app: Settings → Notify through ntfy).")
    else:
        lines.append(f"Sent the notification to {posted} of {phones} phone(s)." + (f" Problem: {problem}." if problem else ""))
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=cfg.TIMEOUT_S)) as session:
            async with session.get(f"{settings.app_url}/v1/health", allow_redirects=False) as response:
                reached = response.status == 200
    except Exception:
        reached = False
    if reached:
        lines.append(f"Phones reach ntfy at {settings.app_url}.")
    else:
        lines.append(f"{settings.app_url} does not answer from this machine. Run once, as an administrator: "
                     f"{cfg.serve_line(settings)}")
        lines.append(cfg.HTTPS_HINT)
    return lines


def send_test(devices: Any, out: Callable[[str], None] = print) -> None:
    """`hermes sealish ntfy test`: say whether the ntfy server is closed to others, post to every phone, and check
    the phones' address."""
    settings = cfg.load()
    if not settings.enabled:
        out("The notifications are off.")
        return
    if settings.problem:
        out(f"Not sent: {settings.problem}.")
        return
    for text in asyncio.run(_test(devices)):
        out(text)
