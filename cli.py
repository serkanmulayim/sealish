"""`hermes sealish …`: enable or disable a profile, pair phones, list, assign and revoke devices, rotate keys,
set the PIN of the key file and its YubiKey.

Settings live in two places: deployment-wide (listen address and port, the address apps use) in
``<main HERMES_HOME>/plugin-data/sealish/config.json``, shared by every profile; and per profile only whether
Sealish is enabled, the name shown in the app and the home chat (the profile's ``.env``).

Sealish is installed once, in the main profile. ``setup <profile>`` links that one copy into another
profile (``<profile>/plugins/sealish`` → the main copy), so one ``hermes plugins update sealish`` updates every
profile; each profile keeps its own chats in its own ``plugin-data/sealish``.
"""

import argparse
import asyncio
import concurrent.futures
import getpass
import ipaddress
import logging
import re
import importlib.util
import os
import socket
import subprocess
import time
import uuid
from pathlib import Path
from typing import Callable, Optional

from . import crypto, keyfile, qr
from .notifications import commands as notifications
from .store import (DEFAULT_HOME_NAME, HOME_ENV, HOME_NAME_ENV, VOICE_ENV, PAIR_CODE_TTL_S, REVOKE_MIN_CHARS, Store,
                    clean_device_type, clean_name, deployment_dir, devices_store, load_passphrase, load_shared_config,
                    profile_id, announce_new_key, relock_all, save_passphrase, save_shared_config, stt_ready)

logger = logging.getLogger(__name__)  # Hermes writes it to agent.log for every `hermes` command

DEFAULT_PORT = 8790  # same default as the adapter
DEFAULT_HOST = "127.0.0.1"  # loopback only; a tunnel or proxy exposes it
LOOPBACK = ("127.0.0.1", "localhost", "::1")  # addresses that stay on this machine
TAILNET = ipaddress.ip_network("100.64.0.0/10")  # the address range Tailscale gives machines
PINNED = "Sealish's own certificate, by its fingerprint in the QR (certificate pinning)"
PUBLIC = "the proxy's public certificate (checked against public certificate authorities)"
PASSPHRASE_HELP = ("Typed in the app when a phone pairs, so a QR alone can't pair; it never crosses the network. "
                   "Make it complex and long: five or more random words, or a long mix of letters, digits and "
                   "symbols.")
PQ_MISSING = ("this Hermes's Python cannot do ML-KEM and ML-DSA (its `cryptography` needs OpenSSL 3.5 or newer); "
              "update Hermes")
PROFILE_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")  # Hermes's rule for profile names (skips e.g. .deleted)


def setup(parser: argparse.ArgumentParser) -> None:
    """Define `hermes sealish` subcommands."""
    sub = parser.add_subparsers(dest="sealish_cmd", required=True)
    s = sub.add_parser("setup", help="Enable Sealish for this profile; the first setup also sets the shared settings")
    s.add_argument("--port", type=int, default=None,
                   help=f"Port Sealish listens on, shared by all profiles (default {DEFAULT_PORT}; asks before "
                        "changing an existing one)")
    s.add_argument("--host", default=None,
                   help=f"Address Sealish listens on, shared by all profiles (default {DEFAULT_HOST}: this machine "
                        "only, reached through a tunnel; 0.0.0.0: every network of this machine)")
    s.add_argument("--app-address", default=None,
                   help="host:port your phone uses to reach Sealish (e.g. a LAN IP, a Tailscale name, or the "
                        "machine running the tunnel). Put in the pairing QR so the app needs no typing")
    s.add_argument("--tls-proxy", action=argparse.BooleanOptionalAction, default=None,
                   help="HTTPS ends at a proxy in front of Sealish (Cloudflare Tunnel, Caddy, nginx); apps then check "
                        "the proxy's public certificate instead of pinning Sealish's. Apps paired before a change "
                        "pair again")
    s.add_argument("--ecc-only-phones", action=argparse.BooleanOptionalAction, default=None,
                   help="Allow phones that only support elliptic-curve cryptography (below Android 17 or iOS 26); "
                        "refused unless this is given. --no-ecc-only-phones refuses them again and revokes the ones "
                        "paired (asks first, or --yes). Pairing with post-quantum cryptography still uses P-256 "
                        "together with ML-KEM and ML-DSA")
    s.add_argument("--name", default="", help="Name of this profile in the app (default: the profile name)")
    s.add_argument("--yes", action="store_true", help="Change the shared address or port without asking")
    s.add_argument("--quiet", action="store_true", help=argparse.SUPPRESS)  # used for linked profiles
    s.add_argument("profile", nargs="?", default=None,
                   help="Another profile to enable: links this Sealish into it (run from the main profile, where "
                        "Sealish is installed). Leave out to set up this profile")
    d = sub.add_parser("disable", help="Stop serving this profile in the app (the others keep running)")
    d.add_argument("profile", nargs="?", default=None,
                   help="Another profile to disable and unlink (run from the main profile)")
    sub.add_parser("status", help="Show the shared settings and whether this profile is enabled")
    p = sub.add_parser("pair", help=f"Show a pairing QR and text for a new phone (all Sealish profiles; valid "
                                    f"{PAIR_CODE_TTL_S // 60} minutes, single use)")
    p.add_argument("--profile", dest="profiles", action="append", default=None, metavar="ID",
                   help="A profile the phone is assigned, by id; give it once per profile. The phone reaches these "
                        "and no other. Without it the phone reaches every profile. `assign` changes it later")
    pp = sub.add_parser("passphrase", help="Set or change the pairing passphrase (asked in the app when a phone pairs)")
    pp.add_argument("--remove", action="store_true", help="Pair without a passphrase from now on")
    h = sub.add_parser("home", help="The home chat of this profile: cron results (deliver: sealish) and "
                                    "`hermes send --to sealish` arrive there")
    h.add_argument("state", nargs="?", choices=("on", "off"), help="Turn it on or off (leave out to show it)")
    h.add_argument("--name", default=None, help=f'Its title when it is created (default "{DEFAULT_HOME_NAME}")')
    v = sub.add_parser("voice", help="Let apps offer voice messages for this profile (the models are set in Hermes: "
                                     "stt.provider, tts.provider)")
    v.add_argument("state", nargs="?", choices=("on", "off"), help="Turn it on or off (leave out to show it)")
    n = sub.add_parser("ntfy", help="Push notifications through ntfy (experimental), for every profile Sealish serves: the "
                                    "phone's ntfy app shows \"You have messages\" while the app is closed. Needs "
                                    "Tailscale and the ntfy program on this machine")
    n.add_argument("state", nargs="?", choices=("on", "off", "test"),
                   help="Turn them on or off, or send one notification to every phone now (leave out to show the "
                        "state)")
    n.add_argument("--program", default=None, help="Path of the ntfy program, when it is not on PATH")
    sub.add_parser("devices", help="List paired devices: id, name, mode, state, and below it the type the device "
                                   "gave and the profiles it is assigned")
    a = sub.add_parser("assign", help="Assign a paired device its profiles: it reaches these and no other, from its "
                                      "next request")
    a.add_argument("device_id", help="Device id, or at least its first 6 characters when they fit one device only "
                                     "(see the devices command)")
    a.add_argument("profiles", nargs="*", metavar="profile", help="The ids of the profiles")
    a.add_argument("--all", action="store_true",
                   help="Every profile, also the ones added later: what a device has unless profiles were named")
    r = sub.add_parser("revoke", help="Revoke a paired device: its entry stops working; no encryption key changes")
    r.add_argument("device_id", help="Device id, or at least its first 6 characters when they fit one device only "
                                     "(see the devices command)")
    k = sub.add_parser("rotate-keys", help="Start a new encryption key: new messages use it, stored ones keep theirs")
    k.add_argument("--relock", action="store_true",
                   help="Also encrypt every stored message again with the new key and delete the older keys (a copy "
                        "of chats.db from before no longer opens; safe to stop and run again)")
    pin = sub.add_parser("pin", help="Set or change the PIN that seals the key file (the master key); asked at every "
                                     "start of the gateway and by every command that needs the keys")
    pin.add_argument("--remove", action="store_true",
                     help="Remove the PIN (and the YubiKey): the master key is a plain file again")
    pin.add_argument("--yes", action="store_true", help="Remove without asking")
    yk = sub.add_parser("yubikey", help="A YubiKey as the second factor of the PIN: the key file then opens only "
                                        "with the PIN and the YubiKey (its own PIN and a touch)")
    yk.add_argument("state", nargs="?", choices=("on", "off"), help="Turn it on or off (leave out to show it)")
    yk.add_argument("--yes", action="store_true", help="Turn it on without asking")
    pg = sub.add_parser("purge", help="Delete Sealish's data for every profile: paired devices, keys, chats (asks "
                                      "twice; disable every profile first)")
    pg.add_argument("--dry-run", action="store_true", help="Show what would be deleted, change nothing")


def profile_values(name: str) -> dict[str, str]:
    """Env values that enable Sealish for this profile."""
    values = {"SEALISH_ENABLED": "true", "SEALISH_ALLOWED_USERS": "owner"}
    if name:
        values["SEALISH_NAME"] = name
    return values


def settle_shared(host: Optional[str], port: Optional[int], confirm: Callable[[str], bool],
                  app_address: Optional[str] = None, tls_proxy: Optional[bool] = None) -> dict:
    """Shared settings after this setup: address and port kept unless a change is asked for and confirmed."""
    if port is not None and not 1 <= port <= 65535:
        raise SystemExit("sealish: --port must be 1-65535")
    current = load_shared_config()
    if current is None:
        chosen = {"host": host or DEFAULT_HOST, "port": port or DEFAULT_PORT, "app_address": app_address or "",
                  "tls_proxy": bool(tls_proxy)}
        save_shared_config(chosen["host"], chosen["port"], chosen["app_address"], chosen["tls_proxy"])
        print(f"Shared Sealish listener set to {chosen['host']}:{chosen['port']} (used by every profile).")
        return chosen
    if app_address is not None and app_address != current["app_address"]:
        save_shared_config(current["host"], current["port"], app_address)
        current["app_address"] = app_address
        print(f"Address for apps set to {app_address or '(none: the app asks for it)'}.")
    if tls_proxy is not None and tls_proxy != current["tls_proxy"]:
        save_shared_config(current["host"], current["port"], tls_proxy=tls_proxy)
        current["tls_proxy"] = tls_proxy
        # Apps choose how to trust the server when they pair, so a switch needs a new pairing.
        print("HTTPS proxy route " + ("on: apps check the proxy's public certificate." if tls_proxy else
                                      "off: apps pin Sealish's own certificate.")
              + " Apps paired before this change must pair again.")
    wanted = {"host": host or current["host"], "port": port or current["port"]}
    if (wanted["host"], wanted["port"]) == (current["host"], current["port"]):
        print(f"Sealish already listens on {current['host']}:{current['port']} for this Hermes; keeping it.")
        return current
    question = (f"Sealish already listens on {current['host']}:{current['port']} for every profile. "
                f"Change it to {wanted['host']}:{wanted['port']} for all of them?")
    if not confirm(question):
        print(f"Kept {current['host']}:{current['port']}.")
        return current
    save_shared_config(wanted["host"], wanted["port"])
    print(f"Shared Sealish listener changed to {wanted['host']}:{wanted['port']}. Update your tunnel if it points "
          "at the old port.")
    return {**current, **wanted}


MESSAGING_HINT = ("Sealish needs Hermes's messaging libraries, which are not installed. Add them with: "
                  "hermes pm install --extra messaging")


def messaging_missing() -> bool:
    """True when aiohttp (Hermes's [messaging] extra) is not installed."""
    return importlib.util.find_spec("aiohttp") is None


def _root_home() -> Path:
    """The main Hermes home (where Sealish is installed once)."""
    from hermes_constants import get_hermes_home
    home = get_hermes_home()
    return home.parent.parent if home.parent.name == "profiles" else home


def _profile_home(name: str) -> Path:
    """Home folder of a profile by name ("default" = the main home); exits if it does not exist."""
    root = _root_home()
    home = root if name == "default" else root / "profiles" / name
    if not home.is_dir():
        raise SystemExit(f"sealish: no profile named '{name}' (see `hermes profile list`)")
    return home


def _run_hermes(profile: str, *args: str) -> None:
    """Run `hermes [-p profile] <args>` as a child process; exits if it fails."""
    from hermes_cli.chat_launch import hermes_command
    argv = hermes_command((["-p", profile] if profile != "default" else []) + list(args))
    done = subprocess.run(argv, capture_output=True, text=True)  # its output is shown only when it fails
    if done.returncode != 0:
        print(done.stdout + done.stderr)
        raise SystemExit(f"sealish: `hermes {'-p ' + profile + ' ' if profile != 'default' else ''}{' '.join(args)}` failed")


def link_into(name: str) -> Path:
    """Link this Sealish into profile ``name`` (``<profile>/plugins/sealish`` → this copy); returns the link."""
    source = Path(__file__).resolve().parent
    link = _profile_home(name) / "plugins" / "sealish"
    if link.is_symlink():
        if link.resolve() == source:
            return link
        link.unlink()  # points elsewhere (an old location): repoint it
    elif link.exists():
        raise SystemExit(f"sealish: profile '{name}' has its own copy of Sealish. Remove it first: "
                         f"hermes -p {name} plugins remove sealish")
    link.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(source, link, target_is_directory=True)
    return link


def _setup_other(args: argparse.Namespace) -> None:
    """`setup NAME`: link Sealish into profile NAME, enable the plugin there, then run setup in NAME."""
    name = args.profile
    if name == profile_id():
        raise SystemExit("sealish: that is this profile; run setup without a profile name")
    link_into(name)
    _run_hermes(name, "plugins", "enable", "sealish")
    forwarded = ["sealish", "setup"]
    for flag, value in (("--host", args.host), ("--port", args.port), ("--app-address", args.app_address),
                        ("--name", args.name or None)):
        if value is not None:
            forwarded += [flag, str(value)]
    if getattr(args, "tls_proxy", None) is not None:
        forwarded.append("--tls-proxy" if args.tls_proxy else "--no-tls-proxy")
    if args.yes:
        forwarded.append("--yes")
    _run_hermes(name, *forwarded, "--quiet")


def _disable_other(name: str) -> None:
    """`disable NAME`: stop serving profile NAME, disable the plugin there and remove the link."""
    link = _profile_home(name) / "plugins" / "sealish"
    if not link.is_symlink():
        if not link.exists():
            raise SystemExit(f"sealish: profile '{name}' does not use Sealish; nothing to disable.")
        raise SystemExit(f"sealish: profile '{name}' has its own copy of Sealish. "
                         f"Use: hermes -p {name} sealish disable")
    _run_hermes(name, "sealish", "disable")
    _run_hermes(name, "plugins", "disable", "sealish")
    link.unlink()
    print(f"Sealish unlinked from profile '{name}'.")


def _cmd() -> str:
    """`hermes [-p <profile>] sealish` for this profile, as the user would type it."""
    pid = profile_id()
    return "hermes sealish" if pid == "default" else f"hermes -p {pid} sealish"


def _ask(question: str) -> bool:
    """Yes/no question on the terminal (no on EOF)."""
    try:
        return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")
    except (EOFError, KeyboardInterrupt):
        return False




def post_quantum_line() -> str:
    """Whether this Sealish pairs phones in post-quantum mode, for `status` (there is no setting: it depends only on
    what this Hermes's Python can do)."""
    if crypto.pq_available():
        return (f"on for every phone that supports it (Android 17+, iOS 26+); others pair with P-256 "
                f"(each phone's mode: {_cmd()} devices)")
    return f"not available, every phone pairs with P-256: {PQ_MISSING}"


ECC_ONLY_QUESTION = "Allow phones that only support elliptic-curve cryptography (ECC)?"  # the setup question
ECC_ONLY_HELP = ("Phones below Android 17 or iOS 26, and older app versions, support only elliptic-curve "
                 "cryptography (ECC, P-256) and need this.\nAll paired phones share the same keys, so one such phone "
                 "leaves every chat without post-quantum protection. With \"no\" (the default) only phones with "
                 "post-quantum cryptography (PQC) can pair; their pairing still uses P-256 together with ML-KEM and "
                 "ML-DSA.")
# Shown when ECC-only phones are refused and this Hermes cannot do the post-quantum algorithms.
NOBODY_PAIRS = ("No phone can pair now: phones with elliptic-curve cryptography only are refused (the default), and "
                f"post-quantum pairing is not available here: {PQ_MISSING}. Or allow such phones, without "
                "post-quantum protection for any chat: {cmd} setup --ecc-only-phones")


def ecc_only_note() -> str:
    """Added to the setup question where this Hermes cannot do the post-quantum algorithms, or ""."""
    return "" if crypto.pq_available() else ("Post-quantum pairing is not available on this Hermes, so with \"no\" "
                                             f"no phone can pair: {PQ_MISSING}.")


def ecc_only_warning(store: Store) -> list[str]:
    """Lines that name the paired phones with P-256 only (not revoked); empty when there are none."""
    weak = store.ecc_only_devices()
    if not weak:
        return []
    return ([f"Warning: {len(weak)} paired phone(s) use elliptic-curve cryptography (P-256) only. All paired phones "
             "share the same keys, so no chat has post-quantum protection while they are paired:"]
            + [f"  {d['id'][:12]}  {clean_name(d['name'])}  (last seen {_ago(d['last_seen'])})" for d in weak]
            + [f"Pair them again with post-quantum cryptography (Android 17+, iOS 26+, newest app) and revoke the old "
               f"entry ({_cmd()} revoke <id>), or revoke all of them: {_cmd()} setup --no-ecc-only-phones"])


def settle_ecc_only(allow: bool, confirm: Callable[[str], bool]) -> bool:
    """Apply the answer to the setup question "allow ECC-only phones?"; returns the setting afterwards (True =
    allowed). Refusing them needs the post-quantum algorithms on this Hermes, and revokes the ECC-only phones
    that are paired, after ``confirm`` says yes; without it nothing changes. Phones paired that way while the
    setting already refuses them (from an earlier setting) are offered for revoking too."""
    shared = load_shared_config()
    if shared is None:
        raise SystemExit(f"sealish: run `{_cmd()} setup` first.")
    allowed = shared["allow_ecc_only_phones"]
    if allow:
        if not allowed:
            save_shared_config(shared["host"], shared["port"], allow_ecc_only_phones=True)
            print("  ✓ Phones that only support elliptic-curve cryptography can pair again.")
        return True
    if allowed and not crypto.pq_available():
        print(f"  Not changed: ECC-only phones cannot be refused here, because no phone could pair then: {PQ_MISSING}")
        return True
    if not (deployment_dir() / "deployment.db").exists():  # nothing is paired yet: no database is made for the check
        old, store = [], None
    else:
        store = devices_store()
        old = store.ecc_only_devices()
    try:
        if old:
            print(f"  {len(old)} paired device(s) use elliptic-curve cryptography only and will stop working:")
            for d in old:
                print(f"    {d['id'][:12]}  {clean_name(d['name'])}  (last seen {_ago(d['last_seen'])})")
            if not confirm("  Revoke them and refuse such phones from now on?"):
                print("  Nothing changed: " + ("phones that only support elliptic-curve cryptography stay allowed."
                                               if allowed else "these phones stay paired; new ones are refused."))
                return allowed
        if allowed:  # saved first: nobody pairs this way meanwhile
            save_shared_config(shared["host"], shared["port"], allow_ecc_only_phones=False)
        if old:
            store.revoke_devices([d["id"] for d in old])
            print(f"  Revoked {len(old)} device(s).")
            # Said here instead of REVOKED_NOTE: the reason for a new key is how their keys travelled, not a loss.
            print(f"  No encryption key changed. The keys these phones received travelled under P-256 alone: "
                  f"{_cmd()} rotate-keys --relock\n  starts a new key, encrypts everything stored again and "
                  f"deletes the older keys.")
    finally:
        if store is not None:
            store.close()
    if allowed or old:
        print("  ✓ Only phones with post-quantum cryptography (PQC) can pair now: Android 17+ or iOS 26+.")
    return False


def ecc_only_line() -> str:
    """The answer to the setup question "allow ECC-only phones?", for `status`."""
    if (load_shared_config() or {}).get("allow_ecc_only_phones", False):
        line = ("allowed (not recommended): phones without post-quantum cryptography (below Android 17 or iOS 26) "
                f"pair with P-256 only (refuse them: {_cmd()} setup --no-ecc-only-phones)")
    elif not crypto.pq_available():
        return (f"refused, but no phone can pair now, because post-quantum pairing is not available here. Allow "
                f"them with `{_cmd()} setup --ecc-only-phones`, or update Hermes")
    else:
        line = ("refused: only phones with post-quantum cryptography pair (Android 17+, iOS 26+); their pairing "
                "uses P-256 together with ML-KEM and ML-DSA")
    if not (deployment_dir() / "deployment.db").exists():
        return line
    store = devices_store()
    try:
        # Phones paired with P-256 before the setting refused them keep working: named here until they are revoked.
        return "\n".join([line] + ["                  " + w for w in ecc_only_warning(store)])
    finally:
        store.close()


def keys_line() -> str:
    """The KEKs of this Hermes, for `status`: the newest one, and how many older ones are kept for the stored
    messages."""
    if not (deployment_dir() / "deployment.db").exists():
        return "none yet (created at the first pairing)"
    store = devices_store()
    try:
        older = len(store.keyring.older())
    finally:
        store.close()
    if not older:
        return "1 (new and stored messages use it)"
    return (f"{older + 1}: the newest for new messages, {older} older one(s) kept for stored messages "
            f"({_cmd()} rotate-keys --relock encrypts those again and deletes the older keys)")


def known_profiles(ids: list[str]) -> list[str]:
    """The ids as given, without repeats, after checking that each is a profile of this Hermes; exits at the
    first one that is not."""
    existing = [name for name, _ in _profiles()]
    known: list[str] = []
    for item in ids:
        if item not in existing:
            # Cleaned: the id is typed by the owner, but it is printed, and only a profile's id is safe to print.
            raise SystemExit(f"sealish: no profile has the id '{clean_name(item, 64)}' (see `hermes profile list`; "
                             "the main profile is 'default')")
        if item not in known:
            known.append(item)
    return known


def not_served_note(ids: list[str]) -> Optional[str]:
    """A line that names the given profiles Sealish does not serve (not enabled in them), or None."""
    served = {name for name, on in _profiles() if on}
    missing = [item for item in ids if item not in served]
    if not missing:
        return None
    return (f"Sealish is not enabled in: {', '.join(missing)}. The device reaches a profile once it is served "
            f"({_cmd()} setup <profile>).")


def profiles_shown(profiles: Optional[list[str]]) -> str:
    """A device's assignment for the listing: every profile, none, or the ids."""
    if profiles is None:
        return "every profile"
    # Cleaned: the stored ids were checked when they were set, but a line of the listing never trusts the store.
    return ", ".join(clean_name(item, 64) for item in profiles) or "none"


def print_pair_code(store: Store, profiles: Optional[list[str]] = None) -> str:
    """Create a pairing code, print its QR and pairing text; returns the code ("" when no phone could pair with
    it: none is made then). ``profiles``: the ids of the profiles the phone that pairs with the code is assigned
    (checked by the caller, ``known_profiles``); None or empty: every profile."""
    shared = load_shared_config() or {}
    allowed = shared.get("allow_ecc_only_phones", False)
    if not allowed and not crypto.pq_available():
        print("  " + NOBODY_PAIRS.format(cmd=_cmd()))
        return ""
    code = store.new_pair_code(profiles or None)
    passphrase = load_passphrase()
    text = crypto.pairing_text(shared.get("app_address", ""), code, store.keyring.public,
                               store.keyring.tls_fingerprint, crypto.QR_TLS_PROXY if shared.get("tls_proxy") else 0,
                               passphrase[0] if passphrase else None,
                               store.keyring.pq_fingerprint if crypto.pq_available() else None)
    print()
    print(qr.terminal(text))
    print(f"  Scan this in your Sealish app, or paste the text:\n\n  {text}\n")
    print(f"  Valid for {PAIR_CODE_TTL_S // 60} minutes, single use; earlier codes no longer work.")
    if profiles:
        print(f"  The paired phone is assigned: {', '.join(profiles)}. It reaches no other profile "
              f"(change it: {_cmd()} assign).")
        if not_served_note(profiles):
            print("  " + not_served_note(profiles))
    else:
        print(f"  Pairs with every Sealish profile of this Hermes ({_cmd()} pair --profile <id> or {_cmd()} assign "
              "names the ones a phone may reach).")
    if passphrase:
        print("  The app asks for the pairing passphrase.")
    if not allowed:
        print("  Only phones with post-quantum cryptography can pair (Android 17+, iOS 26+, newest app); others are "
              f"refused (allow them: {_cmd()} setup --ecc-only-phones).")
    elif crypto.pq_available():
        print("  Phones that support it (Android 17+, iOS 26+) pair in post-quantum mode. Others pair with P-256 "
              f"only, without post-quantum protection (refuse them: {_cmd()} setup --no-ecc-only-phones).")
    else:
        print(f"  Every phone pairs with P-256 only, without post-quantum protection: {PQ_MISSING}.")
    for line in ecc_only_warning(store):
        print("  " + line)
    if not shared.get("app_address"):
        print(f"  No address for apps is set, so the app will ask for it. Set it once with "
              f"`{_cmd()} setup --app-address <host:port>`.")
    print()
    return code


def assign(store: Store, wanted: str, profiles: list[str], every: bool) -> None:
    """`assign <device> <profile>…` and `assign <device> --all`: set the profiles of one paired device that is not
    revoked, named by enough of its id. Exits without a change when the profiles, the device or the form of the
    command are refused."""
    if every == bool(profiles):
        raise SystemExit("sealish: name the profiles the device is assigned, or give --all for every profile "
                         "(not both)")
    named = known_profiles(profiles)
    wanted = wanted.strip()
    if len(wanted) < REVOKE_MIN_CHARS:
        raise SystemExit(f"sealish: give at least the first {REVOKE_MIN_CHARS} characters of the device id (see: "
                         f"{_cmd()} devices)")
    matching = [d for d in store.devices() if d["paired"] and d["id"].startswith(wanted)]
    found = [d for d in matching if not d["revoked"]]
    if not found:
        raise SystemExit("sealish: that device is revoked; a revoked device is assigned nothing" if matching
                         else "sealish: no paired device with that id")
    if len(found) > 1:
        raise SystemExit(f"sealish: {len(found)} devices start with that; give more characters of the id")
    device_id, name = found[0]["id"], clean_name(found[0]["name"])
    store.set_device_profiles(device_id, None if every else named)
    if every:
        logger.info("sealish: device %s is assigned every profile", device_id[:8])
        print(f"The device {device_id[:12]} ({name}) reaches every profile again.")
        return
    # The log has the device and the number of profiles, never their ids.
    logger.info("sealish: device %s is assigned %d profile(s)", device_id[:8], len(named))
    print(f"The device {device_id[:12]} ({name}) is assigned: {', '.join(named)}. Every other profile refuses it "
          "from its next request.")
    if not_served_note(named):
        print(not_served_note(named))


def _ago(ts) -> str:
    """'5 min ago'-style text for an epoch time (or 'never')."""
    if not ts:
        return "never"
    minutes = int((time.time() - ts) // 60)
    return "just now" if minutes < 1 else f"{minutes} min ago" if minutes < 120 else f"{minutes // 60} h ago"


def _enabled() -> bool:
    """Whether this profile has Sealish enabled (SEALISH_ENABLED)."""
    from hermes_cli.config import get_env_value
    return (get_env_value("SEALISH_ENABLED") or "").strip().lower() in ("1", "true", "yes")


def _sethome_chat() -> str:
    """Chat id that `/sethome` saved as Sealish's home in Hermes's config.yaml, or ""."""
    from hermes_cli.config import load_config
    platform = ((load_config() or {}).get("platforms") or {}).get("sealish")
    home = platform.get("home_channel") if isinstance(platform, dict) else None
    return str(home.get("chat_id") or "") if isinstance(home, dict) else ""


def _clear_sethome_chat() -> None:
    """Remove the home `/sethome` saved in config.yaml (Hermes falls back to it when the .env value is empty)."""
    from hermes_cli.config import load_config, save_config
    config = load_config()
    platform = (config.get("platforms") or {}).get("sealish")
    if isinstance(platform, dict) and platform.pop("home_channel", None) is not None:
        save_config(config)


def home_on() -> bool:
    """Whether this profile has a home chat (SEALISH_HOME_CHANNEL, or one set with `/sethome`)."""
    from hermes_cli.config import get_env_value
    return bool((get_env_value(HOME_ENV) or "").strip() or _sethome_chat())


def set_home(state: Optional[str], name: Optional[str] = None) -> None:
    """Turn this profile's home chat on (a new id, or the one it had) or off; ``name`` sets its title."""
    from hermes_cli.config import get_env_value
    from hermes_cli.gateway_setup_wizard import save_env_values
    values = {}
    if state == "on":
        values[HOME_ENV] = (get_env_value(HOME_ENV) or "").strip() or _sethome_chat() or uuid.uuid4().hex
    elif state == "off":
        values[HOME_ENV] = ""
        _clear_sethome_chat()
    if name is not None:
        values[HOME_NAME_ENV] = " ".join(name.split())
    if values:
        save_env_values(**values)


def voice_set() -> bool:
    """Whether this profile lets apps offer voice messages (SEALISH_VOICE)."""
    from hermes_cli.config import get_env_value
    return (get_env_value(VOICE_ENV) or "").strip().lower() in ("1", "true", "yes")


def voice_line() -> str:
    """Status of voice messages for `status` and `voice`."""
    if not voice_set():
        return f"off (turn on: {_cmd()} voice on)"
    from hermes_cli.config import get_env_value, load_config
    if not stt_ready((load_config() or {}).get("stt") or {}, get_env_value):
        return ("on, but Hermes's speech-to-text is not set up (set stt.provider and its key, or install "
                "faster-whisper); apps show the mic grayed out")
    return "on: apps record voice messages; Hermes transcribes them with its speech-to-text (stt.provider)"


def home_line() -> str:
    """Status of this profile's home chat, for `status` and `home`."""
    if not home_on():
        return f"off (turn on: {_cmd()} home on)"
    from hermes_cli.config import get_env_value
    name = (get_env_value(HOME_NAME_ENV) or "").strip() or DEFAULT_HOME_NAME
    return f'on, "{name}": cron `deliver: sealish` and `hermes send --to sealish "…"` arrive there'


# Said after a new KEK started without a re-lock: what it covers, and how to cover the stored messages too.
NEW_KEY_NOTE = ("New messages and titles use the new key. Stored ones keep the key they have: nothing stored was "
                "changed, and the older keys stay in use for them.\n{cmd} rotate-keys --relock also encrypts "
                "everything stored again and deletes the older keys.")

# Said after a revoke: it changes no key, and what to run when the revoked phone may be in other hands.
REVOKED_NOTE = ("No encryption key changed. If the phone is lost or stolen, also run: {cmd} rotate-keys --relock")


def relock_report(store: Store) -> str:
    """Lock stored messages and titles again with the newest key, delete the older keys that nothing uses any
    more, and say what happened."""
    try:
        done = relock_all(store)
    except Exception as exc:  # e.g. a profile's database is locked: nothing is lost, no key was deleted
        return (f"Stored messages could not all be encrypted again with the new key ({exc}); no key was deleted and "
                f"everything stays readable. Run {_cmd()} rotate-keys --relock again to finish.")
    text = f"{done['relocked']} stored item(s) were encrypted again with the new key."
    if done["deleted"]:
        text += (f"\n{done['deleted']} older key(s) were deleted. A copy of chats.db from before this command no "
                 f"longer opens.")
    if done["kept"]:
        text += (f"\n{done['kept']} older key(s) were kept: " + (
            f"{done['unreadable']} stored item(s) could not be opened." if done["unreadable"]
            else "this system has no file locks, or items are still locked with them."))
    return text


def _profiles() -> list[tuple[str, bool]]:
    """Every profile of this Hermes ("default" first) and whether Sealish is enabled in it (its .env)."""
    root = _root_home()
    homes = [("default", root)] + [(p.name, p) for p in sorted((root / "profiles").glob("*"))
                                   if p.is_dir() and PROFILE_NAME.fullmatch(p.name)]
    out = []
    for name, home in homes:
        try:
            lines = (home / ".env").read_text().splitlines()
        except OSError:
            lines = []
        flag = next((l.split("=", 1)[1].strip().strip('"').lower() for l in lines if l.startswith("SEALISH_ENABLED=")), "")
        out.append((name, flag in ("1", "true", "yes")))
    return out


def choose_profiles(answer: str, names: list[str]) -> "Optional[set[str]]":
    """The profiles picked by an answer of numbers and/or names (comma-separated); None if any part is unknown."""
    chosen = set()
    for part in (p.strip() for p in answer.split(",")):
        if not part:
            continue
        if part.isdigit() and 1 <= int(part) <= len(names):
            chosen.add(names[int(part) - 1])
        elif part in names:
            chosen.add(part)
        else:
            return None
    return chosen


def in_container() -> bool:
    """True inside a Docker or Podman container (their marker files)."""
    return Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()


CONTAINER_HINT = ("Hermes runs in a container: with the host network, choose as on the host; with published ports "
                  "(-p), choose 2.")


def lan_ip() -> str:
    """This machine's address on its default network (e.g. 192.168.1.20), or "" when it has none."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))  # no packet is sent: this only picks the outgoing interface
            ip = s.getsockname()[0]
    except OSError:
        return ""
    return "" if ip.startswith("127.") or ip == "0.0.0.0" else ip


def this_machine(host: str) -> "Optional[list[str]]":
    """The IPv4 addresses ``host`` resolves to that belong to this machine ([] when none do), or None when it
    cannot be resolved now. An address belongs to this machine when a socket can be bound to it."""
    try:
        ips = {info[4][0] for info in socket.getaddrinfo(host, None, socket.AF_INET)}
    except (OSError, UnicodeError):
        return None
    mine = []
    for ip in sorted(ips):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind((ip, 0))
            mine.append(ip)
        except OSError:
            pass
    return mine


def address_warning(route: str, address: str) -> Optional[str]:
    """A warning when the phone's address does not fit the chosen route, or None (also when it can't be told)."""
    host = address.rsplit(":", 1)[0].strip("[]")
    if not host or route == "3" or in_container():  # a container can't tell the host's addresses
        return None
    mine = this_machine(host)
    if mine is None:
        return None
    if route == "2" and not mine:
        return (f"{host} is not this machine's address. Keep it if your router forwards that address's port here;"
                " if another computer forwards to this one (a tunnel), choose 1.")
    if route == "1" and any(not ip.startswith("127.") and ipaddress.ip_address(ip) not in TAILNET for ip in mine):
        return (f"{host} is this machine's own address, but with 1 Sealish accepts connections from this machine "
                "only, so phones can't reach it there. For phones on this network, choose 2.")
    return None


def print_route_help(route: str, shared: dict) -> None:
    """What else is needed for the chosen route, with this setup's values."""
    port = shared["port"]
    if route == "2":
        print(f"Sealish accepts connections on all of this machine's networks at port {port}.")
    elif route == "1":
        print(f"Sealish accepts connections from this machine only (127.0.0.1:{port}). Start one forwarder:")
        print(f"  Tailscale, here (as an administrator): tailscale serve --bg --tcp={port} tcp://127.0.0.1:{port}")
        print(f"  SSH tunnel, on a computer the phone reaches: ssh -N -g -L {port}:127.0.0.1:{port} "
              "<user>@<this machine>")
    else:
        print_proxy_help(shared)


def route_of(shared: Optional[dict]) -> str:
    """The setup route of saved settings: 1 through a forwarder, 2 direct, 3 HTTPS proxy (1 when none saved)."""
    if shared is None:
        return "1"
    if shared["tls_proxy"]:
        return "3"
    return "1" if shared["host"] in LOOPBACK else "2"


def https_check_line(shared: dict) -> str:
    """The live HTTPS self-check against the running listener, as one line for `status`."""
    cert = deployment_dir() / "tls.pem"
    if not cert.exists():
        return "not run (Sealish has not started yet: restart the gateway)"
    # On its own thread, so it works whether or not the caller already runs an event loop.
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        passphrase = load_passphrase()
        psk = passphrase[1] if passphrase else b""
        problem = pool.submit(asyncio.run, crypto.https_self_check(shared["host"], shared["port"], cert,
                                                                    timeout=3.0, psk=psk)).result()
    if problem is None:
        return "passed"
    if problem.startswith("nothing answers"):
        return f"failed: {problem}. Is the gateway running with Sealish enabled? (hermes gateway restart)"
    return f"failed: {problem}"


def print_proxy_help(shared: dict) -> None:
    """How to put an HTTPS proxy (Cloudflare Tunnel or another) in front of Sealish, with this setup's values."""
    port, cert = shared["port"], deployment_dir() / "tls.pem"
    host = shared.get("app_address", "").rsplit(":", 1)[0] or "<your host name>"
    print("The proxy forwards to Sealish here and checks Sealish's certificate. Cloudflare Tunnel, in its config.yml:")
    print("    ingress:")
    print(f"      - hostname: {host}")
    print(f"        service: https://127.0.0.1:{port}")
    print("        originRequest:")
    print("          originServerName: sealish")
    print(f"          caPool: {cert}")
    print("      - service: http_status:404")
    print(f"Other proxies (Caddy, nginx): forward to https://127.0.0.1:{port}, trusting {cert}.")


def with_port(address: str, port: int) -> str:
    """``address`` as host:port; a bare host gets ``port`` (said on screen). Empty stays empty."""
    address = address.strip()
    if not address or address.rsplit(":", 1)[-1].isdigit():
        return address
    print(f"  No port given: using {address}:{port}.")
    return f"{address}:{port}"


def _prompt(question: str, default: str = "") -> str:
    """One answer from the terminal ("" on EOF); Enter keeps the default."""
    try:
        answer = input(f"{question}{f' [{default}]' if default else ''}: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        raise SystemExit("sealish: setup cancelled")
    return answer or default


def _secret(question: str) -> str:
    """A hidden answer from the terminal (setup cancelled on EOF)."""
    try:
        return getpass.getpass(f"{question}: ")
    except (EOFError, KeyboardInterrupt):
        print()
        raise SystemExit("sealish: cancelled")


def ask_passphrase() -> str:
    """A new pairing passphrase, typed twice (hidden); at least PASSPHRASE_MIN characters."""
    while True:
        first = _secret("New passphrase")
        if len(first.strip()) < crypto.PASSPHRASE_MIN:
            print(f"  Use at least {crypto.PASSPHRASE_MIN} characters; complex and long is stronger.")
        elif _secret("Again") != first:
            print("  They differ; try again.")
        else:
            return first


def interactive_setup_all() -> None:
    """`hermes sealish setup` with no arguments: the shared settings once, then which profiles to serve."""
    from hermes_cli.gateway_setup_wizard import save_env_values
    print("Sealish setup. Enter keeps the value in brackets.\n")
    shared = load_shared_config()
    port = (shared or {}).get("port", DEFAULT_PORT)
    current = route_of(shared)  # asked on every run; Enter keeps it
    print("How does your phone reach this Hermes?")
    print("  1) Through Tailscale (`tailscale serve`) or an SSH tunnel")
    print("  2) Directly, at this machine's LAN IP (also a VM or container port forwarded by the host)")
    print("  3) Through Cloudflare Tunnel or another HTTPS proxy")
    if in_container():
        print(CONTAINER_HINT)
    while (route := _prompt("Choose 1, 2 or 3 (details: the setup docs)", current)) not in ("1", "2", "3"):
        print("  Answer 1, 2 or 3.")
    host = "0.0.0.0" if route == "2" else DEFAULT_HOST
    print(f"  Apps trust {PUBLIC if route == '3' else PINNED}.")
    if shared and route != current and "3" in (route, current):
        print("  Switching to or from the proxy route: apps paired before must pair again.")
    example = {"1": f"my-hermes:{port} (Tailscale name) or the tunnel computer's IP",
               "2": f"192.168.1.20:{port}", "3": "sealish.example.com"}[route]
    print(f"\nThe address your phone dials goes into the QR (e.g. {example}); empty: type it in the app.")
    saved = (shared or {}).get("app_address", "")
    suggested = saved if saved and route == current else (f"{lan_ip()}:{port}" if route == "2" and lan_ip() else "")
    while True:
        app_address = with_port(_prompt("Address for your phone (host:port)", suggested), 443 if route == "3" else port)
        warning = address_warning(route, app_address)
        if warning is None:
            break
        print(f"  Note: {warning}")
        if _prompt("Use it anyway? (y/n)", "n").lower().startswith("y"):
            break
    shared = settle_shared(host, None, lambda q: True, app_address, route == "3")
    print_route_help(route, shared)
    if route == "1":  # the notifications need Tailscale; setup reads whether it is connected here
        notifications.ask_in_setup(_prompt)
    print(f"\n{ECC_ONLY_HELP}")
    if ecc_only_note():
        print(ecc_only_note())
    allowed = load_shared_config()["allow_ecc_only_phones"]
    answer = _prompt(f"{ECC_ONLY_QUESTION} (y/n)", "y" if allowed else "n").lower()
    settle_ecc_only(not answer.startswith("n"), _ask)
    print(f"\nPairing passphrase (optional). {PASSPHRASE_HELP}")
    if load_passphrase():
        answer = _prompt("A passphrase is set. Keep, change or remove it? (k/c/r)", "k").lower()
        if answer.startswith("c"):
            save_passphrase(ask_passphrase())
            print("  ✓ Passphrase changed. Phones already paired ask for it at their next call.")
        elif answer.startswith("r"):
            save_passphrase(None)
            print("  ✓ Passphrase removed.")
    elif _prompt("Add one? (y/n)", "n").lower().startswith("y"):
        save_passphrase(ask_passphrase())
        print("  ✓ Passphrase set.")
    profiles = _profiles()
    print("\nProfiles of this Hermes:")
    for i, (name, on) in enumerate(profiles, 1):
        print(f"  {i}) {name}{'  (served)' if on else ''}")
    current = ",".join(str(i) for i, (_, on) in enumerate(profiles, 1) if on)
    while True:
        chosen = choose_profiles(_prompt("Profiles to serve in the app (numbers or names, comma-separated)", current),
                                 [name for name, _ in profiles])
        if chosen is not None:
            break
        print("  Answer with numbers or names from the list, e.g. 1,3 or default,work.")
    for name, on in profiles:
        if name in chosen and not on:
            label = _prompt(f"Name of '{name}' in the app", name if name != "default" else "Hermes")
            label = "" if label in (name, "Hermes") else label
            if name == profile_id():
                save_env_values(**profile_values(label))
            else:
                _setup_other(argparse.Namespace(profile=name, name=label, host=None, port=None, app_address=None,
                                                yes=False))
            print(f"  ✓ {name} is served.")
        elif on and name not in chosen:
            if name == profile_id():
                save_env_values(SEALISH_ENABLED="false")
            else:
                _disable_other(name)
            print(f"  ✓ {name} is no longer served.")
    served = [name for name, _ in profiles if name in chosen]
    if served:
        print(f'\nHome chat ("{DEFAULT_HOME_NAME}"): cron results (`deliver: sealish`) and `hermes send --to sealish` '
              "arrive there.")
        state = "on" if _prompt("Turn it on for the served profiles? (y/n)", "y" if home_on() else "n"
                                ).lower().startswith("y") else "off"
        for name in served:
            if name == profile_id():
                set_home(state)
            else:
                _run_hermes(name, "sealish", "home", state)
        print(f"  ✓ Home chat {state}.")
        print("\nVoice messages: the app records them and Hermes transcribes them (models: stt.provider in Hermes).")
        state = "on" if _prompt("Turn them on for the served profiles? (y/n)", "y" if voice_set() else "n"
                                ).lower().startswith("y") else "off"
        for name in served:
            if name == profile_id():
                save_env_values(**{VOICE_ENV: "true" if state == "on" else "false"})
            else:
                _run_hermes(name, "sealish", "voice", state)
        print(f"  ✓ Voice messages {state}.")
    print("\nDone. Restart the gateway: hermes gateway restart")
    print(f"Then pair your phone: {_cmd()} pair")


SERVICE_PIN_NOTE = (f"A gateway that runs now goes on with the keys it has. One that runs as a service reads the "
                    f"PIN from {keyfile.PIN_ENV} in its environment at every start: set it there.")
YUBIKEY_LOSS = ("A lost or broken YubiKey means the key file cannot be opened: the chats stored here cannot be read "
                "any more, and the phones must be paired again. Every start of the gateway then needs a person "
                "for the touch.")


def key_file_line() -> str:
    """How the master key is kept, for `status`. Reads the key file's header: no PIN is asked."""
    try:
        state = keyfile.state(deployment_dir())
    except keyfile.KeyFileError as exc:
        return f"cannot be read ({exc.code}): {exc.message}"
    if state == "pin+yubikey":
        return (f"sealed with the PIN and a YubiKey ({keyfile.SEALED_FILE}); every start of the gateway needs the "
                "PIN, the YubiKey's PIN and a touch")
    if state == "pin":
        return (f"sealed with the PIN ({keyfile.SEALED_FILE}); the gateway reads it from {keyfile.PIN_ENV} or asks "
                "at the terminal")
    return (f"plain ({keyfile.PLAIN_FILE}, no PIN): whoever reads this file opens everything Sealish sealed "
            f"(set a PIN: {_cmd()} pin)")


def pin_command(remove: bool, yes: bool) -> None:
    """`hermes sealish pin`: set the PIN, change it, or remove it. Only the key file is sealed again; the master
    key stays the same, so chats, settings and paired phones are kept."""
    folder = deployment_dir()
    state = keyfile.state(folder)
    if remove:
        if state in ("plain", "none"):
            raise SystemExit("sealish: no PIN is set.")
        # Said before it is done: from then on the key is readable by whoever reads the file.
        print(f"Removing the PIN stores the master key as the plain file {keyfile.PLAIN_FILE} again: whoever reads "
              "that file opens everything Sealish sealed." + (" The YubiKey is turned off with it."
                                                              if state == "pin+yubikey" else ""))
        if not yes and not _ask("Remove the PIN?"):
            print("Nothing changed.")
            return
        pin = keyfile.current_pin()
        try:
            keyfile.remove(folder, pin)
        finally:
            keyfile.wipe(pin)
        logger.info("sealish: pin_removed")
        print(f"PIN removed. The master key is the plain file {keyfile.PLAIN_FILE} again. Chats, settings and "
              f"paired phones are kept. Take {keyfile.PIN_ENV} out of a service's environment.")
        return
    pin = keyfile.current_pin() if state.startswith("pin") else None  # the old PIN is asked first
    try:
        keyfile.change(folder, pin, keyfile.new_pin)
    finally:
        keyfile.wipe(pin)
    if pin is None:
        logger.info("sealish: pin_set")
        print(f"PIN set. The master key is sealed in {keyfile.SEALED_FILE}; the plain {keyfile.PLAIN_FILE} was "
              "overwritten and deleted. Chats, settings and paired phones are kept. A copy of Sealish's folder "
              "made before still holds the plain key.")
    else:
        logger.info("sealish: pin_changed")
        print("PIN changed. Only the key file was sealed again: chats, settings and paired phones are kept. A "
              f"copy of {keyfile.SEALED_FILE} made before still opens with the old PIN.")
    print(SERVICE_PIN_NOTE)


def yubikey_command(wanted: Optional[str], yes: bool) -> None:
    """`hermes sealish yubikey [on|off]`: show, turn on or turn off the YubiKey as the PIN's second factor."""
    folder = deployment_dir()
    state = keyfile.state(folder)
    if wanted is None:
        if state == "pin+yubikey":
            print("YubiKey: on. The key file opens only with the PIN and the YubiKey (its own PIN and a touch).")
        elif state == "pin":
            print(f"YubiKey: off. The key file opens with the PIN alone (turn it on: {_cmd()} yubikey on).")
        else:
            print(f"YubiKey: off. No PIN is set; a YubiKey is the second factor of a PIN (set one: {_cmd()} pin).")
        return
    if not state.startswith("pin"):
        raise SystemExit(f"sealish: a YubiKey is the second factor of a PIN: set a PIN first ({_cmd()} pin).")
    if wanted == "on" and state == "pin":
        print(YUBIKEY_LOSS)  # said before it is done
        if not yes and not _ask("Turn the YubiKey on?"):
            print("Nothing changed.")
            return
    pin = keyfile.current_pin()
    try:
        keyfile.change(folder, pin, keyfile.new_pin, yubikey=(wanted == "on"))
    finally:
        keyfile.wipe(pin)
    logger.info("sealish: yubikey_%s", wanted)
    if wanted == "on":
        print("YubiKey on. The key file opens only with the PIN and this YubiKey: every start of the gateway and "
              "every command that needs the keys asks for the PIN, the YubiKey's PIN and a touch.")
    else:
        print("YubiKey off. The key file opens with the PIN alone again.")


def handle(args: argparse.Namespace) -> None:
    """Run the chosen subcommand. A refusal of the key file (a wrong PIN, none given, a YubiKey's refusal) ends
    the command with the refusal's fixed text."""
    try:
        _handle(args)
    except keyfile.KeyFileError as exc:
        logger.warning("sealish: key file refused: %s", exc.code)  # the fixed word only
        raise SystemExit(f"sealish: {exc.message}") from None


def _handle(args: argparse.Namespace) -> None:
    """Run the chosen subcommand."""
    if args.sealish_cmd == "pin":
        pin_command(bool(getattr(args, "remove", False)), bool(getattr(args, "yes", False)))
        return
    if args.sealish_cmd == "yubikey":
        yubikey_command(getattr(args, "state", None), bool(getattr(args, "yes", False)))
        return
    if args.sealish_cmd == "setup" and getattr(args, "profile", None):
        _setup_other(args)
        return
    if (args.sealish_cmd == "setup" and not any(getattr(args, k, None) for k in ("host", "port", "app_address", "name",
                                                                               "yes", "quiet"))
            and getattr(args, "tls_proxy", None) is None and getattr(args, "ecc_only_phones", None) is None
            and os.isatty(0) and os.isatty(1)):
        if messaging_missing():
            raise SystemExit(f"sealish: {MESSAGING_HINT}")
        interactive_setup_all()
        return
    if args.sealish_cmd == "disable" and getattr(args, "profile", None):
        _disable_other(args.profile)
        return
    if args.sealish_cmd == "purge":
        from . import purge
        shared = load_shared_config()
        purge.run(os.environ, (shared["host"], shared["port"]) if shared else None,
                  dry_run=getattr(args, "dry_run", False))
        return
    if args.sealish_cmd in ("setup", "disable", "status"):
        from hermes_cli.gateway_setup_wizard import save_env_values
        if args.sealish_cmd == "setup":
            if messaging_missing():
                raise SystemExit(f"sealish: {MESSAGING_HINT}")
            shared = settle_shared(args.host, args.port, (lambda q: True) if args.yes else _ask, args.app_address,
                                   getattr(args, "tls_proxy", None))
            save_env_values(**profile_values(args.name))
            if getattr(args, "ecc_only_phones", None) is not None:
                settle_ecc_only(args.ecc_only_phones, (lambda q: True) if args.yes else _ask)
            if getattr(args, "quiet", False):
                return
            if not load_shared_config()["allow_ecc_only_phones"] and not crypto.pq_available():
                print(NOBODY_PAIRS.format(cmd=_cmd()))
            print(f"Sealish enabled for profile '{profile_id()}'. Restart the gateway: hermes gateway restart. "
                  f"Then pair: {_cmd()} pair")
            print_route_help(route_of(shared), shared)
            if route_of(shared) == "2":
                print(f"For phones on this machine's network instead: {_cmd()} setup --host 0.0.0.0 --yes")
            if not shared.get("app_address"):
                print(f"Tip: `{_cmd()} setup --app-address <host:port>` puts the phone's address into the pairing QR.")
        elif args.sealish_cmd == "disable":
            save_env_values(SEALISH_ENABLED="false")
            print(f"Sealish disabled for profile '{profile_id()}'. Restart the gateway: hermes gateway restart. "
                  "The listener closes when no profile uses it.")
        else:
            if (deployment_dir() / "deployment.db").exists():
                # The key file is opened before anything is printed: with a PIN set, the question for it would
                # otherwise come in the middle of the lines below.
                keyfile.master_key(deployment_dir())
            shared = load_shared_config()
            where = f"{shared['host']}:{shared['port']}" if shared else f"not set up (run `{_cmd()} setup`)"
            print(f"Shared listener:  {where}")
            print(f"Address for apps: {(shared or {}).get('app_address') or '(not set; the app asks for it)'}")
            if shared:
                print("Apps trust:       " + (PUBLIC if shared["tls_proxy"] else PINNED))
                print("HTTPS self-check: " + https_check_line(shared))
            print("Passphrase:       " + ("set" if load_passphrase() else f"none (add one: {_cmd()} passphrase)"))
            print("Key file:         " + key_file_line())
            print("Post-quantum:     " + post_quantum_line())
            print("ECC-only phones:  " + ecc_only_line())
            print("Encryption keys:  " + keys_line())
            print("Home chat:        " + home_line())
            print("Voice messages:   " + voice_line())
            print("Notifications:    " + notifications.line(_cmd()))
            print(f"Profile '{profile_id()}': {'enabled' if _enabled() else 'not enabled'}")
            if messaging_missing():
                print(MESSAGING_HINT)
        return
    if args.sealish_cmd == "home":
        if args.state or args.name is not None:
            set_home(args.state, args.name)
            print("Restart the gateway to apply: hermes gateway restart")
        print("Home chat: " + home_line())
        return
    if args.sealish_cmd == "voice":
        if args.state:
            from hermes_cli.gateway_setup_wizard import save_env_values
            save_env_values(**{VOICE_ENV: "true" if args.state == "on" else "false"})
            print("Restart the gateway to apply: hermes gateway restart")
        print("Voice messages: " + voice_line())
        return
    if args.sealish_cmd == "ntfy":
        if args.state == "test":
            store = devices_store()
            try:
                notifications.send_test(store)
            finally:
                store.close()
            return
        if args.state == "on":
            if notifications.turn_on(getattr(args, "program", None)):
                print("Restart the gateway to apply: hermes gateway restart")
        elif args.state == "off":
            notifications.turn_off()
            print("Restart the gateway to apply: hermes gateway restart")
        print("Notifications: " + notifications.line(_cmd()))
        return
    if args.sealish_cmd == "passphrase":
        if getattr(args, "remove", False):
            save_passphrase(None)
            print("Pairing passphrase removed: phones pair with the QR alone, and paired phones go on without one.")
            return
        print(PASSPHRASE_HELP)
        save_passphrase(ask_passphrase())
        print("Pairing passphrase set. Phones already paired ask for it at their next call.")
        return
    store = devices_store()  # devices, codes and keys are shared by all profiles of this Hermes
    try:
        if args.sealish_cmd == "pair":
            # Checked before a code is made: a code for a profile that is not there would pair a phone that
            # sees nothing.
            print_pair_code(store, known_profiles(getattr(args, "profiles", None) or []))
        elif args.sealish_cmd == "assign":
            assign(store, str(args.device_id), list(getattr(args, "profiles", None) or []),
                   bool(getattr(args, "all", False)))
        elif args.sealish_cmd == "devices":
            rows = store.devices()
            if not rows:
                print(f"No paired devices. Run `{_cmd()} pair`.")
            for d in rows:
                state = "revoked" if d["revoked"] else f"last seen {_ago(d['last_seen'])}"
                # Cleaned here too: a name stored before names were cleaned at pairing.
                print(f"  {d['id'][:12]}  {clean_name(d['name']):<24}  {'post-quantum' if d['pq'] else 'P-256':<12}  "
                      f"{state}")
                # The type is what the device said about itself (a label, no proof); cleaned here too.
                kind = clean_device_type(store.device_type(d["id"])) or "not given"
                print(f"      type: {kind}; profiles: {profiles_shown(d['profiles'])}")
            for line in ecc_only_warning(store):
                print(line)
        elif args.sealish_cmd == "revoke":
            # One device per call, named by enough of its id: an empty or short argument, or one that fits several
            # devices, revokes nothing (it used to revoke every device it fitted).
            wanted = str(args.device_id).strip()
            found = store.active_devices(wanted) if len(wanted) >= REVOKE_MIN_CHARS else []
            if len(wanted) < REVOKE_MIN_CHARS:
                print(f"Give at least the first {REVOKE_MIN_CHARS} characters of the device id (see: {_cmd()} devices).")
            elif not found:
                print("No active device with that id.")
            elif len(found) > 1:
                print(f"{len(found)} devices start with that; give more characters of the id:")
                for d in found:
                    print(f"  {d['id'][:12]}  {clean_name(d['name'])}")
            else:
                store.revoke_devices([found[0]["id"]])
                print("Revoked 1 device(s).")
                print(REVOKED_NOTE.format(cmd=_cmd()))
        elif args.sealish_cmd == "rotate-keys":
            store.keyring.rotate()
            announce_new_key(store)
            print("New encryption key started. Paired apps fetch it automatically.")
            # The re-lock is asked for, never automatic: it rewrites everything stored and deletes keys for good.
            print(relock_report(store) if getattr(args, "relock", False) else NEW_KEY_NOTE.format(cmd=_cmd()))
    finally:
        store.close()
