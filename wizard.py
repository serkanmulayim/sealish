"""Sealish's step in `hermes gateway setup` (public setup helpers only)."""


def interactive_setup() -> None:
    """Sealish's step of the wizard. A refusal of the key file (a wrong PIN, none given) ends the step with the
    refusal's fixed text, and the wizard goes on."""
    from . import keyfile
    try:
        _interactive_setup()
    except keyfile.KeyFileError as exc:
        print(f"  Sealish: {exc.message}")


def _port(answer: str) -> "int | None":
    """The port an answer names (1-65535), or None. ASCII digits only: int() refuses other digits, such as "²"."""
    if answer.isascii() and answer.isdigit() and len(answer) <= 5 and 1 <= int(answer) <= 65535:
        return int(answer)
    return None


def _interactive_setup() -> None:
    """Enable Sealish for this profile; set the shared address and port only the first time (or on request)."""
    from hermes_cli.gateway_setup_wizard import confirm_reconfigure, print_setup_header, save_env_values
    from hermes_cli.setup import prompt, prompt_yes_no

    from .cli import (DEFAULT_HOST, DEFAULT_PORT, ECC_ONLY_HELP, ECC_ONLY_QUESTION, ecc_only_note, print_pair_code,
                      profile_values, settle_ecc_only, settle_key_file, settle_shared, with_port)
    from .store import devices_store, load_shared_config

    print_setup_header("Sealish")
    if not confirm_reconfigure("Sealish", "SEALISH_ENABLED"):
        return
    settle_key_file("  ")  # first: without a PIN nothing below would be served
    print("  Sealish serves chat apps directly from this gateway. All profiles that enable it share one listener.")
    print("  Listening address: 127.0.0.1 = this machine only, reached through an SSH tunnel or Tailscale;")
    print("  0.0.0.0 = every network of this machine, so the phone connects directly (LAN, or a forwarded port).")
    shared = load_shared_config()
    host = port = None
    if shared is None:
        answer = prompt("  Port (shared by all profiles)", str(DEFAULT_PORT)).strip() or str(DEFAULT_PORT)
        port = _port(answer)
        if port is None:  # said here: the same value would end the whole wizard inside settle_shared
            print("  Port must be a number from 1 to 65535; Sealish setup skipped.")
            return
        host = prompt("  Listening address", DEFAULT_HOST).strip() or DEFAULT_HOST
    else:
        print(f"  Shared listener: {shared['host']}:{shared['port']} (used by every Sealish profile).")
        if prompt_yes_no("  Change it for all profiles?", False):
            answer = prompt("  Port", str(shared["port"])).strip() or str(shared["port"])
            port = _port(answer)
            if port is None:
                print(f"  Port must be a number from 1 to 65535; keeping {shared['port']}.")
                port = shared["port"]
            host = prompt("  Listening address", shared["host"]).strip() or shared["host"]
    current_app = (shared or {}).get("app_address", "")
    print("  Address for apps: the host:port your phone uses to reach Sealish (LAN IP, Tailscale name, or the")
    print("  machine running your tunnel). It goes into the pairing QR; leave empty to type it in the app.")
    app_address = with_port(prompt("  Address for apps (host:port)", current_app),
                            port or (shared or {}).get("port", DEFAULT_PORT))
    settle_shared(host, port, confirm=lambda _q: True, app_address=app_address)  # change confirmed above
    print("  " + ECC_ONLY_HELP.replace("\n", "\n  "))
    if ecc_only_note():
        print("  " + ecc_only_note())
    allowed = load_shared_config()["allow_ecc_only_phones"]
    settle_ecc_only(prompt_yes_no(f"  {ECC_ONLY_QUESTION}", allowed), lambda q: prompt_yes_no(q, False))
    name = prompt("  Name of this profile in the app (empty = profile name)", "").strip()
    save_env_values(**profile_values(name))
    print("  Saved. This profile appears in the app after the gateway restarts.")
    if prompt_yes_no("  Show a pairing QR for your phone now?", True):
        store = devices_store()
        try:
            print_pair_code(store)
        finally:
            store.close()
