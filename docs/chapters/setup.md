[← Docs index](../index.md)

# Setup

- [1. Commands](#1-commands)
- [2. Setup](#2-setup)
- [3. Pairing](#3-pairing)
- [4. Home chat](#4-home-chat)
- [5. Voice messages](#5-voice-messages)
- [6. Notifications](#6-notifications)
- [7. Backups](#7-backups)
- [8. Removing Sealish](#8-removing-sealish)

## 1. Commands

```
# install and set up: once, in the main profile
hermes plugins install serkanmulayim/sealish     # answer y to "Enable 'sealish' now?"
hermes sealish setup                             # route, address, ECC-only phones, passphrase, profiles, home chat (section 2)
hermes gateway restart                         # also restarts the gateway's other platforms
hermes sealish pair                              # QR for your app: one use, 5 minutes

# day to day
hermes sealish status                            # shared settings, this profile on/off, a live HTTPS self-check
hermes sealish devices                           # paired phones, each with its mode (post-quantum or P-256)
hermes sealish revoke <id>                       # lock one phone out now (its id, or its first 6+ characters); no key changes
hermes sealish passphrase [--remove]             # set, change or remove the pairing passphrase; paired phones ask for the new one
hermes sealish home [on|off] [--name <title>]    # the home chat for cron results and `hermes send` (section 4)
hermes sealish voice [on|off]                    # let the app send voice messages (section 5)
hermes sealish ntfy [on|off|test]                # "You have messages" through ntfy, experimental (section 6)
hermes sealish rotate-keys                       # new encryption key for what comes after; stored messages keep theirs
hermes sealish rotate-keys --relock              # also encrypt stored messages again and delete the older keys
hermes sealish disable <profile>                 # stop serving one profile
hermes -p <profile> sealish setup --name <name>  # rename a profile in apps (or long-press it in the app)
hermes plugins update sealish                    # update for every profile, then: hermes gateway restart

# remove (section 8)
hermes sealish disable [<profile>]               # each served profile, then: hermes gateway restart
hermes sealish purge                             # delete Sealish's data for every profile
hermes plugins remove sealish
```

- You can run `setup` again at any time. Pressing Enter keeps each current answer.
- If Hermes's messaging extra is missing, `setup` says so and shows the command:
  `hermes pm install --extra messaging`.

## 2. Setup

`hermes sealish setup` asks for the **route**, the **address** your phone dials (it goes into the pairing QR),
whether to allow [ECC-only phones](#ecc-only-phones), an optional **pairing passphrase**, the **profiles** to serve, the [home chat](#4-home-chat) and
[voice messages](#5-voice-messages). Find how your phone reaches Hermes:

| How the phone reaches Hermes | Route | Address | Also needed |
|---|---|---|---|
| Tailscale | 1 | the Hermes machine's Tailscale name, e.g. `my-hermes:8790` | Tailscale on the phone and on the Hermes machine; on the Hermes machine, once: `sudo tailscale serve --bg --tcp=8790 tcp://127.0.0.1:8790` ([steps](tailscale.md), [why sudo](tailscale.md#2-the-commands-that-need-sudo)) |
| Cloudflare Tunnel | 3 | your host name, e.g. `sealish.example.com` | a [Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/) to your host name, with the ingress `setup` prints |
| Same network, Hermes on this computer | 2 | this computer's LAN IP (`setup` suggests it) | a fixed IP for this computer (a DHCP reservation in the router) |
| Same network, Hermes in a VM | 1 | the VM host's LAN IP, e.g. `192.168.1.30:8790` | on the VM's host, keep running: `ssh -N -g -L 8790:127.0.0.1:8790 <user>@<the VM>` |

- Tailscale and Cloudflare Tunnel run where Hermes runs (inside the VM, if there is one).
- Docker: use the host network (as in Hermes's `docker-compose.yml`); then it is the same as Hermes on this
  computer. Run the commands with `docker exec -it hermes hermes sealish …`. With published ports (`-p`) instead,
  run `setup` with `--host 0.0.0.0 --app-address <address> --yes` (add `--tls-proxy` for Cloudflare Tunnel).

**Routes**

| Route | Sealish listens on | The app trusts |
|---|---|---|
| **1. Through a forwarder** (default) | this machine only (`127.0.0.1`) | Sealish's own certificate (certificate pinning: the QR carries its fingerprint) |
| **2. Directly** | all of this machine's networks | Sealish's own certificate (certificate pinning) |
| **3. Through an HTTPS proxy** | this machine only (`127.0.0.1`) | the proxy's public certificate |

With route 3, HTTPS ends at the proxy, but content stays encrypted between the app and Sealish, and every request and response stays
signed, so the proxy cannot read or forge them. There is no certificate to deploy: the proxy provides it. Apps
choose how to trust the server when they pair, so switching to or from route 3 means pairing again.

### Post-quantum

Post-quantum mode needs nothing turned on. Every pairing QR offers it
([the two modes](encryption-and-pairing-protocol.md#the-two-modes)):

| Phone | Pairs with |
|---|---|
| Android 17 or newer, iOS 26 or newer, current app | ML-KEM-1024 and ML-DSA-87 next to P-256 (post-quantum mode) |
| An older system | Refused. With [ECC-only phones](#ecc-only-phones) allowed: P-256, from the same QR; the app says that the pairing is not post-quantum |
| An app build from before post-quantum pairing | cannot read the new QR: update the app |

- `hermes sealish devices` shows each phone's mode; `hermes sealish status` shows whether this Hermes can do it.
- A phone paired with P-256 stays that way until it pairs again (in the app: Settings, the Hermes, Pair again);
  the app then revokes its old entry itself (`hermes sealish devices` shows it as revoked).
- A Hermes whose Python `cryptography` lacks ML-KEM and ML-DSA (it needs OpenSSL 3.5 or newer) cannot pair in
  post-quantum mode. No phone can pair there until Hermes is updated, or until
  [ECC-only phones](#ecc-only-phones) are allowed (P-256 for every phone). `status`, `pair` and the log say why.
- What this protects and what it does not: [security](security.md#26-an-attacker-who-can-break-elliptic-curve-cryptography).

### ECC-only phones

**ECC-only phone**: a phone that supports only elliptic-curve cryptography (ECC, here P-256) and no post-quantum
cryptography (PQC): a system below Android 17 or iOS 26, or an older app version. It pairs in
[P-256 mode](encryption-and-pairing-protocol.md#the-two-modes).

`setup` asks: "Allow phones that only support elliptic-curve cryptography (ECC)?" The default is no.
Without the question: `hermes sealish setup --ecc-only-phones` or `--no-ecc-only-phones`.

| Answer | Effect |
|---|---|
| no (default) | A pairing without the post-quantum capabilities is refused (`pq_required`); the app shows why. Applies at once, without a restart |
| yes | Every phone can pair; an ECC-only phone pairs with P-256 |

- Why "no": all paired phones share the same keys, so one ECC-only phone leaves every chat without post-quantum
  protection ([security](security.md#26-an-attacker-who-can-break-elliptic-curve-cryptography)).
- A setup that already saved "yes" keeps it, also one that only pressed Enter at the question while "yes" was
  the default. `hermes sealish status` shows the saved answer.
- An ECC-only phone that is paired keeps working until it is revoked. While one is paired, `pair`, `devices` and
  `status` print a warning that names it.
- "No" does not remove P-256 from pairing. A phone with PQC still pairs with P-256 **together with** ML-KEM-1024
  and ML-DSA-87; only phones that have P-256 alone are refused.
- Answering "no" while ECC-only phones are paired: `setup` lists them, says that they will stop working and
  asks. With yes it revokes all of them and changes no key (it names the command for a
  [relock](revoke-rotate-relock.md#2-which-one-when)); without it nothing changes. `--yes` answers the question. This also happens when the saved answer is
  already "no".
- A Hermes whose Python lacks the algorithms cannot switch from "yes" to "no": no phone could pair then.
  `setup` says so. A new setup there starts with "no": `pair` makes no code and says how to allow such phones.
- `hermes sealish status` shows the answer in the line "ECC-only phones".

## 3. Pairing

`hermes sealish pair` prints a QR and the same content as text (`ssmp1.…`). Scan it in the app, or paste the text.
One QR covers every served profile; it works once, for 5 minutes, and a new QR ends the earlier ones. Each phone
pairs with its own QR and can be revoked on its own. With a pairing passphrase, type it in the app too. Make it
complex and long: five or more random words, or a long mix of letters, digits and symbols. The same QR pairs phones on every system, each in the best mode it supports
([post-quantum](#post-quantum)). The handshake: [pairing](encryption-and-pairing-protocol.md#4-pairing).

## 4. Home chat

With the home chat on (a setup question, or `hermes sealish home on`), Hermes can send to the app without a
conversation started from it, and you can reply there:

- cron jobs with `deliver: sealish` (or e.g. `telegram,sealish`);
- `hermes send --to sealish "text"`, from scripts on the Hermes machine.

They arrive in one chat per profile, "Hermes updates" (`--name` changes the title it gets when created; you can also
rename it in the app). If you delete it, the next message creates it again. `/sethome` in another chat makes that
chat the home chat instead. `hermes sealish home off` stops both. Restart the gateway after turning it on or off.

## 5. Voice messages

With voice messages on (a setup question, or `hermes sealish voice on`), apps offer a record button for that profile.
Hermes transcribes the recording with its own speech-to-text and answers in text. The chat then shows the words
as your message and Sealish deletes its copy of the recording (Hermes keeps its own copy in its cache for a while).
The models are Hermes settings
(`stt.provider`, and `tts.provider` for spoken output): Hermes's local engines, a local server, or a cloud provider.
Apps show the button grayed out while Hermes's speech-to-text is not set up (`stt.enabled` false, or no provider
with what it needs, e.g. its API key); `hermes sealish status` says so. Restart the gateway after a change.

## 6. Notifications

Optional, off by default, experimental: while the app is closed, the phone's [ntfy](https://ntfy.sh) app shows "You
have messages in Sealwing" ([what it does](notifications.md#1-what-it-does)). One setting for every profile Sealish
serves. Needs [Tailscale](tailscale.md) and the ntfy program on the Hermes machine.

```
hermes sealish ntfy on       # asks nothing; prints one `tailscale serve` line to run once
hermes gateway restart     # Sealish starts its ntfy server with the gateway
hermes sealish ntfy test     # checks the server and notifies every phone that has notifications on
```

`hermes sealish setup` asks the same in one line after the choice "Tailscale", when Tailscale is connected on the
machine, and names the link to the details instead of the steps. Most setups answer no:
[which phone gains what](notifications.md#1-what-it-does). [The steps](notifications.md#2-turn-it-on), then
[the phone](notifications.md#3-the-phone).

`hermes sealish ntfy` shows the state, `ntfy off` stops the notifications (then restart the gateway).

## 7. Backups

Sealish's data is in `plugin-data/sealish` of the main Hermes home (`deployment.db` with the paired devices and the
keys, and the key files) and of each profile (`chats.db` and `blobs`). Copy these folders to back up.

- A `chats.db` from any earlier moment opens with the current `deployment.db` and key files, also after
  `revoke` or `rotate-keys`.
- After `rotate-keys --relock` a `chats.db` from before it no longer opens: the older keys are deleted
  ([relock](revoke-rotate-relock.md#4-relock)).
- The other way round does not work: a `deployment.db` older than a `chats.db` lacks the newer keys.
- `hermes sealish status` shows how many keys are kept.

## 8. Removing Sealish

`hermes plugins remove sealish` deletes Sealish's code only; its data (paired devices, keys, chats) stays in
`plugin-data`, so a reinstall keeps every phone paired. To remove everything:

1. `hermes sealish disable <profile>` for each served profile (and `hermes sealish disable` for the main one), then
   `hermes gateway restart`.
2. Optionally `hermes sealish purge`: it deletes Sealish's data folders for every profile. It refuses while a profile
   still serves Sealish or Sealish still answers on its port, shows what it will delete, and asks twice. There is no
   backup: every phone must pair again. `--dry-run` only shows what it would delete. It also takes away what ran
   for Sealish outside those folders:
   - an [ntfy server](notifications.md) that Sealish started and that still runs (it normally stops with the
     gateway);
   - the `tailscale serve` entries that lead to Sealish's port and to Sealish's ntfy, and no other entry. Where
     Tailscale allows that only to root (the usual case on Linux,
     [why](tailscale.md#2-the-commands-that-need-sudo)), purge prints the lines to run with `sudo`:
     `tailscale serve --tcp=8790 off` and `tailscale serve --https=8443 off`.
3. `hermes plugins remove sealish`.

Not removed, because Sealish did not install them: the ntfy program and Tailscale.

[← Docs index](../index.md)
