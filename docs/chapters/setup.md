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
- [9. The PIN of the key file](#9-the-pin-of-the-key-file)
- [10. YubiKey](#10-yubikey)

## 1. Commands

```
# install and set up: once, in the main profile
hermes plugins install serkanmulayim/sealish     # answer y to "Enable 'sealish' now?"
hermes sealish setup                             # route, address, ECC-only phones, passphrase, profiles, home chat (section 2)
hermes gateway restart                         # also restarts the gateway's other platforms
hermes sealish pair                              # QR for your app: one use, 5 minutes

# day to day
hermes sealish status                            # shared settings, this profile on/off, a live HTTPS self-check
hermes sealish pair --profile <id>               # a QR for a phone that reaches this profile only; once per profile (section 3.1)
hermes sealish devices                           # paired phones: mode (post-quantum or P-256), type, assigned profiles
hermes sealish assign <id> <profile>…            # a phone's profiles (its id, or its first 6+ characters); --all: every profile again
hermes sealish revoke <id>                       # lock one phone out now (its id, or its first 6+ characters); no key changes
hermes sealish passphrase [--remove]             # set, change or remove the pairing passphrase; paired phones ask for the new one
hermes sealish home [on|off] [--name <title>]    # the home chat for cron results and `hermes send` (section 4)
hermes sealish voice [on|off]                    # let the app send voice messages (section 5)
hermes sealish ntfy [on|off|test]                # "You have messages" through ntfy, experimental (section 6)
hermes sealish rotate-keys                       # new encryption key for what comes after; stored messages keep theirs
hermes sealish rotate-keys --relock              # also encrypt stored messages again and delete the older keys
hermes sealish pin [--remove]                    # set, change or remove the PIN that seals the key file (section 9)
hermes sealish yubikey [on|off]                  # a YubiKey as the PIN's second factor; without a word: its state (section 10)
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
- With a [PIN](#9-the-pin-of-the-key-file) set, every command that needs the keys asks for it: `pair`, `devices`,
  `assign`, `revoke`, `rotate-keys`, `status`, `ntfy test`, `pin`, `yubikey on` and `off`, and a `setup` that
  looks at the paired phones. These do not: `disable`, `home`, `voice`, `passphrase`, `ntfy on` and `off`,
  `yubikey` without a word, and `purge`.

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
One QR covers every served profile, unless it [names profiles](#31-profiles-of-a-phone); it works once, for 5
minutes, and a new QR ends the earlier ones. Each phone
pairs with its own QR and can be revoked on its own. With a pairing passphrase, type it in the app too. Make it
complex and long: five or more random words, or a long mix of letters, digits and symbols. The same QR pairs phones on every system, each in the best mode it supports
([post-quantum](#post-quantum)). The handshake: [pairing](encryption-and-pairing-protocol.md#4-pairing).

`hermes sealish devices` lists the paired phones: id, name, mode and state, and below it the
[type the phone gave](encryption-and-pairing-protocol.md#the-devices-type) (`not given` when it gave none) and
its profiles.

### 3.1 Profiles of a phone

A paired phone reaches every profile, also the ones added later, unless it is **assigned** profiles: then it
reaches these and no other. An assigned list with nothing in it means no profile.

```mermaid
sequenceDiagram
    participant O as Owner (terminal)
    participant S as Sealish
    participant A as App
    O->>S: hermes sealish pair --profile work
    A->>S: pair with the code
    S-->>A: paired (assigned: work)
    A->>S: GET /v1/profiles
    S-->>A: work
    A->>S: any request of the profile default
    S-->>A: 404 unknown_profile
    O->>S: hermes sealish assign <device> default work
    A->>S: GET /v1/profiles
    S-->>A: default, work
```

| | |
|---|---|
| Set | With the pairing code (`hermes sealish pair --profile <id>`, once per profile), or later with `hermes sealish assign <device> <profile>…`; `hermes sealish assign <device> --all` gives every profile again. At the terminal only: no request of an app reads or changes it |
| The profile's id | Its Hermes name (`hermes profile list`); `default` is the main profile. An id that is no profile is refused, before a code is made |
| The device | Named by its id or its first 6 or more characters (`hermes sealish devices`). Only a paired phone that is not revoked can be assigned |
| Counts | From the phone's next request, without a new pairing and without a gateway restart. A [`sync`](api.md#4-sync) that is waiting ends within seconds |
| A profile that is not assigned | Is not in the phone's list, and answers every request as a profile that is not there (`404 unknown_profile`). The phone gets no [notification](notifications.md#1-what-it-does) of it |
| Shown | `hermes sealish devices`: `every profile`, `none`, or the ids |
| Kept | With the phone's entry in `deployment.db`: the ids of its profiles plain, like the ids themselves; the type sealed |
| The log | An assignment is logged with the phone's id and the number of profiles, never their ids |
| The keys | All paired phones hold the same keys ([devices](encryption-and-pairing-protocol.md#8-devices)), also a phone with some profiles only. The limit is in what Sealish answers: it gives such a phone nothing of another profile |
| A profile taken from a phone | Refuses the phone from then on. What the phone already downloaded stays on the phone |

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

`purge` asks no PIN: whoever can run it can remove the same folders by hand.

## 9. The PIN of the key file

Off by default: without a PIN the master key is the plain file `master.key`, and whoever reads it opens
everything Sealish sealed. With a PIN it is sealed in `master.key.json`
([the key file](security.md#4-the-key-file): what the PIN protects and what it does not).

```
hermes sealish pin             # no PIN yet: asks the new PIN twice. With a PIN: asks it, then the new one twice
hermes sealish pin --remove    # says that the master key becomes a plain file again, asks, then asks the PIN
```

| Rule | Detail |
|---|---|
| The PIN | 6 or more characters. A new one is asked twice and must differ from the old one. A forgotten PIN cannot be recovered |
| What changes | Only the key file is sealed again. The master key stays the same: chats, settings and paired phones are kept |
| Without a terminal | The PIN comes from the variable `SEALISH_PIN`, a new one from `SEALISH_NEW_PIN`; `pin --remove --yes` asks nothing |
| The plain file | Setting a PIN overwrites `master.key` and deletes it; `pin --remove` writes it again |
| A copy made before | A copy of Sealish's folder from before the PIN was set holds the plain key. A copy of `master.key.json` from before a change opens with the old PIN |
| A failure | A wrong PIN, a too short one, the same one again, two entries that differ, a stop in the middle: the key file opens as before, or with the new PIN when the change was already in place |
| A running gateway | Goes on with the keys it has. Its next start needs the PIN |
| Shown | A `Key file:` line in `hermes sealish status`; `pin_set`, `pin_changed`, `pin_removed` in the log |

**Starting the gateway with a PIN set** ([how the gateway gets the PIN](security.md#43-how-the-gateway-gets-the-pin)):

| Start | What to do |
|---|---|
| In a terminal: `hermes gateway run` | Type the PIN when `Sealish PIN:` is asked. Typed later than 20 seconds after the start, Sealish is served at Hermes's next try |
| As a service | Put `SEALISH_PIN` into the service's environment. The key file is then protected only while the machine is off or against a copy of the disk without that environment, not against someone who reads the service's environment |
| Without the PIN, or with a wrong one | Sealish serves nothing and the rest of Hermes runs; the log has `sealish_locked` and the cause. Start the gateway again with the PIN |

After a PIN change, change `SEALISH_PIN` in the service's environment too; after `pin --remove`, take it out.

## 10. YubiKey

Off by default, and only with a [PIN](#9-the-pin-of-the-key-file) set. With it on, the key file opens only with
the PIN **and** the YubiKey, which wants its own PIN and a touch
([the YubiKey](security.md#42-the-yubikey): how it works, and its limits). A copy of Sealish's folder with the
PIN does not open without the device.

**A lost or broken YubiKey means the key file cannot be opened: the stored chats cannot be read any more, and
the phones must be paired again.**

```
uv pip install --python "<the Python that runs Hermes>" "yubikey-manager>=5.9,<6"   # Yubico's library, once
ykman piv keys generate --algorithm ECCP256 --pin-policy ONCE --touch-policy ALWAYS 9d -   # once, on the YubiKey
hermes sealish yubikey on      # says what a lost YubiKey means and asks; then the PIN, the YubiKey's PIN, a touch
hermes sealish yubikey         # shows whether it is on
hermes sealish yubikey off     # back to the PIN alone; needs the YubiKey once more
```

| Rule | Detail |
|---|---|
| Yubico's library | `yubikey-manager` is loaded only when a YubiKey is turned on or used; an installation without a YubiKey does not need it. When it is missing, the command says so and prints the install line with the path of the Python that runs Hermes. It is not one of Hermes's own libraries: a Hermes update that builds a new Python environment can leave it out, and the same line installs it again. Until then Sealish does not serve (`sealish_locked`, `yubikey_library_missing`); nothing is lost |
| The smart card service | PCSC: part of macOS; `pcscd` on Linux, where installing the library also needs `swig` and the PCSC development files (it is built on the machine) |
| The device's key | Slot 9d, P-256, made with `ykman` as above; firmware 5.3 or newer. A key that is used without the PIN or without a touch is refused |
| One YubiKey | Exactly one is plugged in while a command or a start needs it |
| The YubiKey's PIN | Typed hidden, or from `SEALISH_YUBIKEY_PIN` without a terminal. Three wrong ones block it; a PIN from the variable is not tried when one try is left |
| Every start of the gateway | Needs a person for the touch, also after a crash or a reboot. A service without a person there is not served (`sealish_locked`, `yubikey_no_touch`) |
| Every command that needs the keys | Asks the PIN, the YubiKey's PIN and a touch |
| PIN change, `yubikey off`, `pin --remove` | Each needs the YubiKey once. `pin --remove` turns the YubiKey off with the PIN |
| Shown | The `Key file:` line in `hermes sealish status`; `yubikey_on`, `yubikey_off` in the log |

[← Docs index](../index.md)
