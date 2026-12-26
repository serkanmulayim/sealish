[← Docs index](../index.md)

# Security

- [1. Why a second encryption layer](#1-why-a-second-encryption-layer)
- [2. What is protected](#2-what-is-protected)
- [3. Keys](#3-keys)
- [4. The key file](#4-the-key-file)
- [5. Out of scope](#5-out-of-scope)

## 1. Why a second encryption layer

Every request travels over HTTPS, and the content inside it is encrypted a second time, between the
app and Sealish.

- **Attacks are very cheap, and getting cheaper.** AI tools make it faster to find and exploit weaknesses in
  networks, proxies and TLS setups. A second, independent layer means one broken link is not enough to read your
  conversations.
- **HTTPS can end before Sealish.** Services that put Hermes on the internet, such as Cloudflare Tunnel or other
  reverse proxies ([HTTPS proxy route](setup.md#2-setup)), terminate TLS on their own servers and read
  the traffic there. With the second layer, what they see is ciphertext: messages, chat names and files stay
  readable only to your app and your Sealish, whichever route connects them.
- **HTTP middleware can log what passes through.** Proxies, load balancers and debugging tools in front of a
  service often write request and response bodies to their logs in plain text. With the second layer,
  those logs hold only ciphertext.
- **RSA and elliptic-curve cryptography may be broken.** HTTPS certificates and key exchanges rest on RSA or
  elliptic-curve cryptography (ECC). A large quantum computer would break both, and as AI gets more capable it
  may find a way to break them sooner. HTTPS then protects nothing, also what was recorded before. Sealish's
  second layer therefore adds post-quantum algorithms to pairing, key delivery and signatures
  ([section 2.6](#26-an-attacker-who-can-break-elliptic-curve-cryptography)).

With [Tailscale](tailscale.md), content is encrypted three times: Tailscale's own tunnel (WireGuard), HTTPS, and
Sealish's own layer. The first two rest on elliptic-curve cryptography; if it is broken, only Sealish's own
layer protects content.

**On the device.** Content reaches an app already encrypted. An app can keep it exactly as received and open it
only for display, so its local copy is encrypted at rest without extra work, with the keys protected by the
device's key store.

**Where it ends.** The second layer protects data between the app and Sealish: Sealish decrypts the content and
passes it to Hermes and to the model provider. Sealish
stores messages and files encrypted, exactly as apps receive them, so it can deliver them to any paired device
without encrypting them again; its keys are on the same machine. Hermes itself works with plain content and keeps its own session history, media
cache and logs, so data at rest on the Hermes machine is protected only as well as that machine is.

## 2. What is protected

Threats are grouped by where the attacker is. Each row: the threat, the protection, the detail.

| Attacker | Section |
|---|---|
| On the network path (a proxy, a tunnel or VPN provider, a traffic log) | [2.1](#21-on-the-network-path) |
| At pairing (holds a QR, guesses codes, runs a fake server) | [2.2](#22-at-pairing) |
| Holds a phone, or a copy of its data | [2.3](#23-holding-a-phone-or-a-copy-of-its-data) |
| Holds a copy of Sealish's folder | [2.4](#24-holding-a-copy-of-sealishs-folder) |
| Reaches the API (a stranger, or a paired device) | [2.5](#25-on-the-api) |
| Can break elliptic-curve cryptography (ECC), now or later | [2.6](#26-an-attacker-who-can-break-elliptic-curve-cryptography) |
| Controls a model Hermes uses (language, speech-to-text, text-to-speech), or what Hermes's tools may do | Not covered: [out of scope](#5-out-of-scope) |

What each protection rests on, by what is broken or obtained: [2.7](#27-what-each-protection-rests-on).

### 2.1 On the network path

| Threat | Protection | Detail |
|---|---|---|
| Reads chats where HTTPS ends or is broken, or in a log | Bodies, titles and files are encrypted between the app and Sealish (AES-256-GCM) | [Encryption](encryption-and-pairing-protocol.md#3-encryption) |
| Changes, moves or replays a message | Each blob is bound to its conversation, message, sender and type (AAD); a changed or moved blob does not decrypt | [Encryption](encryption-and-pairing-protocol.md#3-encryption) |
| Reads ids, sizes or timing | HTTPS; the app trusts only Sealish's certificate (fingerprint in the QR). On the HTTPS proxy route the proxy sees these, not content | [Overview](encryption-and-pairing-protocol.md#1-overview) |
| Forges, changes or replays a request (e.g. an approval answer) | Every request is signed by the device and carries the [MAC](encryption-and-pairing-protocol.md#the-request-mac) of its request key; Sealish refuses unknown, changed, stale (±5 min) and repeated ones. No secret travels | [Signed requests](encryption-and-pairing-protocol.md#6-signed-requests-and-responses) |
| Replays a request after Sealish was restarted | Refused like every repeated one: the used nonces are in Sealish's database (`deployment.db`), for 10 minutes, twice the time a request is accepted in | [Signed requests](encryption-and-pairing-protocol.md#6-signed-requests-and-responses) |
| Forges or replays a response | Every response is signed by Sealish, carries the MAC of the device's request key, and is bound to the request's nonce | [Signed requests](encryption-and-pairing-protocol.md#6-signed-requests-and-responses) |
| Changes the protocol version of a request | Not protected: `X-SSMP-Protocol` is not in the signed string. The phone gets a signed 426 and shows that an update is needed | [Refusals](encryption-and-pairing-protocol.md#refusals) |
| Changes what `health` says before pairing | Not protected: that answer is not signed. The mode of a pairing comes from the QR, not from `health` | [Passphrase](encryption-and-pairing-protocol.md#passphrase) |
| Sends wrong MACs in a device's name (its id is readable in the headers) | A right MAC always passes. The device's 10 wrong MACs of a minute are used up: a device that is behind a [passphrase change](encryption-and-pairing-protocol.md#a-passphrase-change) gets 429 in place of the salt while this lasts | [The request MAC](encryption-and-pairing-protocol.md#the-request-mac) |
| Sends a recorded `passphrase_changed` refusal again, as the answer to a later request | Not protected: the sealed salt is bound to the device only. A phone that follows a salt of an earlier passphrase makes a wrong request key, and pairs again | [A passphrase change](encryption-and-pairing-protocol.md#a-passphrase-change) |

### 2.2 At pairing

| Threat | Protection | Detail |
|---|---|---|
| A fake server | The QR carries Sealish's pairing key; only that server can read the pairing request | [Pairing](encryption-and-pairing-protocol.md#4-pairing) |
| Guessing a code | 10 attempts a minute per server; a code ends after 5 wrong guesses, one use, or 5 minutes | [Limits](api.md#6-errors-and-limits) |
| Gets a QR (a photo, a screen share) and pairs first | Optional passphrase, typed in the app and never sent; without it the QR cannot pair. A QR works once, for 5 minutes, and a new QR ends the earlier ones | [Passphrase](encryption-and-pairing-protocol.md#passphrase) |
| Someone on the network path who can change the traffic (a proxy, or HTTPS broken) replaces Sealish's post-quantum keys while the app downloads them. Sealish's machine is not involved | The app compares them with the fingerprint in the QR and stops on a difference | [Post-quantum pairing](encryption-and-pairing-protocol.md#steps-in-post-quantum-mode) |
| The same attacker makes a capable phone pair in the weaker mode (P-256 alone) | The phone's capability list is inside the sealed request and bound into the answer; Sealish refuses P-256 pairing from a phone that lists the post-quantum capabilities | [Capabilities](encryption-and-pairing-protocol.md#capabilities) |

### 2.3 Holding a phone or a copy of its data

| Threat | Protection | Detail |
|---|---|---|
| A copy of the app's data, without the phone | The device keys are in the phone's key store, or saved encrypted by a key that stays in it; the saved KEKs likewise. A copy cannot sign requests, unlock new KEKs or open the chats kept on the phone | [On the phone](encryption-and-pairing-protocol.md#keys-on-the-phone) |
| Malware that fully controls the unlocked phone | It can use the keys while it runs there. On Android it can also copy the software keys. `hermes sealish revoke <id>` stops its entry; `hermes sealish rotate-keys --relock` then takes the KEKs it holds out of use ([which one when](revoke-rotate-relock.md#2-which-one-when)) | [On the phone](encryption-and-pairing-protocol.md#keys-on-the-phone) |
| A lost phone | `hermes sealish revoke <id>` locks it out at once. `hermes sealish rotate-keys --relock` then seals everything stored and everything new with a KEK the phone never gets, and deletes the KEKs it holds. What the phone already received stays readable on it | [Revoke, rotate, relock](revoke-rotate-relock.md#2-which-one-when) |
| A lost phone, after the passphrase was changed | It is kept out only while its holder does not know the new passphrase: the phone is given the new salt and tests 10 guesses a minute. A revoked phone gets no salt, so it is revoked first | [Revoke, rotate, relock](revoke-rotate-relock.md#2-which-one-when) |

### 2.4 Holding a copy of Sealish's folder

| Threat | Protection | Detail |
|---|---|---|
| A copy of the databases and files without the key file | Content is stored encrypted; KEKs are sealed with the master key; devices are stored as public keys only | [Keys](#3-keys) |
| A copy of the whole folder, key files included | The master key is in the folder only sealed under the [PIN](#4-the-key-file): without the PIN the copy opens no KEK, so no stored chat, no recorded traffic and no device secret. The other key files are plain ([what the PIN does not protect](#44-what-it-protects-and-what-it-does-not)) | [The key file](#4-the-key-file) |
| A copy of the Hermes machine's other files | Not protected by Sealish: Hermes keeps its own plain copy of the chats on the same machine | [Where it ends](#1-why-a-second-encryption-layer) |

### 2.5 On the API

| Threat | Protection | Detail |
|---|---|---|
| A stranger calls the API | Everything except `health`, `pq-keys` and `pair` needs a paired device's signature | [API](api.md#2-endpoints) |
| A stranger probes Sealish or floods pairing | With a passphrase, these three requests need a token derived from it (Argon2id with 64 MiB of memory, then HKDF), and at most 10 wrong tokens a minute are compared. A token passes one request: read on the path, it passes no second one | [Passphrase](encryption-and-pairing-protocol.md#passphrase) |
| A paired device does more than chat | Not limited by Sealish: a paired device has the owner's authority in Hermes. It sends Hermes's slash commands, among them the ones that change approvals or restart and update Hermes, and it answers the approval cards that its own requests raise. It also changes two of Sealish's settings of a profile: its name in apps, and whether apps are served (never the last profile; serving it again needs the Hermes machine). Pair only your own devices, and revoke a lost one. Hermes can limit slash commands per platform (`allow_admin_from`, `user_allowed_commands`); Sealish presents every device as the same user, so such a limit would apply to all devices together | [API](api.md#2-endpoints) |
| A paired device reaches a profile it should not | The owner [assigns](setup.md#31-profiles-of-a-phone) the device some profiles only: every other profile answers it as one that is not there, is left out of its profile list and sends it no notification. The limit is in Sealish's answers, not in the keys: all paired devices hold the same KEKs, so a device that also had a copy of another profile's `chats.db` could open it. The device's type in `hermes sealish devices` is what the device said at pairing: a label, no proof | [Profiles of a phone](setup.md#31-profiles-of-a-phone) |

### 2.6 An attacker who can break elliptic-curve cryptography

**ECC** (elliptic-curve cryptography) is what P-256 key agreement and signatures are. A large quantum computer
would break it, and a new method, for example one found with AI, could break it sooner. The attacker can read
later what was recorded today, and forge live from the day the break exists.
**PQC** (post-quantum cryptography) is built to resist that: here ML-KEM-1024 and ML-DSA-87.

Sealish pairs every phone that supports PQC (Android 17 or newer, iOS 26 or newer) with P-256 **together with**
ML-KEM and ML-DSA ([post-quantum mode](encryption-and-pairing-protocol.md#the-two-modes)). An attacker must then
break both. Nothing has to be turned on.

| Threat, for a phone paired with PQC | Protection |
|---|---|
| Opens a recorded pairing or key delivery later, which gives the KEKs and so the content | Every key also depends on an ML-KEM-1024 secret. The lock of a key delivery also has a key from the device secret in it, which is never sent ([key delivery](encryption-and-pairing-protocol.md#key-delivery-in-post-quantum-mode)) |
| Forges a request of the phone, or a response of Sealish | Each also carries an ML-DSA-87 signature, and both are checked. Each also carries a MAC that uses no public-key algorithm ([the request MAC](encryption-and-pairing-protocol.md#the-request-mac)) |
| Pushes the phone down to ECC only at pairing | Its capability list is inside the sealed request and bound into the answer ([capabilities](encryption-and-pairing-protocol.md#capabilities)) |

**What a passphrase adds.** The [passphrase](encryption-and-pairing-protocol.md#passphrase) key (Argon2id, 64 MiB
of memory for every guess) is mixed into the keys that seal the pairing request and the pairing answer, in both
modes. These boxes carry the phone's public keys and the KEKs. Whoever breaks the key agreement therefore still
cannot open a recorded pairing: that also needs the passphrase and its salt, and the salt is only in the QR. The
passphrase key of the pairing is also in the device secret, and the current one is in every device's request
key, so [a passphrase change](encryption-and-pairing-protocol.md#a-passphrase-change) replaces all request keys,
and each phone asks for the new passphrase once, without pairing again.

**If the post-quantum algorithms are broken too.** With a passphrase, what was recorded of a phone paired with
PQC stays closed, because Argon2id, HKDF, HMAC and AES-256-GCM are not public-key cryptography
([what each protection rests on](#27-what-each-protection-rests-on)).

- All of it rests on the passphrase and the secrecy of its salt then. The salt is the same in every QR until
  the passphrase is changed. With the salt and one recorded token, guesses are tested without Sealish, at one
  Argon2id each. Make the passphrase [complex and long](setup.md#3-pairing).
- Not covered: a Sealish without a passphrase (the device secret is then made from the key agreements alone),
  and a phone paired with P-256 (below).
- A later protocol version can add a mode with new algorithms next to the two
  [modes](encryption-and-pairing-protocol.md#the-two-modes); phones then pair again.

**The weak link: an ECC-only phone.** A phone below Android 17 or iOS 26, or an older app version, pairs with
P-256 alone. All paired phones share the same KEKs, so one such phone leaves **every** chat open to this
attacker, also the chats of the phones paired with PQC. The attacker can also sign requests in that phone's
name, with the authority of a [paired device](#25-on-the-api), and forge Sealish's answers to that phone.

| To close it | How |
|---|---|
| See each phone's mode | `hermes sealish devices` (`post-quantum` or `P-256`), or the app's Settings |
| Refuse ECC-only phones | The default. A setup that saved "yes": answer no to the setup question ([ECC-only phones](setup.md#ecc-only-phones)); the ones paired are revoked, new ones are refused |
| Find the ones still paired | `hermes sealish pair`, `devices` and `status` print a warning that names them |
| Move a phone that became capable | The app suggests **Pair again**, and revokes its old entry itself; `hermes sealish devices` shows whether that worked |

What stays exposed to this attacker:

| Not protected | Why |
|---|---|
| Content from the time an ECC-only phone was paired | Its KEKs travelled under P-256 alone. `hermes sealish rotate-keys --relock` re-seals what is stored, but a recording made before stays readable |
| What travels outside the envelopes: ids, sender, type, status, times and sizes of messages, profile and device names, the command list, the value of a tapped card button, the passphrase token | Only HTTPS hides these, and HTTPS uses a certificate with an elliptic-curve key. Content stays encrypted between the app and Sealish |
| A Hermes whose Python lacks the algorithms | No phone can pair, or with ECC-only phones allowed every phone pairs with P-256; `hermes sealish status` says why (update Hermes) |

Content itself is AES-256-GCM in both modes; a quantum computer leaves AES-256 at about 128-bit strength
(Grover's algorithm).

### 2.7 What each protection rests on

**Public-key algorithms** here are the key agreements (ECDH on P-256, ML-KEM-1024) and the signatures (ECDSA on
P-256, ML-DSA-87). The passphrase key `p`, the device secret `d` and the request key `r` are defined in
[keys](encryption-and-pairing-protocol.md#2-keys). The diagram and the table are for a phone paired with PQC, on a Sealish with a passphrase.

```mermaid
flowchart LR
    Q["QR: salt"] --> P["p"]
    W["Passphrase, typed"] --> P
    X["Key agreement of the pairing<br/>(ECDH and ML-KEM)"] --> D["d"]
    P --> D
    D --> R["r"]
    P --> R
    R --> M["MAC"]
    S["Signatures<br/>(ECDSA and ML-DSA)"] --> A["A request or a response<br/>is accepted"]
    M --> A
    Y["Key agreement of a key delivery<br/>(ECDH and ML-KEM)"] --> K["KEKs"]
    D --> K
    K --> E["DEKs and file keys"]
    E --> C["Content is read"]
```

A request or a response needs the signatures and the MAC, and the MAC needs no public-key algorithm. Reading
content needs the KEKs, and their lock needs the key agreement of the delivery and `d`
([key delivery](encryption-and-pairing-protocol.md#key-delivery-in-post-quantum-mode)). Neither content nor a request rests on public-key
algorithms alone.

| Broken or obtained | Content | Requests and responses |
|---|---|---|
| ECC | Not readable (ML-KEM) | Not forged (ML-DSA, MAC) |
| ECC and ML-KEM | Not readable while `d` is not known: a recorded key delivery also needs it | Not forged |
| ECC and ML-DSA | Not readable | Not forged (MAC) |
| Every public-key algorithm | Not readable while `d` is not known: `d` needs a recorded pairing, the passphrase and the salt | Not forged while `d` is not known |
| Every public-key algorithm, a recorded pairing, the salt and the passphrase | **Readable** from a recorded key delivery | Forged |
| A phone's `d` and `r` alone | Not readable: a key delivery also needs both key agreements | Not forged: a request also needs the signatures of the phone's keys |
| One KEK, from any device, at any time | Everything sealed with it, stored or recorded, is readable | Not forged |

- Without a passphrase, `d` is made from the key agreement of the pairing alone: whoever breaks every public-key
  algorithm and recorded the pairing computes it.
- A phone paired with P-256 rests on ECC and `d`: [the weak link](#26-an-attacker-who-can-break-elliptic-curve-cryptography).

## 3. Keys

Every key, its type, who holds it and what it does is in one place:
[keys](encryption-and-pairing-protocol.md#2-keys), with [where a phone keeps its keys](encryption-and-pairing-protocol.md#keys-on-the-phone).

On the machine that runs Hermes the keys are these files in Sealish's data folder (`plugin-data/sealish`). Each is
readable by its owner only (mode 0600). The key file is made by setup; the others are created on first use:

| File | Holds |
|---|---|
| `master.key.json` | The master key, sealed under the [PIN](#4-the-key-file). It is the only form the master key has on disk |
| `server_key.pem` | The pairing key (P-256) |
| `server_mlkem.key`, `server_mldsa.key` | Sealish's ML-KEM-1024 and ML-DSA-87 keys |
| `tls.pem` | The TLS certificate and its key: P-384, or P-256 when an earlier Sealish made it ([Sealish's certificate](setup.md#sealishs-certificate)) |
| `passphrase.json` | The salt and the passphrase key (not the passphrase) |
| `deployment.db` | The KEKs, sealed with the master key; the public keys of the paired devices |

`hermes sealish rotate-keys` starts a new KEK for what comes after; with `--relock` it also seals everything
stored again and deletes the older KEKs ([revoke, rotate, relock](revoke-rotate-relock.md)).

## 4. The key file

The **key file** is the file that holds the master key. The master key seals every KEK, every device secret
and every device's type. A **PIN** seals the key file. The PIN is
required: setup asks for it before anything else, the master key is made in memory and written only sealed, and
without a PIN Sealish has no master key and serves nothing
([the commands](setup.md#9-the-pin-of-the-key-file)).

```mermaid
flowchart LR
    PIN["PIN"] -- "scrypt" --> PK["PIN key"]
    PK -- "seals (AES-256-GCM)" --> M["Master key<br/>(master.key.json)"]
    M -- "seals" --> K["KEKs, device secrets,<br/>device types"]
```

### 4.1 Why the PIN exists

Everything Sealish stores is encrypted, and every key of that encryption leads to the master key: content is
sealed with a DEK, the DEK with a KEK, the KEK with the master key
([keys](encryption-and-pairing-protocol.md#2-keys)). The master key is in the same folder as the data it seals.
The table compares the two ways to keep it there:

| | As a plain file | Sealed under the PIN (what Sealish does) |
|---|---|---|
| What the disk holds | The master key itself, beside what it seals | The master key sealed. The key that opens it is derived from the PIN at each start and is never written |
| What protects the master key | The file's permissions (mode 0600). They hold on the running machine only | The seal, which goes with the file: a copy is as closed as the original |
| A backup, a disk image, a synced folder, a disk taken out of the machine | Carries the key with the data: whoever has the copy opens every stored chat and recorded traffic | Without the PIN it opens no KEK, so no stored chat and no recorded traffic |
| What the encryption of the stored data protects | Only a copy that leaves the key file out | A copy of the whole folder |

- **Why the PIN cannot be turned off.** A PIN that is set later leaves the plain key in every copy of the
  folder made before, and in the blocks that a solid-state drive keeps after a file is deleted. A master key
  that is sealed from the moment it is made was never on the disk in any other form.
- The PIN is the only protection of the master key at rest. Sealish uses the master key in its own process; no
  hardware holds it.
- A phone keeps its keys in its key store ([on the phone](encryption-and-pairing-protocol.md#keys-on-the-phone)).
  Sealish uses no such store on the Hermes machine: there the PIN seals the master key.
- The cost: every start of the gateway needs the PIN ([how it gets it](#43-how-the-gateway-gets-the-pin)), and a
  forgotten PIN cannot be recovered.
- [What the PIN does not protect](#44-what-it-protects-and-what-it-does-not): Hermes's own files, a running
  gateway, a service that keeps the PIN in its environment.

### 4.2 The PIN

| Rule | Detail |
|---|---|
| The file | `master.key.json`, mode 0600: a version, the names of its algorithms, the scrypt salt and cost, and the sealed master key. A file of another version, or with an algorithm this Sealish does not know, is refused (`key_file_version`) and left as it is |
| The PIN's key | scrypt (N = 131072, r = 8, p = 1, a random 16-byte salt) over the PIN. The PIN is 6 or more characters; its NFKC form without surrounding spaces is used |
| The seal | AES-256-GCM. The file's header (version, algorithms, salt, cost) is bound to the seal: a file whose header was changed does not open |
| The first PIN | Setup (or `hermes sealish pin`) asks for it, makes the master key in memory and writes it only sealed. The PIN cannot be removed |
| A change | Changing the PIN seals the same master key again. No KEK, chat, setting or paired phone changes |
| No PIN set | Sealish has no master key and makes none: the commands that need the keys and the gateway refuse (`pin_not_set`) |
| A folder of a Sealish without a PIN | Its plain `master.key` is not read, converted or deleted. Everything refuses (`key_file_plain`) until [Sealish's data is removed](setup.md#8-removing-sealish) and set up again; the phones pair again |
| Data without its key file | `deployment.db` is there and `master.key.json` is not: no new key is made, because it would open nothing that is stored (`key_file_missing`). The file is put back from a copy, or the data is removed |
| A crash | The new file is written beside the old one, opened again, renamed into place, and the folder is written to disk. A stop at any step of a change leaves a key file that opens: with the old PIN or with the new one. A stop while the first PIN is set leaves no key file or one that opens; nothing was sealed with a key that is lost |
| Two changes at once | A lock on the folder: the second change is refused (`key_file_busy`) |
| A wrong PIN | Refused (`bad_pin`); the file is only read. AES-256-GCM does not tell a wrong PIN from changed bytes, so both read as `bad_pin` |
| A failure of the key derivation | Too little memory (scrypt needs about 128 MiB) or a fault of the library: refused (`key_file_failed`) with the kind of the error only, and nothing is changed |
| In memory | The PIN and the keys derived from it are overwritten after use. The master key stays in the gateway's memory while it runs. None of them is written to a log or into an error message |

### 4.3 How the gateway gets the PIN

| Start | The PIN |
|---|---|
| In a terminal (`hermes gateway run`) | Asked hidden at the start. Until it is typed, Sealish serves nothing and the rest of Hermes runs; Hermes connects Sealish at its next try (the first after 30 seconds) |
| As a service | Read from the variable `SEALISH_PIN` in the service's environment |
| A `hermes sealish` command that needs the keys, and `hermes send --to sealish` | The same: `SEALISH_PIN` when it is set, else asked in the terminal, else refused |

- **`SEALISH_PIN` in a service's environment:** the key file is then protected only while the machine is off, or
  against someone who has a copy of the disk without that environment. It is not protected against someone who
  reads the service's environment: the service's own user, root, and whoever reads the file that holds the
  variable. A PIN stored in a file on the same disk (a unit file, Hermes's `.env`) protects nothing against a
  copy of that disk.
- **Without the PIN, or with a wrong one, Sealish does not serve:** no listener is started, so no route
  answers, and the rest of Hermes starts as usual. The log has the fixed word `sealish_locked` with the cause
  (`pin_required`, `bad_pin`, `pin_not_set`, `key_file_plain`, `key_file_missing`, `key_file_damaged`,
  `key_file_version` or `key_file_failed`). Hermes does not try again; the gateway is started again with the
  PIN. A wrong PIN never changes the file.
- Sealish takes `SEALISH_PIN` out of its process's environment once read. A program that Hermes starts
  afterwards, such as a command of the agent, does not inherit it, so a `hermes` command started by the agent
  cannot open the key file.
- A gateway that runs while the PIN is changed goes on with the master key it has.

### 4.4 What it protects and what it does not

| Protected by the PIN | Why |
|---|---|
| Every chat, title and file that Sealish stores (`chats.db`, `blobs`), in every profile | Their KEKs are sealed with the master key |
| Recorded traffic between an app and Sealish | It opens with the same KEKs |
| Each paired device's secret, from which its [request key](encryption-and-pairing-protocol.md#the-request-mac) is made, and the type it gave | Sealed with the master key |

| Not protected | Why |
|---|---|
| Hermes's own files: its session files, `.env`, memory, media cache and logs | Hermes writes them plain, and Sealish cannot seal them. They hold the same chats in plain text. Only the machine protects them: an encrypted disk, and [a virtual machine of its own](#5-out-of-scope) |
| `server_key.pem`, `server_mlkem.key`, `server_mldsa.key`, `tls.pem`, `passphrase.json` | Plain files (mode 0600). With them someone can act as this Sealish toward a phone that pairs, and open a pairing request sent to it. They open no stored chat |
| A copy of `master.key.json` made before a PIN change | It opens with the old PIN: the master key stays the same |
| A running gateway | The master key and the plain content are in its memory. The service's user and root can read them |
| A weak PIN against someone with a copy of the key file | The copy can be tried against guesses without limit; scrypt makes each guess cost about 128 MiB of memory. A long PIN is what protects it |

## 5. Out of scope

Sealish protects content between your app and Hermes. It does not cover what happens inside Hermes:

| Not covered | Why | Who decides |
|---|---|---|
| The language model (LLM) | It reads the plain content Hermes gives it and shapes the answers and tool calls. A malicious or compromised model, package or provider is not stopped by Sealish | Hermes: which model and provider, and command approvals (Sealish shows them as cards) |
| Speech-to-text and text-to-speech models | They receive the plain audio or text of a voice message | Hermes: `stt` and `tts` settings (local or a cloud provider) |
| What Hermes's tools may do (commands, files, network) | Sealish runs inside the Hermes gateway with the same rights and adds no isolation | Hermes: its terminal environment and approvals |
| How the software reaches you | `hermes plugins install` and `update` take the newest commit of Sealish's repository over HTTPS; the repository has no tagged or signed release. The apps' stores and downloads rest on RSA or elliptic-curve signatures as well. An attacker who can break these could deliver changed code | You: where you install from |
| Data at rest on the Hermes machine | Hermes keeps its own plain session history, media cache and logs there | The machine's own protection |

**Run Hermes in its own virtual machine.** Sealish does not limit what the agent does, and a paired device has
the owner's authority in Hermes ([on the API](#25-on-the-api)). In a VM, whatever goes wrong there (a mistaken
command, a hostile answer of a model, a stolen phone) stays away from the host. A VM is a stronger limit than a
container, which shares the host's kernel.

[← Docs index](../index.md)
