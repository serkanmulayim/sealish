[← Docs index](../index.md)

# Security

- [1. Why a second encryption layer](#1-why-a-second-encryption-layer)
- [2. What is protected](#2-what-is-protected)
- [3. Keys](#3-keys)
- [4. The key file](#4-the-key-file)
- [5. Out of scope](#5-out-of-scope)

## 1. Why a second encryption layer

Every request travels over HTTPS, and the content inside it is encrypted a second time, between the app and
Sealish.

- **HTTPS can end before Sealish.** A tunnel or a reverse proxy ([HTTPS proxy route](setup.md#2-setup))
  terminates TLS on its own servers, and middleware in front of a service can log what passes. With the second
  layer they hold ciphertext only.
- **RSA and elliptic-curve cryptography (ECC) can be broken.** Sealish assumes so. HTTPS rests on them and
  then protects nothing, also what was recorded before. The second layer adds post-quantum algorithms to
  pairing, key delivery and signatures
  ([section 2.6](#26-an-attacker-who-can-break-elliptic-curve-cryptography)).
- **One broken link is not enough.** With [Tailscale](tailscale.md) content is encrypted three times:
  Tailscale's tunnel, HTTPS and Sealish's layer. The first two rest on ECC.

**Where it ends.** Sealish decrypts the content and passes it to Hermes and to the model provider. Sealish
stores bodies, titles and files encrypted, as apps receive them. Hermes keeps its own plain session history,
media cache and logs, so data at rest on the Hermes machine is protected only as well as that machine is.

## 2. What is protected

Threats are grouped by where the attacker is.

| Attacker | Section |
|---|---|
| On the network path (a proxy, a tunnel or VPN provider, a traffic log) | [2.1](#21-on-the-network-path) |
| At pairing (holds a QR, guesses codes, runs a fake server) | [2.2](#22-at-pairing) |
| Holds a phone, or a copy of its data | [2.3](#23-holding-a-phone-or-a-copy-of-its-data) |
| Holds a copy of Sealish's folder | [2.4](#24-holding-a-copy-of-sealishs-folder) |
| Reaches the API (a stranger, or a paired device) | [2.5](#25-on-the-api) |
| Can break ECC, now or later | [2.6](#26-an-attacker-who-can-break-elliptic-curve-cryptography) |
| Controls a model Hermes uses, or what Hermes's tools may do | Not covered: [out of scope](#5-out-of-scope) |

What each protection rests on, by what is broken or obtained: [2.7](#27-what-each-protection-rests-on).

### 2.1 On the network path

| Threat | Protection | Detail |
|---|---|---|
| Reads chats where HTTPS ends or is broken, or in a log | Bodies, titles and files are encrypted between the app and Sealish (AES-256-GCM) | [Encryption](encryption-and-pairing-protocol.md#3-encryption) |
| Changes or moves a body, a title or a file | Each is bound to its place (AAD): a body to its conversation, message, sender and type, a title to its conversation, a file chunk to its file and position. A changed or moved one does not open | [Encryption](encryption-and-pairing-protocol.md#3-encryption) |
| Reads ids, sizes or timing | HTTPS (TLS 1.3); the app trusts only Sealish's certificate (its hash is in the QR). On the HTTPS proxy route the proxy sees these, not content | [Overview](encryption-and-pairing-protocol.md#1-overview) |
| Forges, changes or replays a request (e.g. an approval answer) | Every request is signed by the device and carries the [MAC](encryption-and-pairing-protocol.md#the-request-mac) of its request key. Sealish refuses unknown, changed, stale (±5 minutes) and repeated ones, also after a restart: the used nonces are in its database. No secret travels | [Signed requests](encryption-and-pairing-protocol.md#6-signed-requests-and-responses) |
| Forges or replays a response | Sealish signs every response to a valid request, adds the MAC of the device's request key and binds it to the request's nonce | [Signed requests](encryption-and-pairing-protocol.md#6-signed-requests-and-responses) |

### 2.2 At pairing

| Threat | Protection | Detail |
|---|---|---|
| A fake server | The QR carries Sealish's pairing key; only that server can read the pairing request | [Pairing](encryption-and-pairing-protocol.md#4-pairing) |
| Guessing a code | 10 attempts a minute per server; a code ends after 5 wrong guesses, one use, or 5 minutes | [Limits](api.md#6-errors-and-limits) |
| Gets a QR (a photo, a screen share) and pairs first | Optional passphrase, typed in the app and never sent; without it the QR cannot pair. A QR works once, for 5 minutes, and a new QR ends the earlier ones | [Passphrase](encryption-and-pairing-protocol.md#passphrase) |
| Replaces Sealish's post-quantum keys while the app downloads them | The app compares them with the fingerprint in the QR and stops on a difference | [Post-quantum pairing](encryption-and-pairing-protocol.md#steps-in-post-quantum-mode) |
| Makes a capable phone pair in the weaker mode (P-256 alone) | The phone's capability list is inside the sealed request: a Sealish that has the algorithms refuses a P-256 pairing from a phone that lists the post-quantum capabilities | [Capabilities](encryption-and-pairing-protocol.md#capabilities) |

### 2.3 Holding a phone or a copy of its data

| Threat | Protection | Detail |
|---|---|---|
| A copy of the app's data, without the phone | The device keys are in the phone's key store, or saved encrypted by a key that stays in it; the saved KEKs likewise. A copy cannot sign requests, unlock new KEKs or open the chats kept on the phone | [On the phone](encryption-and-pairing-protocol.md#keys-on-the-phone) |
| Malware that fully controls the unlocked phone | It can use the keys while it runs there, and copy the ones that are software keys. Revoke the phone, then relock | [Which one when](revoke-rotate-relock.md#2-which-one-when) |
| A lost phone | `hermes sealish revoke <id>` locks it out at once. `hermes sealish rotate-keys --relock` then seals what is stored and everything new with a KEK the phone never gets. What the phone already received stays readable on it | [Revoke, rotate, relock](revoke-rotate-relock.md#2-which-one-when) |

**Key hardware.** A key that the phone's hardware holds can be used on that phone only, never copied. Where a
phone's hardware does not hold ML-KEM or ML-DSA keys yet, the app keeps those as software keys, saved encrypted
by a hardware key. They move into hardware as phones support them.

### 2.4 Holding a copy of Sealish's folder

| Threat | Protection | Detail |
|---|---|---|
| A copy of the databases and files without the key file | Bodies, titles and files are stored encrypted; the KEKs and the device secrets are sealed with the master key | [Keys](#3-keys) |
| A copy of the whole folder | The master key is in the folder only sealed under the [PIN](#4-the-key-file): without the PIN the copy opens no KEK, so no stored chat | [The key file](#4-the-key-file) |
| A copy of the Hermes machine's other files | Not protected by Sealish: Hermes keeps its own plain copy of the chats on the same machine | [Where it ends](#1-why-a-second-encryption-layer) |

### 2.5 On the API

| Threat | Protection | Detail |
|---|---|---|
| A stranger calls the API | Everything except `health`, `pq-keys` and `pair` needs a paired device's signature and MAC | [API](api.md#2-endpoints) |
| A stranger probes Sealish or floods pairing | With a passphrase, these three requests need a token made from it for that one request (Argon2id, then HKDF). A token read on the path passes no second request | [Passphrase](encryption-and-pairing-protocol.md#passphrase) |
| A paired device does more than chat | Not limited by Sealish: a paired device has the owner's authority in Hermes (slash commands, answers to approval cards), and it can rename a profile or stop serving it to apps. Pair only your own devices, and revoke a lost one | [API](api.md#2-endpoints) |
| A paired device reaches a profile it should not | The owner [assigns](setup.md#31-profiles-of-a-phone) a device some profiles only; every other profile answers it as one that is not there. The limit is in Sealish's answers, not in the keys: all paired devices hold the same KEKs | [Profiles of a phone](setup.md#31-profiles-of-a-phone) |

### 2.6 An attacker who can break elliptic-curve cryptography

**ECC** here is P-256 key agreement and signatures, and the certificates of HTTPS. Whoever breaks it reads
later what was recorded today, and forges from the day the break exists. **PQC** (post-quantum cryptography)
is built to resist that: here ML-KEM-1024 and ML-DSA-87.

Sealish pairs every phone that supports PQC (Android 17 or newer, iOS 26 or newer) with P-256 **together with**
ML-KEM and ML-DSA ([post-quantum mode](encryption-and-pairing-protocol.md#the-two-modes)). The attacker must
then break both. Nothing has to be turned on.

| Threat, for a phone paired with PQC | Protection |
|---|---|
| Opens a recorded pairing or key delivery later, which gives the KEKs and so the content | Every key also depends on an ML-KEM-1024 secret. The lock of a key delivery also has a key from the device secret in it, which is never sent ([key delivery](encryption-and-pairing-protocol.md#key-delivery-in-post-quantum-mode)) |
| Forges a request of the phone, or a response of Sealish | Each also carries an ML-DSA-87 signature, and a MAC that uses no public-key algorithm ([the request MAC](encryption-and-pairing-protocol.md#the-request-mac)) |

- **A passphrase.** Its key (Argon2id, 64 MiB of memory for every guess) is mixed into the keys that seal the
  pairing request and answer, into the device secret and into every request key. Whoever breaks the key
  agreements still cannot open a recorded pairing: that also needs the passphrase key. Make the passphrase
  [complex and long](setup.md#3-pairing).
- **The post-quantum algorithms can be broken too.** With a passphrase, what was recorded of a phone paired
  with PQC stays closed, because Argon2id, HKDF, HMAC and AES-256-GCM are not public-key cryptography
  ([2.7](#27-what-each-protection-rests-on)). The algorithms are replaceable: a later protocol version can add
  a mode with new ones next to the two [modes](encryption-and-pairing-protocol.md#the-two-modes); phones then
  pair again.
- **An ECC-only phone** (below Android 17 or iOS 26, or an older app version) pairs with P-256 alone, and is
  refused by default ([ECC-only phones](setup.md#ecc-only-phones)). All paired phones share the same KEKs, so
  one such phone leaves **every** chat open to this attacker, also what was recorded while it was paired.
  `hermes sealish devices` shows each phone's mode.
- **Outside the envelopes.** Ids, sender, type, status, times and sizes of messages, profile names and the
  command list are hidden by HTTPS only.
- **A Hermes whose Python lacks the algorithms** pairs no phone, or with ECC-only phones allowed pairs every
  phone with P-256; `hermes sealish status` says why.

### 2.7 What each protection rests on

**Public-key algorithms** here are the key agreements (ECDH on P-256, ML-KEM-1024) and the signatures (ECDSA on
P-256, ML-DSA-87). The passphrase key `p`, the device secret `d` and the request key `r` are defined in
[keys](encryption-and-pairing-protocol.md#2-keys). The diagram and the table are for a phone paired with PQC,
on a Sealish with a passphrase.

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

| Broken or obtained | Content | Requests and responses |
|---|---|---|
| ECC | Not readable (ML-KEM) | Not forged (ML-DSA, MAC) |
| ECC and ML-DSA | Not readable | Not forged (MAC) |
| ECC and ML-KEM | Not readable while `d` is not known: `d` needs a recorded pairing and `p` | Not forged |
| Every public-key algorithm | Not readable while `d` is not known | Not forged while `d` is not known |
| Every public-key algorithm, a recorded pairing and `p` | **Readable** from a recorded key delivery | Forged |
| A phone's `d` and `r` alone | Not readable: a key delivery also needs both key agreements | Not forged: a request also needs the signatures of the phone's keys |
| One KEK, from any device, at any time | Everything sealed with it, stored or recorded, is readable | Not forged |

- Without a passphrase, `d` is made from the key agreement of the pairing alone: whoever breaks both key
  agreements and recorded the pairing computes it.
- A phone paired with P-256 rests on ECC and `d`.

## 3. Keys

Every key, its type, who holds it and what it does: [keys](encryption-and-pairing-protocol.md#2-keys), with
[where a phone keeps its keys](encryption-and-pairing-protocol.md#keys-on-the-phone).

On the Hermes machine the keys are these files in Sealish's data folder (`plugin-data/sealish`), each readable
by its owner only (mode 0600):

| File | Holds |
|---|---|
| `master.key.json` | The master key, sealed under the [PIN](#4-the-key-file). It is the only form the master key has on disk |
| `deployment.db` | The KEKs and each device's secret and type, sealed with the master key; the devices' public keys, names and assigned profiles |
| `server_key.pem` | The pairing key (P-256) |
| `server_mlkem.key`, `server_mldsa.key` | Sealish's ML-KEM-1024 and ML-DSA-87 keys |
| `tls.pem` | The TLS certificate and its key ([Sealish's certificate](setup.md#sealishs-certificate)) |
| `passphrase.json` | The salt and the passphrase key (not the passphrase), while a passphrase is set |

## 4. The key file

The **key file** (`master.key.json`) holds the master key, which seals every KEK, every device secret and every
device's type. A **PIN** seals the key file. The PIN is required: setup asks for it before anything else, the
master key is made in memory and written only sealed, and without the PIN Sealish serves nothing
([the commands](setup.md#9-the-pin-of-the-key-file)).

```mermaid
flowchart LR
    PIN["PIN"] -- "scrypt" --> PK["PIN key"]
    PK -- "seals (AES-256-GCM)" --> M["Master key<br/>(master.key.json)"]
    M -- "seals" --> K["KEKs, device secrets,<br/>device types"]
```

### 4.1 Why the PIN exists

Content is sealed with a DEK, the DEK with a KEK, the KEK with the master key
([keys](encryption-and-pairing-protocol.md#2-keys)), and the master key is in the same folder as the data it
seals.

| | As a plain file | Sealed under the PIN (what Sealish does) |
|---|---|---|
| What protects the master key | The file's permissions (mode 0600). They hold on the running machine only | The seal, which goes with the file: a copy is as closed as the original |
| A backup, a disk image, a synced folder, a disk taken out of the machine | Carries the key with the data: whoever has the copy opens every stored chat | Without the PIN it opens no KEK, so no stored chat |

- **Why the PIN cannot be turned off.** A PIN that is set later leaves the plain key in every copy of the
  folder made before, and in the blocks that a solid-state drive keeps after a file is deleted. A master key
  that is sealed from the moment it is made was never on the disk in any other form.
- **No hardware.** Sealish uses the master key in its own process; no hardware holds it. The PIN is its only
  protection at rest.
- **The cost.** Every start of the gateway needs the PIN, and a forgotten PIN cannot be recovered.

### 4.2 The PIN

| Rule | Detail |
|---|---|
| The file | `master.key.json`, mode 0600: a version, the names of its algorithms, the scrypt salt and cost, and the sealed master key |
| The PIN's key | scrypt (N = 131072, r = 8, p = 1, a random 16-byte salt) over the PIN. The PIN is 6 or more characters; its NFKC form without surrounding spaces is used |
| The seal | AES-256-GCM. The file's header (version, algorithms, salt, cost) is bound to the seal: a file whose header was changed does not open |
| A change | Seals the same master key again; no KEK, chat, setting or paired phone changes. The PIN cannot be removed |
| A crash | The new file is written beside the old one, opened again and renamed into place. A stop at any step leaves a key file that opens, with the old PIN or the new one, or no key file when the first PIN was being set |
| In memory | Sealish overwrites its copies of the PIN and of the PIN's key after use. The master key stays in the gateway's memory while it runs. None of them is written to a log or into an error message |

A refusal changes nothing in the file and names its cause:

| Cause | When |
|---|---|
| `pin_required` | No PIN was given |
| `bad_pin` | A wrong PIN, or a file whose sealed part was changed (AES-256-GCM does not tell the two apart) |
| `pin_not_set` | No key file and no data: setup was not run |
| `key_file_plain` | The folder has the plain `master.key` of a Sealish from before the PIN. It is not read, converted or deleted: [remove Sealish's data](setup.md#8-removing-sealish) and set it up again |
| `key_file_missing` | `deployment.db` is there and the key file is not. No new key is made, because it would open nothing that is stored: put the file back from a copy, or remove the data |
| `key_file_damaged`, `key_file_version` | The file cannot be read, or has a version or an algorithm this Sealish does not know |
| `key_file_failed` | The key derivation failed (scrypt needs about 128 MiB of memory) |
| `key_file_busy` | Another change of the key file is running |

### 4.3 How the gateway gets the PIN

| Start | The PIN |
|---|---|
| In a terminal (`hermes gateway run`) | Asked hidden at the start. Until it is typed, Sealish serves nothing and the rest of Hermes runs |
| As a service | Read from the variable `SEALISH_PIN` in the service's environment |
| A `hermes sealish` command that needs the keys, and `hermes send --to sealish` | `SEALISH_PIN` when it is set, else asked in the terminal, else refused |

- **`SEALISH_PIN` in a service's environment** protects the key file while the machine is off, and against a
  copy of the disk without that environment. It does not protect against someone who reads the environment or
  the file that holds the variable: the service's own user and root. A PIN stored in a file on the same disk
  protects nothing against a copy of that disk.
- **Without the PIN, or with a wrong one,** no listener is started and the rest of Hermes starts as usual. The
  log has the fixed word `sealish_locked` with the cause. Hermes does not try again: the gateway is started
  again with the PIN.
- Sealish takes `SEALISH_PIN` out of its process's environment once it has read it, so a program that Hermes
  starts afterwards does not inherit it.
- A gateway that runs while the PIN is changed goes on with the master key it has.

### 4.4 What it protects and what it does not

| Protected by the PIN | Why |
|---|---|
| Every chat, title and file that Sealish stores (`chats.db`, `blobs`), in every profile | Their KEKs are sealed with the master key |
| Each paired device's secret, from which its [request key](encryption-and-pairing-protocol.md#the-request-mac) is made, and the type it gave | Sealed with the master key |

| Not protected | Why |
|---|---|
| Hermes's own files: its session files, `.env`, memory, media cache and logs | Hermes writes them plain, with the same chats in them. Only the machine protects them: an encrypted disk, and [a virtual machine of its own](#5-out-of-scope) |
| A running gateway | The master key and the plain content are in its memory. The service's user and root can read them |
| A copy of `master.key.json` made before a PIN change | It opens with the old PIN: the master key stays the same |
| A weak PIN against someone with a copy of the key file | The copy can be tried against guesses without limit; scrypt makes each guess cost about 128 MiB of memory. A long PIN is what protects it |

## 5. Out of scope

Sealish protects content between your app and Hermes. It does not cover what happens inside Hermes:

| Not covered | Why | Who decides |
|---|---|---|
| The language model (LLM) | It reads the plain content Hermes gives it and shapes the answers and tool calls. A malicious or compromised model, package or provider is not stopped by Sealish | Hermes: which model and provider, and command approvals (Sealish shows them as cards) |
| Speech-to-text and text-to-speech models | They receive the plain audio or text of a voice message | Hermes: `stt` and `tts` settings (local or a cloud provider) |
| What Hermes's tools may do (commands, files, network) | Sealish runs inside the Hermes gateway with the same rights and adds no isolation | Hermes: its terminal environment and approvals |
| How the software reaches you | `hermes plugins install` and `update` take Sealish from its repository over HTTPS, and the apps' stores rest on RSA or elliptic-curve signatures as well. An attacker who can break these could deliver changed code | You: where you install from |

**Run Hermes in its own virtual machine.** Whatever goes wrong inside Hermes (a mistaken command, a hostile
answer of a model, a stolen phone) then stays away from the host. A VM is a stronger limit than a container,
which shares the host's kernel.

[← Docs index](../index.md)
