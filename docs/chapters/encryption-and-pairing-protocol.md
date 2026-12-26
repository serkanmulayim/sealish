[← Docs index](../index.md)

# Encryption and pairing protocol

- [1. Overview](#1-overview)
- [2. Keys](#2-keys)
- [3. Encryption](#3-encryption)
- [4. Pairing](#4-pairing)
- [5. Key delivery](#5-key-delivery)
- [6. Signed requests and responses](#6-signed-requests-and-responses)
- [7. Key rotation](#7-key-rotation)
- [8. Devices](#8-devices)

## 1. Overview

- Every request travels over HTTPS; Sealish accepts TLS 1.3 only. Sealish's certificate is self-signed; apps trust exactly the one whose SHA-256
  is in the pairing QR (pinning), with no certificate authority or host name check. On the
  [HTTPS proxy route](setup.md#2-setup), flagged in the QR, HTTPS ends at the proxy and apps
  check its certificate against public certificate authorities and the host name instead (the proxy's settings
  decide the TLS version towards the app). Content stays encrypted and every request and response stays signed,
  so the proxy cannot read or forge them. Changing to or from this route means pairing again.
- Inside HTTPS, message bodies, conversation titles and files are encrypted a second time, between
  the app and Sealish ([section 3](#3-encryption)).
- Every request after pairing is signed by keys of the phone ([where they are kept](#keys-on-the-phone)), and every response by Sealish
  ([section 6](#6-signed-requests-and-responses)). No secret travels with a request.
- Every signed request and response also carries a MAC under a key that only the app and Sealish have
  ([the request MAC](#the-request-mac)). It uses no public-key algorithm, so it still holds when the signature
  algorithms are broken.
- Optionally, pairing also needs a passphrase that the user types in the app; it is mixed into the pairing keys
  and the request key, and never sent ([passphrase](#passphrase)). A [passphrase change](#a-passphrase-change)
  replaces every device's request key: a paired app asks for the new passphrase and goes on without pairing again.
- The requests themselves are listed in the [API](api.md).

### The two modes

A device pairs in one of two modes and keeps that mode until it pairs again. Sealish offers post-quantum mode in
every QR, and each device gets the best mode it supports. P-256 mode is refused unless a setup setting allows it
([ECC-only phones](setup.md#ecc-only-phones)). Message, title and file
encryption ([section 3](#3-encryption)) is the same in both; the modes differ only in how keys are agreed and
how requests and responses are signed.

| | **P-256 mode** | **Post-quantum mode** |
|---|---|---|
| Used by | A device that lists no [capabilities](#capabilities): a phone older than Android 17 or iOS 26, or an older app version | A device that lists the capabilities `ml-kem-1024` and `ml-dsa-87` (Android 17 or newer, iOS 26 or newer) |
| Key agreement | ECDH on P-256 | ECDH on P-256 **and** ML-KEM-1024; both secrets go into every derived key |
| Signatures | ECDSA on P-256 | ECDSA on P-256 **and** ML-DSA-87, over the same string; both are checked |
| Hash and HKDF | SHA-256 | SHA-384 |
| Version string in AADs and signed strings | `ssmp/v1` | `ssmp/v2` |
| Extra wire fields | none | `pq` objects and the `X-SSMP-Signature-PQ` header |

Post-quantum mode is a hybrid: it adds ML-KEM-1024 (FIPS 203) and ML-DSA-87 (FIPS 204) to the P-256 steps and
removes none of them, so an attacker has to break both families. Each section below describes P-256 mode first
and then, under a heading that names post-quantum mode, only what that mode adds or changes.

Rules that hold across the modes:

- A P-256 pairing is refused unless the setup setting
  [allows ECC-only phones](setup.md#ecc-only-phones). A device paired in P-256 mode before keeps working until it
  is revoked. `hermes sealish devices` and the app's Settings show each device's mode; `pair`, `devices` and
  `status` name the P-256 devices in a warning.
- A device paired in post-quantum mode is never accepted or served in P-256 mode.
- A device paired in P-256 mode stays in it until it pairs again.
- A Hermes whose Python cannot do ML-KEM or ML-DSA (its `cryptography` needs OpenSSL 3.5 or newer) has P-256
  mode only: the QR has no fingerprint, and no phone can pair unless the setup setting allows ECC-only phones.
  `hermes sealish status`, `pair` and the log say why.

## 2. Keys

All encryption is AES-256-GCM. In [P-256 mode](#the-two-modes) all public-key operations use the P-256 elliptic
curve (ECDH for key agreement, ECDSA with SHA-256 for signatures), and HKDF is HKDF-SHA256 with salt `ssmp/v1`
and a 32-byte output. These keys exist in both modes. "Held by Sealish" means a file in Sealish's data folder
(`plugin-data/sealish`) on the machine that runs Hermes; "held by the app" means on the phone.

| Key | Type | Held by | Purpose |
|---|---|---|---|
| **Pairing key** | P-256 key pair, long-term | Sealish (`server_key.pem`); its **public** half is `k` in the QR | Authenticates Sealish during pairing; signs every response |
| **Agreement key** | P-256 key pair, long-term, one per app | The app ([on the phone](#keys-on-the-phone)); Sealish keeps the **public** half | Receives KEKs |
| **Signing key** | P-256 key pair, long-term, one per app | The app ([on the phone](#keys-on-the-phone)); Sealish keeps the **public** half | Signs every request |
| **KEK** (key encryption key) | 256-bit random key | Sealish (sealed with the master key) and every paired app | Wraps DEKs. The newest is used for new items; the older ones stay for the stored items until a [relock](revoke-rotate-relock.md#4-relock) deletes them ([rotation](#7-key-rotation)); each has a 16-hex-character id |
| **DEK** (data encryption key) | 256-bit random key, one per message or title | Inside each envelope, wrapped with a KEK | Encrypts one message body or title |
| **File key** | 256-bit random key, one per file | Inside the encrypted message that announces the file | Encrypts one file |
| **Master key** | 256-bit random key | Sealish only: on disk only sealed under the [PIN](security.md#4-the-key-file), in `master.key.json`; it is never sent anywhere | Seals the KEKs, the device secrets and the device types stored in `deployment.db` |
| **PIN key** | 256-bit key derived from the PIN with scrypt | Nobody: derived at each opening and overwritten after it | Seals the master key in `master.key.json` ([the key file](security.md#4-the-key-file)) |
| **TLS certificate** | Self-signed certificate with a P-384 key, signed with ECDSA and SHA-384. One that an earlier Sealish made has a P-256 key ([Sealish's certificate](setup.md#sealishs-certificate)) | Sealish (`tls.pem`); the SHA-256 of the certificate is `t` in the QR | HTTPS for every request ([overview](#1-overview)) |
| **Device secret** `d` | 256-bit key derived at pairing, one per app; it never changes | Sealish (sealed with its master key, in the devices table) and the app | With the passphrase key it makes the request key; it seals the salt of a [passphrase change](#a-passphrase-change); in post-quantum mode a key from it is in the lock of every [key delivery](#key-delivery-in-post-quantum-mode) ([its keys](#keys-from-the-device-secret)) |
| **Request key** `r` | 256-bit key derived from the device secret, the current passphrase key and the device id, one per app | Sealish (which derives it for each request) and the app | Key of the MAC of every signed request and response ([the request MAC](#the-request-mac)) |
| **Passphrase key** `p` | 256-bit key derived from the pairing passphrase, when one is set | Sealish (`passphrase.json`, with its salt); the app derives it at pairing and after a passphrase change, and does not keep it | Mixed into the pairing keys, the device secret and the request key; the token of the unsigned requests ([passphrase](#passphrase)) |
| **One-time keys** `e`, `s`, `x` | P-256 key pairs, used once | `e`: the app; `s`, `x`: Sealish. The private half is discarded after one use; the **public** half travels as `epk` | Pairing (`e`, `s`) and KEK delivery (`x`) |

The private halves of the agreement and signing keys never leave the phone's key store
([keys on the phone](#keys-on-the-phone)).
[Post-quantum mode](#keys-in-post-quantum-mode) adds an ML-KEM and an ML-DSA key next to the pairing, agreement
and signing keys; the other keys are the same in both modes.

### Keys from the device secret

The device secret is only ever an input to HKDF, with a label of its own for each job. It is never used as an
encryption key or a MAC key itself, so a key of one job is of no use in another.

| Label | Key | Job |
|---|---|---|
| `request-key` | `r = HKDF(d‖p‖device_id, "request-key")` | The [request MAC](#the-request-mac) |
| `salt` | `HKDF(d, "salt")` | Seals the salt of a [passphrase change](#a-passphrase-change) |
| `kek-delivery` | `dk = HKDF384(d, "kek-delivery")`, the **delivery key** | Third input of the lock of a [key delivery](#key-delivery-in-post-quantum-mode), in post-quantum mode |

Sealish makes the delivery key when it seals a delivery. It is not stored, and its buffer is overwritten after
use.

### Keys in post-quantum mode

[Post-quantum mode](#the-two-modes) keeps every key above and adds the keys below. Its HKDF is HKDF-SHA384 with
salt `ssmp/v2` and a 32-byte output. ML-KEM is a key encapsulation mechanism: **encapsulating** to a public key
gives a 32-byte secret and a ciphertext, and only the private key gets the same secret back from the ciphertext
(**decapsulating**).

Each added key is used together with a P-256 key from the table above (column "Used together with"), never
instead of it.

| Key | Type | Used together with | Held by | Purpose |
|---|---|---|---|---|
| **Sealish's ML-KEM key** | ML-KEM-1024 key pair, long-term | Pairing key | Sealish (`server_mlkem.key`); public half from `GET /v1/pq-keys` | Second secret of the pairing request |
| **Sealish's ML-DSA key** | ML-DSA-87 key pair, long-term | Pairing key | Sealish (`server_mldsa.key`); public half from `GET /v1/pq-keys` | Second signature on every response to a post-quantum device |
| **Device ML-KEM key** | ML-KEM-1024 key pair, long-term, one per app | Agreement key | The app ([on the phone](#keys-on-the-phone)); Sealish keeps the **public** half | Second secret of every KEK delivery |
| **Device ML-DSA key** | ML-DSA-87 key pair, long-term, one per app | Signing key | The app ([on the phone](#keys-on-the-phone)); Sealish keeps the **public** half | Second signature on every request |
| **One-time ML-KEM key** `m` | ML-KEM-1024 key pair, used once | One-time keys `e` and `s` | The app; the public half travels as `pq.epk` | Second secret of the pairing response |

### Keys on the phone

| Key | iPhone and iPad | Android |
|---|---|---|
| Agreement and signing key (P-256) | Secure Enclave | Keystore (the place the phone gives: its trusted environment, TEE, on most phones) |
| Device ML-DSA key | Secure Enclave | Keystore: the StrongBox chip when the phone has one that makes the key and signs quickly, else the Keystore's default place. A software key, saved sealed, on a phone whose Keystore makes no ML-DSA key |
| Device ML-KEM key | Secure Enclave | A software key, saved sealed (Android's Keystore has no ML-KEM) |
| KEKs | Saved sealed | Saved sealed |

"Saved sealed" means encrypted with an AES-256-GCM key of the app:

- iOS 26: that key is saved wrapped. It opens only with a secret that an ML-KEM key in the Secure Enclave
  computes, so a copy of the Keychain does not give it. On older iOS it is a Keychain item of this device only.
- Android: that key is a Keystore key, in the StrongBox chip when the phone has one that works with it. It cannot
  be read out, but software that runs as the app can ask the Keystore to use it.

A software key can therefore be copied by malware that fully controls the phone; a key in the Secure Enclave, the
StrongBox chip or the TEE cannot, it can only be used while the malware runs there. The Android app's Settings,
under the Hermes, says where each key of that pairing is. A Simulator or emulator has no such hardware: its keys
are software keys.

Public key sizes: ML-KEM-1024 1568 bytes (ciphertext 1568 bytes), ML-DSA-87 2592 bytes (signature 4627 bytes).
The QR carries a 48-byte **fingerprint** of Sealish's two keys instead of the keys:
`SHA-384(ML-KEM public key ‖ ML-DSA public key)`.

The diagram shows what each key does. The keys marked "post-quantum mode" are used together with the P-256 key
next to them, never instead of it.

```mermaid
flowchart LR
    PIN["PIN"] -- "scrypt" --> PK["PIN key"]
    PK -- "seals at rest" --> M
    M["Master key<br/>(Sealish only)"] -- "seals at rest" --> K["KEKs"]
    A["Agreement key, P-256<br/>(app key store)"] -- "receives" --> K
    AK["Device ML-KEM key<br/>(post-quantum mode)"] -- "receives, together with<br/>the agreement key" --> K
    DS -- "a key from it is in the lock<br/>of a delivery (post-quantum mode)" --> K
    K -- "wraps" --> E["DEK / file key<br/>(one per item)"]
    E -- "encrypts" --> C["Message body, title, file"]
    S["Signing key, P-256<br/>(app key store)"] -- "signs" --> Q["Every request"]
    SD["Device ML-DSA key<br/>(post-quantum mode)"] -- "also signs" --> Q
    DS["Device secret<br/>(app and Sealish)"] -- "makes, with the<br/>passphrase key" --> RK
    RK["Request key<br/>(app and Sealish)"] -- "MAC of" --> Q
    RK -- "MAC of" --> R
    P["Pairing key, P-256<br/>(Sealish)"] -- "signs" --> R["Every response"]
    PD["Sealish's ML-DSA key<br/>(post-quantum mode)"] -- "also signs" --> R
```

## 3. Encryption

Every encryption is **AES-256-GCM** with a 12-byte random IV and a 16-byte tag. A sealed blob is
`IV | ciphertext | tag`, sent as base64url without padding. Every blob has an **AAD** (associated data) that binds
it to its place. The AAD is never sent; both sides rebuild it. `ssmp/v1` names the protocol and its version.
Messages, titles and files are encrypted the same way in [both modes](#the-two-modes), with the `ssmp/v1` AADs
below, so devices of both modes read the same stored content. Only the last row has a post-quantum form
([key delivery](#key-delivery-in-post-quantum-mode)).

| Blob | Key | AAD |
|---|---|---|
| Message body | DEK | `ssmp/v1\|msg\|<conversation_id>\|<message_id>\|<sender>\|<type>\|<kek_id>` |
| DEK of a message | KEK | `ssmp/v1\|dek\|<message_id>\|<kek_id>` |
| Title | DEK | `ssmp/v1\|title\|<conversation_id>\|<kek_id>` |
| DEK of a title | KEK | `ssmp/v1\|dek\|title:<conversation_id>\|<kek_id>` |
| File chunk *i* | file key | `ssmp/v1\|file\|<file_id>\|<i>\|<1 if last else 0>` |
| KEK for one app | KEK wrap key ([section 5](#5-key-delivery)) | `ssmp/v1\|kek\|<kek_id>\|<device_id>` |

**Envelope** (message bodies and titles): `{"v":1, "kek":"<kek_id>", "dek":"<sealed DEK>", "ct":"<sealed body>"}`.
A message body is compact JSON ([API](api.md#3-messages)); a title is UTF-8 text.

**Files** are split into 64 KiB plaintext chunks, each sealed with the file's own key; the encrypted file is the
chunks one after another (an empty file is one empty chunk). The chunk number and the last-chunk flag in the AAD
detect reordered, missing or appended chunks. The file key travels only inside the encrypted message body that
announces the file.

**Stored as sent.** Sealish keeps every message, title and file in the sealed form above and hands that same
blob to every device. A sync that returns many messages therefore needs no encryption work, and a new device
only needs the KEKs ([key delivery](#5-key-delivery)). Only a [relock](revoke-rotate-relock.md#4-relock) seals stored items
again. This is the reason for encrypted storage; it does not protect against someone who holds the whole
machine ([Security](security.md#1-why-a-second-encryption-layer)).

`sender` is `user` or `agent`; with it in the AAD, a reply sent back as the user's own message does not decrypt.
Shared test vectors for app implementations: `tests/vectors.json` (built by `tests/vectors.py`). Its `refused` section lists inputs every implementation must refuse (changed, cut or mixed-up blobs, envelopes, files and pairing texts), three locks that must not open a post-quantum [key delivery](#key-delivery-in-post-quantum-mode) and twelve keys that must not come out of the [passphrase](#passphrase); `file_sizes` lists files at the sizes where the chunk count changes. The file is the protocol's own, so it also has the vectors of live recordings, which Sealish does not serve.

One test creates every kind of content (text of both sides, files, cards, statistics, a title) and checks that none of it is readable in Sealish's stored data or in any answer, that no key is stored in the clear, and that each sealed body opens only as its own message. Plain by design: ids, sender, type, status, times, profile and device names, and the value of a tapped card button. A received file is handed to Hermes decrypted, so Hermes's own media cache holds it readable ([Security](security.md)).

## 4. Pairing

Pairing introduces one app to one Sealish: the app learns Sealish's pairing key and certificate, Sealish learns the
app's public keys, and the app receives its `device_id` and the KEKs. One QR serves both
[modes](#the-two-modes): Sealish does not know the phone when it shows the QR.

### Capabilities

A **capability** is the name of an algorithm an app can use: `ml-kem-1024`, `ml-dsa-87`. The app works its list
out from its system version and its libraries and sends it as `caps` inside the sealed pairing request.

| The app | Mode |
|---|---|
| lists both capabilities, and the QR carries the fingerprint | post-quantum |
| lists none, or sends no list (an older app version) | Refused with 403 `pq_required`; P-256 when the setup setting [allows ECC-only phones](setup.md#ecc-only-phones) |
| lists both, but sends a P-256 request to a Sealish that has the algorithms | refused: 403 `pq_expected` (its code lost the fingerprint on the way) |

Nobody on the path can remove or change the list to push a capable phone down to P-256: it is inside the
sealed box, and a post-quantum answer is bound to it through its AAD.

### The device's type

`device_type` is an optional text in the box of the pairing request, in both modes: what the device is, for the
owner's list of paired devices, e.g. its maker and model (`Samsung SM-S921B`, `iPad`). It changes no step of the
pairing and no key.

| Side | Does |
|---|---|
| App | Sends it or leaves it out. Up to 40 characters of letters, digits, spaces and `- _ . , ( ) + /` |
| Sealish | Keeps what it knows how to show and leaves the rest out: other characters, and everything after 40. An empty result is kept as no type. A request without the field, or with a field Sealish does not know, pairs as before |

- It is what the device says about itself: a label, and no proof of what the device is.
- Sealish keeps it with the device's entry, sealed with its master key like the device secret. No answer to an
  app holds it, and the log does not.
- `hermes sealish devices` shows it for each device, and `not given` when there is none.

### The pairing QR

`hermes sealish pair` prints a QR and, under it, the same content as text (`ssmp1.…`). An app scans the QR or the
text is pasted into it. The content is `ssmp1.` + base64url of these bytes:

| Bytes | Content |
|---|---|
| 1 | length *n* of the address (the only field whose size varies) |
| *n* | `a`: address for apps (`host:port`, UTF-8; empty = the app asks) |
| 9 | `c`: one-time code `XXXX-XXXX` (5 minutes, single use; a new code ends the earlier ones) |
| 33 | `k`: Sealish's pairing **public** key, in compressed form |
| 32 | `t`: SHA-256 of Sealish's TLS certificate (DER), which the app pins |
| 0 or 1 | `f`: flags, present only when not 0. Bit 0: HTTPS proxy route; check the certificate against public CAs and the host of `a` instead of pinning `t`. Bit 1: pairing needs the passphrase. Bit 2: the fingerprint of Sealish's post-quantum keys follows. Any other bit: refuse the QR (it comes from a newer Sealish) |
| 0 or 16 | salt of the passphrase, present only with bit 1 |
| 0 or 48 | fingerprint of Sealish's post-quantum keys ([keys](#keys-in-post-quantum-mode)), present only with bit 2 |

Every QR carries all three: the P-256 pairing key itself, the certificate hash and the fingerprint. A capable
phone uses all three; another phone uses the first two and ignores the third. An app build from before bit 2
refuses the QR and asks for an update. A Hermes without the algorithms prints the QR without bit
2 and the fingerprint.

### Names used in pairing

| Name | What it is |
|---|---|
| `k` | Sealish's pairing public key (from the QR); its private half stays with Sealish |
| `e` | the app's one-time key pair; its private half stays in the app and is discarded after pairing |
| `s` | Sealish's one-time key pair; its private half is discarded after the response |
| `epk` | a one-time **public** key on the wire: `e`'s in the request, `s`'s in the response |
| `es`, `ee` | shared secrets: `es = ECDH(e, k)`, `ee = ECDH(e, s)`; computed by both sides, never sent |
| `p` | the passphrase key ([passphrase](#passphrase)); empty when Sealish has no passphrase |
| `d`, `r` | the device secret and the request key ([keys](#2-keys)) |
| `device_id` | Sealish's random id for this app; each paired app has its own |
| box | one AES-256-GCM sealed blob (`IV \| ciphertext \| tag`, base64url) |

### Steps in P-256 mode

0. **On the Hermes machine**: `hermes sealish pair` creates a one-time code and prints the QR and the text.
1. **The app** reads the QR (or the pasted text). It creates its agreement key and signing key in its
   key store, and a one-time key pair `e`. It computes `es = ECDH(e, k)` and sends `POST /v1/pair` over HTTPS
   pinned to `t`:
   - `epk`: `e`'s public key (uncompressed, base64url);
   - `box`: `{code, device_name, agree_key, sign_key}` (the two public keys, uncompressed, base64url), sealed
     with `HKDF(es‖p, "pair-req")` and AAD `ssmp/v1|pair|req|<epk>`. An app that knows
     [capabilities](#capabilities) adds `caps` when its list is not empty. An app may add
     [`device_type`](#the-devices-type).
2. **Sealish** computes the same `es` from its pairing private key and `epk`, opens the box and redeems the code
   (an unknown, used or expired code is refused). It creates a new `device_id`, stores the two public keys under
   it, creates a one-time key pair `s`, computes `ee = ECDH(s, epk)` and responds:
   - `epk`: `s`'s public key;
   - `box`: `{device_id, current, epk, keys}` (every KEK, locked to the agreement key as in
     [key delivery](#5-key-delivery)), sealed with `HKDF(es‖ee‖p, "pair-resp")` and AAD
     `ssmp/v1|pair|resp|<app epk>|<Sealish epk>`.
3. **The app** computes `ee`, opens the box, unlocks the KEKs with its agreement key and discards `e`.
4. **Both sides** keep the **device secret** `d = HKDF(es‖ee‖p, "device-secret")`: Sealish under the
   `device_id`, the app with its other keys. It is never sent and never changes. From it comes the
   [request key](#the-request-mac) `r = HKDF(d‖p‖device_id, "request-key")`.

Only the holder of the QR can build a request Sealish accepts, because only the QR carries the one-time code
(and, with a passphrase, the salt); `k` alone is not a secret. Only the Sealish named in the QR can read the
request. Without a passphrase, anyone who reaches the port can use up the
[pairing attempts](api.md#6-errors-and-limits) of a minute, which all phones share. Whoever also knows `k` (it
can be computed from a signed answer seen on the path) can send sealed requests with wrong codes: 5 of them end
the open code. A [passphrase](#passphrase) stops both for a caller without the passphrase: a token read on the
path passes no second request. 
`ee` uses two keys that are discarded after pairing, so a later leak of `server_key.pem` does not open recorded
pairings.

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant A as App
    participant I as Sealish
    U->>I: hermes sealish pair
    Note over I: new one-time code (5 min)
    I-->>A: QR or text: a (address), c (code), k (pairing public key), t (certificate hash), f (flags), salt
    Note over A: create agreement key and signing key in its key store<br/>one-time key pair e, es = ECDH(e, k)<br/>p from the typed passphrase (if flagged)
    A->>I: POST /v1/pair {epk: e public, box(code, name, agree_key, sign_key)}<br/>HTTPS pinned to t
    Note over I: es = ECDH(pairing private key, epk), open the box with p<br/>redeem the code, new device_id, store both public keys<br/>one-time key pair s, ee = ECDH(s, epk)
    I->>A: {epk: s public, box(device_id, current, epk, keys)}<br/>KEKs locked to the agreement key
    Note over A: ee = ECDH(e, s public), open the box<br/>unlock the KEKs, discard e
    Note over A,I: both keep the device secret d = HKDF(es‖ee‖p, "device-secret")<br/>request key r = HKDF(d‖p‖device_id, "request-key")
```

### Steps in post-quantum mode

The P-256 steps stay; these are added. More names: `ps` and `pe` are ML-KEM secrets, `m` is the app's one-time
ML-KEM key pair, `D(…)` is the base64url SHA-384 of the values (as sent) joined with `|`.

1. **The app** first downloads Sealish's two post-quantum public keys with `GET /v1/pq-keys` (unsigned), hashes
   them and compares the result with the fingerprint from the QR. If they differ it stops with a message and
   sends nothing else. The download needs no protection: the keys are public, and a replaced key fails this
   check.
2. **The app** also creates its ML-KEM and ML-DSA device keys and the one-time pair `m`, and encapsulates to
   Sealish's ML-KEM key: secret `ps`, ciphertext `ct`. The request becomes
   `{epk, box, pq: {ct, epk: m's public key}}`. The box also carries `kem_key` and `dsa_key` (the device's two
   post-quantum public keys) and `caps` (its [capability list](#capabilities)), and is sealed with `HKDF384(es‖ps‖p, "pair-req")` and AAD
   `ssmp/v2|pair|req|<epk>|D(ct, pq.epk)`.
3. **Sealish** decapsulates `ct` to get `ps`, opens the box, stores the four public keys and marks the device as
   post-quantum. It encapsulates to `m`: secret `pe`, ciphertext `ct2`. The response becomes
   `{epk, box, pq: {ct: ct2}}`, sealed with `HKDF384(es‖ee‖ps‖pe‖p, "pair-resp")` and AAD
   `ssmp/v2|pair|resp|<app epk>|<Sealish epk>|D(ct, pq.epk, ct2, caps joined with ",")`. The KEKs inside are locked to both of the
   device's agreement keys and to a key from the device secret of this pairing
   ([key delivery](#key-delivery-in-post-quantum-mode)).
4. **The app** decapsulates `ct2` with `m` to get `pe`, opens the box, keeps Sealish's ML-DSA public key for
   checking responses, and discards `e` and `m`.
5. **Both sides** keep the device secret `d = HKDF384(es‖ee‖ps‖pe‖p, "device-secret")`; the
   [request key](#the-request-mac) is `r = HKDF384(d‖p‖device_id, "request-key")`. The app then unlocks the
   KEKs of the box: their lock needs `d`.

Reading the request needs Sealish's pairing key and its ML-KEM key; reading the response also needs the two
one-time keys. The mode is part of both AADs and of the salt, so a box of one mode does not open in the other.
Removing the `pq` part or changing the box makes the request unreadable (400 `bad_pairing`), and the app opens
only an answer made for the capability list it sent.

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant A as App
    participant I as Sealish
    U->>I: hermes sealish pair
    Note over I: new one-time code (5 min)
    I-->>A: QR or text: a, c, k, t, f (bit 2 set), salt, fingerprint of the post-quantum keys
    A->>I: GET /v1/pq-keys (unsigned)
    I->>A: {kem: ML-KEM public key, dsa: ML-DSA public key}
    Note over A: SHA-384(kem ‖ dsa) must equal the fingerprint, else stop
    Note over A: caps = [ml-kem-1024, ml-dsa-87]<br/>create P-256 agreement and signing keys, ML-KEM and ML-DSA device keys<br/>one-time pairs e (P-256) and m (ML-KEM)<br/>es = ECDH(e, k), (ps, ct) = encapsulate(kem)
    A->>I: POST /v1/pair {epk: e public, pq: {ct, epk: m public},<br/>box(code, name, agree_key, sign_key, kem_key, dsa_key, caps)}
    Note over I: es = ECDH(pairing private key, epk), ps = decapsulate(ct)<br/>open the box, check caps, redeem the code, new device_id, store the four public keys<br/>one-time pair s, ee = ECDH(s, epk), (pe, ct2) = encapsulate(m public)
    I->>A: {epk: s public, pq: {ct: ct2}, box(device_id, current, epk, pq, keys)}<br/>KEKs locked to both agreement keys
    Note over A: ee = ECDH(e, s public), pe = decapsulate(ct2), open the box<br/>unlock the KEKs, discard e and m
    Note over A,I: both keep the device secret d = HKDF384(es‖ee‖ps‖pe‖p, "device-secret")<br/>request key r = HKDF384(d‖p‖device_id, "request-key")
```

Refusals of `POST /v1/pair` that concern the mode (the code is not used up):

| Answer | When |
|---|---|
| 403 `pq_expected` | A P-256 request whose box lists both capabilities, on a Sealish that has the algorithms |
| 403 `pq_unavailable` | A post-quantum request to a Sealish whose Python lacks the algorithms |
| 403 `pq_required` | A P-256 request while [ECC-only phones](setup.md#ecc-only-phones) are refused (the default). The message is a sentence for the user |
| 400 `bad_pairing` | A post-quantum request that does not list both capabilities, or any request changed on the path |

### Passphrase

The passphrase is optional. It protects three things:

| # | What it protects | How |
|---|---|---|
| 1 | The pairing boxes: a QR alone cannot pair | The passphrase key `p` is mixed into the keys that seal the pairing request and the pairing answer, in [either mode](#the-two-modes). A request sealed without `p` cannot be opened: `bad_passphrase`, counted like a wrong code |
| 2 | The unsigned requests `health`, `pq-keys` and `pair` | They need a token that is made for one request (below). Without it Sealish answers 403 `passphrase_required` before a pairing attempt is counted, so a caller without the passphrase can't use up pairing attempts or codes |
| 3 | The [request key](#the-request-mac) of every paired device | The `p` of the pairing is the last secret mixed into the device secret, and the current `p` is in the request key. Someone who recorded the pairing and later breaks its public-key algorithms still cannot compute the request key without the passphrase, and [a change](#a-passphrase-change) replaces every request key |

**The token** of an unsigned request is three headers, the same in [either mode](#the-two-modes):

| Header | Value |
|---|---|
| `X-SSMP-Time` | Unix time in seconds |
| `X-SSMP-Nonce` | 16 random bytes, base64url, never reused (16-64 characters of `[A-Za-z0-9_-]`) |
| `X-SSMP-Token` | base64url of `HMAC-SHA384(HKDF(p, "api-token"), "ssmp/v2\|open\|<METHOD>\|<path?query as sent>\|<time>\|<nonce>\|<body hash>")`, with the base64url SHA-384 of the body |

- It passes one request. Whoever reads it on the path
  ([an attacker who breaks elliptic-curve cryptography](security.md#26-an-attacker-who-can-break-elliptic-curve-cryptography),
  or a TLS-terminating proxy) cannot use it again: the same headers get 401 `replayed`, and on another request,
  body, time or nonce the token is wrong.
- A right token with a time more than 5 minutes off gets 401 `bad_time` with `server_time`.
- A wrong token gets 403 `passphrase_required`. Wrong tokens are limited: after 10 in a minute, from anywhere,
  further wrong ones get 429 `rate_limited`. The right token and a request without a token are not limited.
- Sealish records a nonce only after the token was right.
- The token key `HKDF(p, "api-token")` is made with HKDF-SHA256 and salt `ssmp/v1` in both modes.
- The token proves the request only. The answers to these three requests carry no signature and no MAC: the
  keys of `pq-keys` are checked against the fingerprint, the answer of `pair` opens only with the secrets of that
  pairing, and nothing proves what `health` says before pairing.
- Without a passphrase these three requests need no token, and anyone who reaches the port can send them.

It encrypts nothing that is stored: KEKs, DEKs, messages and files do not depend on it. A paired app keeps
neither the passphrase, `p` nor the salt; it keeps its device secret and its request key, and signs `health`
instead (no token; the answer is signed too).

**Set it** with `hermes sealish setup` or `hermes sealish passphrase`. Sealish keeps only a random 16-byte salt and
`p = Argon2id(passphrase, salt)`, over the UTF-8 of the passphrase's NFKC form without surrounding spaces:

| Argon2id (RFC 9106) | Value |
|---|---|
| Version | 0x13 |
| Memory | 65536 KiB (64 MiB) |
| Passes | 3 |
| Lanes | 1 |
| Output | 32 bytes |
| Secret, associated data | none |

The costs are the protocol's: they are the same in both modes, they are not sent, and no setting changes them,
so nobody can lower them. A salt of another length than 16 bytes is refused. Argon2id needs its memory for
every guess, which makes guessing on graphics cards expensive. The QR carries the salt (flag bit 1); the app asks
for the passphrase and derives `p`. Neither the passphrase nor `p` is sent. A token does not reveal the
passphrase, and guessing the passphrase from one also needs the salt, which is only in the QR and, sealed, in the
refusal of a [passphrase change](#a-passphrase-change).

- The salt is the same in every QR until the passphrase is changed.
- With the salt and one token, guesses of the passphrase are tested without Sealish: the token's string is not
  secret. Each guess costs one Argon2id with the costs above.

### A passphrase change

The passphrase is changed, set or removed on the server (`hermes sealish passphrase`): a new salt and a new `p`
(none after a removal). Every device's request key is another one from that moment, because the current `p` is in
it. No device pairs again: its device secret stays.

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant A as App
    participant I as Sealish
    U->>I: new passphrase
    Note over I: new salt, new p
    A->>I: any signed request, MAC under the earlier r
    I->>A: 401 passphrase_changed, salt: box(new salt)
    Note over A: opens the box with d<br/>asks for the new passphrase
    U->>A: new passphrase
    Note over A: p = Argon2id(passphrase, salt)<br/>r = HKDF(d‖p‖device_id, "request-key")<br/>forgets the salt and p
    A->>I: the request again, MAC under the new r
    I->>A: signed response
```

- The refusal is 401 `passphrase_changed`, not [signed](#refusals), with `salt` next to `error`: the new salt
  sealed with AES-256-GCM under `HKDF(d, "salt")`, AAD `ssmp/v1|salt|<device_id>` (`HKDF384` and `ssmp/v2` in
  post-quantum mode). Only that device opens it, so a refusal that someone made up carries no salt the app accepts.
- An empty salt in the box means Sealish has no passphrase: the app asks nothing and uses an empty `p`.
- An app that typed a wrong passphrase gets the same refusal again and asks again.
- `r` is made from `d` and the current `p` only, not from an earlier `r`: an app that missed several changes
  needs the last salt and the last passphrase, in one step.
- Sealish gives the salt only to a device that is **behind**: one that has not paired with, or made a valid
  request under, the current passphrase. A device that is up to date gets 401 `bad_mac` without a salt. With a
  device secret and a request key, which a stolen phone holds, the salt would allow testing guesses of the
  passphrase without Sealish.
- A revoked device that is behind gets 401 `unauthorized` without a salt.
- Wrong MACs are limited for each device: after 10 in a minute, further wrong ones get 429 `rate_limited`. The
  right MAC is never limited. So a device that is behind tests at most 10 guesses a minute through Sealish.
- A passphrase change changes no KEK and nothing that is stored.
- A passphrase change keeps a device out only while the new passphrase is not typed on it: every device that
  is not revoked is given the new salt, and tests 10 guesses a minute. A lost phone is
  [revoked](revoke-rotate-relock.md#2-which-one-when) before the passphrase is changed.
- The sealed salt is bound to the device, not to a request or a time: the same box is a valid `salt` for every
  request of that device.
- The app replaces its request key when the passphrase is typed, before an answer proves the new one. A device
  that is up to date and holds a wrong request key gets `bad_mac`, without a salt, and pairs again.

## 5. Key delivery

KEKs reach an app only locked to its agreement key (ECIES). For each delivery Sealish creates a one-time key pair
`x`, computes `wrap = HKDF(ECDH(x, agreement public key), "kek")` and seals every KEK with `wrap`. The result is
`{current, epk: x's public key, keys:[{id, key}]}`; the app computes the same `wrap` inside its key store.
This happens in the pairing response and in `GET /v1/keys` ([key rotation](#7-key-rotation)).

In P-256 mode `wrap` is made from the agreement key alone: the passphrase key, the device secret and the request
key are not in it. In [post-quantum mode](#key-delivery-in-post-quantum-mode) a key from the device secret is in
it. The answer that carries a delivery is signed and has the MAC, as every answer. A delivery inside a pairing
answer is also inside that answer's box, whose key has `p` in it.

### One key set

SSMP has two kinds of server: one with one set of KEKs, and one with a set per profile. Sealish has one key set.

| | Sealish |
|---|---|
| KEKs | One set, used by every [profile](api.md#1-basics) |
| Content of the pairing answer's box | `device_id` and a key delivery |
| Request for a key delivery | `GET /v1/keys`; there is no `GET /v1/p/{p}/keys` |
| `kek` in a `sync` answer, the `keys` event, 409 `old_key` | Sealish's current KEK |
| A [rotation](#7-key-rotation) or relock | For every profile at once |

An app learns the kind from the pairing answer: a box with `keys` is from a server with one key set. It keeps
the kind with the pairing.

### Key delivery in post-quantum mode

For a device paired in [post-quantum mode](#the-two-modes), Sealish also encapsulates to the device's ML-KEM key
(a new ciphertext per delivery) and uses both secrets and the device's
[delivery key](#keys-from-the-device-secret) `dk`:
`wrap = HKDF384(ECDH(x, agreement public key) ‖ ML-KEM secret ‖ dk, "kek")`, with AAD
`ssmp/v2|kek|<kek_id>|<device_id>` for each KEK. The result is
`{current, epk, pq: {ct: the ML-KEM ciphertext}, keys:[{id, key}]}`. Such a device never receives the P-256
form.

```mermaid
sequenceDiagram
    autonumber
    participant A as App
    participant I as Sealish
    A->>I: GET /v1/keys (signed, with the MAC)
    Note over I: one-time key x, (ML-KEM secret, ct) = encapsulate(device ML-KEM key)<br/>dk = HKDF384(d, "kek-delivery")<br/>wrap = HKDF384(ECDH(x, agreement key) ‖ ML-KEM secret ‖ dk, "kek")<br/>seal every KEK with wrap, overwrite dk
    I->>A: {current, epk: x public, pq: {ct}, keys: [{id, key}]}
    Note over A: the same wrap from its two agreement keys and its d<br/>unlock the KEKs
```

- The lock does not rest on public-key algorithms alone. Whoever records a delivery and breaks both key
  agreements still needs the device secret, which is never sent: it takes the recorded pairing, the
  passphrase and its salt to compute it ([passphrase](#passphrase)).
- A delivery opens only for the device it was made for: another device has another device secret, also with
  the same agreement keys.
- A delivery inside a pairing answer uses the device secret of that same pairing. Both sides make the device
  secret from the secrets of the pairing first, and the app opens the delivery after it.
- `GET /v1/keys` uses the device secret that Sealish stored at pairing.

## 6. Signed requests and responses

The app signs every request after pairing with its signing key (ECDSA P-256 with SHA-256, DER signature,
base64url) and adds five headers:

| Header | Value |
|---|---|
| `X-SSMP-Device` | the `device_id` from pairing |
| `X-SSMP-Time` | Unix time in seconds |
| `X-SSMP-Nonce` | 16 random bytes, base64url, never reused. Sealish accepts 16-64 characters of `[A-Za-z0-9_-]` and nothing else |
| `X-SSMP-Signature` | signature of `ssmp/v1\|req\|<METHOD>\|<path?query as sent>\|<time>\|<nonce>\|<body hash>` |
| `X-SSMP-Mac` | [MAC](#the-request-mac) of the same string under the request key, base64url |

The response to a request with a valid signature carries `X-SSMP-Signature`: Sealish's pairing key signs
`ssmp/v1|resp|<request nonce>|<HTTP status>|<body hash>`. The body hash is the base64url SHA-256 of the body
(of the empty body for none). The app checks it with `k` from the QR and treats a response without it as a
network error, so a response cannot be forged or changed, and it belongs to one nonce. Messages from Hermes reach
the app inside these signed responses.

The request and response strings above are those of [P-256 mode](#the-two-modes).

`health` (without the device headers), `pq-keys` and `pair` are not signed.

- `X-SSMP-Protocol` ([protocol version](api.md#1-basics)) is not part of the signed string.
- Sealish keeps a used nonce for 10 minutes, twice the time it accepts a request in. It keeps them in its
  database (`deployment.db`), so a request is not accepted a second time after a restart.

### The request MAC

The MAC is an HMAC of the same string that the signature covers. It adds no field: the method, the path, the
time, the nonce and the body hash are already in that string. Only the key is new: the request key
`r = HKDF(d‖p‖device_id, "request-key")` (`HKDF384` in post-quantum mode), made from the device secret `d` of the
[pairing](#4-pairing), the current passphrase key `p` (empty without a [passphrase](#passphrase)) and the UTF-8 of
the device id. Neither `d` nor `r` is ever sent. A hash of the string without a key would protect nothing, since anyone can compute it.

| | Value |
|---|---|
| Request | `X-SSMP-Mac: base64url(HMAC(r, request string))` |
| Response | `X-SSMP-Mac: base64url(HMAC(r, response string))`, on every signed response |
| HMAC | HMAC-SHA256 in P-256 mode, HMAC-SHA384 in post-quantum mode, over the string of that mode |

- The MAC differs for every request, because the time and the nonce are in the string.
- Sealish checks the MAC before the signatures: 401 `mac_required` without it, 401 `bad_mac` for a wrong one
  (401 `passphrase_changed` when the device is behind [a passphrase change](#a-passphrase-change)),
  401 `unauthorized` for a device without a device secret (it pairs again). None of them is [signed](#refusals).
- The app accepts a response only with a valid MAC and valid signatures.
- Someone who breaks every signature algorithm still cannot compute the MAC without `r`. With a
  [passphrase](#passphrase), its key is in `d` and in `r`, so this also holds when the key agreement of a
  recorded pairing is broken, as long as the passphrase is not known.
- `r` differs per device, because the one-time keys of its pairing are in `d`: someone who knows the passphrase
  cannot compute any device's `r`, and a lost phone holds its own `d` and `r` only, not the passphrase and not
  another device's.
- Sealish keeps `d` encrypted with its master key and makes `r` for each request; `r` is not stored. A revoked
  device's `d` stays, so its refusal can be checked.

### Refusals

Sealish signs a refusal (and adds its MAC) only when the request's own MAC and signature were valid. Otherwise anyone could ask for a signed
refusal with a nonce of their choice and hand it to a phone as the response to the phone's request.

| Refusal | When | Signed |
|---|---|---|
| 401 `unauthorized` | the device is revoked; `error.device` is its id | yes |
| 401 `replayed` | the nonce was seen before | yes |
| 401 `bad_time` | clock more than 5 minutes off; the response adds `server_time` | yes |
| 426 `app_outdated`, `server_outdated`, `bad_protocol` | protocol not served, request signature valid | yes |
| 401 `unauthorized` | signature headers missing, or unknown device | no |
| 401 `bad_signature`, `pq_signature_required` | the signature does not match, or one is missing | no |
| 401 `mac_required`, `bad_mac` | the [MAC](#the-request-mac) is missing, or does not match | no |
| 401 `passphrase_changed` | the MAC does not match and the device is behind [a passphrase change](#a-passphrase-change); the response adds `salt` | no |
| 429 `rate_limited` | more than 10 wrong MACs of the device in a minute | no |
| 413 `too_big` | refused before the body is read, so before the signature check | no |
| 426 | protocol not served, request signature not valid | no |

The order of the checks in Sealish. A refusal before the step marked "valid" is not signed; one after it is
signed and has the MAC.

```mermaid
flowchart TD
    A[Request] --> C{pq-keys, pair, or health<br/>without X-SSMP-Device?}
    C -->|yes| N{Protocol served?<br/>health: not checked}
    N -->|no| N1[426]
    N -->|yes| P{Passphrase set?}
    P -->|no| T4
    P -->|yes| T{Token sent?}
    T -->|no| T1[403 passphrase_required]
    T -->|yes| S{Body within the size limit?}
    S -->|no| S1[413 too_big]
    S -->|yes| R{Token right?}
    R -->|no| R1[403 passphrase_required<br/>429 after 10 wrong in a minute]
    R -->|yes| T2{Time within 5 min,<br/>nonce new?}
    T2 -->|no| T3[401 bad_time, replayed]
    T2 -->|yes| T4[The request runs;<br/>the answer is not signed]
    C -->|no| D{Headers complete,<br/>device known?}
    D -->|no| D1[401 unauthorized]
    D -->|yes| B{Body within the size limit?}
    B -->|no| B1[413 too_big]
    B -->|yes| M{ML-DSA signature and MAC sent,<br/>device secret kept?}
    M -->|no| M1[401 pq_signature_required,<br/>mac_required, unauthorized]
    M -->|yes| E{MAC right?}
    E -->|no| F{10 wrong MACs<br/>this minute?}
    F -->|yes| F1[429 rate_limited]
    F -->|no| G{Device up to date<br/>with the passphrase?}
    G -->|yes| G1[401 bad_mac]
    G -->|no, revoked| G2[401 unauthorized]
    G -->|no| G3[401 passphrase_changed<br/>with the sealed salt]
    E -->|yes| H{Signatures right?}
    H -->|no| H1[401 bad_signature]
    H -->|yes: valid| K{Protocol served?<br/>health: not checked}
    K -->|no| K1[426, signed]
    K -->|yes| I{Revoked?}
    I -->|yes| I1[401 unauthorized, signed]
    I -->|no| J{Time within 5 min,<br/>nonce new?}
    J -->|no| J1[401 bad_time, replayed, signed]
    J -->|yes| L[The request runs;<br/>the answer is signed]
```

A request with the device headers whose protocol is not served gets 426, not signed, in place of each 401 and
429 before the step marked "valid".

What the app does:

- **Revoked** only for a signed `unauthorized` whose `error.device` is its own device id. It then deletes its
  cached chats and files of that Hermes and stops asking until it is paired again.
- `bad_time`: it corrects its clock with `server_time` and retries once.
- `passphrase_changed` whose `salt` opens with its device secret: it asks for the new passphrase, makes the
  request key again and repeats the request ([a passphrase change](#a-passphrase-change)). A `salt` that does
  not open is treated like every other unsigned response.
- Every other refusal, and every unsigned response: shown as a problem and retried later. Nothing is deleted.

```mermaid
sequenceDiagram
    autonumber
    participant A as App
    participant I as Sealish
    Note over A: time, new nonce<br/>signature by the signing key, MAC with r
    A->>I: request + X-SSMP-Device, -Time, -Nonce, -Signature, -Mac
    Note over I: check the MAC with r, the signature with the stored public key<br/>time ±5 min, nonce not seen, device not revoked
    I->>A: response + X-SSMP-Signature (pairing key) + X-SSMP-Mac (r)
    Note over A: check the response with k and r
```

### Signatures in post-quantum mode

A device paired in [post-quantum mode](#the-two-modes) signs twice, and so does Sealish when it answers that device:

| | P-256 mode | Post-quantum mode |
|---|---|---|
| Request string | `ssmp/v1\|req\|<METHOD>\|<path?query>\|<time>\|<nonce>\|<body hash>` | `ssmp/v2\|req\|…` with the same fields |
| Response string | `ssmp/v1\|resp\|<request nonce>\|<HTTP status>\|<body hash>` | `ssmp/v2\|resp\|…` with the same fields |
| Body hash | base64url SHA-256 | base64url SHA-384 |
| `X-SSMP-Signature` | ECDSA P-256 | ECDSA P-256, over the `ssmp/v2` string |
| `X-SSMP-Signature-PQ` | absent | ML-DSA-87 (no context string), base64url, over the same string |
| `X-SSMP-Mac` | HMAC-SHA256 with `r`, over the `ssmp/v1` string | HMAC-SHA384 with `r`, over the `ssmp/v2` string |

- Sealish checks both request signatures. A missing `X-SSMP-Signature-PQ` gets 401 `pq_signature_required`, a
  wrong one `bad_signature` (both [not signed](#refusals)).
- The app checks both response signatures, the ML-DSA one with the key it verified against the QR fingerprint,
  and accepts no response with only one.
- Sealish chooses by the device's stored mode, never by what a request carries.

```mermaid
sequenceDiagram
    autonumber
    participant A as App
    participant I as Sealish
    Note over A: time, new nonce, ssmp/v2 string with a SHA-384 body hash<br/>two signatures: ECDSA and ML-DSA-87, and the MAC with r
    A->>I: request + X-SSMP-Device, -Time, -Nonce, -Signature, -Signature-PQ, -Mac
    Note over I: check the MAC and both signatures<br/>time ±5 min, nonce not seen, device not revoked
    I->>A: response + X-SSMP-Signature (pairing key) + X-SSMP-Signature-PQ (ML-DSA key) + X-SSMP-Mac (r)
    Note over A: check all three
```

## 7. Key rotation

A rotation starts a new KEK. It is started on the Hermes machine (`hermes sealish rotate-keys`); a revoke starts
none. The operations, and the optional relock of the stored items, are in
[Revoke, rotate, relock](revoke-rotate-relock.md). What an app sees:

| Step | What happens |
|---|---|
| 1. New KEK | New messages and titles use it. Stored items keep the KEK they have |
| 2. Apps follow | Every `sync` response names the current KEK id (`kek`), and one `keys` event is sent. An app that sees an unknown KEK id calls `GET /v1/keys` and gets every KEK that is handed out ([key delivery](#5-key-delivery)) |
| 3. Old KEK refused | A new message or title sealed with a KEK that is not the current one gets 409 `old_key`; the app fetches the keys and sends it again |
| 4. After a relock | Stored items arrive sealed with the new KEK, and the older KEKs are no longer handed out. The app keeps the ones it has for its own cache |

```mermaid
sequenceDiagram
    autonumber
    participant A as App
    participant I as Sealish
    Note over I: Rotate: create a new KEK
    I->>A: Sync: "kek", event "keys" and new envelopes name the new KEK id
    Note over A: This KEK id is unknown
    A->>I: GET /v1/keys (signed)
    Note over I: Lock every KEK that is handed out to this device's agreement key
    I->>A: {current, epk, keys: [{id, key}]}
    Note over A: Unlock the KEKs, then open the items
```

The diagram shows P-256 mode. In post-quantum mode the request and the response carry both signatures, and the
KEKs are also locked to the device's ML-KEM key (`pq: {ct}`) and to a key from its device secret
([key delivery](#key-delivery-in-post-quantum-mode)).

## 8. Devices

- Any number of apps can be paired with one Sealish. Each pairs with its own QR and gets its own `device_id`,
  agreement key and signing key (in post-quantum mode also its ML-KEM and ML-DSA keys).
- Devices of [both modes](#the-two-modes) can be paired with one Sealish at once and read the same conversations.
  `hermes sealish devices` shows each device's mode.
- All paired apps receive the same KEKs, so each can read every conversation; a newly paired app can fetch any
  of the history ([starting on a new device](api.md#4-sync)).
- One pairing covers every profile Sealish serves, unless the owner
  [assigns the device some profiles only](setup.md#31-profiles-of-a-phone). The assignment is made on the Hermes
  machine; no request reads or changes it. The device's id and its state (paired or revoked) stay as they are.
- `hermes sealish devices` lists them, each with [the type it gave](#the-devices-type) and the profiles it is
  assigned; `hermes sealish revoke <id>` locks one out at once and changes no key
  ([revoke, rotate, relock](revoke-rotate-relock.md)). A `sync` of that device that is waiting at that moment
  ends within seconds with the [refusal](#refusals).
- An app that pairs again becomes a new device next to its old entry. It then revokes the old entry itself with
  `DELETE /v1/device`, signed with the old keys, before it deletes them. Only that entry is revoked, as with
  every revoke: no key changes and nothing stored changes. The request can name no other device. When Sealish cannot be reached at that moment, the old entry stays until it
  is revoked on the Hermes machine.
- An app that forgets a Hermes ("Forget this Hermes") revokes its entry the same way before it deletes its keys.

[← Docs index](../index.md)
