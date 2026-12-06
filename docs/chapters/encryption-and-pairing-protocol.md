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

- Every request travels over HTTPS; Izmir accepts TLS 1.3 only. Izmir's certificate is self-signed; apps trust exactly the one whose SHA-256
  is in the pairing QR (pinning), with no certificate authority or host name check. On the
  [HTTPS proxy route](setup.md#2-setup), flagged in the QR, HTTPS ends at the proxy and apps
  check its certificate against public certificate authorities and the host name instead (the proxy's settings
  decide the TLS version towards the app).
- Inside HTTPS, message bodies, conversation titles and files are encrypted a second time, end to end, between
  the app and Izmir ([section 3](#3-encryption)).
- Every request after pairing is signed by a key held in the phone's hardware, and every response by Izmir
  ([section 6](#6-signed-requests-and-responses)). No secret travels with a request.
- Optionally, pairing also needs a passphrase that the user types in the app; it is mixed into the pairing keys
  and never sent ([passphrase](#passphrase)).
- The requests themselves are listed in the [API](api.md).

### The two modes

A device pairs in one of two modes and keeps that mode until it pairs again. Izmir offers post-quantum mode in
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
| Version string in AADs and signed strings | `izmir/v1` | `izmir/v2` |
| Extra wire fields | none | `pq` objects and the `X-Izmir-Signature-PQ` header |

Post-quantum mode is a hybrid: it adds ML-KEM-1024 (FIPS 203) and ML-DSA-87 (FIPS 204) to the P-256 steps and
removes none of them, so an attacker has to break both families. Each section below describes P-256 mode first
and then, under a heading that names post-quantum mode, only what that mode adds or changes.

Rules that hold across the modes:

- A P-256 pairing is refused unless the setup setting
  [allows ECC-only phones](setup.md#ecc-only-phones). A device paired in P-256 mode before keeps working until it
  is revoked. `hermes izmir devices` and the app's Settings show each device's mode; `pair`, `devices` and
  `status` name the P-256 devices in a warning.
- A device paired in post-quantum mode is never accepted or served in P-256 mode.
- A device paired in P-256 mode stays in it until it pairs again.
- A Hermes whose Python cannot do ML-KEM or ML-DSA (its `cryptography` needs OpenSSL 3.5 or newer) has P-256
  mode only: the QR has no fingerprint, and no phone can pair unless the setup setting allows ECC-only phones.
  `hermes izmir status`, `pair` and the log say why.

## 2. Keys

All encryption is AES-256-GCM. In [P-256 mode](#the-two-modes) all public-key operations use the P-256 elliptic
curve (ECDH for key agreement, ECDSA with SHA-256 for signatures), and HKDF is HKDF-SHA256 with salt `izmir/v1`
and a 32-byte output. These keys exist in both modes. "Held by Izmir" means a file in Izmir's data folder
(`plugin-data/izmir`) on the machine that runs Hermes; "held by the app" means on the phone.

| Key | Type | Held by | Purpose |
|---|---|---|---|
| **Pairing key** | P-256 key pair, long-term | Izmir (`server_key.pem`); its **public** half is `k` in the QR | Authenticates Izmir during pairing; signs every response |
| **Agreement key** | P-256 key pair, long-term, one per app | The app's hardware key store (e.g. the Android Keystore); Izmir keeps the **public** half | Receives KEKs |
| **Signing key** | P-256 key pair, long-term, one per app | The app's hardware key store; Izmir keeps the **public** half | Signs every request |
| **KEK** (key encryption key) | 256-bit random key | Izmir (sealed with the master key) and every paired app | Wraps DEKs. The newest is used for new items; an older one is retired once nothing is locked with it: kept by Izmir, no longer handed out ([rotation](#7-key-rotation)); each has a 16-hex-character id |
| **DEK** (data encryption key) | 256-bit random key, one per message or title | Inside each envelope, wrapped with a KEK | Encrypts one message body or title |
| **File key** | 256-bit random key, one per file | Inside the encrypted message that announces the file | Encrypts one file |
| **Master key** | 256-bit random key | Izmir only (`master.key`); it is never sent anywhere | Seals the KEKs stored in `deployment.db` |
| **One-time keys** `e`, `s`, `x` | P-256 key pairs, used once | `e`: the app; `s`, `x`: Izmir. The private half is discarded after one use; the **public** half travels as `epk` | Pairing (`e`, `s`) and KEK delivery (`x`) |

The private halves of the agreement and signing keys never leave the app's hardware.
[Post-quantum mode](#keys-in-post-quantum-mode) adds an ML-KEM and an ML-DSA key next to the pairing, agreement
and signing keys; the other keys are the same in both modes.

### Keys in post-quantum mode

[Post-quantum mode](#the-two-modes) keeps every key above and adds the keys below. Its HKDF is HKDF-SHA384 with
salt `izmir/v2` and a 32-byte output. ML-KEM is a key encapsulation mechanism: **encapsulating** to a public key
gives a 32-byte secret and a ciphertext, and only the private key gets the same secret back from the ciphertext
(**decapsulating**).

Each added key is used together with a P-256 key from the table above (column "Used together with"), never
instead of it.

| Key | Type | Used together with | Held by | Purpose |
|---|---|---|---|---|
| **Izmir's ML-KEM key** | ML-KEM-1024 key pair, long-term | Pairing key | Izmir (`server_mlkem.key`); public half from `GET /v1/pq-keys` | Second secret of the pairing request |
| **Izmir's ML-DSA key** | ML-DSA-87 key pair, long-term | Pairing key | Izmir (`server_mldsa.key`); public half from `GET /v1/pq-keys` | Second signature on every response to a post-quantum device |
| **Device ML-KEM key** | ML-KEM-1024 key pair, long-term, one per app | Agreement key | iOS: Secure Enclave. Android: software key, stored encrypted by a hardware-held AES key (Android has no ML-KEM). Izmir keeps the **public** half | Second secret of every KEK delivery |
| **Device ML-DSA key** | ML-DSA-87 key pair, long-term, one per app | Signing key | iOS: Secure Enclave. Android: the Keystore where its hardware supports ML-DSA, otherwise stored like the ML-KEM key. Izmir keeps the **public** half | Second signature on every request |
| **One-time ML-KEM key** `m` | ML-KEM-1024 key pair, used once | One-time keys `e` and `s` | The app; the public half travels as `pq.epk` | Second secret of the pairing response |

Public key sizes: ML-KEM-1024 1568 bytes (ciphertext 1568 bytes), ML-DSA-87 2592 bytes (signature 4627 bytes).
The QR carries a 48-byte **fingerprint** of Izmir's two keys instead of the keys:
`SHA-384(ML-KEM public key ‖ ML-DSA public key)`.

The diagram shows what each key does. The keys marked "post-quantum mode" are used together with the P-256 key
next to them, never instead of it.

```mermaid
flowchart LR
    M["Master key<br/>(Izmir only)"] -- "seals at rest" --> K["KEKs"]
    A["Agreement key, P-256<br/>(app hardware)"] -- "receives" --> K
    AK["Device ML-KEM key<br/>(post-quantum mode)"] -- "receives, together with<br/>the agreement key" --> K
    K -- "wraps" --> E["DEK / file key<br/>(one per item)"]
    E -- "encrypts" --> C["Message body, title, file"]
    S["Signing key, P-256<br/>(app hardware)"] -- "signs" --> Q["Every request"]
    SD["Device ML-DSA key<br/>(post-quantum mode)"] -- "also signs" --> Q
    P["Pairing key, P-256<br/>(Izmir)"] -- "signs" --> R["Every response"]
    PD["Izmir's ML-DSA key<br/>(post-quantum mode)"] -- "also signs" --> R
```

## 3. Encryption

Every encryption is **AES-256-GCM** with a 12-byte random IV and a 16-byte tag. A sealed blob is
`IV | ciphertext | tag`, sent as base64url without padding. Every blob has an **AAD** (associated data) that binds
it to its place. The AAD is never sent; both sides rebuild it. `izmir/v1` names the protocol and its version.
Messages, titles and files are encrypted the same way in [both modes](#the-two-modes), with the `izmir/v1` AADs
below, so devices of both modes read the same stored content. Only the last row has a post-quantum form
([key delivery](#key-delivery-in-post-quantum-mode)).

| Blob | Key | AAD |
|---|---|---|
| Message body | DEK | `izmir/v1\|msg\|<conversation_id>\|<message_id>\|<sender>\|<type>\|<kek_id>` |
| DEK of a message | KEK | `izmir/v1\|dek\|<message_id>\|<kek_id>` |
| Title | DEK | `izmir/v1\|title\|<conversation_id>\|<kek_id>` |
| DEK of a title | KEK | `izmir/v1\|dek\|title:<conversation_id>\|<kek_id>` |
| File chunk *i* | file key | `izmir/v1\|file\|<file_id>\|<i>\|<1 if last else 0>` |
| KEK for one app | KEK wrap key ([section 5](#5-key-delivery)) | `izmir/v1\|kek\|<kek_id>\|<device_id>` |

**Envelope** (message bodies and titles): `{"v":1, "kek":"<kek_id>", "dek":"<sealed DEK>", "ct":"<sealed body>"}`.
A message body is compact JSON ([API](api.md#3-messages)); a title is UTF-8 text.

**Files** are split into 64 KiB plaintext chunks, each sealed with the file's own key; the encrypted file is the
chunks one after another (an empty file is one empty chunk). The chunk number and the last-chunk flag in the AAD
detect reordered, missing or appended chunks. The file key travels only inside the encrypted message body that
announces the file.

**Stored as sent.** Izmir keeps every message, title and file in the sealed form above and hands that same
blob to every device. A sync that returns many messages therefore needs no encryption work, and a new device
only needs the KEKs ([key delivery](#5-key-delivery)). Only a [key rotation](#7-key-rotation) seals stored items
again. This is the reason for encrypted storage; it does not protect against someone who holds the whole
machine ([Security](security.md#1-why-end-to-end-encryption)).

`sender` is `user` or `agent`; with it in the AAD, a reply sent back as the user's own message does not decrypt.
Shared test vectors for app implementations: `tests/vectors.json` (built by `tests/vectors.py`). Its `refused` section lists inputs every implementation must refuse (changed, cut or mixed-up blobs, envelopes, files and pairing texts), and `file_sizes` lists files at the sizes where the chunk count changes.

One test creates every kind of content (text of both sides, files, cards, statistics, a title) and checks that none of it is readable in Izmir's stored data or in any answer, that no key is stored in the clear, and that each sealed body opens only as its own message. Plain by design: ids, sender, type, status, times, profile and device names, and the value of a tapped card button. A received file is handed to Hermes decrypted, so Hermes's own media cache holds it readable ([Security](security.md)).

## 4. Pairing

Pairing introduces one app to one Izmir: the app learns Izmir's pairing key and certificate, Izmir learns the
app's public keys, and the app receives its `device_id` and the KEKs. One QR serves both
[modes](#the-two-modes): Izmir does not know the phone when it shows the QR.

### Capabilities

A **capability** is the name of an algorithm an app can use: `ml-kem-1024`, `ml-dsa-87`. The app works its list
out from its system version and its libraries and sends it as `caps` inside the sealed pairing request.

| The app | Mode |
|---|---|
| lists both capabilities, and the QR carries the fingerprint | post-quantum |
| lists none, or sends no list (an older app version) | Refused with 403 `pq_required`; P-256 when the setup setting [allows ECC-only phones](setup.md#ecc-only-phones) |
| lists both, but sends a P-256 request to an Izmir that has the algorithms | refused: 403 `pq_expected` (its code lost the fingerprint on the way) |

Nobody on the path can remove or change the list to push a capable phone down to P-256: it is inside the
sealed box, and a post-quantum answer is bound to it through its AAD.

### The pairing QR

`hermes izmir pair` prints a QR and, under it, the same content as text (`izmir1.…`). An app scans the QR or the
text is pasted into it. The content is `izmir1.` + base64url of these bytes:

| Bytes | Content |
|---|---|
| 1 | length *n* of the address (the only field whose size varies) |
| *n* | `a`: address for apps (`host:port`, UTF-8; empty = the app asks) |
| 9 | `c`: one-time code `XXXX-XXXX` (5 minutes, single use; a new code ends the earlier ones) |
| 33 | `k`: Izmir's pairing **public** key, in compressed form |
| 32 | `t`: SHA-256 of Izmir's TLS certificate (DER), which the app pins |
| 0 or 1 | `f`: flags, present only when not 0. Bit 0: HTTPS proxy route; check the certificate against public CAs and the host of `a` instead of pinning `t`. Bit 1: pairing needs the passphrase. Bit 2: the fingerprint of Izmir's post-quantum keys follows. Any other bit: refuse the QR (it comes from a newer Izmir) |
| 0 or 16 | salt of the passphrase, present only with bit 1 |
| 0 or 48 | fingerprint of Izmir's post-quantum keys ([keys](#keys-in-post-quantum-mode)), present only with bit 2 |

Every QR carries all three: the P-256 pairing key itself, the certificate hash and the fingerprint. A capable
phone uses all three; another phone uses the first two and ignores the third. An app build from before bit 2
refuses the QR and asks for an update. A Hermes without the algorithms prints the QR without bit
2 and the fingerprint.

### Names used in pairing

| Name | What it is |
|---|---|
| `k` | Izmir's pairing public key (from the QR); its private half stays with Izmir |
| `e` | the app's one-time key pair; its private half stays in the app and is discarded after pairing |
| `s` | Izmir's one-time key pair; its private half is discarded after the response |
| `epk` | a one-time **public** key on the wire: `e`'s in the request, `s`'s in the response |
| `es`, `ee` | shared secrets: `es = ECDH(e, k)`, `ee = ECDH(e, s)`; computed by both sides, never sent |
| `p` | the passphrase key ([passphrase](#passphrase)); empty when Izmir has no passphrase |
| `device_id` | Izmir's random id for this app; each paired app has its own |
| box | one AES-256-GCM sealed blob (`IV \| ciphertext \| tag`, base64url) |

### Steps in P-256 mode

0. **On the Hermes machine**: `hermes izmir pair` creates a one-time code and prints the QR and the text.
1. **The app** reads the QR (or the pasted text). It creates its agreement key and signing key in its hardware
   key store, and a one-time key pair `e`. It computes `es = ECDH(e, k)` and sends `POST /v1/pair` over HTTPS
   pinned to `t`:
   - `epk`: `e`'s public key (uncompressed, base64url);
   - `box`: `{code, device_name, agree_key, sign_key}` (the two public keys, uncompressed, base64url), sealed
     with `HKDF(es‖p, "pair-req")` and AAD `izmir/v1|pair|req|<epk>`. An app that knows
     [capabilities](#capabilities) adds `caps` when its list is not empty.
2. **Izmir** computes the same `es` from its pairing private key and `epk`, opens the box and redeems the code
   (an unknown, used or expired code is refused). It creates a new `device_id`, stores the two public keys under
   it, creates a one-time key pair `s`, computes `ee = ECDH(s, epk)` and responds:
   - `epk`: `s`'s public key;
   - `box`: `{device_id, current, epk, keys}` (every KEK, locked to the agreement key as in
     [key delivery](#5-key-delivery)), sealed with `HKDF(es‖ee‖p, "pair-resp")` and AAD
     `izmir/v1|pair|resp|<app epk>|<Izmir epk>`.
3. **The app** computes `ee`, opens the box, unlocks the KEKs with its agreement key and discards `e`.

Only the holder of the QR can build a request Izmir accepts, because only the QR carries the one-time code
(and, with a passphrase, the salt); `k` alone is not a secret. Only the Izmir named in the QR can read the
request. Without a passphrase, anyone who reaches the port can use up the
[pairing attempts](api.md#6-errors-and-limits) of a minute, which all phones share. Whoever also knows `k` (it
can be computed from a signed answer seen on the path) can send sealed requests with wrong codes: 5 of them end
the open code. A [passphrase](#passphrase) stops both for a caller without its token, not for someone who read
the token on the path.
`ee` uses two keys that are discarded after pairing, so a later leak of `server_key.pem` does not open recorded
pairings.

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant A as App
    participant I as Izmir
    U->>I: hermes izmir pair
    Note over I: new one-time code (5 min)
    I-->>A: QR or text: a (address), c (code), k (pairing public key), t (certificate hash), f (flags), salt
    Note over A: create agreement key and signing key in hardware<br/>one-time key pair e, es = ECDH(e, k)<br/>p from the typed passphrase (if flagged)
    A->>I: POST /v1/pair {epk: e public, box(code, name, agree_key, sign_key)}<br/>HTTPS pinned to t
    Note over I: es = ECDH(pairing private key, epk), open the box with p<br/>redeem the code, new device_id, store both public keys<br/>one-time key pair s, ee = ECDH(s, epk)
    I->>A: {epk: s public, box(device_id, current, epk, keys)}<br/>KEKs locked to the agreement key
    Note over A: ee = ECDH(e, s public), open the box<br/>unlock the KEKs in hardware, discard e
```

### Steps in post-quantum mode

The P-256 steps stay; these are added. More names: `ps` and `pe` are ML-KEM secrets, `m` is the app's one-time
ML-KEM key pair, `D(…)` is the base64url SHA-384 of the values (as sent) joined with `|`.

1. **The app** first downloads Izmir's two post-quantum public keys with `GET /v1/pq-keys` (unsigned), hashes
   them and compares the result with the fingerprint from the QR. If they differ it stops with a message and
   sends nothing else. The download needs no protection: the keys are public, and a replaced key fails this
   check.
2. **The app** also creates its ML-KEM and ML-DSA device keys and the one-time pair `m`, and encapsulates to
   Izmir's ML-KEM key: secret `ps`, ciphertext `ct`. The request becomes
   `{epk, box, pq: {ct, epk: m's public key}}`. The box also carries `kem_key` and `dsa_key` (the device's two
   post-quantum public keys) and `caps` (its [capability list](#capabilities)), and is sealed with `HKDF384(es‖ps‖p, "pair-req")` and AAD
   `izmir/v2|pair|req|<epk>|D(ct, pq.epk)`.
3. **Izmir** decapsulates `ct` to get `ps`, opens the box, stores the four public keys and marks the device as
   post-quantum. It encapsulates to `m`: secret `pe`, ciphertext `ct2`. The response becomes
   `{epk, box, pq: {ct: ct2}}`, sealed with `HKDF384(es‖ee‖ps‖pe‖p, "pair-resp")` and AAD
   `izmir/v2|pair|resp|<app epk>|<Izmir epk>|D(ct, pq.epk, ct2, caps joined with ",")`. The KEKs inside are locked to both of the
   device's agreement keys ([key delivery](#5-key-delivery)).
4. **The app** decapsulates `ct2` with `m` to get `pe`, opens the box, keeps Izmir's ML-DSA public key for
   checking responses, and discards `e` and `m`.

Reading the request needs Izmir's pairing key and its ML-KEM key; reading the response also needs the two
one-time keys. The mode is part of both AADs and of the salt, so a box of one mode does not open in the other.
Removing the `pq` part or changing the box makes the request unreadable (400 `bad_pairing`), and the app opens
only an answer made for the capability list it sent.

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant A as App
    participant I as Izmir
    U->>I: hermes izmir pair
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
```

Refusals of `POST /v1/pair` that concern the mode (the code is not used up):

| Answer | When |
|---|---|
| 403 `pq_expected` | A P-256 request whose box lists both capabilities, on an Izmir that has the algorithms |
| 403 `pq_unavailable` | A post-quantum request to an Izmir whose Python lacks the algorithms |
| 403 `pq_required` | A P-256 request while [ECC-only phones](setup.md#ecc-only-phones) are refused (the default). The message is a sentence for the user |
| 400 `bad_pairing` | A post-quantum request that does not list both capabilities, or any request changed on the path |

### Passphrase

The passphrase is optional and is used only at pairing. It protects two things:

| # | What it protects | How |
|---|---|---|
| 1 | The pairing boxes: a QR alone cannot pair | The passphrase key `p` is mixed into the keys that seal the pairing request and the pairing answer, in [either mode](#the-two-modes). A request sealed without `p` cannot be opened: `bad_passphrase`, counted like a wrong code |
| 2 | The unsigned requests `health`, `pq-keys` and `pair` | They need `X-Izmir-Token: base64url(HKDF(p, "api-token"))`. Without it Izmir answers 403 `passphrase_required` before a pairing attempt is counted, so a caller without the token can't use up pairing attempts or codes |

Limits of the token:

- It is the same for every request until the passphrase changes, and it travels inside HTTPS only. Whoever can
  read the connection ([an attacker who breaks elliptic-curve cryptography](security.md#26-an-attacker-who-can-break-elliptic-curve-cryptography),
  or a TLS-terminating proxy) sees it once and passes this check from then on. Row 1 still holds for them: they
  cannot open or make a pairing box without `p`.
- Wrong tokens are limited: after 10 in a minute, from anywhere, further wrong ones get 429 `rate_limited`. The
  right token and a request without a token are not limited.

It encrypts nothing that is stored and nothing after pairing: KEKs, DEKs, messages and files do not depend on it.
A paired app does not keep it; it signs `health` instead (no token; the answer is signed too). Changing or
removing the passphrase therefore affects only later pairings.

**Set it** with `hermes izmir setup` or `hermes izmir passphrase`. Izmir keeps only a random 16-byte salt and
`p = PBKDF2-HMAC-SHA256(passphrase, salt, 600000 rounds, 32 bytes)`, over the UTF-8 of the passphrase's NFKC form
without surrounding spaces. The QR carries the salt (flag bit 1); the app asks for the passphrase and derives `p`.
Neither the passphrase nor `p` is sent. The token does not reveal the passphrase, and guessing the passphrase from
it also needs the salt, which is only in the QR.

## 5. Key delivery

KEKs reach an app only locked to its agreement key (ECIES). For each delivery Izmir creates a one-time key pair
`x`, computes `wrap = HKDF(ECDH(x, agreement public key), "kek")` and seals every KEK with `wrap`. The result is
`{current, epk: x's public key, keys:[{id, key}]}`; the app computes the same `wrap` inside its hardware key store.
This happens in the pairing response and in `GET /v1/keys` ([key rotation](#7-key-rotation)).

### Key delivery in post-quantum mode

For a device paired in [post-quantum mode](#the-two-modes), Izmir also encapsulates to the device's ML-KEM key
(a new ciphertext per delivery) and uses both secrets:
`wrap = HKDF384(ECDH(x, agreement public key) ‖ ML-KEM secret, "kek")`, with AAD
`izmir/v2|kek|<kek_id>|<device_id>` for each KEK. The result is
`{current, epk, pq: {ct: the ML-KEM ciphertext}, keys:[{id, key}]}`. Such a device never receives the P-256
form.

## 6. Signed requests and responses

The app signs every request after pairing with its signing key (ECDSA P-256 with SHA-256, DER signature,
base64url) and adds four headers:

| Header | Value |
|---|---|
| `X-Izmir-Device` | the `device_id` from pairing |
| `X-Izmir-Time` | Unix time in seconds |
| `X-Izmir-Nonce` | 16 random bytes, base64url, never reused. Izmir accepts 16-64 characters of `[A-Za-z0-9_-]` and nothing else |
| `X-Izmir-Signature` | signature of `izmir/v1\|req\|<METHOD>\|<path?query as sent>\|<time>\|<nonce>\|<body hash>` |

The response to a request with a valid signature carries `X-Izmir-Signature`: Izmir's pairing key signs
`izmir/v1|resp|<request nonce>|<HTTP status>|<body hash>`. The body hash is the base64url SHA-256 of the body
(of the empty body for none). The app checks it with `k` from the QR and treats a response without it as a
network error, so a response cannot be forged or changed, and it belongs to one nonce. Messages from Hermes reach
the app inside these signed responses.

The request and response strings above are those of [P-256 mode](#the-two-modes).

`health` (without the device headers), `pq-keys` and `pair` are not signed.

### Refusals

Izmir signs a refusal only when the request's own signature was valid. Otherwise anyone could ask for a signed
refusal with a nonce of their choice and hand it to a phone as the response to the phone's request.

| Refusal | When | Signed |
|---|---|---|
| 401 `unauthorized` | the device is revoked; `error.device` is its id | yes |
| 401 `replayed` | the nonce was seen before | yes |
| 401 `bad_time` | clock more than 5 minutes off; the response adds `server_time` | yes |
| 426 `app_outdated`, `server_outdated`, `bad_protocol` | protocol not served, request signature valid | yes |
| 401 `unauthorized` | signature headers missing, or unknown device | no |
| 401 `bad_signature`, `pq_signature_required` | the signature does not match, or one is missing | no |
| 413 `too_big` | refused before the body is read, so before the signature check | no |
| 426 | protocol not served, request signature not valid | no |

What the app does:

- **Revoked** only for a signed `unauthorized` whose `error.device` is its own device id. It then deletes its
  cached chats and files of that Hermes and stops asking until it is paired again.
- `bad_time`: it corrects its clock with `server_time` and retries once.
- Every other refusal, and every unsigned response: shown as a problem and retried later. Nothing is deleted.

```mermaid
sequenceDiagram
    autonumber
    participant A as App
    participant I as Izmir
    Note over A: time, new nonce<br/>signature by the hardware signing key
    A->>I: request + X-Izmir-Device, -Time, -Nonce, -Signature
    Note over I: check the signature with the stored public key<br/>time ±5 min, nonce not seen, device not revoked
    I->>A: response + X-Izmir-Signature (pairing key)
    Note over A: check the response with k
```

### Signatures in post-quantum mode

A device paired in [post-quantum mode](#the-two-modes) signs twice, and so does Izmir when it answers that device:

| | P-256 mode | Post-quantum mode |
|---|---|---|
| Request string | `izmir/v1\|req\|<METHOD>\|<path?query>\|<time>\|<nonce>\|<body hash>` | `izmir/v2\|req\|…` with the same fields |
| Response string | `izmir/v1\|resp\|<request nonce>\|<HTTP status>\|<body hash>` | `izmir/v2\|resp\|…` with the same fields |
| Body hash | base64url SHA-256 | base64url SHA-384 |
| `X-Izmir-Signature` | ECDSA P-256 | ECDSA P-256, over the `izmir/v2` string |
| `X-Izmir-Signature-PQ` | absent | ML-DSA-87 (no context string), base64url, over the same string |

- Izmir checks both request signatures. A missing `X-Izmir-Signature-PQ` gets 401 `pq_signature_required`, a
  wrong one `bad_signature` (both [not signed](#refusals)).
- The app checks both response signatures, the ML-DSA one with the key it verified against the QR fingerprint,
  and accepts no response with only one.
- Izmir chooses by the device's stored mode, never by what a request carries.

```mermaid
sequenceDiagram
    autonumber
    participant A as App
    participant I as Izmir
    Note over A: time, new nonce, izmir/v2 string with a SHA-384 body hash<br/>two signatures: ECDSA and ML-DSA-87
    A->>I: request + X-Izmir-Device, -Time, -Nonce, -Signature, -Signature-PQ
    Note over I: check both signatures with the stored public keys<br/>time ±5 min, nonce not seen, device not revoked
    I->>A: response + X-Izmir-Signature (pairing key) + X-Izmir-Signature-PQ (ML-DSA key)
    Note over A: check both
```

## 7. Key rotation

A rotation starts a new KEK: `hermes izmir rotate-keys`, and automatically on `hermes izmir revoke`.

| Step | What happens |
|---|---|
| 1. Rotate | A new KEK is created; new messages and titles use it |
| 2. Re-lock | Every stored message, title and sync-log copy, in every profile, is opened and sealed again with the new KEK |
| 3. Retire | The old KEK is no longer handed out to devices. Izmir keeps it; no KEK is ever deleted |
| 4. Apps follow | Every `sync` response names the current KEK id (`kek`). An app that sees an unknown KEK id calls `GET /v1/keys` and gets the current KEK ([key delivery](#5-key-delivery)) |
| 5. Old KEK refused | A message or title sealed with a KEK that is not the current one gets 409 `old_key`; the app fetches the keys and sends it again. A revoked device also holds the old KEK, so nothing new is accepted under it |

```mermaid
sequenceDiagram
    autonumber
    participant A as App
    participant I as Izmir
    Note over I: Rotate: create a new KEK
    Note over I: Re-lock: seal every stored item again with the new KEK
    Note over I: Retire the old KEK: keep it, stop handing it out
    I->>A: Sync: "kek", event "keys" and envelopes name the new KEK id
    Note over A: This KEK id is unknown
    A->>I: GET /v1/keys (signed)
    Note over I: Lock the current KEK to this device's agreement key
    I->>A: {current, epk, keys: [{id, key}]}
    Note over A: Unlock the KEK in hardware, then open the items
```

The diagram shows P-256 mode. In post-quantum mode the request and the response carry both signatures, and the
KEK is also locked to the device's ML-KEM key (`pq: {ct}`).

### Re-locking stored items

**Re-lock**: Izmir opens a stored envelope with its old KEK and seals the same content again with the current
KEK, in the same [envelope format](#3-encryption). The whole envelope is sealed again (a new DEK), because the
AAD of the content names the KEK id. A file is not touched: its key is inside the re-locked message body.

**Retired KEK**: a KEK that no stored envelope names any more. It stays in `deployment.db`, sealed with the
master key, and is not sent to any device.

| Question | Answer |
|---|---|
| When does it run? | Right after `rotate-keys` or `revoke`, while the gateway runs. The gateway also runs it at start |
| What if it stops part-way? | Nothing is lost: each envelope is replaced in one database write, items not reached keep their old KEK, and the next run finishes |
| When is a KEK retired? | When no envelope in any profile names it. The count is made while a lock file (`keys.lock`) keeps every process from sealing. If an item cannot be opened, its KEK stays handed out and the command says so |
| Why keep retired KEKs? | A backup of `chats.db` from before a rotation still opens. A device that has not fetched the new KEK yet can still send a message sealed with the old one |
| How do apps learn of it? | One `keys` [sync event](api.md#4-sync) per profile names the new KEK id. Re-locked items send no event; an app's cache keeps opening with the KEKs the app already has |
| Do older apps work? | Yes: the envelope format is unchanged |
| How many are kept? | `hermes izmir status` shows it |

**Limits.**

- Re-locking takes nothing back. A device that already received an item, or anyone with an older copy of the
  data, still opens that copy with the old KEK.
- Every KEK ever used stays on the Hermes machine. Someone who gets Izmir's key files (`master.key` and
  `deployment.db`) can decrypt any envelope ever made, also from recorded traffic of chats deleted since.

## 8. Devices

- Any number of apps can be paired with one Izmir. Each pairs with its own QR and gets its own `device_id`,
  agreement key and signing key (in post-quantum mode also its ML-KEM and ML-DSA keys).
- Devices of [both modes](#the-two-modes) can be paired with one Izmir at once and read the same conversations.
  `hermes izmir devices` shows each device's mode.
- All paired apps receive the same KEKs, so each can read every conversation; a newly paired app can fetch any
  of the history ([starting on a new device](api.md#4-sync)).
- One pairing covers every profile Izmir serves.
- `hermes izmir devices` lists them; `hermes izmir revoke <id>` locks one out at once and starts a
  [key rotation](#7-key-rotation), which also re-locks the stored items. A `sync` of that device that is
  waiting at that moment ends within seconds with the [refusal](#refusals).
- An app that pairs again becomes a new device next to its old entry. It then revokes the old entry itself with
  `DELETE /v1/device`, signed with the old keys, before it deletes them. The effect is that of
  `hermes izmir revoke`; the request can name no other device. When Izmir cannot be reached at that moment, the
  old entry stays until it is revoked on the Hermes machine.
- An app that forgets a Hermes ("Forget this Hermes") revokes its entry the same way before it deletes its keys.

[← Docs index](../index.md)
