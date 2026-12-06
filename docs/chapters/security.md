[← Docs index](../index.md)

# Security

- [1. Why end-to-end encryption](#1-why-end-to-end-encryption)
- [2. What is protected](#2-what-is-protected)
- [3. Keys](#3-keys)
- [4. Out of scope](#4-out-of-scope)

## 1. Why end-to-end encryption

Every request travels over HTTPS, and the content inside it is encrypted a second time, end to end, between the
app and Izmir.

- **Attacks are very cheap, and getting cheaper.** AI tools make it faster to find and exploit weaknesses in
  networks, proxies and TLS setups. A second, independent layer means one broken link is not enough to read your
  conversations.
- **HTTPS can end before Izmir.** Services that put Hermes on the internet, such as Cloudflare Tunnel or other
  reverse proxies ([HTTPS proxy route](setup.md#2-setup)), terminate TLS on their own servers and read
  the traffic there. With end-to-end encryption, what they see is ciphertext: messages, chat names and files stay
  readable only to your app and your Izmir, whichever route connects them.
- **HTTP middleware can log what passes through.** Proxies, load balancers and debugging tools in front of a
  service often write request and response bodies to their logs in plain text. With end-to-end encryption,
  those logs hold only ciphertext.
- **RSA and elliptic-curve cryptography may be broken.** HTTPS certificates and key exchanges rest on RSA or
  elliptic-curve cryptography (ECC). A large quantum computer would break both, and as AI gets more capable it
  may find a way to break them sooner. HTTPS then protects nothing, also what was recorded before. Izmir's
  end-to-end layer therefore adds post-quantum algorithms to pairing, key delivery and signatures
  ([section 2.6](#26-an-attacker-who-can-break-elliptic-curve-cryptography)).

With [Tailscale](tailscale.md), content is encrypted three times: Tailscale's own tunnel (WireGuard), HTTPS, and
end-to-end encryption. The first two rest on elliptic-curve cryptography; if it is broken, only the end-to-end
layer protects content.

**On the device.** Content reaches an app already encrypted. An app can keep it exactly as received and open it
only for display, so its local copy is encrypted at rest without extra work, with the keys protected by the
device's key store.

**Where it ends.** End-to-end encryption protects data between the app and Izmir. Izmir stores messages and files
encrypted, exactly as apps receive them, so it can deliver them to any paired device without encrypting them again;
its keys are on the same machine. Hermes itself works with plain content and keeps its own session history, media
cache and logs, so data at rest on the Hermes machine is protected only as well as that machine is.

## 2. What is protected

Threats are grouped by where the attacker is. Each row: the threat, the protection, the detail.

| Attacker | Section |
|---|---|
| On the network path (a proxy, a tunnel or VPN provider, a traffic log) | [2.1](#21-on-the-network-path) |
| At pairing (holds a QR, guesses codes, runs a fake server) | [2.2](#22-at-pairing) |
| Holds a phone, or a copy of its data | [2.3](#23-holding-a-phone-or-a-copy-of-its-data) |
| Holds a copy of Izmir's folder | [2.4](#24-holding-a-copy-of-izmirs-folder) |
| Reaches the API (a stranger, or a paired device) | [2.5](#25-on-the-api) |
| Can break elliptic-curve cryptography (ECC), now or later | [2.6](#26-an-attacker-who-can-break-elliptic-curve-cryptography) |
| Controls a model Hermes uses (language, speech-to-text, text-to-speech), or what Hermes's tools may do | Not covered: [out of scope](#4-out-of-scope) |

### 2.1 On the network path

| Threat | Protection | Detail |
|---|---|---|
| Reads chats where HTTPS ends or is broken, or in a log | Bodies, titles and files are end-to-end encrypted (AES-256-GCM) | [Encryption](encryption-and-pairing-protocol.md#3-encryption) |
| Changes, moves or replays a message | Each blob is bound to its conversation, message, sender and type (AAD); a changed or moved blob does not decrypt | [Encryption](encryption-and-pairing-protocol.md#3-encryption) |
| Reads ids, sizes or timing | HTTPS; the app trusts only Izmir's certificate (fingerprint in the QR). On the HTTPS proxy route the proxy sees these, not content | [Overview](encryption-and-pairing-protocol.md#1-overview) |
| Forges, changes or replays a request (e.g. an approval answer) | Every request is signed by the device; Izmir refuses unknown, changed, stale (±5 min) and repeated ones. No secret travels | [Signed requests](encryption-and-pairing-protocol.md#6-signed-requests-and-responses) |
| Forges or replays a response | Every response is signed by Izmir and bound to the request's nonce | [Signed requests](encryption-and-pairing-protocol.md#6-signed-requests-and-responses) |

### 2.2 At pairing

| Threat | Protection | Detail |
|---|---|---|
| A fake server | The QR carries Izmir's pairing key; only that server can read the pairing request | [Pairing](encryption-and-pairing-protocol.md#4-pairing) |
| Guessing a code | 10 attempts a minute per server; a code ends after 5 wrong guesses, one use, or 5 minutes | [Limits](api.md#6-errors-and-limits) |
| Gets a QR (a photo, a screen share) and pairs first | Optional passphrase, typed in the app and never sent; without it the QR cannot pair. A QR works once, for 5 minutes, and a new QR ends the earlier ones | [Passphrase](encryption-and-pairing-protocol.md#passphrase) |
| Someone on the network path who can change the traffic (a proxy, or HTTPS broken) replaces Izmir's post-quantum keys while the app downloads them. Izmir's machine is not involved | The app compares them with the fingerprint in the QR and stops on a difference | [Post-quantum pairing](encryption-and-pairing-protocol.md#steps-in-post-quantum-mode) |
| The same attacker makes a capable phone pair in the weaker mode (P-256 alone) | The phone's capability list is inside the sealed request and bound into the answer; Izmir refuses P-256 pairing from a phone that lists the post-quantum capabilities | [Capabilities](encryption-and-pairing-protocol.md#capabilities) |

### 2.3 Holding a phone or a copy of its data

| Threat | Protection | Detail |
|---|---|---|
| A copy of the app's data | Device keys stay in the phone's hardware key store, so a copy cannot sign requests or unlock new KEKs | [Keys](#3-keys) |
| A lost phone | `hermes izmir revoke <id>` locks it out at once and starts a new KEK; everything stored is sealed again with it, and the KEK the phone holds is no longer handed out. What the phone already received stays readable on it | [Key rotation](encryption-and-pairing-protocol.md#7-key-rotation) |

### 2.4 Holding a copy of Izmir's folder

| Threat | Protection | Detail |
|---|---|---|
| A copy of the databases and files without `master.key` | Content is stored encrypted; KEKs are sealed with the master key; devices are stored as public keys only | [Keys](#3-keys) |
| A copy of the whole folder, key files included | Only the file permissions (mode 0600) and the machine itself: the keys are in the folder, every KEK ever used among them, so the copy also opens recorded traffic and older copies of the data. Hermes also keeps its own plain copy on the same machine. This risk is accepted | [Where it ends](#1-why-end-to-end-encryption) |

### 2.5 On the API

| Threat | Protection | Detail |
|---|---|---|
| A stranger calls the API | Everything except `health`, `pq-keys` and `pair` needs a paired device's signature | [API](api.md#2-endpoints) |
| A stranger probes Izmir or floods pairing | With a passphrase, these three requests need a token derived from it (PBKDF2 with 600000 rounds, then HKDF), and at most 10 wrong tokens a minute are compared. The token is the same each time: it stops a stranger, not someone who can read the connection | [Passphrase](encryption-and-pairing-protocol.md#passphrase) |
| A paired device does more than chat | Not limited by Izmir: a paired device has the owner's authority in Hermes. It sends Hermes's slash commands, among them the ones that change approvals or restart and update Hermes, and it answers the approval cards that its own requests raise. It also changes two of Izmir's settings of a profile: its name in apps, and whether apps are served (never the last profile; serving it again needs the Hermes machine). Pair only your own devices, and revoke a lost one. Hermes can limit slash commands per platform (`allow_admin_from`, `user_allowed_commands`); Izmir presents every device as the same user, so such a limit would apply to all devices together | [API](api.md#2-endpoints) |

### 2.6 An attacker who can break elliptic-curve cryptography

**ECC** (elliptic-curve cryptography) is what P-256 key agreement and signatures are. A large quantum computer
would break it, and a new method, for example one found with AI, could break it sooner. The attacker can read
later what was recorded today, and forge live from the day the break exists.
**PQC** (post-quantum cryptography) is built to resist that: here ML-KEM-1024 and ML-DSA-87.

Izmir pairs every phone that supports PQC (Android 17 or newer, iOS 26 or newer) with P-256 **together with**
ML-KEM and ML-DSA ([post-quantum mode](encryption-and-pairing-protocol.md#the-two-modes)). An attacker must then
break both. Nothing has to be turned on.

| Threat, for a phone paired with PQC | Protection |
|---|---|
| Opens a recorded pairing or key delivery later, which gives the KEKs and so the content | Every key also depends on an ML-KEM-1024 secret |
| Forges a request of the phone, or a response of Izmir | Each also carries an ML-DSA-87 signature, and both are checked |
| Pushes the phone down to ECC only at pairing | Its capability list is inside the sealed request and bound into the answer ([capabilities](encryption-and-pairing-protocol.md#capabilities)) |

**What a passphrase adds.** The [passphrase](encryption-and-pairing-protocol.md#passphrase) key (PBKDF2, 600000
rounds) is mixed into the keys that seal the pairing request and the pairing answer, in both modes. These boxes
carry the phone's public keys and the KEKs. Whoever breaks the key agreement therefore still cannot open a
recorded pairing: that also needs the passphrase and its salt, and the salt is only in the QR.

**If the post-quantum algorithms are broken too.** Not covered. A pairing made with a passphrase stays closed
as described above, because PBKDF2, HKDF and AES-256-GCM are not public-key cryptography. A later protocol
version can add a mode with new algorithms next to the two
[modes](encryption-and-pairing-protocol.md#the-two-modes); phones then pair again.

**The weak link: an ECC-only phone.** A phone below Android 17 or iOS 26, or an older app version, pairs with
P-256 alone. All paired phones share the same KEKs, so one such phone leaves **every** chat open to this
attacker, also the chats of the phones paired with PQC. The attacker can also sign requests in that phone's
name, with the authority of a [paired device](#25-on-the-api), and forge Izmir's answers to that phone.

| To close it | How |
|---|---|
| See each phone's mode | `hermes izmir devices` (`post-quantum` or `P-256`), or the app's Settings |
| Refuse ECC-only phones | The default. A setup that saved "yes": answer no to the setup question ([ECC-only phones](setup.md#ecc-only-phones)); the ones paired are revoked, new ones are refused |
| Find the ones still paired | `hermes izmir pair`, `devices` and `status` print a warning that names them |
| Move a phone that became capable | The app suggests **Pair again**, and revokes its old entry itself; `hermes izmir devices` shows whether that worked |

What stays exposed to this attacker:

| Not protected | Why |
|---|---|
| Content from the time an ECC-only phone was paired | Its KEKs travelled under P-256 alone. A rotation re-seals what is stored, but a recording made before stays readable |
| What travels outside the envelopes: ids, sender, type, status, times and sizes of messages, profile and device names, the command list, the value of a tapped card button, the passphrase token | Only HTTPS hides these, and HTTPS uses a P-256 certificate. Content stays end-to-end encrypted |
| A Hermes whose Python lacks the algorithms | No phone can pair, or with ECC-only phones allowed every phone pairs with P-256; `hermes izmir status` says why (update Hermes) |

Content itself is AES-256-GCM in both modes; a quantum computer leaves AES-256 at about 128-bit strength
(Grover's algorithm).

## 3. Keys

Keys of every deployment. "Izmir" as the place means a file in Izmir's data folder (`plugin-data/izmir`) on the
machine that runs Hermes:

| Key | Where | Purpose |
|---|---|---|
| Master key | Izmir (`master.key`) | Seals the KEKs in `deployment.db` |
| Pairing key (P-256) | Izmir (`server_key.pem`); public half in each QR | Authenticates Izmir during pairing; signs every response |
| TLS certificate | Izmir (`tls.pem`); its fingerprint in each QR | HTTPS for every request (on the proxy route, from the proxy to Izmir) |
| Device keys (P-256) | The app's hardware key store; Izmir keeps the public halves | Agreement key: receives KEKs. Signing key: signs every request |
| Passphrase key | Izmir (`passphrase.json`: only the salt and the derived key) | Mixed into the pairing keys, when a passphrase is set |
| KEKs | Izmir (sealed) and every paired app | Wrap the per-message DEKs |
| DEK / file key | Inside each envelope / message | Encrypts one message, title or file |

Added for [post-quantum mode](encryption-and-pairing-protocol.md#the-two-modes) (on every Hermes whose Python has the algorithms):

| Key | Where | Purpose |
|---|---|---|
| Izmir's ML-KEM-1024 key | Izmir (`server_mlkem.key`) (mode 0600, created on first use); a fingerprint of both public keys in each QR | Second secret of pairing |
| Izmir's ML-DSA-87 key | Izmir (`server_mldsa.key`) (mode 0600, created on first use) | Second signature on responses to post-quantum devices |
| Device ML-KEM-1024 key | iOS: Secure Enclave. Android: a software key in the app's data, encrypted by a Keystore AES key (Android's Keystore has no ML-KEM) | Second secret of every KEK delivery |
| Device ML-DSA-87 key | iOS: Secure Enclave. Android: the Keystore where its hardware supports ML-DSA, otherwise stored like the ML-KEM key | Second signature on every request |

On iOS 26 the app saves the KEKs encrypted under a key that opens only with a secret from the Secure Enclave's
ML-KEM key, so a copy of the phone's Keychain does not give them. On older iOS that key is a Keychain item.

On Android the app asks for the StrongBox chip for its ML-DSA key and for the AES key, and uses the Keystore's
default place when the phone has no such chip or the chip is too slow. The app's Settings, under the Hermes, says
where each key is. A software key can be copied by malware that fully controls the phone: revoke the device and
pair it again after such a suspicion.

`hermes izmir rotate-keys` starts a new KEK and seals everything stored again with it
([key rotation](encryption-and-pairing-protocol.md#7-key-rotation)). Terms: [keys](encryption-and-pairing-protocol.md#2-keys).

## 4. Out of scope

Izmir protects content between your app and Hermes. It does not cover what happens inside Hermes:

| Not covered | Why | Who decides |
|---|---|---|
| The language model (LLM) | It reads the plain content Hermes gives it and shapes the answers and tool calls. A malicious or compromised model, package or provider is not stopped by Izmir | Hermes: which model and provider, and command approvals (Izmir shows them as cards) |
| Speech-to-text and text-to-speech models | They receive the plain audio or text of a voice message | Hermes: `stt` and `tts` settings (local or a cloud provider) |
| What Hermes's tools may do (commands, files, network) | Izmir runs inside the Hermes gateway with the same rights and adds no isolation | Hermes: its terminal environment and approvals |
| How the software reaches you | `hermes plugins install` and `update` take the newest commit of Izmir's repository over HTTPS; the repository has no tagged or signed release. The apps' stores and downloads rest on RSA or elliptic-curve signatures as well. An attacker who can break these could deliver changed code | You: where you install from |
| Data at rest on the Hermes machine | Hermes keeps its own plain session history, media cache and logs there | The machine's own protection |

[← Docs index](../index.md)
