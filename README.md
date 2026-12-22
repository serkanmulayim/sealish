# Sealish

[![Tests](https://github.com/serkanmulayim/sealish/actions/workflows/tests.yml/badge.svg)](https://github.com/serkanmulayim/sealish/actions/workflows/tests.yml)

Sealish is a [Hermes Agent](https://github.com/NousResearch/hermes-agent) plugin. A chat app on your phone talks
to your Hermes through it, with no server in between.

```mermaid
flowchart LR
    App["App"] -- "SSMP:<br/>HTTPS + a second encryption layer" --> Sealish["Sealish<br/>(in the Hermes gateway)"]
    Sealish --> P1["Profile A"]
    Sealish --> P2["Profile B"]
```

| | |
|---|---|
| **Protocol** | SSMP, the Sealwing secure messaging protocol: [encryption and pairing](docs/chapters/encryption-and-pairing-protocol.md), [API](docs/chapters/api.md). Any app that speaks it can connect |
| **App** | The Sealwing app (Android, iOS, macOS) is the first |
| **Status** | Early development |

## Install

On the Hermes machine:

```
hermes plugins install serkanmulayim/sealish     # answer y to enable it
hermes sealish setup                             # the PIN of the key file, the phone's address, the profiles to serve
hermes gateway restart
hermes sealish pair                              # QR for your app (one use, 5 minutes)
```

Every step and every command: [setup](docs/chapters/setup.md).

## What it does

**Security**

| | |
|---|---|
| Encryption | Messages, chat names and files are encrypted between the app and Sealish (AES-256-GCM), inside HTTPS. Sealish decrypts them and passes them to Hermes and to the model provider |
| HTTPS | A certificate that the app pins, or an HTTPS proxy such as Cloudflare Tunnel |
| Pairing | By QR, with an optional passphrase. A device is revoked at once |
| Signatures | Every request is signed by a key held in the phone's hardware, every answer by Sealish |
| Post-quantum cryptography | ML-KEM-1024 and ML-DSA-87 next to P-256, for pairing, key delivery and signatures, on every phone that supports them (Android 17+, iOS 26+). Other phones are refused, unless a setup setting lets them pair with P-256 alone ([the two modes](docs/chapters/encryption-and-pairing-protocol.md#the-two-modes)) |
| Stored data | Encrypted. The master key is on disk only sealed under a PIN that setup asks for ([why](docs/chapters/security.md#41-why-the-pin-exists)) |

**Chat**

| | |
|---|---|
| Profiles | One listener per Hermes, shared by every served profile; each profile keeps its own chats. A phone can be [assigned some profiles only](docs/chapters/setup.md#31-profiles-of-a-phone) |
| Messages | Sync with no loss while offline, delivery status, typing, files both ways |
| Cards | Approvals, questions, and slash-command pickers (`/model`, `/reasoning`) |
| Voice messages | Transcribed by Hermes's own speech-to-text |
| From Hermes | A home chat for cron results (`deliver: sealish`) and `hermes send --to sealish` |
| Notifications | Optional, [through your own ntfy server](docs/chapters/notifications.md): one fixed text, nothing from a chat |

## Docs

| Document | What it covers |
|---|---|
| [Setup](docs/chapters/setup.md) | Commands, setup by connection, pairing, removal, the PIN |
| [Encryption and pairing protocol](docs/chapters/encryption-and-pairing-protocol.md) | Keys, encryption, pairing, signed requests, key rotation, devices |
| [API](docs/chapters/api.md) | The requests an app sends |
| [Security](docs/chapters/security.md) | Threats by attacker position, the keys, the key file |
| [Notifications](docs/chapters/notifications.md) | Notifications through ntfy |
| [All documents](docs/index.md) | The full list |

## License

MIT. See [LICENSE](LICENSE).
