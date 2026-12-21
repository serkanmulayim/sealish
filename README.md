# Sealish

[![Tests](https://github.com/serkanmulayim/sealish/actions/workflows/tests.yml/badge.svg)](https://github.com/serkanmulayim/sealish/actions/workflows/tests.yml)

A [Hermes Agent](https://github.com/NousResearch/hermes-agent) platform plugin that serves chat apps directly from
the Hermes gateway, with no backend in between. It speaks SSMP (the Sealwing Secure Messaging Protocol), so any app
that speaks SSMP can use it; the [Sealwing app](https://github.com/serkanmulayim/sealwing-app) (Android, iOS, macOS) is
the first. SSMP is specified in the [Sealwing agent](https://github.com/serkanmulayim/sealwing)'s documentation
(`docs/protocol/`).

```mermaid
flowchart LR
    App["App"] -- "SSMP:<br/>HTTPS (pinned) + a second encryption layer" --> Sealish["Sealish<br/>(in the Hermes gateway)"]
    Sealish --> P1["Profile A"]
    Sealish --> P2["Profile B"]
```

- Messages, chat names and files are encrypted between the app and Sealish (AES-256-GCM), in addition to pinned
  HTTPS or an HTTPS proxy such as Cloudflare Tunnel. Sealish decrypts them and passes them to Hermes and to the
  model provider.
- QR pairing, with an optional passphrase; every call signed by a key held in the phone's hardware, every answer
  signed by Sealish; revoke any device at once.
- Post-quantum cryptography (PQC) for every phone that supports it (Android 17+, iOS 26+): ML-KEM-1024 and
  ML-DSA-87 next to P-256 for pairing, key delivery and signatures. Other phones are refused; a setup setting
  lets them pair with elliptic-curve cryptography alone (ECC, P-256) from the same QR
  ([the two modes](docs/chapters/encryption-and-pairing-protocol.md#the-two-modes)).
- What Sealish stores is encrypted, and its master key is on disk only sealed under a PIN that setup asks for
  ([why](docs/chapters/security.md#41-why-the-pin-exists)).
- One listener per Hermes, shared by every served profile; each profile keeps its own chats. A phone can be
  [assigned some profiles only](docs/chapters/setup.md#31-profiles-of-a-phone).
- Sync with no loss while offline, delivery status, typing, approval and question cards, files both ways.
- A home chat for cron results (`deliver: sealish`) and `hermes send --to sealish`.
- Optional [notifications through your own ntfy server](docs/chapters/notifications.md): one fixed text, nothing
  from a chat.
- Voice messages, transcribed by Hermes's own speech-to-text; slash-command pickers (`/model`, `/reasoning`) as cards.

**Status:** early development.

## Install

On the Hermes machine:

```
hermes plugins install serkanmulayim/sealish     # answer y to enable it
hermes sealish setup                             # the PIN of the key file, the phone's address, the profiles to serve
hermes gateway restart
hermes sealish pair                              # QR for your app (one use, 5 minutes)
```

Docs: [setup](docs/chapters/setup.md), [encryption and pairing protocol](docs/chapters/encryption-and-pairing-protocol.md),
[optional dependencies](docs/chapters/optional-dependencies.md), [notifications](docs/chapters/notifications.md), [API](docs/chapters/api.md), [security](docs/chapters/security.md), [testing](docs/chapters/testing.md).

## License

MIT. See [LICENSE](LICENSE).
