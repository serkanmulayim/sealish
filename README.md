# Izmir

[![Tests](https://github.com/serkanmulayim/izmir/actions/workflows/tests.yml/badge.svg)](https://github.com/serkanmulayim/izmir/actions/workflows/tests.yml)

A [Hermes Agent](https://github.com/NousResearch/hermes-agent) platform plugin that serves chat apps directly from
the Hermes gateway, with no backend in between. Any app that speaks the protocol can use it;
[Purpie](https://github.com/serkanmulayim/purpie) (Android and iOS) is the first.

```mermaid
flowchart LR
    App["App"] -- "HTTPS (pinned)<br/>+ end-to-end encryption" --> Izmir["Izmir<br/>(in the Hermes gateway)"]
    Izmir --> P1["Profile A"]
    Izmir --> P2["Profile B"]
```

- End-to-end encrypted messages, chat names and files (AES-256-GCM), over pinned HTTPS, or through an HTTPS
  proxy such as Cloudflare Tunnel.
- QR pairing, with an optional passphrase; every call signed by a key held in the phone's hardware, every answer
  signed by Izmir; revoke any device at once.
- Post-quantum cryptography (PQC) for every phone that supports it (Android 17+, iOS 26+): ML-KEM-1024 and
  ML-DSA-87 next to P-256 for pairing, key delivery and signatures. Other phones are refused; a setup setting
  lets them pair with elliptic-curve cryptography alone (ECC, P-256) from the same QR
  ([the two modes](docs/chapters/encryption-and-pairing-protocol.md#the-two-modes)). **Support for ECC-only phones
  will be removed soon:** pairing will then need PQC (P-256 stays, together with ML-KEM and ML-DSA).
- One listener per Hermes, shared by every served profile; each profile keeps its own chats.
- Sync with no loss while offline, delivery status, typing, approval and question cards, files both ways.
- A home chat for cron results (`deliver: izmir`) and `hermes send --to izmir`.
- Optional [notifications through your own ntfy server](docs/chapters/notifications.md): one fixed text, nothing
  from a chat.
- Voice messages, transcribed by Hermes's own speech-to-text; slash-command pickers (`/model`, `/reasoning`) as cards.

**Status:** early development.

## Install

On the Hermes machine:

```
hermes plugins install serkanmulayim/izmir     # answer y to enable it
hermes izmir setup                             # the phone's address and which profiles to serve
hermes gateway restart
hermes izmir pair                              # QR for your app (one use, 5 minutes)
```

Docs: [setup](docs/chapters/setup.md), [encryption and pairing protocol](docs/chapters/encryption-and-pairing-protocol.md),
[optional dependencies](docs/chapters/optional-dependencies.md), [notifications](docs/chapters/notifications.md), [API](docs/chapters/api.md), [security](docs/chapters/security.md), [testing](docs/chapters/testing.md).

## License

MIT. See [LICENSE](LICENSE).
