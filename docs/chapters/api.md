[← Docs index](../index.md)

# API

- [1. Basics](#1-basics)
- [2. Endpoints](#2-endpoints)
- [3. Messages](#3-messages)
- [4. Sync](#4-sync)
- [5. Statuses](#5-statuses)
- [6. Errors and limits](#6-errors-and-limits)

## 1. Basics

- Machine-readable spec: [`docs/openapi.json`](../openapi.json) (OpenAPI 3.1; open it in any OpenAPI viewer, e.g.
  editor.swagger.io). It is generated from `openapi.py`, the route table the server itself registers:
  `python tools/openapi.py` (or `--check` in CI).
- JSON over HTTPS. Keys, encryption, pairing and request signing are described in
  [Encryption and pairing](encryption-and-pairing-protocol.md).
- One server = one Hermes deployment with any number of **profiles**; each profile's requests are under
  `/v1/p/<profile>/` (`default` = the main profile). Paired devices are server-wide: one pairing covers every
  profile, unless Sealish **assigns** the device some profiles only
  ([profiles of a phone](setup.md#31-profiles-of-a-phone)). Such a device gets these alone from
  `GET /v1/profiles`, and every request of another profile gets `404 unknown_profile`, also a `sync` that is
  waiting (within seconds): the same answer as for a profile that is not there. The owner changes the assignment
  on the Hermes machine, at any time; no request does. An app treats the answer as it treats a removed profile.
- **Conversation**: a chat; its id is chosen by the app (8-64 characters `[A-Za-z0-9_-]`) and becomes the
  Hermes chat id. Message and file ids are chosen the same way by whoever creates them.
- **Protocol version**: an integer. The app sends the one it speaks as `X-SSMP-Protocol: <n>` on every request
  except `health`. `health` lists what Sealish serves: `protocol: {min, max, deprecated}`. Outside `min`..`max`,
  requests get 426 with `app_outdated` (update the app) or `server_outdated` (update Sealish); a version in
  `deprecated` still works, and the app shows that it should be updated. The header is
  [not part of the signed string](encryption-and-pairing-protocol.md#6-signed-requests-and-responses).

## 2. Endpoints

"Signed" requests carry the signature headers and a [MAC](encryption-and-pairing-protocol.md#the-request-mac),
and get a signed response with a MAC
([signed requests](encryption-and-pairing-protocol.md#6-signed-requests-and-responses); a request without a valid
MAC and signature gets an [unsigned refusal](encryption-and-pairing-protocol.md#refusals)). When Sealish has a pairing
passphrase, the unsigned ones also need a token made for that one request: `X-SSMP-Token` with `X-SSMP-Time`
and `X-SSMP-Nonce` ([passphrase](encryption-and-pairing-protocol.md#passphrase));
a paired app signs `health` instead. The table shows [P-256 mode](encryption-and-pairing-protocol.md#the-two-modes);
what post-quantum mode adds is listed under it.

| Request | Signed | Body / query | Response |
|---|---|---|---|
| `GET /v1/health` | no | – | `{server:"sealish", version, protocol:{min, max, deprecated}, post_quantum}`: `post_quantum` true when this Sealish pairs capable phones in [post-quantum mode](encryption-and-pairing-protocol.md#the-two-modes) (false: its Python lacks the algorithms) |
| `GET /v1/pq-keys` | no | – | `{kem, dsa}`: Sealish's ML-KEM-1024 and ML-DSA-87 public keys, base64url; the app checks them against the fingerprint in the QR ([pairing](encryption-and-pairing-protocol.md#steps-in-post-quantum-mode)). `404 pq_unavailable` when this Sealish's Python lacks the algorithms |
| `POST /v1/pair` | no | `{epk, box}` ([pairing](encryption-and-pairing-protocol.md#4-pairing)) | `{epk, box}` |
| `GET /v1/keys` | yes | – | `{current, epk, keys:[{id, key}]}` ([key delivery](encryption-and-pairing-protocol.md#5-key-delivery)): every KEK Sealish hands out. After a [relock](revoke-rotate-relock.md#4-relock) older KEKs are no longer listed; the app keeps the ones it has for its cache |
| `GET /v1/profiles` | yes | – | `{profiles:[{id, name, voice}], notifications}`: the served profiles that this device is [assigned](#1-basics); `voice` true when the app may offer voice messages ([setup](setup.md#5-voice-messages)); `notifications` true when this Hermes has [notifications through ntfy](notifications.md) on, for every profile |
| `DELETE /v1/device` | yes | – | `{revoked: true}`: this device revokes its own entry ([devices](encryption-and-pairing-protocol.md#8-devices)): the entry is refused from then on. Nothing else changes: no new KEK starts and nothing stored is touched. An app calls it for its old entry after it [paired again](encryption-and-pairing-protocol.md#8-devices), and when it forgets a Hermes. It can name no other device |
| `PUT /v1/notifications` | yes | `{client, platform}`: the app's id in Sealish's fixed list (`sealwing`) and `android` or `ios`; anything else is ignored | `{ntfy: {url, topic}}`: this phone turns its notifications on and gets what its ntfy app subscribes to, the server's HTTPS address and this phone's own topic ([notifications](notifications.md#3-the-phone)). Repeating it returns the same topic. `409 notifications_off` when this Hermes has them off |
| `DELETE /v1/notifications` | yes | – | `{ntfy: null}`: this phone turns its notifications off; Sealish forgets its topic and posts nothing to it |
| `POST /v1/notifications/test` | yes | – | `{sent, problem}`: posts the normal fixed notification to this phone's own topic now; `sent` false with the reason when the ntfy server did not take it. `409 notifications_off` (off for this phone), `429 rate_limited` (one per minute) |
| `PATCH /v1/p/{p}` | yes | `{name}` (1-40 characters, none of ``$ ` \ " ' # =``) | `{profile:{id, name, voice}}`: renames the profile for every device and saves it (`SEALISH_NAME`); other devices see it at their next profile list |
| `DELETE /v1/p/{p}` | yes | – | `{removed:<id>}`: stops serving the profile now and after restarts (`SEALISH_ENABLED=false`); its chats stay on the Hermes machine and `hermes -p <profile> sealish setup` serves it again. `409 last_profile` for the only served profile |
| `GET /v1/p/{p}/commands` | yes | – | `{commands:[{name, description, args}]}` |
| `GET /v1/p/{p}/conversations` | yes | `?before=<id>&limit=<1-200>` | `{conversations, more}`: by last activity, newest first |
| `GET /v1/p/{p}/conversations/{id}/messages` | yes | `?before=<message id>&limit=<1-200>` | `{messages, more}`: newest first |
| `PATCH /v1/p/{p}/conversations/{id}` | yes | `{title:<envelope>}` | `{conversation}` |
| `DELETE /v1/p/{p}/conversations/{id}` | yes | – | `{agent_session: deleted\|pending}`; also deletes Hermes's sessions of that chat |
| `POST /v1/p/{p}/messages` | yes | `{id, conversation_id, type: text\|file, enc:<envelope>}` | `{message}` |
| `GET /v1/p/{p}/sync` | yes | `?cursor=<n>&wait=<0-600>` | `{events, cursor, more, typing, boot, kek}` |
| `POST /v1/p/{p}/files?conversation_id=…&id=…` | yes | the encrypted file | `{file:{id, size}}` |
| `GET /v1/p/{p}/files/{id}` | yes | – | the encrypted file |
| `POST /v1/p/{p}/cards/{message_id}/answer` | yes | `{value}` | `{message}` (the card, now closed) |

`POST …/messages` is idempotent on `id`.

**Post-quantum mode** (a device paired that way; every other field is as above):

| Where | Added |
|---|---|
| `POST /v1/pair` request | `pq: {ct, epk}`; the box also holds `kem_key`, `dsa_key` and `caps` |
| `POST /v1/pair` response | `pq: {ct}`; the box's key delivery holds `pq: {ct}` |
| `GET /v1/keys` response | `pq: {ct}` ([key delivery](encryption-and-pairing-protocol.md#key-delivery-in-post-quantum-mode)) |
| Every signed request and its response | the header `X-SSMP-Signature-PQ` ([signatures](encryption-and-pairing-protocol.md#signatures-in-post-quantum-mode)) |

The pairing box can list what the app supports, `caps: ["ml-kem-1024", "ml-dsa-87"]`
([capabilities](encryption-and-pairing-protocol.md#capabilities)); no list means P-256 mode. In both modes it can
say what the device is, `device_type` ([the device's type](encryption-and-pairing-protocol.md#the-devices-type)).

**Pages.** The two lists are paged by position, not by number: `before` is the last id of the previous page (for
messages, the oldest message the app has), `limit` defaults to 50, and `more: true` means older items exist.
Messages come in the order Sealish stored them, so pages stay stable while new messages arrive.

## 3. Messages

A chat turn, with the app holding a long-poll open ([sync](#4-sync)):

```mermaid
sequenceDiagram
    autonumber
    participant A as App
    participant I as Sealish
    participant H as Hermes
    A->>I: GET /v1/p/{p}/sync?cursor=N&wait=600 (held open)
    Note over A: new DEK, seal body, wrap DEK with current KEK
    A->>I: POST /v1/p/{p}/messages {id, conversation_id, type, enc}
    I-->>A: {message (status sent)}
    Note over I: open envelope with KEK
    I->>H: user message (plain text)
    I-->>A: sync response: status delivered
    A->>I: GET /sync?cursor=N+1&wait=600
    H->>I: reply (or approval card)
    Note over I: new DEK, seal reply as sender agent
    I-->>A: sync response: message event {enc}
    Note over A: unwrap DEK with KEK, open body
    opt card
        A->>I: POST /v1/p/{p}/cards/{message_id}/answer {value}
        I->>H: the chosen option
        I-->>A: sync response: card again, state answered
    end
```

```
{"id": "…", "conversation_id": "…", "sender": "user|agent", "type": "text|file|card|metrics",
 "enc": {"v": 1, "kek": "…", "dek": "…", "ct": "…"}, "status": "sent|delivered|failed", "created": <Unix time in seconds>}
```

The decrypted body by `type`:

| `type` | body |
|---|---|
| `text` | `{text}`: full text, never truncated, CommonMark |
| `file` | `{file_id, key, name, mime, size, caption, voice, thumb?}`: `key` is the file key (base64url); `thumb` a tiny base64url JPEG |
| `transcript` | `{text}`: the user's voice message as text. Hermes's transcript replaces the `file` message (same id, a new `message` event); the recording is deleted on Sealish |
| `card` | `{kind: approval\|clarify\|choice\|model\|confirm, text, options:[{label, value, style, current?, group?}], other, state: open\|answered\|expired, answer}` |
| `metrics` | `{reply_to, turn_seconds, ttft_seconds, context_tokens, context_length, output_tokens, reasoning_tokens, input_tokens, cache_read_tokens, api_calls, model}` |

To send a file: upload the encrypted file with an app-chosen id, then send a `file` message whose body names it
with its key. Sealish decrypts it only to hand it to Hermes.

**Cards.** Approvals, multiple-choice questions and slash-command pickers arrive as `card` messages. The app answers
with one option `value` (or `other`, after which Hermes takes the next typed message as the answer). A card that
closes is sent again with `state` `answered` or `expired`; answering it then returns 409 `card_closed`.

| `kind` | Sent for | Notes |
|---|---|---|
| `approval` | a dangerous command | once, session, always or deny |
| `clarify` | a question with choices | plus `other` |
| `choice` | `/reasoning`, `/fast` and other one-choice settings | `current: true` marks the active value; Hermes's reply follows as a `text` message |
| `model` | `/model` with no arguments | one option per model, `group` is its provider; the reply follows as a `text` message |
| `confirm` | a slash command that asks first (e.g. `/reload-mcp`) | the answer is sent on as the user's `/approve`, `/always` or `/cancel` message |

## 4. Sync

Each profile keeps an ordered event log. `GET /v1/p/{p}/sync?cursor=N&wait=25` returns events with `seq > N`,
waiting up to `wait` seconds when there are none.

| Event `kind` | `data` |
|---|---|
| `message` | a message ([section 3](#3-messages)) |
| `status` | `{message_id, conversation_id, status}` |
| `conversation` | `{id, title:<envelope>, created, updated}` |
| `conversation_deleted` | `{id}` |
| `keys` | `{kek}`: the id of the current KEK, sent once after a [key rotation](encryption-and-pairing-protocol.md#7-key-rotation). An app that does not have this KEK calls `GET /v1/keys` (it already does so for any unknown `kek` id in an answer) |
| `notice` | `{text, kind, at}`: a Hermes restart or shutdown notice (`kind`: `down` while it stops or restarts, `online` when it is back), for passing status rather than a chat message |

`more: true`: call again with `wait=0`. `cursor=-1` returns no events, only the latest cursor. `typing` lists
conversations where Hermes is typing. `boot` changes each time Sealish starts: a new value means Hermes restarted
and is back. Unknown kinds are ignored. `cursor=0` replays the whole history. Behind an
HTTPS proxy that limits request time ([proxy route](setup.md#2-setup); Cloudflare: about
120 s), keep `wait` below the limit, e.g. 90. `kek` is the id of the current KEK: an app that
does not have it calls `GET /v1/keys` before it seals anything, and a message sealed with another KEK gets 409
`old_key` ([key rotation](encryption-and-pairing-protocol.md#7-key-rotation)).

**Starting on a new device**, without replaying everything:

1. `GET …/sync?cursor=-1`: the latest cursor, to follow news from now on.
2. `GET …/conversations`: the chats, newest first (more pages as needed).
3. `GET …/conversations/{id}/messages`: the latest page of each chat; older pages when the user scrolls up.
4. `GET …/sync?cursor=<latest>&wait=…`: new events from then on.

## 5. Statuses

| Status | Meaning |
|---|---|
| `sent` | Stored by Sealish |
| `delivered` | Handed to Hermes |
| `failed` | Hermes could not take it |

## 6. Errors and limits

Errors: HTTP status plus `{"error": {"code", "message"}}`; `unauthorized` for a revoked device adds
`error.device`, its id, and `passphrase_changed` adds `salt` next to `error`
([a passphrase change](encryption-and-pairing-protocol.md#a-passphrase-change)) ([refusals](encryption-and-pairing-protocol.md#refusals)). Codes: `unauthorized` / `bad_signature` / `bad_time` /
`replayed` / `pq_signature_required` / `mac_required` / `bad_mac` / `passphrase_changed` (401), `pq_expected` / `pq_unavailable` (403, pairing in the wrong
[mode](encryption-and-pairing-protocol.md#steps-in-post-quantum-mode)), `pq_required` (403, pairing with P-256 only while [ECC-only phones](setup.md#ecc-only-phones) are refused, which is the default; apps show its `message`), `bad_code` / `bad_passphrase` / `passphrase_required` / `not_allowed` (403), `unknown_profile` / `not_found` (404), `card_closed` /
`exists` / `last_profile` / `old_key` (409), `deleted` (410), `too_big` (413), `app_outdated` / `server_outdated` / `bad_protocol` (426),
`rate_limited` (429); 400: `bad_pairing`, `bad_enc`, `bad_type`, `bad_value`, `bad_id`, `bad_text`, `bad_title`, `bad_name`,
`bad_file`, `bad_query`, `bad_request`, `empty`.

| Limit | Value |
|---|---|
| Request body (JSON requests) | 256 KB |
| File | 25 MB before encryption |
| Uploads without a message | An upload for a conversation that does not exist yet waits for its message: at most 100 MB of them at a time (more get 429), each deleted after an hour |
| Message text | 100,000 characters |
| Long-poll wait | 600 s |
| Pairing attempts | 10 per minute per server; a code dies after 5 wrong guesses |
| Wrong passphrase tokens | 10 per minute per server; more get 429 (the right token is never limited) |
| Wrong MACs | 10 per minute per device; more get 429 (the right MAC is never limited) |
| Pairing code | 8 characters from 30 (≈ 39 bits), 5 minutes, single use; a new code ends the earlier ones |
| Signed request time | within 5 minutes of Sealish's clock |
| Protocol version check | `pq-keys` and `pair`: before the token. Signed requests: after the MAC and the signatures, and its 426 is then signed; with a wrong MAC or signature the 426 is not signed ([order of the checks](encryption-and-pairing-protocol.md#refusals)). `health` is not checked |

[← Docs index](../index.md)
