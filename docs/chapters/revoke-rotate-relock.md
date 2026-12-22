[← Docs index](../index.md)

# Revoke, rotate, relock

- [1. The three operations](#1-the-three-operations)
- [2. Which one when](#2-which-one-when)
- [3. Rotate](#3-rotate)
- [4. Relock](#4-relock)

The keys named here (KEK, DEK) are defined in the [protocol](encryption-and-pairing-protocol.md#2-keys).

## 1. The three operations

| Operation | Command | Changes | Does not change |
|---|---|---|---|
| **Revoke**: one device's entry stops working | `hermes sealish revoke <id>`; in the app "Forget this Hermes" and "Pair again" (its own entry only) | That device is refused at once | Any key; anything stored |
| **Rotate**: a new KEK starts | `hermes sealish rotate-keys` | New messages and titles are sealed with the new KEK | Stored items keep their KEK and DEK; the older KEKs stay handed out |
| **Relock**: a rotate, then stored items are sealed again | `hermes sealish rotate-keys --relock` | Every stored message and title is sealed with the new KEK and a new DEK; the older KEKs are deleted | Files on disk (a file's key is inside its message) |

Rotate and relock exist only on the Hermes machine. No operation starts another one: a revoke never rotates,
and a rotate relocks only with `--relock`.

## 2. Which one when

| Situation | Run |
|---|---|
| A phone is no longer used, or was paired again | Revoke. The app does it itself when it reaches Sealish |
| A phone is lost or stolen | Revoke, then relock. Revoke before a passphrase change |
| Someone else knows the pairing passphrase | Change the passphrase ([a passphrase change](encryption-and-pairing-protocol.md#a-passphrase-change)) |
| A new key from now on | Rotate |
| ECC-only phones were paired and are refused now | Relock |

- A passphrase change is none of the three. It replaces every device's
  [request key](encryption-and-pairing-protocol.md#the-request-mac) and changes no KEK. A device that is not
  revoked is given the new salt and asks for the new passphrase: it is kept out only while that passphrase is not
  typed on it.
- After a revoke alone, the device still holds its KEKs. Sealish refuses it, but those KEKs open whatever is
  sealed with them, if the ciphertext is obtained another way (another phone's traffic, a copy of `chats.db`).
- No operation takes back what a device already downloaded.

## 3. Rotate

```mermaid
sequenceDiagram
    autonumber
    participant H as Hermes machine
    participant I as Sealish
    participant A as App
    H->>I: hermes sealish rotate-keys
    Note over I: New KEK. Stored items are not touched
    I->>A: Sync: "kek" and one "keys" event name the new KEK id
    A->>I: GET /v1/keys (signed)
    I->>A: Every KEK that is handed out: the older ones and the new one
    A->>I: A message sealed with an older KEK
    I->>A: 409 old_key
    Note over A: Fetch the keys, seal with the new KEK, send again
```

- Every paired device, and every device paired later, gets all KEKs that are handed out and reads everything.
- `hermes sealish status` shows how many KEKs are kept.

## 4. Relock

```mermaid
flowchart TD
    A[New KEK] --> B[Each stored item of every profile:<br/>open, seal with the new KEK and a new DEK,<br/>replace in one database write]
    B --> C[Count while no process can seal:<br/>which KEKs does a stored item still name?]
    C -->|a KEK that nothing names| D[Delete it]
    C -->|a KEK that an item still names| E[Keep it, and say so]
```

Stored items are messages, titles and their copies in the sync log. The gateway keeps running.

| Question | Answer |
|---|---|
| What if it stops part-way? | Nothing is lost. Items not reached keep their KEK, and no KEK was deleted. Run the command again |
| When is a KEK deleted? | Only after the count finds no stored item that names it, in any profile. An item that cannot be opened keeps its KEK; an item whose KEK id cannot be read keeps all of them |
| What no longer opens afterwards? | Anything still sealed with a deleted KEK: a copy of `chats.db` from before the relock, recorded traffic from before |
| Can it be undone? | No |
| What do apps do? | They fetch the new KEK ([rotate](#3-rotate)) and keep the KEKs they have, so their own cache still opens |
| A system without file locks | No KEK is deleted |

[← Docs index](../index.md)
