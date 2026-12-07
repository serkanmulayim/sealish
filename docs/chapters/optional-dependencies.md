[← Docs index](../index.md)

# Optional dependencies

- [1. Overview](#1-overview)
- [2. Tailscale](#2-tailscale)
- [3. ntfy](#3-ntfy)

## 1. Overview

Sealish works without any other app on the same network. These two are optional.

| App | Used for | Without it | Configure |
|---|---|---|---|
| [Tailscale](https://tailscale.com) | The phone reaches Hermes from anywhere | Same network only, or [another route](setup.md#2-setup) | [Tailscale](tailscale.md) |
| [ntfy](https://ntfy.sh) | "You have messages" while the app is closed | The app's own background notifications | [Notifications](notifications.md) |

## 2. Tailscale

Why Tailscale:

- No port is opened to the internet: only your own devices reach Sealish.
- It works from any network, also behind a home router, with no router setup.
- It carries traffic encrypted between your devices and does not read it.

What it means:

- Sealish does not rely on it for secrecy: content is encrypted between the app and Sealish, and Sealish's HTTPS certificate is pinned
  ([security](security.md)).
- It sees which of your devices connect, and when.
- When it is down, the phone cannot reach Hermes away from home. Messages wait; nothing is lost.

## 3. ntfy

Experimental. Why ntfy:

- It is open source, and Sealish runs the server itself, next to the gateway: no account at a notification service.
- It has phone apps for Android and iOS that receive while the chat app is closed. iOS allows that only through
  Apple's push service, which ntfy's app already uses, so the chat app needs no Apple push key and no Google service.
- Sending is one HTTP request, so Sealish needs no extra library.

What it means:

- Sealish relies on it only to deliver one fixed notification. Messages stay in Sealish and are read in the app.
- It needs Tailscale, and the ntfy program installed on the Hermes machine; Sealish starts and configures it
  ([notifications](notifications.md#4-what-sealish-does-by-itself)).
- It sees the fixed text and the time. While an iPhone has notifications on, `ntfy.sh` and Apple also see a message
  id and a hash of the topic's address, for every notification.
- When it is down, there is no notification; chats work as before.

[← Docs index](../index.md)
