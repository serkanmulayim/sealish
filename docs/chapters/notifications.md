[← Docs index](../index.md)

# Push notifications through ntfy (experimental)

- [1. What it does](#1-what-it-does)
- [2. Turn it on](#2-turn-it-on)
- [3. The phone](#3-the-phone)
- [4. What Sealish does by itself](#4-what-sealish-does-by-itself)
- [5. Who can post and read](#5-who-can-post-and-read)
- [6. When something is wrong](#6-when-something-is-wrong)

## 1. What it does

[ntfy](https://ntfy.sh) is a push notification server with its own phone app. With notifications turned on, Sealish runs an
ntfy server next to the gateway and posts one fixed notification when Hermes writes while a phone is not connected;
the ntfy app on that phone shows it. Off by default. **Experimental**: when it fails, notifications do not arrive;
chats are never affected.

Most setups do not need it. The app has its own notifications, and what ntfy adds depends on the phone. Android
lets an app keep a process running in the background, so the app stays connected to Sealish (a long poll) and shows
each message itself. iOS does not: a closed app is woken only by a push notification, which is what ntfy sends.

The two side by side:

| | Android | iPhone and iPad |
|---|---|---|
| The app's own notifications (Settings → Notify in the background) | At once. They show the reply or the approval, and a tap opens that chat. | When iOS lets the app check: about every 15 minutes or more. |
| They stop when | the phone restarts or Android stops the app, until the app is opened again | iOS decides; the app cannot change it |
| Push notifications through ntfy | At once. Always the same line, never the message; a tap opens the app. | At once. Always the same line, never the message; a tap opens the app. |
| Use ntfy when | the app should not stay connected in the background, or Android keeps stopping it | notifications should arrive at once |
| Subscribing in the ntfy app | one button in the app (**Open in ntfy**) | by hand: copy server and topic from the app |
| What leaves your machines | nothing: the ntfy app talks to your server only | per notification, one request to `ntfy.sh` with a message id and a SHA-256 of the topic's address ([section 4](#4-what-sealish-does-by-itself)); Apple then wakes the ntfy app |

With both kinds on, a connected app shows the message itself and ntfy sends nothing.

```mermaid
sequenceDiagram
    participant H as Hermes
    participant I as Sealish
    participant N as ntfy server (same machine)
    participant P as ntfy app (phone)
    H->>I: reply, file, approval or question
    I->>I: wait 10 s: does this phone ask for news?
    I->>N: POST /<this phone's topic>: "You have messages in Sealwing"
    N->>P: notification (through Tailscale)
    P->>P: tap opens the app
```

- **Needs [Tailscale](tailscale.md)** on the Hermes machine and on the phone. Phones reach ntfy only at
  `https://<machine>.<tailnet>.ts.net:8443`; ntfy itself listens on `127.0.0.1`.
- **Always the same notification** for an app: title `Sealwing`, text `You have messages in Sealwing`, a tap opens the
  app. Nothing from a chat, a profile or a device is in it. An app Sealish does not know gets `Hermes`,
  `You have new messages`, no tap link.
- **One topic per phone** (`sealish-` and 12 random characters), for every profile Sealish serves.
- **Only its profiles:** a phone is told nothing of a profile it is
  [not assigned](setup.md#31-profiles-of-a-phone).
- **A connected phone gets none:** it asks Sealish for news right after every message.
- **One at a time:** after a notification, the next one for that phone is sent only after it asked Sealish for news.
- **Not for notices:** "Hermes is restarting" and "Gateway online" send none.
- `hermes send` and cron jobs that run outside the gateway notify every phone that is assigned the profile at
  once (they cannot see which phone is connected).

Why ntfy, and what it sees: [optional dependencies](optional-dependencies.md#3-ntfy).

## 2. Turn it on

1. Install the ntfy program on the Hermes machine. Sealish does not install it. On Debian or Ubuntu (`arch=amd64` on
   Intel or AMD machines; other systems: [docs.ntfy.sh/install](https://docs.ntfy.sh/install/)):

   ```
   sudo mkdir -p /etc/apt/keyrings
   sudo curl -L -o /etc/apt/keyrings/ntfy.gpg https://archive.ntfy.sh/apt/keyring.gpg
   echo "deb [arch=arm64 signed-by=/etc/apt/keyrings/ntfy.gpg] https://archive.ntfy.sh/apt stable main" | sudo tee /etc/apt/sources.list.d/ntfy.list
   sudo apt update && sudo apt install ntfy
   ```

   Do not start it as a service: Sealish starts its own (`sudo systemctl disable --now ntfy` after the install
   above). Without sudo: download the ntfy program for your system from
   [ntfy's releases](https://github.com/binwiederhier/ntfy/releases) into your home folder and name it:
   `hermes sealish ntfy on --program /path/to/ntfy`. It must be a build with the server in it (Homebrew's on macOS
   has none).
2. Answer yes to the notifications question in `hermes sealish setup` (asked after the choice "Tailscale", when
   Tailscale is connected on the machine), or run:

   ```
   hermes sealish ntfy on
   ```

   Nothing is asked: Sealish reads the machine's Tailscale name (`tailscale status --json`, read only).
3. Run this line, once. On Linux it needs `sudo`, because only root may change what Tailscale offers
   ([why](tailscale.md#2-the-commands-that-need-sudo)); Sealish never runs it:

   ```
   sudo tailscale serve --bg --https=8443 http://127.0.0.1:2586
   ```

   If Tailscale prints a web address, open it and turn on HTTPS certificates; the command then finishes by itself.
   Turning on HTTPS
   certificates makes the machine's Tailscale name public in certificate logs (rename the machine first if its name
   should not be public, then run `hermes sealish ntfy on` again); it stays reachable only inside your tailnet.
4. `hermes gateway restart`, then `hermes sealish ntfy test`.

`hermes sealish ntfy` shows the state; `ntfy off` turns the notifications off (then restart the gateway).

## 3. The phone

Both need the ntfy app ([docs.ntfy.sh/subscribe/phone](https://docs.ntfy.sh/subscribe/phone/)) and Tailscale turned
on. No account or password is entered in the ntfy app.

**Android**

1. In the Sealwing app: Settings → Notifications → **Notify through ntfy**. The phone gets its own topic from Sealish
   ([API](api.md#2-endpoints)).
2. **Open in ntfy**: the ntfy app opens, subscribed to that server and topic. Allow its notifications.
3. Turn **Notify in the background** off, or the app shows the messages itself and ntfy sends nothing.
4. **Send a test notification** shows whether it arrives.

**iPhone and iPad**

1. In the Sealwing app: Settings → Notifications → **Notify through ntfy**.
2. In the ntfy app: **+**, turn on "Use another server", and paste the server and the topic (the app has a copy
   button for each). Allow its notifications.
3. **Send a test notification** shows whether it arrives.

Switching it off in the app, or `hermes sealish revoke`, makes Sealish forget the phone's topic: nothing is posted to it
any more.

## 4. What Sealish does by itself

- Starts ntfy when the gateway starts and stops it with the gateway, as the user that owns Hermes. Its
  configuration, data and log are in `plugin-data/sealish/ntfy` of the main Hermes home.
- Writes ntfy's configuration at every start and sets its access rules ([section 5](#5-who-can-post-and-read)).
- Checks after every start that ntfy refuses a post without Sealish's account; a server that accepts one is not used.
- Starts ntfy again when it stops by itself (at most 3 times in 10 minutes), and replaces one that a crashed
  gateway left running.
- **iPhones:** iOS wakes an app only through Apple's push service, which the ntfy app reaches through `ntfy.sh`.
  When the first iPhone turns its switch on, Sealish restarts ntfy with `upstream-base-url: https://ntfy.sh`; ntfy
  then sends `ntfy.sh` one request per notification holding a message id and a SHA-256 of the topic's address
  ([ntfy: iOS instant notifications](https://docs.ntfy.sh/config/#ios-instant-notifications)). When no iPhone has
  the switch on any more, Sealish takes the setting away. The setting covers the whole server, also Android phones'
  topics. Android phones connect to your server directly.

## 5. Who can post and read

| Who | May |
|---|---|
| Sealish's ntfy account (password made by Sealish, in a file only the owner reads) | post to `sealish-*`; read nothing |
| Anyone who reaches the server (your tailnet), without an account | read a topic `sealish-*` whose name they know |
| Everyone else, everything else | nothing (`auth-default-access: deny-all`; no web app, no sign-up) |

- A phone's topic is its secret: it is sent to that phone only, over the paired connection.
- ntfy limits requests per visitor, which makes guessing a topic (62 bits) impractical.
- Phones' requests arrive over HTTPS from `tailscale serve`, with Tailscale's certificate (checked the ordinary way,
  not pinned); Sealish itself posts over `http://127.0.0.1`, which does not leave the machine.
- Someone who controls the Hermes machine can send any notification. With the machine they also have Hermes, its
  keys and every chat.

## 6. When something is wrong

`hermes sealish status` (line "Notifications") and the gateway log say what. Chats work in every case.

| Message | Meaning |
|---|---|
| the ntfy program is not installed / has no server in it | [Section 2](#2-turn-it-on), step 1 |
| port 2586 on this machine is in use by another program | Stop the other program (e.g. an ntfy system service), or set another `port` in `plugin-data/sealish/ntfy/settings.json` and run the `tailscale serve` line with it |
| the ntfy server accepts posts without Sealish's account | Sealish does not use it; another ntfy answers on that port |
| ntfy stopped … times in a short time | See `plugin-data/sealish/ntfy/ntfy.log`; then restart the gateway |
| `https://…ts.net:8443` does not answer (`ntfy test`) | The `tailscale serve` line of section 2 is missing, or HTTPS certificates are off |
| The notifications need Tailscale on this machine | Tailscale is not installed, not running or not logged in (in a container it runs on the host) |

[← Docs index](../index.md)
