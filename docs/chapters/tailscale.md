[← Docs index](../index.md)

# Tailscale

- [1. Set it up](#1-set-it-up)
- [2. The commands that need sudo](#2-the-commands-that-need-sudo)
- [3. Take it away](#3-take-it-away)

## 1. Set it up

[Tailscale](https://tailscale.com) puts the phone and the Hermes machine on one private network (a tailnet), so the
phone reaches Sealish from anywhere, and only your tailnet can reach it. Content is then encrypted three times:
Tailscale's tunnel, HTTPS, and Sealish's own encryption layer. The first two rest on elliptic-curve cryptography;
against an attacker who can break it, only the third counts
([security](security.md#26-an-attacker-who-can-break-elliptic-curve-cryptography)).

1. Create a Tailscale account. Install the Tailscale app on the phone, sign in, and turn the VPN on.
2. Install Tailscale where Hermes runs (inside the VM, if there is one), and sign in to the same account:
   - Linux: install it as [tailscale.com/download/linux](https://tailscale.com/download/linux) shows, then
     `sudo tailscale up --hostname=my-hermes`, and open the login link it prints.
   - macOS or Windows: install the app from [tailscale.com/download](https://tailscale.com/download).
3. On the same machine, once ([why sudo](#2-the-commands-that-need-sudo)):

   ```
   sudo tailscale serve --bg --tcp=8790 tcp://127.0.0.1:8790
   ```

4. Run `hermes sealish setup`:
   - Route: choose **1**
   - Address: enter `my-hermes:8790` (the machine's Tailscale name)
   - Profiles: choose the profiles to serve
5. Run `hermes gateway restart`, then `hermes sealish pair`, and scan the QR in the app.

To check: turn Wi-Fi off on the phone, keep Tailscale on, and open this Hermes in the app.

## 2. The commands that need sudo

You run these yourself, once. Sealish never uses sudo and never runs them.

| Command | For | When |
|---|---|---|
| `sudo tailscale serve --bg --tcp=8790 tcp://127.0.0.1:8790` | the app reaches Sealish | once, at setup |
| `sudo tailscale serve --bg --https=8443 http://127.0.0.1:2586` | the ntfy app reaches Sealish's ntfy server ([notifications](notifications.md)) | once, only with notifications |
| `sudo tailscale serve --tcp=8790 off`, `sudo tailscale serve --https=8443 off` | take them away | when [removing Sealish](setup.md#8-removing-sealish) |

- **Why sudo:** Tailscale's service (`tailscaled`) runs as root and owns the machine's place in the tailnet.
  Any user may read its state (`tailscale status`, `tailscale serve status`); changing it, which includes opening
  one of the machine's ports to the tailnet, is allowed only to root. On macOS and Windows the Tailscale app runs
  as you, and the lines work without `sudo`.
- **They stay:** Tailscale keeps the entries across restarts of the machine, of Tailscale and of the gateway.
- **What they open:** the named port, to devices of your tailnet only (`tailscale serve status` shows it).
  Sealish and ntfy themselves listen on `127.0.0.1`.
- **Without sudo each time:** `sudo tailscale set --operator=$USER` (once) lets that user change Tailscale
  without sudo. Every program of that user, Hermes and its agent included, can then do the same: serve other
  ports, or disconnect the machine. Not recommended where the agent runs as that user.
- **Without any sudo:** [route 2](setup.md#2-setup) with the machine's Tailscale name as the address. Sealish then
  listens on all of the machine's networks, not only for the tailnet, and the notifications are not available.

## 3. Take it away

```
tailscale serve status                       # what is offered now
sudo tailscale serve --tcp=8790 off
sudo tailscale serve --https=8443 off        # only with notifications
```

`hermes sealish purge` tries both lines without sudo and prints them when Tailscale refuses.

[← Docs index](../index.md)
