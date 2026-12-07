"""Push notifications through ntfy (https://ntfy.sh), experimental: "you have messages" for phones whose app is closed.

Sealish runs an ntfy server next to the gateway and posts one fixed notification to a topic per phone; the ntfy app
on the phone shows it. Spec: docs/chapters/notifications.md.

- ``settings``: the deployment's settings, the fixed list of clients, topics, the Tailscale name.
- ``ntfy_server``: the ntfy program as a child process: its configuration, start, checks, stop.
- ``notifier``: when to post and to which phones; the calls behind the API routes.

Hardened:
- Fixed content: title, text and tap link come from Sealish's own list of clients (``settings.CLIENTS``). Nothing
  from a chat, a model, a file, a profile or a device is put into a notification; a device only selects an entry.
- Only Sealish posts: the ntfy server refuses everyone by default, Sealish's account may only write ``sealish-*`` and
  anyone may only read ``sealish-*``; Sealish checks after every start that a post without its account is refused.
- One random topic per phone: a phone learns only its own; a revoked or switched-off phone gets no more posts.
- Tailscale only: phones reach ntfy at ``https://<name>.ts.net:<port>``; ntfy itself listens on 127.0.0.1.
- No failure here reaches a chat, a sync or the gateway's start.
"""
