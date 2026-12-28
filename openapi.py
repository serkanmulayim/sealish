"""Sealish's HTTP API as data: the route table the server registers, and the OpenAPI 3.1 document built from it.

One source of truth: ``server.py`` binds its handlers from ``ROUTES``, and ``document()`` describes the same
routes, so the spec and the server cannot drift apart. ``tools/openapi.py`` writes ``docs/openapi.json`` from
``document()``; the tests check that the file is current and that real responses match these schemas.
No imports beyond the standard library, so tools can load this file on its own.
"""

from typing import Any, NamedTuple, Optional


class Route(NamedTuple):
    """One API route: how the server binds it and how the spec describes it."""

    method: str  # HTTP method
    path: str  # aiohttp path template, e.g. /v1/p/{profile}/sync
    handler: str  # handler method name (on the hub, or on a profile's API under /v1/p/{profile})
    signed: bool  # needs request signing; its response is signed
    summary: str  # one line for the spec
    request: Optional[str]  # request body schema name ("binary" = raw encrypted bytes), or None
    response: str  # 200 response schema name ("binary" = raw encrypted bytes)
    errors: tuple[int, ...] = ()  # error statuses specific to this route


ROUTES: tuple[Route, ...] = (
    Route("GET", "/v1/health", "health", False, "Sealish's version and the protocols it serves", None, "Health",
          (403, 429)),
    Route("POST", "/v1/pair", "pair", False, "Pairing handshake (sealed boxes; see the encryption and pairing "
          "protocol). The request box carries the app's capability list and may carry device_type, what the "
          "device is; a field Sealish does not know is ignored. 403 codes: bad_code, bad_passphrase, "
          "pq_expected (a capable phone sent a P-256 request), pq_unavailable (this Sealish's Python lacks the "
          "algorithms), pq_required (this Sealish refuses ECC-only phones; the message is a sentence for the user)",
          "PairBoxes", "PairBoxes", (400, 403, 429)),
    Route("GET", "/v1/pq-keys", "pq_keys", False, "Sealish's post-quantum public keys (the app checks them against "
          "the fingerprint in the QR); 404 when this Sealish's Python lacks the algorithms", None, "PqKeys", (403, 404, 429)),
    Route("GET", "/v1/profiles", "list_profiles", True, "Profiles this Hermes serves and this device is assigned "
          "(every served profile, unless the owner assigned the device some profiles only on the Hermes machine)",
          None, "Profiles"),
    Route("PUT", "/v1/notifications", "notifications_on", True,
          "This phone turns its notifications through ntfy on (experimental): it gets what its ntfy app subscribes "
          "to, the server's address and this phone's own topic. Repeating it returns the same topic. Error code: "
          "notifications_off (this Hermes has them off)", "NotificationsOn", "Notifications", (400, 409)),
    Route("DELETE", "/v1/notifications", "notifications_off", True,
          "This phone turns its notifications off: Sealish forgets its topic and posts nothing to it any more", None,
          "Notifications"),
    Route("POST", "/v1/notifications/test", "notifications_test", True,
          "Post the normal fixed notification to this phone's own topic now; at most one per minute. Error codes: "
          "notifications_off (this phone has them off), rate_limited", None, "NotificationsTest", (409, 429)),
    Route("DELETE", "/v1/device", "revoke_self", True,
          "This device revokes its own entry (an app does this for its old entry after it paired again, and when it "
          "forgets a Hermes): the entry stops working at once; no new KEK starts and nothing stored changes", None, "Revoked"),
    Route("GET", "/v1/keys", "keys", True, "Every KEK Sealish hands out (older ones are deleted by a relock), locked to this device's agreement key", None, "Keys"),
    Route("PATCH", "/v1/p/{profile}", "rename_profile", True, "Rename a profile for every device", "ProfileRename",
          "ProfileResponse", (400, 404)),
    Route("DELETE", "/v1/p/{profile}", "remove_profile", True,
          "Stop serving a profile in apps (its chats stay on the Hermes machine)", None, "ProfileRemoved", (404, 409)),
    Route("GET", "/v1/p/{profile}/commands", "commands", True, "The profile's slash commands", None, "Commands",
          (404,)),
    Route("GET", "/v1/p/{profile}/conversations", "list_conversations", True,
          "Conversations by last activity, newest first, a page at a time", None, "ConversationPage", (400, 404)),
    Route("GET", "/v1/p/{profile}/conversations/{item_id}/messages", "list_messages", True,
          "A conversation's messages, newest first, a page at a time (older ones while scrolling up)", None,
          "MessagePage", (400, 404)),
    Route("DELETE", "/v1/p/{profile}/conversations/{item_id}", "delete_conversation", True,
          "Delete a conversation (and Hermes's sessions of it)", None, "Deleted", (404,)),
    Route("PATCH", "/v1/p/{profile}/conversations/{item_id}", "rename_conversation", True,
          "Rename a conversation (sealed title)", "RenameRequest", "ConversationResponse", (400, 404, 409)),
    Route("POST", "/v1/p/{profile}/messages", "send", True, "Send a message (idempotent on id)", "SendRequest",
          "MessageResponse", (400, 404, 409, 410, 413)),
    Route("GET", "/v1/p/{profile}/sync", "sync", True, "Events after a cursor; long-poll up to wait seconds", None,
          "Sync", (400, 404)),
    Route("GET", "/v1/p/{profile}/files/{item_id}", "download", True, "Download an encrypted file", None, "binary",
          (404,)),
    Route("POST", "/v1/p/{profile}/files", "upload", True, "Upload an encrypted file", "binary", "FileResponse",
          (400, 404, 409, 410, 413, 429)),
    Route("POST", "/v1/p/{profile}/cards/{item_id}/answer", "answer_card", True,
          "Answer an approval or question card", "CardAnswer", "MessageResponse", (400, 403, 404, 409)),
)

_STR = {"type": "string"}  # a JSON string
_B64 = {"type": "string", "description": "base64url, no padding"}  # binary data as text
_NUM = {"type": "number"}  # a JSON number


def _obj(props: dict[str, Any], required: Optional[list[str]] = None, extra: bool = True) -> dict[str, Any]:
    """An object schema; ``required`` defaults to every property."""
    out: dict[str, Any] = {"type": "object", "properties": props,
                           "required": list(props) if required is None else required}
    if not extra:
        out["additionalProperties"] = False
    return out


def _ref(name: str) -> dict[str, str]:
    """A reference to a component schema."""
    return {"$ref": f"#/components/schemas/{name}"}


SCHEMAS: dict[str, Any] = {
    "Error": _obj({"error": _obj({"code": _STR, "message": _STR, "device": {
                       "type": "string", "description": "only with unauthorized for a revoked device: its id"}},
                       ["code", "message"]),
                   "server_time": {"type": "integer", "description": "only with bad_time"},
                   "salt": {"type": "string", "description": "only with passphrase_changed: the new passphrase "
                            "salt (empty: no passphrase), base64url of AES-256-GCM under HKDF(device secret, "
                            "\"salt\"), AAD ssmp/v1|salt|<device_id> (ssmp/v2 for a post-quantum device)"}},
                  ["error"]),
    "Health": _obj({"server": {"const": "ssmp"}, "version": _STR,
                    "protocol": _obj({"min": {"type": "integer"}, "max": {"type": "integer"},
                                      "deprecated": {"type": "array", "items": {"type": "integer"}}}),
                    "post_quantum": {"type": "boolean", "description": "this Sealish pairs phones that support it "
                                     "in post-quantum mode (false: its Python lacks the algorithms)"}}),
    "PairBoxes": _obj({"epk": {**_B64, "description": "one-time public key, uncompressed P-256, base64url"},
                       "box": {**_B64, "description": "AES-256-GCM sealed JSON: IV | ciphertext | tag, base64url. "
                               "Request: the code, the device name, the device's public keys, caps (its "
                               "capability list: ml-kem-1024, ml-dsa-87; none = P-256 mode) and, optional, "
                               "device_type (what the device is, e.g. Samsung SM-S921B: up to 40 characters of "
                               "letters, digits, spaces and - _ . , ( ) + /; other characters are left out; a "
                               "label, no proof). Answer: device_id "
                               "and the KEKs, as in GET /v1/keys"},
                       "pq": _obj({"ct": {**_B64, "description": "ML-KEM-1024 ciphertext: in the request for "
                                          "Sealish's ML-KEM key, in the answer for the app's one-time ML-KEM key"},
                                   "epk": {**_B64, "description": "request only: the app's one-time ML-KEM-1024 "
                                           "public key"}}, ["ct"])}, ["epk", "box"]),
    "PqKeys": _obj({"kem": {**_B64, "description": "Sealish's ML-KEM-1024 public key (1568 bytes)"},
                    "dsa": {**_B64, "description": "Sealish's ML-DSA-87 public key (2592 bytes)"}}),
    "Keys": _obj({"current": {**_STR, "description": "id of the KEK for new items"},
                  "epk": {**_B64, "description": "Sealish's one-time public key for this delivery"},
                  "pq": _obj({"ct": {**_B64, "description": "post-quantum devices only: ML-KEM-1024 ciphertext for "
                                     "the device's ML-KEM key"}}),
                  "keys": {"type": "array", "items": _obj({"id": _STR, "key": {
                      **_B64, "description": "KEK sealed with HKDF(ECDH(x, agreement key), \"kek\"); for a "
                      "post-quantum device with HKDF-SHA384(ECDH secret + ML-KEM secret + delivery key, \"kek\"), "
                      "the delivery key being HKDF-SHA384(device secret, \"kek-delivery\")"}})}},
                 ["current", "epk", "keys"]),
    "Profile": _obj({"id": _STR, "name": _STR, "voice": {"type": "boolean"}}, ["id", "name"]),
    "Ntfy": _obj({"url": {**_STR, "description": "the ntfy server as phones reach it: https://<Tailscale name>:<port>"},
                  "topic": {**_STR, "description": "this phone's own topic: sealish- and random characters"}},
                 ["url", "topic"]),
    "NotificationsOn": _obj({"client": {**_STR, "description": "the app's id in Sealish's fixed list of clients (e.g. "
                                        "sealwing): selects the notification's title, text and tap link. Unknown or "
                                        "missing: a neutral notification"},
                             "platform": {**_STR, "description": "android or ios; an iPhone makes Sealish turn on "
                                          "ntfy's wake-up through ntfy.sh"}}),
    "Notifications": _obj({"ntfy": {"anyOf": [_ref("Ntfy"), {"type": "null"}]}}),
    "NotificationsTest": _obj({"sent": {"type": "boolean", "description": "the ntfy server took the notification"},
                               "problem": {**_STR, "description": "why not, when sent is false"}}, ["sent"]),
    "Revoked": _obj({"revoked": {"type": "boolean", "description": "always true"}}, ["revoked"]),
    "Profiles": _obj({"profiles": {"type": "array", "items": _ref("Profile")},
                      "notifications": {"type": "boolean", "description": "this Hermes has notifications through "
                                        "ntfy turned on (for every profile it serves)"}}, ["profiles"]),
    "ProfileRename": _obj({"name": {**_STR, "description": "1-40 characters after trimming, none of $ ` \\ \" ' # ="}}),
    "ProfileResponse": _obj({"profile": _ref("Profile")}),
    "ProfileRemoved": _obj({"removed": {**_STR, "description": "the profile id"}}),
    "Commands": _obj({"commands": {"type": "array", "items": _obj(
        {"name": _STR, "description": _STR, "args": _STR}, ["name"])}}),
    "Envelope": _obj({"v": {"const": 1}, "kek": _STR, "dek": _B64, "ct": _B64}),
    "Message": _obj({"id": _STR, "conversation_id": _STR, "sender": {"enum": ["user", "agent"]},
                     "type": {"enum": ["text", "file", "card", "metrics", "transcript"],
                              "description": "transcript: the user's voice message as text, body {text}. The "
                              "message is sent as a file (voice); when Hermes has transcribed it, a message "
                              "event with the same id replaces it and the recording is deleted on Sealish"},
                     "enc": _ref("Envelope"),
                     "status": {"enum": ["sent", "delivered", "failed"]}, "created": _NUM}),
    "MessageResponse": _obj({"message": _ref("Message")}),
    "SendRequest": _obj({"id": _STR, "conversation_id": _STR, "type": {"enum": ["text", "file"]},
                         "enc": _ref("Envelope")}),
    "Conversation": _obj({"id": _STR, "title": _ref("Envelope"), "created": _NUM, "updated": _NUM}),
    "ConversationResponse": _obj({"conversation": _ref("Conversation")}),
    "ConversationPage": _obj({"conversations": {"type": "array", "items": _ref("Conversation")},
                              "more": {"type": "boolean", "description": "older pages exist"}}),
    "MessagePage": _obj({"messages": {"type": "array", "items": _ref("Message")},
                         "more": {"type": "boolean", "description": "older messages exist"}}),
    "RenameRequest": _obj({"title": _ref("Envelope")}),
    "Deleted": _obj({"agent_session": {"enum": ["deleted", "pending"]}}),
    "Event": _obj({"seq": {"type": "integer"},
                   "kind": {"type": "string", "description": "message, status, conversation, conversation_deleted, keys, notice; "
                                                             "apps ignore unknown kinds. A message event whose id the "
                                                             "app already has replaces that message (an answered "
                                                             "card, a voice message turned into its transcript)"},
                   "data": {"type": "object"}}),
    "Sync": _obj({"events": {"type": "array", "items": _ref("Event")}, "cursor": {"type": "integer"},
                  "more": {"type": "boolean"}, "typing": {"type": "array", "items": _STR},
                  "boot": {**_STR, "description": "changes each time Sealish starts (a restart)"},
                  "kek": {**_STR, "description": "id of the current KEK; an app that lacks it fetches the keys"}},
                 ["events", "cursor", "more", "typing"]),
    "FileResponse": _obj({"file": _obj({"id": _STR, "size": {"type": "integer"}})}),
    "CardAnswer": _obj({"value": {**_STR, "description": "one option value, or \"other\""}}),
}

_PARAMS: dict[str, Any] = {
    "Protocol": {"name": "X-SSMP-Protocol", "in": "header", "required": True, "schema": {"type": "integer"},
                 "description": "The protocol version the app speaks"},
    "Device": {"name": "X-SSMP-Device", "in": "header", "required": True, "schema": _STR,
               "description": "device_id from pairing"},
    "Time": {"name": "X-SSMP-Time", "in": "header", "required": True, "schema": _STR,
             "description": "Unix time in seconds; within 5 minutes of Sealish's clock"},
    "Nonce": {"name": "X-SSMP-Nonce", "in": "header", "required": True, "schema": _STR,
              "description": "16 random bytes, base64url, never reused"},
    "Signature": {"name": "X-SSMP-Signature", "in": "header", "required": True, "schema": _STR,
                  "description": "ECDSA P-256/SHA-256 (DER, base64url) by the device's signing key over "
                                 "ssmp/v1|req|METHOD|path?query|time|nonce|body hash (a post-quantum device: "
                                 "over ssmp/v2|req|…, with a SHA-384 body hash)"},
    "SignaturePq": {"name": "X-SSMP-Signature-PQ", "in": "header", "required": False, "schema": _STR,
                    "description": "Post-quantum devices only, and required for them: ML-DSA-87 (base64url) by the "
                                   "device's ML-DSA key over the same ssmp/v2|req|… string"},
    "Mac": {"name": "X-SSMP-Mac", "in": "header", "required": True, "schema": _STR,
            "description": "HMAC (base64url) of the same request string under the device's request key "
                           "(from the device secret of pairing, the current passphrase key and the device id): HMAC-SHA256 over the ssmp/v1 string, or HMAC-SHA384 over the ssmp/v2 string "
                           "for a post-quantum device. Missing: 401 mac_required; wrong: 401 bad_mac, or 401 passphrase_changed "
                           "with the new salt when the device is behind a passphrase change; after 10 wrong "
                           "ones of a device in a minute, every request of it: 429 rate_limited"},
    "Token": {"name": "X-SSMP-Token", "in": "header", "required": False, "schema": _STR,
              "description": "Only when Sealish has a pairing passphrase: base64url of HMAC-SHA384(HKDF(passphrase "
                             "key, \"api-token\"), ssmp/v2|open|METHOD|path?query|time|nonce|body hash), with the "
                             "time and nonce of X-SSMP-Time and X-SSMP-Nonce and a SHA-384 body hash. Without it, "
                             "403 passphrase_required. A token passes one request: a time more than 5 minutes off "
                             "gets 401 bad_time, a nonce used before 401 replayed. Health may instead be signed by "
                             "a paired device, like the signed calls"},
    "TokenTime": {"name": "X-SSMP-Time", "in": "header", "required": False, "schema": _STR,
                  "description": "With X-SSMP-Token: Unix time in seconds; within 5 minutes of Sealish's clock"},
    "TokenNonce": {"name": "X-SSMP-Nonce", "in": "header", "required": False, "schema": _STR,
                   "description": "With X-SSMP-Token: 16 random bytes, base64url, never reused"},
    "profile": {"name": "profile", "in": "path", "required": True, "schema": _STR,
                "description": "profile id (default = the main profile). A profile that the device is not "
                               "assigned answers 404 unknown_profile on every route, also a sync that is "
                               "waiting: the same answer as for a profile that is not there"},
    "item_id": {"name": "item_id", "in": "path", "required": True,
                "schema": {"type": "string", "pattern": "^[A-Za-z0-9_-]{8,64}$"}},
    "cursor": {"name": "cursor", "in": "query", "schema": {"type": "integer", "default": 0},
               "description": "events after this sequence number; -1 = only the latest cursor"},
    "wait": {"name": "wait", "in": "query", "schema": {"type": "integer", "minimum": 0, "maximum": 600},
             "description": "seconds to wait for news (long-poll)"},
    "conversation_id": {"name": "conversation_id", "in": "query", "required": True, "schema": _STR},
    "before": {"name": "before", "in": "query", "schema": {"type": "string", "pattern": "^[A-Za-z0-9_-]{8,64}$"},
               "description": "the last id of the previous page (the oldest item the app has); empty = newest"},
    "limit": {"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 200,
                                                         "default": 50}},
    "id": {"name": "id", "in": "query", "required": True, "schema": _STR, "description": "the file id"},
}

_RESPONSE_SIGNATURE = {"X-SSMP-Signature": {
    "schema": _STR, "description": "ECDSA by Sealish's pairing key over ssmp/v1|resp|request nonce|status|body hash "
                                   "(to a post-quantum device: over ssmp/v2|resp|…, with a SHA-384 body hash)"},
    "X-SSMP-Signature-PQ": {
    "schema": _STR, "description": "To a post-quantum device only: ML-DSA-87 by Sealish's ML-DSA key over the same "
                                   "ssmp/v2|resp|… string"},
    "X-SSMP-Mac": {
    "schema": _STR, "description": "HMAC (base64url) of the same response string under the device's request key: "
                                   "HMAC-SHA256, or HMAC-SHA384 to a post-quantum device"}}


def _content(schema: str) -> dict[str, Any]:
    """Request or response content for a schema name."""
    if schema == "binary":
        return {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}
    return {"application/json": {"schema": _ref(schema)}}


def _operation(route: Route) -> dict[str, Any]:
    """The OpenAPI operation of one route."""
    params = [{"$ref": "#/components/parameters/Protocol"}] if route.path != "/v1/health" else []
    if route.signed:
        params += [{"$ref": f"#/components/parameters/{n}"} for n in ("Device", "Time", "Nonce", "Signature",
                                                                    "SignaturePq", "Mac")]
    else:
        params += [{"$ref": f"#/components/parameters/{n}"} for n in ("Token", "TokenTime", "TokenNonce")]
    for name in ("profile", "item_id"):
        if "{" + name + "}" in route.path:
            params.append({"$ref": f"#/components/parameters/{name}"})
    if route.handler == "sync":
        params += [{"$ref": "#/components/parameters/cursor"}, {"$ref": "#/components/parameters/wait"}]
    if route.handler in ("list_conversations", "list_messages"):
        params += [{"$ref": "#/components/parameters/before"}, {"$ref": "#/components/parameters/limit"}]
    if route.handler == "upload":
        params += [{"$ref": "#/components/parameters/conversation_id"}, {"$ref": "#/components/parameters/id"}]
    ok: dict[str, Any] = {"description": "OK", "content": _content(route.response)}
    if route.signed:
        ok["headers"] = _RESPONSE_SIGNATURE
    responses: dict[str, Any] = {"200": ok}
    # 401: a signed call that is refused, or an unsigned one whose right token is stale or was used before.
    statuses = set(route.errors) | {401} | ({426} if route.path != "/v1/health" else set())
    for status in sorted(statuses):
        responses[str(status)] = {"description": "Error (see the API errors)", "content": _content("Error")}
    op: dict[str, Any] = {"operationId": route.handler, "summary": route.summary, "parameters": params,
                          "responses": responses}
    if route.request:
        op["requestBody"] = {"required": True, "content": _content(route.request)}
    if route.signed:
        op["security"] = [{"ssmpSignature": []}]
    return op


def document(version: str = "") -> dict[str, Any]:
    """The OpenAPI 3.1 document of Sealish's API."""
    paths: dict[str, Any] = {}
    for route in ROUTES:
        paths.setdefault(route.path, {})[route.method.lower()] = _operation(route)
    return {
        "openapi": "3.1.0",
        "info": {"title": "Sealish API", "version": version or "0",
                 "description": "Chat API an app speaks to Sealish. Keys, encryption, pairing and signing: "
                                "docs/chapters/encryption-and-pairing-protocol.md."},
        "paths": paths,
        "components": {
            "schemas": SCHEMAS,
            "parameters": _PARAMS,
            "securitySchemes": {"ssmpSignature": {
                "type": "apiKey", "in": "header", "name": "X-SSMP-Signature",
                "description": "Not a secret key: an ECDSA signature per request, with X-SSMP-Device, "
                               "X-SSMP-Time and X-SSMP-Nonce. See the encryption and pairing protocol."}},
        },
    }
