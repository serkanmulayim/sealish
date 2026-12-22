"""A reference Sealish app in Python: pairing handshake, encrypted messages, titles and files.

Used by the tests to play the phone; it also documents, in code, what an app has to do.
"""

import json
import secrets
import time
import uuid
from typing import Any, Optional

import httpx
from cryptography.hazmat.primitives.asymmetric import ec


class Signer(httpx.Auth):
    """Signs every call with the device's signing key and checks Sealish's signature on every answer."""

    requires_request_body = True  # the signature covers the body
    requires_response_body = True  # so does the answer's

    def __init__(self, app: "App") -> None:
        self.app = app  # the paired app whose keys sign

    def auth_flow(self, request: httpx.Request):
        """Add the signature headers, send, then verify the answer (CryptoError if it is not Sealish's)."""
        if request.url.path == "/v1/pair":  # the only call a paired app never signs (health is signed, as in apps)
            yield request
            return
        c = self.app.c
        timestamp, nonce = str(int(time.time()) + self.app.clock_offset), c.b64e(secrets.token_bytes(c.NONCE_BYTES))
        request.headers.update({"X-SSMP-Device": self.app.device_id, "X-SSMP-Time": timestamp,
                                "X-SSMP-Nonce": nonce})
        pq = self.app.pq  # a post-quantum pairing: both signatures, over the ssmp/v2 strings
        text = (c.pq_request_string if pq else c.request_string)(
            request.method, request.url.raw_path.decode(), timestamp, nonce, request.content)
        request.headers["X-SSMP-Signature"] = c.ecdsa_sign(self.app.sign_key, text)
        if pq and self.app.send_pq_signature:
            request.headers["X-SSMP-Signature-PQ"] = c.mldsa_sign(self.app.dsa_key, text)
        mac = c.pq_mac if pq else c.mac  # the MAC under the request key, over the same string
        if self.app.send_mac:
            request.headers["X-SSMP-Mac"] = mac(self.app.request_key, text)
        response = yield request
        if not self.app.verify_answers or self.app.passphrase_changed(response):
            return  # a passphrase_changed refusal is unsigned, but its salt opens with the device secret
        answer = (c.pq_response_string if pq else c.response_string)(nonce, response.status_code, response.content)
        if not c.ecdsa_ok(self.app.server_key, answer, response.headers.get("X-SSMP-Signature", "")):
            raise c.CryptoError(f"unsigned or changed answer (HTTP {response.status_code})")
        if pq and not c.mldsa_ok(self.app.server_dsa, answer, response.headers.get("X-SSMP-Signature-PQ", "")):
            raise c.CryptoError(f"answer without Sealish's ML-DSA signature (HTTP {response.status_code})")
        if not c.mac_ok(self.app.request_key, answer, response.headers.get("X-SSMP-Mac", ""), pq):
            raise c.CryptoError(f"answer without this device's MAC (HTTP {response.status_code})")


class App:
    """One paired app: its device id, its two key pairs (stand-ins for hardware-held keys) and the KEKs, talking
    to Sealish through an httpx.AsyncClient."""

    def __init__(self, http, crypto, caps: Optional[list[str]] = None) -> None:
        self.caps = caps  # capabilities the app lists when pairing (crypto.PQ_CAPS); None = an older app, no list
        self.pq = False  # paired in post-quantum mode
        self.send_pq_signature = True  # tests turn it off to send only the ECDSA signature
        self.send_mac = True  # tests turn it off to send a call without its MAC
        self.verify_answers = True  # tests turn it off to read a refusal that Sealish did not sign
        self.token_psk = b""  # tests: a passphrase key used for the token only, not for the pairing boxes
        self.device_secret = b""  # from pairing: it never changes
        self.request_key = b""  # from the device secret and the passphrase key: the key of the MAC of every call
        self.kem_key: Any = None  # post-quantum: the device's ML-KEM-1024 key (KEKs are also locked to it)
        self.dsa_key: Any = None  # post-quantum: the device's ML-DSA-87 key (also signs every call)
        self.server_dsa = b""  # post-quantum: Sealish's ML-DSA-87 public key, checked against the QR fingerprint
        self.http = http  # httpx.AsyncClient with base_url set
        if http is not None:
            http.headers["X-SSMP-Protocol"] = "1"  # the protocol this client speaks
        self.c = crypto  # the plugin's crypto module (same code the server uses)
        self.device_id = ""  # this app's id on the server
        self.agree_key = ec.generate_private_key(ec.SECP256R1())  # KEKs are locked to it
        self.sign_key = ec.generate_private_key(ec.SECP256R1())  # signs every call
        self.server_key = b""  # Sealish's pairing key from the QR; checks every answer
        self.keks: dict[str, bytes] = {}  # kek id → key
        self.current = ""  # KEK for new items
        self.clock_offset = 0  # seconds added to this computer's clock (tests move it)

    # -- pairing -------------------------------------------------------------------------

    def parse(self, text: str) -> dict[str, Any]:
        """Contents of a pairing text: {a: app address, c: code, k: server public key, t: certificate hash,
        f: flags, s: passphrase salt or None}."""
        return self.c.parse_pairing(text)

    def pq_capable(self) -> bool:
        """True when this app lists both post-quantum capabilities."""
        return all(cap in (self.caps or []) for cap in self.c.PQ_CAPS)

    async def pair(self, text: str, device_name: str = "device", code: Optional[str] = None,
                   passphrase: Optional[str] = None, force_classic: bool = False,
                   swap_keys: Optional[Any] = None, tamper: Optional[Any] = None,
                   device_type: Any = None, extra: Optional[dict[str, Any]] = None):
        """Run the pairing handshake; on success keep the device id and KEKs and sign every later call.
        ``passphrase``: typed by the user when the QR asks for one. Post-quantum mode when the QR offers it and
        the app lists both capabilities. ``force_classic``: a P-256 request anyway (a downgrade attempt).
        ``swap_keys``: a function that changes the downloaded post-quantum keys, ``tamper``: one that changes the
        pairing request before it is sent (an attacker on the path). ``device_type``: what the device says it is
        (optional in the request box; None sends none). ``extra``: more fields for the request box (a newer app).
        Returns the httpx response."""
        data = self.parse(text)
        psk = self.c.passphrase_key(passphrase, data["s"]) if passphrase is not None and data["s"] else b""
        self.server_key = data["k"]

        def token(method: str, path: str, body: bytes = b"") -> dict[str, str]:
            """The token headers of one unsigned call, when the passphrase was typed."""
            key = psk or self.token_psk
            return self.c.token_headers(key, method, path, body) if key else {}

        eph = ec.generate_private_key(ec.SECP256R1())
        epk = self.c.b64e(self.c.public_bytes(eph))
        es = self.c.ecdh(eph, self.c.load_public(self.server_key))
        fields = {"code": code if code is not None else data["c"], "device_name": device_name,
                  "agree_key": self.c.b64e(self.c.public_bytes(self.agree_key)),
                  "sign_key": self.c.b64e(self.c.public_bytes(self.sign_key))}
        if self.caps is not None:
            fields["caps"] = list(self.caps)
        if device_type is not None:
            fields["device_type"] = device_type
        fields.update(extra or {})
        pq = data["q"] is not None and self.pq_capable() and not force_classic
        if pq:
            # Sealish's post-quantum keys are downloaded and must hash to the fingerprint from the QR; nothing is
            # sealed to them before that check.
            r = await self.http.get("/v1/pq-keys", headers=token("GET", "/v1/pq-keys"))
            if r.status_code != 200:
                return r
            keys = swap_keys(r.json()) if swap_keys else r.json()
            server_kem, server_dsa = self.c.b64d(keys["kem"]), self.c.b64d(keys["dsa"])
            if self.c.pq_fingerprint(server_kem, server_dsa) != data["q"]:
                raise self.c.CryptoError("Sealish's post-quantum keys do not match the QR")
            import secrets as _secrets
            self.kem_key = self.c.mlkem_private(_secrets.token_bytes(64))
            self.dsa_key = self.c.mldsa_private(_secrets.token_bytes(32))
            kem_eph = self.c.mlkem_private(_secrets.token_bytes(64))  # one-time ML-KEM key of this pairing
            ps, kem_ct = self.c.mlkem_encapsulate(server_kem)
            kem_ct, kem_epk = self.c.b64e(kem_ct), self.c.b64e(self.c.mlkem_public(kem_eph))
            fields.update({"kem_key": self.c.b64e(self.c.mlkem_public(self.kem_key)),
                           "dsa_key": self.c.b64e(self.c.mldsa_public(self.dsa_key))})
            box = self.c.seal(self.c.pq_pair_req_key(es, ps, psk), json.dumps(fields).encode(),
                              self.c.pq_pair_req_aad(epk, kem_ct, kem_epk))
            body = {"epk": epk, "box": self.c.b64e(box), "pq": {"ct": kem_ct, "epk": kem_epk}}
        else:
            box = self.c.seal(self.c.pair_req_key(es, psk), json.dumps(fields).encode(), self.c.pair_req_aad(epk))
            body = {"epk": epk, "box": self.c.b64e(box)}
        sent = json.dumps(tamper(body) if tamper else body).encode()
        r = await self.http.post("/v1/pair", content=sent,
                                 headers={"Content-Type": "application/json", **token("POST", "/v1/pair", sent)})
        if r.status_code != 200:
            return r
        resp = r.json()
        ee = self.c.ecdh(eph, self.c.load_public(self.c.b64d(resp["epk"])))
        if pq:
            pe = self.c.mlkem_decapsulate(kem_eph, self.c.b64d(resp["pq"]["ct"]))
            resp_key = self.c.pq_pair_resp_key(es, ee, ps, pe, psk)
            resp_aad = self.c.pq_pair_resp_aad(epk, resp["epk"], kem_ct, kem_epk, resp["pq"]["ct"], list(self.caps))
            device_secret = self.c.pq_device_secret(es, ee, ps, pe, psk)
        else:
            resp_key, resp_aad = self.c.pair_resp_key(es, ee, psk), self.c.pair_resp_aad(epk, resp["epk"])
            device_secret = self.c.device_secret(es, ee, psk)
        self.paired = json.loads(self.c.unseal(resp_key, self.c.b64d(resp["box"]), resp_aad))
        self.device_id = self.paired["device_id"]
        self.pq, self.server_dsa = pq, (server_dsa if pq else b"")
        self.device_secret = device_secret
        self.rekey(psk)
        self.http.auth = Signer(self)
        self._take_keys(self.paired)
        return r

    def rekey(self, psk: bytes) -> None:
        """Make the request key from the device secret and a passphrase key (empty: no passphrase): at pairing, and
        after the passphrase was changed. The salt and the passphrase key are not kept."""
        self.request_key = self.c.request_key(self.device_secret, psk, self.device_id, self.pq)

    def passphrase_changed(self, refusal: Any) -> bool:
        """True when an answer is a ``passphrase_changed`` refusal whose salt Sealish sealed for this device. It is
        not signed (this app's MAC was wrong), so the box under the device secret is what shows it is Sealish's."""
        try:
            self.open_salt(refusal)
            return True
        except (self.c.CryptoError, ValueError, KeyError, TypeError, AttributeError):
            return False

    def new_passphrase(self, refusal: Any, passphrase: str) -> None:
        """Follow a ``passphrase_changed`` refusal with the passphrase the user typed: the request key is made
        again from the salt in the refusal. An empty salt means Sealish has no passphrase: nothing is asked."""
        salt = self.open_salt(refusal)
        self.rekey(self.c.passphrase_key(passphrase, salt) if salt else b"")

    def open_salt(self, refusal: Any) -> bytes:
        """The salt of a ``passphrase_changed`` refusal (an httpx response), which Sealish sealed for this device;
        CryptoError when it is another refusal or the box does not open."""
        data = refusal.json()
        if refusal.status_code != 401 or data.get("error", {}).get("code") != "passphrase_changed":
            raise self.c.CryptoError(f"not a passphrase_changed refusal (HTTP {refusal.status_code})")
        return self.c.open_salt(self.device_secret, self.device_id, self.c.b64d(data["salt"]), self.pq)

    def _take_keys(self, data: dict[str, Any]) -> None:
        """Unlock the KEKs of a pairing or /v1/keys answer with the key-agreement key (post-quantum: with both
        key-agreement keys and the delivery key of the device secret; an answer without the ML-KEM part is
        refused)."""
        shared = self.c.ecdh(self.agree_key, self.c.load_public(self.c.b64d(data["epk"])))
        if self.pq:
            if "pq" not in data:
                raise self.c.CryptoError("keys for a post-quantum device without the ML-KEM part")
            wrap = self.c.pq_kek_wrap_key(shared, self.c.mlkem_decapsulate(self.kem_key, self.c.b64d(data["pq"]["ct"])),
                                          self.device_secret)
            aad = self.c.pq_device_kek_aad
        else:
            wrap, aad = self.c.kek_wrap_key(shared), self.c.device_kek_aad
        for item in data["keys"]:
            self.keks[item["id"]] = self.c.unseal(wrap, self.c.b64d(item["key"]), aad(item["id"], self.device_id))
        self.current = data["current"]

    async def refresh_keys(self) -> None:
        """Fetch KEKs again (after a rotation)."""
        r = await self.http.get("/v1/keys")
        assert r.status_code == 200, r.text
        self._take_keys(r.json())

    # -- messages --------------------------------------------------------------------------

    def seal_body(self, conv: str, mid: str, mtype: str, body: dict, sender: str = "user") -> dict:
        """Envelope of a message body."""
        return self.c.seal_json(self.current, self.keks[self.current], body,
                                lambda k: self.c.msg_aad(conv, mid, sender, mtype, k))

    async def send(self, profile: str, conv: str, text: str, mid: Optional[str] = None, follow_keys: bool = True):
        """Send a text message; returns the httpx response. Refused with ``old_key`` (Sealish rotated its KEK since
        this app fetched the keys), the app fetches the keys and sends it once more, sealed with the new KEK;
        ``follow_keys`` False returns the refusal instead."""
        mid = mid or uuid.uuid4().hex

        async def post():
            """One attempt, sealed with the KEK this app takes as current."""
            return await self.http.post(f"/v1/p/{profile}/messages", json={
                "id": mid, "conversation_id": conv, "type": "text",
                "enc": self.seal_body(conv, mid, "text", {"text": text})})

        r = await post()
        if follow_keys and r.status_code == 409 and r.json()["error"]["code"] == "old_key":
            await self.refresh_keys()
            r = await post()
        return r

    async def upload(self, profile: str, conv: str, data: bytes) -> tuple[Any, str, bytes]:
        """Encrypt and upload a file; returns (response, file id, file key)."""
        file_id, key = uuid.uuid4().hex, self.c.new_key()
        r = await self.http.post(f"/v1/p/{profile}/files", params={"conversation_id": conv, "id": file_id},
                                 content=self.c.seal_file(key, file_id, data))
        return r, file_id, key

    async def send_file(self, profile: str, conv: str, file_id: str, key: bytes, name: str, mime: str, size: int,
                        caption: str = "", voice: bool = False):
        """Send a message carrying an uploaded file."""
        mid = uuid.uuid4().hex
        body = {"file_id": file_id, "key": self.c.b64e(key), "name": name, "mime": mime, "size": size,
                "caption": caption, "voice": voice}
        return await self.http.post(f"/v1/p/{profile}/messages", json={
            "id": mid, "conversation_id": conv, "type": "file", "enc": self.seal_body(conv, mid, "file", body)})

    async def download(self, profile: str, file_id: str, key: bytes) -> bytes:
        """Download and decrypt a file."""
        r = await self.http.get(f"/v1/p/{profile}/files/{file_id}")
        assert r.status_code == 200, r.text
        return self.c.unseal_file(key, file_id, r.content)

    def open_message(self, m: dict) -> dict:
        """A wire message with ``body`` decrypted."""
        if m["enc"]["kek"] not in self.keks:
            raise self.c.CryptoError("unknown key")
        body = self.c.open_json(m["enc"], self.keks.get,
                                lambda k: self.c.msg_aad(m["conversation_id"], m["id"], m["sender"], m["type"], k))
        return {**m, "body": body}

    def open_conversation(self, conv: dict) -> dict:
        """A wire conversation with ``title`` decrypted."""
        title = self.c.open_envelope(conv["title"], self.keks.get, lambda k: self.c.title_aad(conv["id"], k))
        return {**conv, "title": title.decode()}

    async def sync(self, profile: str, cursor: int = 0, wait: int = 0) -> dict:
        """One sync call with message bodies and titles decrypted."""
        r = await self.http.get(f"/v1/p/{profile}/sync", params={"cursor": cursor, "wait": wait})
        assert r.status_code == 200, r.text
        out = r.json()
        for e in out["events"]:
            if e["kind"] == "message":
                e["data"] = self.open_message(e["data"])
            elif e["kind"] == "conversation":
                e["data"] = self.open_conversation(e["data"])
        return out

    async def conversations(self, profile: str) -> list[dict]:
        """Current conversations from the whole sync history (titles decrypted), most recent first."""
        found: dict[str, dict] = {}
        for e in (await self.sync(profile))["events"]:
            if e["kind"] == "conversation":
                found[e["data"]["id"]] = e["data"]
            elif e["kind"] == "conversation_deleted":
                found.pop(e["data"]["id"], None)
        return sorted(found.values(), key=lambda c: c["updated"], reverse=True)

    async def rename_profile(self, profile: str, name: str):
        """Rename a profile for every device."""
        return await self.http.patch(f"/v1/p/{profile}", json={"name": name})

    async def remove_profile(self, profile: str):
        """Stop serving a profile in apps."""
        return await self.http.delete(f"/v1/p/{profile}")

    async def rename(self, profile: str, conv: str, title: str):
        """Rename a conversation (encrypted title)."""
        env = self.c.seal_envelope(self.current, self.keks[self.current], title.encode(),
                                   lambda k: self.c.title_aad(conv, k))
        return await self.http.patch(f"/v1/p/{profile}/conversations/{conv}", json={"title": env})
