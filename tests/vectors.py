"""Shared crypto test vectors for Sealish and its apps (fixed keys and IVs, so every implementation must match).

The vectors are owned by Sealwing (``tests/vectors/ssmp-vectors.json`` there): Sealish and the apps copy that file.
Run ``python tests/vectors.py`` (with ``cryptography`` installed) after copying it: the file must come out unchanged,
or a string in the code differs from the protocol. ``check`` recomputes every value with the plugin's crypto module.
"""

import hashlib
import importlib.util
import json
import sys
import unicodedata
from pathlib import Path

HERE = Path(__file__).resolve().parent  # tests folder
PROXY_ADDRESS = "ssmp.example.com:443"  # the address in the pairing texts of the HTTPS proxy route


def load_crypto():
    """The plugin's crypto.py as a standalone module (it has no package imports)."""
    spec = importlib.util.spec_from_file_location("sealish_crypto_vectors", HERE.parent / "crypto.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _hex(n: int, size: int) -> bytes:
    """Deterministic bytes: n, n+1, ... (mod 256)."""
    return bytes((n + i) % 256 for i in range(size))


def _reuse(previous: dict, name: str, valid, make):
    """A value that cannot be recomputed (ML-KEM ciphertexts and ML-DSA signatures are random): the one already in
    vectors.json while ``valid(value)`` holds, otherwise a new one from ``make()``."""
    value = previous.get(name)
    try:
        if value is not None and valid(value):
            return value
    except Exception:
        pass
    return make()


def build_pq(c, previous: dict, es: bytes, ee: bytes, app_epk: str, server_epk: str, agree_key, sign_key,
             server_static, wrap_eph, psk: bytes, salt: bytes, changed: tuple[bytes, bytes]) -> dict:
    """The post-quantum vectors: fixed seeds for every ML-KEM-1024 and ML-DSA-87 key; the P-256 values are the ones
    of the "pairing" vectors. ``previous``: this section of the current vectors.json (see [_reuse])."""
    server_kem, server_dsa = c.mlkem_private(_hex(1, 64)), c.mldsa_private(_hex(2, 32))
    app_kem = c.mlkem_private(_hex(3, 64))  # the app's one-time ML-KEM key of one pairing
    device_kem, device_dsa = c.mlkem_private(_hex(4, 64)), c.mldsa_private(_hex(5, 32))
    kem_epk = c.b64e(c.mlkem_public(app_kem))
    fingerprint = c.pq_fingerprint(c.mlkem_public(server_kem), c.mldsa_public(server_dsa))

    def ciphertext(name: str, private) -> tuple[str, bytes]:
        """(base64url ciphertext for ``private``'s public key, its secret), kept from the current file if valid."""
        text = _reuse(previous, name, lambda t: len(c.mlkem_decapsulate(private, c.b64d(t))) == 32,
                      lambda: c.b64e(c.mlkem_encapsulate(c.mlkem_public(private))[1]))
        return text, c.mlkem_decapsulate(private, c.b64d(text))

    def signature(name: str, private, text: str) -> str:
        """base64url ML-DSA signature of ``text``, kept from the current file if valid."""
        public = c.mldsa_public(private)
        return _reuse(previous, name, lambda sig: c.mldsa_ok(public, text, sig), lambda: c.mldsa_sign(private, text))

    kem_ct, ps = ciphertext("kem_ct", server_kem)
    server_kem_ct, pe = ciphertext("server_kem_ct", app_kem)
    req_key, resp_key = c.pq_pair_req_key(es, ps), c.pq_pair_resp_key(es, ee, ps, pe)
    # The device secret stays for as long as the device is paired; the request key (the key of the MAC of every
    # signed call and answer) is made from it, the current passphrase key and the device's id.
    secret, secret_psk = c.pq_device_secret(es, ee, ps, pe), c.pq_device_secret(es, ee, ps, pe, psk)
    request_key = c.request_key(secret, b"", "dev-1", True)
    new_salt, new_psk = changed
    req_aad = c.pq_pair_req_aad(app_epk, kem_ct, kem_epk)
    caps = list(c.PQ_CAPS)
    resp_aad = c.pq_pair_resp_aad(app_epk, server_epk, kem_ct, kem_epk, server_kem_ct, caps)
    req = json.dumps({"code": "ABCD-EFGH", "device_name": "Pixel", "agree_key": c.b64e(c.public_bytes(agree_key)),
                      "sign_key": c.b64e(c.public_bytes(sign_key)), "kem_key": c.b64e(c.mlkem_public(device_kem)),
                      "dsa_key": c.b64e(c.mldsa_public(device_dsa)), "caps": caps},
                     separators=(",", ":"))
    resp = json.dumps({"device_id": "dev-1"}, separators=(",", ":"))
    # Key delivery: the P-256 one-time key of the "pairing" vectors and an ML-KEM ciphertext for the device's key.
    kek_id, kek = "0011223344556677", _hex(20, 32)
    kek_ct, kek_secret = ciphertext("kek_ct", device_kem)
    wrap_key = c.pq_kek_wrap_key(c.ecdh(wrap_eph, agree_key.public_key()), kek_secret)
    path, stamp, nonce = "/v1/p/default/cards/msg-00000001/answer?x=1", "1000", c.b64e(_hex(210, 16))
    req_body, resp_body = b'{"value":"yes"}', b'{"message":{"id":"msg-00000001"}}'
    req_text = c.pq_request_string("POST", path, stamp, nonce, req_body)
    resp_text = c.pq_response_string(nonce, 200, resp_body)
    return {
        "hkdf": {"ikm": _hex(7, 32).hex(), "info": "device", "okm": c.pq_hkdf(_hex(7, 32), "device").hex()},
        "server_kem_seed": _hex(1, 64).hex(), "server_kem_public": c.b64e(c.mlkem_public(server_kem)),
        "server_dsa_seed": _hex(2, 32).hex(), "server_dsa_public": c.b64e(c.mldsa_public(server_dsa)),
        "fingerprint": fingerprint.hex(),
        "pairing_text": c.pairing_text("192.168.1.30:8790", "ABCD-EFGH", c.public_bytes(server_static),
                                       _hex(200, 32), pq_fingerprint=fingerprint),
        "pairing_text_passphrase": c.pairing_text("192.168.1.30:8790", "ABCD-EFGH", c.public_bytes(server_static),
                                                  _hex(200, 32), salt=salt, pq_fingerprint=fingerprint),
        # All three flags: the HTTPS proxy route, the passphrase and the post-quantum fingerprint.
        "pairing_text_proxy_passphrase": c.pairing_text(PROXY_ADDRESS, "ABCD-EFGH", c.public_bytes(server_static),
                                                        _hex(200, 32), c.QR_TLS_PROXY, salt=salt,
                                                        pq_fingerprint=fingerprint),
        "app_kem_seed": _hex(3, 64).hex(), "kem_epk": kem_epk,
        "device_kem_seed": _hex(4, 64).hex(), "device_kem_public": c.b64e(c.mlkem_public(device_kem)),
        "device_dsa_seed": _hex(5, 32).hex(), "device_dsa_public": c.b64e(c.mldsa_public(device_dsa)),
        "caps": caps, "kem_ct": kem_ct, "ps": ps.hex(), "server_kem_ct": server_kem_ct, "pe": pe.hex(),
        "req_aad": req_aad, "resp_aad": resp_aad, "req_key": req_key.hex(), "resp_key": resp_key.hex(),
        "req_key_passphrase": c.pq_pair_req_key(es, ps, psk).hex(),
        "resp_key_passphrase": c.pq_pair_resp_key(es, ee, ps, pe, psk).hex(),
        "device_secret": secret.hex(), "device_secret_passphrase": secret_psk.hex(),
        "request_key": request_key.hex(),
        "request_key_passphrase": c.request_key(secret_psk, psk, "dev-1", True).hex(),
        # After a passphrase change: the same device secret, the new passphrase key; the new salt travels sealed.
        "changed": {
            "request_key": c.request_key(secret_psk, new_psk, "dev-1", True).hex(),
            "salt_key": c.pq_hkdf(secret_psk, "salt").hex(), "salt_aad": c.salt_aad("dev-1", True),
            "salt_box": c.b64e(c.seal_salt(secret_psk, "dev-1", new_salt, True, _hex(160, 12)))},
        "request": req, "response": resp,
        "req_box": c.b64e(c.seal(req_key, req.encode(), req_aad, _hex(130, 12))),
        "resp_box": c.b64e(c.seal(resp_key, resp.encode(), resp_aad, _hex(140, 12))),
        "kek_ct": kek_ct, "kek_secret": kek_secret.hex(), "kek_wrap_key": wrap_key.hex(),
        "kek_for_device_aad": c.pq_device_kek_aad(kek_id, "dev-1"),
        "keks_for_device": {"epk": c.b64e(c.public_bytes(wrap_eph)), "pq": {"ct": kek_ct}, "keys": [{
            "id": kek_id, "key": c.b64e(c.seal(wrap_key, kek, c.pq_device_kek_aad(kek_id, "dev-1"), _hex(150, 12)))}]},
        "signing": {
            "method": "POST", "path": path, "time": stamp, "nonce": nonce, "body": req_body.decode(),
            "body_hash": c.pq_body_hash(req_body), "request_string": req_text,
            "request_signature": c.ecdsa_sign(sign_key, req_text),
            "request_signature_pq": signature("request_signature_pq", device_dsa, req_text),
            "request_mac": c.pq_mac(request_key, req_text),
            "status": 200, "response_body": resp_body.decode(), "response_string": resp_text,
            "response_signature": c.ecdsa_sign(server_static, resp_text),
            "response_signature_pq": signature("response_signature_pq", server_dsa, resp_text),
            "response_mac": c.pq_mac(request_key, resp_text)},
    }


def build_refused(c, v: dict) -> dict:
    """Inputs every implementation must refuse, made from the vectors in ``v``: changed, cut, moved or mixed-up
    data. Each case has a ``name`` saying what was done."""
    a, m, f = v["aes_gcm"], v["message"], v["file"]
    sealed = bytes.fromhex(a["sealed"])

    def flip(data: bytes, index: int) -> bytes:
        """``data`` with one bit of the byte at ``index`` changed."""
        index %= len(data)
        return data[:index] + bytes([data[index] ^ 1]) + data[index + 1:]

    def unseal_case(name: str, blob: bytes, key: str = a["key"], aad: str = a["aad"]) -> dict:
        """One AES-256-GCM blob that must not open."""
        return {"name": name, "key": key, "blob": blob.hex(), "aad": aad}

    unseal = [
        unseal_case("a ciphertext byte changed", flip(sealed, c.IV_BYTES)),
        unseal_case("a tag byte changed", flip(sealed, -1)),
        unseal_case("an IV byte changed", flip(sealed, 0)),
        unseal_case("another key", sealed, key=_hex(2, 32).hex()),
        unseal_case("other additional data", sealed, aad="ssmp/v1|other"),
        unseal_case("the last byte cut off", sealed[:-1]),
        unseal_case("shorter than an IV and a tag", sealed[:c.IV_BYTES + c.TAG_BYTES - 1]),
        unseal_case("empty", b""),
    ]

    env, kek_id, other_id = m["envelope"], m["kek_id"], "8899aabbccddeeff"

    def envelope_case(name: str, envelope: dict | None = None, keks: dict | None = None, **context: str) -> dict:
        """One message envelope that must not open as the message of ``context`` with the keys ``keks``."""
        return {"name": name, "keks": {kek_id: m["kek"]} if keks is None else keks,
                "conversation_id": context.get("conversation_id", m["conversation_id"]),
                "message_id": context.get("message_id", m["message_id"]),
                "sender": context.get("sender", m["sender"]), "type": context.get("type", m["type"]),
                "envelope": env if envelope is None else envelope}

    def changed(field: str) -> str:
        """The envelope's base64url ``field`` with one bit changed."""
        return c.b64e(flip(c.b64d(env[field]), c.IV_BYTES))

    envelope = [
        envelope_case("opened in another conversation", conversation_id="conv-0002"),
        envelope_case("opened as another message", message_id="msg-00000002"),
        envelope_case("opened as the agent's message", sender="agent"),
        envelope_case("opened as another type", type="card"),
        envelope_case("named after another key id of the same key", {**env, "kek": other_id},
                      keks={kek_id: m["kek"], other_id: m["kek"]}),
        envelope_case("another key under the same id", keks={kek_id: _hex(21, 32).hex()}),
        envelope_case("no key with that id", keks={}),
        envelope_case("the wrapped key changed", {**env, "dek": changed("dek")}),
        envelope_case("the ciphertext changed", {**env, "ct": changed("ct")}),
        envelope_case("the wrapped key and the ciphertext swapped", {**env, "dek": env["ct"], "ct": env["dek"]}),
        envelope_case("the title's wrapped key", {**env, "dek": v["title"]["envelope"]["dek"]}),
        envelope_case("without the wrapped key", {k: x for k, x in env.items() if k != "dek"}),
        envelope_case("without the ciphertext", {k: x for k, x in env.items() if k != "ct"}),
        envelope_case("without the key id", {k: x for k, x in env.items() if k != "kek"}),
        envelope_case("another version", {**env, "v": 2}),
        envelope_case("without a version", {k: x for k, x in env.items() if k != "v"}),
        envelope_case("the wrapped key is not base64", {**env, "dek": "***"}),
        envelope_case("the ciphertext is empty", {**env, "ct": ""}),
    ]

    # Files: the blob is made of byte ranges [start, end) of the "file" vector's blob (two chunks), then one bit
    # of the byte at "flip" is changed; or it is given whole as "blob".
    size, full = len(c.b64d(f["blob"])), c.SEALED_CHUNK_BYTES

    def file_case(name: str, parts: list | None = None, flip_at: int | None = None, key: str = f["key"],
                  file_id: str = f["file_id"], blob: bytes | None = None) -> dict:
        """One encrypted file that must not open."""
        case = {"name": name, "key": key, "file_id": file_id}
        if blob is not None:
            return {**case, "blob": c.b64e(blob)}
        return {**case, "parts": [[0, size]] if parts is None else parts, "flip": flip_at}

    files = [
        file_case("the two chunks swapped", [[full, size], [0, full]]),
        file_case("only the first chunk", [[0, full]]),
        file_case("only the last chunk", [[full, size]]),
        file_case("the last byte cut off", [[0, size - 1]]),
        file_case("the first chunk twice", [[0, full], [0, full], [full, size]]),
        file_case("the last chunk twice", [[0, size], [full, size]]),
        file_case("a byte of the first chunk changed", flip_at=100),
        file_case("a byte of the last chunk changed", flip_at=size - 1),
        file_case("another file id", file_id="file-0002"),
        file_case("another key", key=_hex(91, 32).hex()),
        file_case("empty", []),
        file_case("one chunk sealed as not the last one",
                  blob=c.seal(bytes.fromhex(f["key"]), b"cut", c.chunk_aad(f["file_id"], 0, False), _hex(160, 12))),
    ]

    # Pairing texts: the bytes inside the "pairing" vector's text, changed.
    raw = c.b64d(v["pairing"]["pairing_text"][len(c.PAIR_PREFIX):])
    n = raw[0]
    key_at = 1 + n + 9

    def text(payload: bytes) -> str:
        """A pairing text around ``payload``."""
        return c.PAIR_PREFIX + c.b64e(payload)

    texts = [
        ("empty", ""),
        ("the prefix alone", c.PAIR_PREFIX),
        ("another prefix", "ssmp2." + c.b64e(raw)),
        ("not base64", c.PAIR_PREFIX + "***"),
        ("one byte", text(raw[:1])),
        ("cut in half", text(raw[:len(raw) // 2])),
        ("the last byte cut off", text(raw[:-1])),
        ("one byte too many", text(raw + b"\x00")),
        ("an address length beyond the text", text(bytes([255]) + raw[1:])),
        ("an unknown flag", text(raw + bytes([0x80]))),
        ("the passphrase flag without a salt", text(raw + bytes([c.QR_PASSPHRASE]))),
        ("the passphrase flag with a short salt", text(raw + bytes([c.QR_PASSPHRASE]) + _hex(220, c.SALT_BYTES - 1))),
        ("the post-quantum flag without a fingerprint", text(raw + bytes([c.QR_POST_QUANTUM]))),
        ("the post-quantum flag with a short fingerprint",
         text(raw + bytes([c.QR_POST_QUANTUM]) + _hex(230, c.PQ_FINGERPRINT_BYTES - 1))),
        ("a server key that is not on the curve", text(raw[:key_at] + b"\x02" + b"\xff" * 32 + raw[key_at + 33:])),
        ("a server key of an unknown form", text(raw[:key_at] + b"\x05" + raw[key_at + 1:])),
    ]
    return {"unseal": unseal, "envelope": envelope, "file": files,
            "pairing_text": [{"name": name, "text": value} for name, value in texts]}


def build_file_sizes(c) -> list:
    """Files at the sizes where the chunk count changes (plain byte i = i mod 251), sealed with fixed IVs (one per
    chunk): every implementation gets the same blob (its SHA-256 is given) and opens it again."""
    key, file_id, cases = _hex(92, 32), "file-0003", []
    for name, size in (("empty", 0), ("one byte", 1), ("one byte less than a chunk", c.CHUNK_BYTES - 1),
                       ("exactly one chunk", c.CHUNK_BYTES), ("one byte more than a chunk", c.CHUNK_BYTES + 1),
                       ("exactly two chunks", 2 * c.CHUNK_BYTES)):
        data = bytes(i % 251 for i in range(size))
        count = max(1, -(-size // c.CHUNK_BYTES))
        ivs = [_hex(170 + i, 12) for i in range(count)]
        blob = b"".join(c.seal(key, data[i * c.CHUNK_BYTES:(i + 1) * c.CHUNK_BYTES],
                               c.chunk_aad(file_id, i, i == count - 1), ivs[i]) for i in range(count))
        cases.append({"name": name, "key": key.hex(), "file_id": file_id, "plain_size": size,
                      "plain_sha256": hashlib.sha256(data).hexdigest(), "ivs": [iv.hex() for iv in ivs],
                      "blob_size": len(blob), "blob_sha256": hashlib.sha256(blob).hexdigest()})
    return cases


def refused_file_blob(c, vectors: dict, case: dict) -> bytes:
    """The encrypted bytes of one "refused" file case (see [build_refused])."""
    if "blob" in case:
        return c.b64d(case["blob"])
    base = c.b64d(vectors["file"]["blob"])
    blob = b"".join(base[start:end] for start, end in case["parts"])
    if case["flip"] is not None:
        blob = blob[:case["flip"]] + bytes([blob[case["flip"]] ^ 1]) + blob[case["flip"] + 1:]
    return blob


def check_refused(c, vectors: dict) -> None:
    """Every "refused" case raises CryptoError (nothing else), and every "file_sizes" case opens."""
    r = vectors["refused"]

    def refuses(kind: str, case: dict, run) -> None:
        """``run`` must raise CryptoError."""
        try:
            run()
        except c.CryptoError:
            return
        except Exception as exc:
            raise AssertionError(f"{kind}: {case['name']}: {type(exc).__name__} instead of CryptoError") from exc
        raise AssertionError(f"{kind}: {case['name']}: was accepted")

    for case in r["unseal"]:
        refuses("unseal", case, lambda: c.unseal(bytes.fromhex(case["key"]), bytes.fromhex(case["blob"]), case["aad"]))
    for case in r["envelope"]:
        keks = {k: bytes.fromhex(x) for k, x in case["keks"].items()}
        refuses("envelope", case, lambda: c.open_envelope(case["envelope"], keks.get, lambda k: c.msg_aad(
            case["conversation_id"], case["message_id"], case["sender"], case["type"], k)))
    for case in r["file"]:
        refuses("file", case, lambda: c.unseal_file(bytes.fromhex(case["key"]), case["file_id"],
                                                    refused_file_blob(c, vectors, case)))
    for case in r["pairing_text"]:
        refuses("pairing text", case, lambda: c.parse_pairing(case["text"]))
    for case in vectors["file_sizes"]:
        key, data = bytes.fromhex(case["key"]), bytes(i % 251 for i in range(case["plain_size"]))
        blob = c.seal_file(key, case["file_id"], data)  # random IVs: the size is what can be compared
        assert len(blob) == case["blob_size"], f"file size {case['name']}"
        assert c.unseal_file(key, case["file_id"], blob) == data, f"file size {case['name']}"
    # Random values are new every time: two seals of the same text differ, and both open.
    key = bytes.fromhex(vectors["aes_gcm"]["key"])
    one, two = c.seal(key, b"same", "aad"), c.seal(key, b"same", "aad")
    assert one != two and one[:c.IV_BYTES] != two[:c.IV_BYTES] and c.unseal(key, two, "aad") == b"same"
    assert c.new_key() != c.new_key()


def build(c, previous: dict | None = None) -> dict:
    """Every vector, computed with crypto module ``c``. ``previous``: the current vectors.json; its random
    post-quantum values are kept while they are valid, so the file stays the same from run to run."""
    from cryptography.hazmat.primitives.asymmetric import ec
    v: dict = {}
    key, iv = _hex(1, 32), _hex(100, 12)
    v["aes_gcm"] = {"key": key.hex(), "iv": iv.hex(), "aad": "ssmp/v1|test", "plaintext": "hello ssmp",
                    "sealed": c.seal(key, b"hello ssmp", "ssmp/v1|test", iv).hex()}
    v["hkdf"] = {"ikm": _hex(7, 32).hex(), "info": "device", "okm": c.hkdf(_hex(7, 32), "device").hex()}

    # Message envelope with a fixed DEK and IVs.
    kek_id, kek, dek = "0011223344556677", _hex(20, 32), _hex(60, 32)
    conv, mid, sender, mtype = "conv-0001", "msg-00000001", "user", "text"
    body = json.dumps({"text": "Merhaba, Hermes!"}, separators=(",", ":"))
    body_aad, dek_aad = c.msg_aad(conv, mid, sender, mtype, kek_id)
    v["message"] = {"kek_id": kek_id, "kek": kek.hex(), "dek": dek.hex(), "conversation_id": conv, "message_id": mid,
                    "sender": sender, "type": mtype, "body": body, "body_aad": body_aad, "dek_aad": dek_aad,
                    "envelope": {"v": 1, "kek": kek_id, "dek": c.b64e(c.seal(kek, dek, dek_aad, _hex(30, 12))),
                                 "ct": c.b64e(c.seal(dek, body.encode(), body_aad, _hex(40, 12)))}}
    t_aad, t_dek_aad = c.title_aad(conv, kek_id)
    v["title"] = {"kek_id": kek_id, "kek": kek.hex(), "dek": dek.hex(), "conversation_id": conv, "title": "Home",
                  "title_aad": t_aad, "dek_aad": t_dek_aad,
                  "envelope": {"v": 1, "kek": kek_id, "dek": c.b64e(c.seal(kek, dek, t_dek_aad, _hex(50, 12))),
                               "ct": c.b64e(c.seal(dek, b"Home", t_aad, _hex(70, 12)))}}

    # A two-chunk file (64 KB + 100 bytes) with fixed IVs.
    file_key, file_id = _hex(90, 32), "file-0001"
    data = bytes(i % 251 for i in range(c.CHUNK_BYTES + 100))
    blob = (c.seal(file_key, data[:c.CHUNK_BYTES], c.chunk_aad(file_id, 0, False), _hex(110, 12))
            + c.seal(file_key, data[c.CHUNK_BYTES:], c.chunk_aad(file_id, 1, True), _hex(120, 12)))
    v["file"] = {"key": file_key.hex(), "file_id": file_id, "plain_sha256": hashlib.sha256(data).hexdigest(),
                 "plain_rule": "byte i = i mod 251", "plain_size": len(data), "blob": c.b64e(blob),
                 "chunk0_aad": c.chunk_aad(file_id, 0, False), "chunk1_aad": c.chunk_aad(file_id, 1, True)}

    # Pairing with fixed private keys. The device's two keys live in its hardware key store; here they are fixed.
    app_eph = ec.derive_private_key(0x1111, ec.SECP256R1())
    server_static = ec.derive_private_key(0x2222, ec.SECP256R1())
    server_eph = ec.derive_private_key(0x3333, ec.SECP256R1())
    agree_key = ec.derive_private_key(0x4444, ec.SECP256R1())
    sign_key = ec.derive_private_key(0x5555, ec.SECP256R1())
    wrap_eph = ec.derive_private_key(0x6666, ec.SECP256R1())
    app_epk, server_epk = c.b64e(c.public_bytes(app_eph)), c.b64e(c.public_bytes(server_eph))
    es = c.ecdh(app_eph, server_static.public_key())
    ee = c.ecdh(app_eph, server_eph.public_key())
    resp_key = c.pair_resp_key(es, ee)
    req = json.dumps({"code": "ABCD-EFGH", "device_name": "Pixel", "agree_key": c.b64e(c.public_bytes(agree_key)),
                      "sign_key": c.b64e(c.public_bytes(sign_key))}, separators=(",", ":"))
    resp = json.dumps({"device_id": "dev-1"}, separators=(",", ":"))
    wrap_key = c.kek_wrap_key(c.ecdh(wrap_eph, agree_key.public_key()))
    wrapped = {"epk": c.b64e(c.public_bytes(wrap_eph)), "keys": [{"id": kek_id, "key": c.b64e(
        c.seal(wrap_key, kek, c.device_kek_aad(kek_id, "dev-1"), _hex(150, 12)))}]}
    v["pairing"] = {
        "app_private": "1111", "server_static_private": "2222", "server_ephemeral_private": "3333",
        "agree_private": "4444", "sign_private": "5555", "kek_ephemeral_private": "6666",
        "app_epk": app_epk, "server_static_public": c.b64e(c.public_bytes(server_static)), "server_epk": server_epk,
        "es": es.hex(), "ee": ee.hex(), "req_key": c.pair_req_key(es).hex(), "resp_key": resp_key.hex(),
        "device_secret": c.device_secret(es, ee).hex(),
        "request_key": c.request_key(c.device_secret(es, ee), b"", "dev-1").hex(),
        "request": req, "response": resp,
        "req_box": c.b64e(c.seal(c.pair_req_key(es), req.encode(), c.pair_req_aad(app_epk), _hex(130, 12))),
        "resp_box": c.b64e(c.seal(resp_key, resp.encode(), c.pair_resp_aad(app_epk, server_epk), _hex(140, 12))),
        "kek_wrap_key": wrap_key.hex(),
        "keks_for_device": wrapped, "kek_for_device_aad": c.device_kek_aad(kek_id, "dev-1"),
        "pairing_text": c.pairing_text("192.168.1.30:8790", "ABCD-EFGH", c.public_bytes(server_static), _hex(200, 32)),
        "tls_fingerprint": c.b64e(_hex(200, 32)),
    }

    # Pairing with a passphrase: its key (PBKDF2 over the NFKC form without surrounding spaces; "ﬁ" becomes "fi") is
    # mixed into both pairing keys; the QR carries the passphrase flag and the salt.
    phrase, salt = "  Çok gizli parola ﬁ 7 ", _hex(220, 16)
    psk = c.passphrase_key(phrase, salt)
    # The passphrase after a change: a new salt and a new key; the device secret of the pairing stays.
    new_phrase, new_salt = "yeni parola 9", _hex(230, 16)
    new_psk = c.passphrase_key(new_phrase, new_salt)
    secret_psk = c.device_secret(es, ee, psk)
    token_nonce = c.b64e(_hex(210, 16))
    v["passphrase"] = {
        "passphrase": phrase, "normalized": "Çok gizli parola fi 7", "salt": salt.hex(),
        "iterations": c.PASSPHRASE_ITERATIONS, "key": psk.hex(), "token_key": c.token_key(psk).hex(),
        # The token of one unsigned call: an HMAC under the token key over a string with a time and a nonce.
        "token_request": {
            "method": "GET", "path": "/v1/pq-keys", "time": "1000", "nonce": token_nonce, "body": "",
            "string": c.open_string("GET", "/v1/pq-keys", "1000", token_nonce, b""),
            "token": c.request_token(psk, "GET", "/v1/pq-keys", "1000", token_nonce, b"")},
        "req_key": c.pair_req_key(es, psk).hex(), "resp_key": c.pair_resp_key(es, ee, psk).hex(),
        "device_secret": secret_psk.hex(), "request_key": c.request_key(secret_psk, psk, "dev-1").hex(),
        # After a passphrase change: the same device secret, the new passphrase key; the new salt travels sealed.
        "changed": {
            "passphrase": new_phrase, "salt": new_salt.hex(), "key": new_psk.hex(),
            "request_key": c.request_key(secret_psk, new_psk, "dev-1").hex(),
            "salt_key": c.hkdf(secret_psk, "salt").hex(), "salt_aad": c.salt_aad("dev-1"),
            "salt_box": c.b64e(c.seal_salt(secret_psk, "dev-1", new_salt, False, _hex(160, 12)))},
        "req_box": c.b64e(c.seal(c.pair_req_key(es, psk), req.encode(), c.pair_req_aad(app_epk), _hex(130, 12))),
        "resp_box": c.b64e(c.seal(c.pair_resp_key(es, ee, psk), resp.encode(), c.pair_resp_aad(app_epk, server_epk),
                                  _hex(140, 12))),
        "pairing_text": c.pairing_text("192.168.1.30:8790", "ABCD-EFGH", c.public_bytes(server_static), _hex(200, 32),
                                       salt=salt),
    }

    # The HTTPS proxy route: the QR carries the proxy flag (bit 0, no extra bytes), alone and with the passphrase.
    v["proxy"] = {
        "address": PROXY_ADDRESS,
        "pairing_text": c.pairing_text(PROXY_ADDRESS, "ABCD-EFGH", c.public_bytes(server_static), _hex(200, 32),
                                       c.QR_TLS_PROXY),
        "pairing_text_passphrase": c.pairing_text(PROXY_ADDRESS, "ABCD-EFGH", c.public_bytes(server_static),
                                                  _hex(200, 32), c.QR_TLS_PROXY, salt=salt),
    }

    # Signatures: a call signed by the device's signing key, and Sealish's answer signed by its pairing key
    # (deterministic ECDSA here, so the file is reproducible; apps must accept any valid signature).
    path, stamp, nonce = "/v1/p/default/cards/msg-00000001/answer?x=1", "1000", c.b64e(_hex(210, 16))
    req_body, resp_body = b'{"value":"yes"}', b'{"message":{"id":"msg-00000001"}}'
    req_text = c.request_string("POST", path, stamp, nonce, req_body)
    resp_text = c.response_string(nonce, 200, resp_body)
    request_key = bytes.fromhex(v["pairing"]["request_key"])
    v["signing"] = {
        "sign_public": c.b64e(c.public_bytes(sign_key)), "server_public": c.b64e(c.public_bytes(server_static)),
        "method": "POST", "path": path, "time": stamp, "nonce": nonce, "body": req_body.decode(),
        "body_hash": c.body_hash(req_body), "request_string": req_text,
        "request_signature": c.ecdsa_sign(sign_key, req_text),
        "request_mac": c.mac(request_key, req_text), "status": 200, "response_body": resp_body.decode(),
        "response_string": resp_text, "response_signature": c.ecdsa_sign(server_static, resp_text),
        "response_mac": c.mac(request_key, resp_text),
    }
    # What must be refused, and files at the chunk boundaries.
    v["refused"] = build_refused(c, v)
    v["file_sizes"] = build_file_sizes(c)
    # Post-quantum mode: the same P-256 keys, plus ML-KEM-1024 and ML-DSA-87 (skipped where they are missing).
    if c.pq_available():
        old = dict((previous or {}).get("post_quantum") or {})
        old.update(old.pop("signing", None) or {})  # _reuse looks names up in one flat dict
        v["post_quantum"] = build_pq(c, old, es, ee, app_epk, server_epk, agree_key, sign_key, server_static,
                                     wrap_eph, psk, salt, (new_salt, new_psk))
    elif previous and "post_quantum" in previous:
        v["post_quantum"] = previous["post_quantum"]
    return v


def check(c, vectors: dict) -> None:
    """Recompute every vector and compare; also decrypt the sealed values back."""
    assert build(c, vectors) == vectors, "crypto output differs from tests/vectors.json"
    m = vectors["message"]
    plain = c.open_envelope(m["envelope"], {m["kek_id"]: bytes.fromhex(m["kek"])}.get,
                            lambda k: c.msg_aad(m["conversation_id"], m["message_id"], m["sender"], m["type"], k))
    assert plain.decode() == m["body"]
    f = vectors["file"]
    data = c.unseal_file(bytes.fromhex(f["key"]), f["file_id"], c.b64d(f["blob"]))
    assert hashlib.sha256(data).hexdigest() == f["plain_sha256"]
    s = vectors["signing"]
    assert c.ecdsa_ok(c.b64d(s["sign_public"]), s["request_string"], s["request_signature"])
    assert c.ecdsa_ok(c.b64d(s["server_public"]), s["response_string"], s["response_signature"])
    assert not c.ecdsa_ok(c.b64d(s["sign_public"]), s["response_string"], s["request_signature"])
    request_key = bytes.fromhex(vectors["pairing"]["request_key"])
    assert c.mac_ok(request_key, s["request_string"], s["request_mac"], False)
    assert c.mac_ok(request_key, s["response_string"], s["response_mac"], False)
    assert not c.mac_ok(request_key, s["response_string"], s["request_mac"], False)  # a request's is not its answer's
    assert not c.mac_ok(b"\x01" * 32, s["request_string"], s["request_mac"], False)
    check_refused(c, vectors)
    pp = vectors["passphrase"]
    # A passphrase change: the sealed salt opens with the device secret and this device's id only, and the request
    # key is another one while the device secret stays.
    secret, ch = bytes.fromhex(pp["device_secret"]), pp["changed"]
    assert c.open_salt(secret, "dev-1", c.b64d(ch["salt_box"])).hex() == ch["salt"]
    assert c.passphrase_key(ch["passphrase"], bytes.fromhex(ch["salt"])).hex() == ch["key"]
    assert c.request_key(secret, bytes.fromhex(ch["key"]), "dev-1").hex() == ch["request_key"] != pp["request_key"]
    assert c.request_key(secret, bytes.fromhex(pp["key"]), "dev-2").hex() != pp["request_key"]  # the id is in it
    for other in ((secret, "dev-2", False), (bytes(32), "dev-1", False), (secret, "dev-1", True)):
        try:
            c.open_salt(other[0], other[1], c.b64d(ch["salt_box"]), other[2])
            raise AssertionError("a salt box opened with another secret, id or mode")
        except c.CryptoError:
            pass
    assert c.passphrase_mark(bytes.fromhex(ch["salt"])) != c.passphrase_mark(bytes.fromhex(pp["salt"]))
    assert unicodedata.normalize("NFKC", pp["passphrase"]).strip() == pp["normalized"]
    assert c.parse_pairing(pp["pairing_text"])["s"].hex() == pp["salt"]
    assert c.parse_pairing(pp["pairing_text"])["f"] == c.QR_PASSPHRASE
    assert c.parse_pairing(vectors["pairing"]["pairing_text"])["f"] == 0
    x = vectors["proxy"]
    plain, with_phrase = c.parse_pairing(x["pairing_text"]), c.parse_pairing(x["pairing_text_passphrase"])
    assert plain["f"] == c.QR_TLS_PROXY and plain["a"] == x["address"] and plain["s"] is None and plain["q"] is None
    assert with_phrase["f"] == c.QR_TLS_PROXY | c.QR_PASSPHRASE and with_phrase["s"].hex() == pp["salt"]
    if c.pq_available():
        q = vectors["post_quantum"]
        parsed = c.parse_pairing(q["pairing_text_passphrase"])
        assert parsed["q"].hex() == q["fingerprint"] and parsed["s"].hex() == pp["salt"]
        assert c.parse_pairing(q["pairing_text"])["q"].hex() == q["fingerprint"]
        every = c.parse_pairing(q["pairing_text_proxy_passphrase"])
        assert every["f"] == c.QR_KNOWN_FLAGS and every["a"] == x["address"]
        assert every["s"].hex() == pp["salt"] and every["q"].hex() == q["fingerprint"]
        assert c.pq_fingerprint(c.b64d(q["server_kem_public"]), c.b64d(q["server_dsa_public"])).hex() == q["fingerprint"]
        assert c.unseal(bytes.fromhex(q["req_key"]), c.b64d(q["req_box"]), q["req_aad"]).decode() == q["request"]
        qs = q["signing"]
        for public, text, name in ((q["device_dsa_public"], qs["request_string"], "request_signature_pq"),
                                   (q["server_dsa_public"], qs["response_string"], "response_signature_pq")):
            assert c.mldsa_ok(c.b64d(public), text, qs[name])
            assert not c.mldsa_ok(c.b64d(public), text + "x", qs[name])
        pq_key = bytes.fromhex(q["request_key"])
        assert c.mac_ok(pq_key, qs["request_string"], qs["request_mac"], True)
        assert c.mac_ok(pq_key, qs["response_string"], qs["response_mac"], True)
        assert not c.mac_ok(pq_key, qs["request_string"], qs["request_mac"], False)  # HMAC-SHA384, not SHA-256
        assert q["request_key_passphrase"] != q["request_key"]
        pq_secret, qc = bytes.fromhex(q["device_secret_passphrase"]), q["changed"]
        assert c.open_salt(pq_secret, "dev-1", c.b64d(qc["salt_box"]), True).hex() == ch["salt"]
        assert c.request_key(pq_secret, bytes.fromhex(ch["key"]), "dev-1", True).hex() == qc["request_key"]
        assert qc["request_key"] not in (q["request_key_passphrase"], ch["request_key"])


if __name__ == "__main__":
    out = HERE / "vectors.json"
    old = json.loads(out.read_text()) if out.exists() else None
    out.write_text(json.dumps(build(load_crypto(), old), indent=2) + "\n")
    print(f"wrote {out}", file=sys.stderr)
