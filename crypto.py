"""Sealish's encryption between the app and Sealish: AES-256-GCM envelopes, chunked files, the pairing handshake and the server keys.

Every symmetric step is AES-256-GCM with a 12-byte random IV and a 16-byte tag; a sealed blob is
``IV | ciphertext | tag``. AAD strings bind each blob to its place (see docs/chapters/encryption-and-pairing-protocol.md#3-encryption) and
are rebuilt by both sides, never sent. Pairing: P-256 ECDH (the app's ephemeral key with the server's static key
from the QR, then with a server ephemeral key) and HKDF-SHA256; an optional passphrase (Argon2id) is mixed into both
pairing keys, so a QR alone cannot pair. Post-quantum mode (optional, per device) adds ML-KEM-1024 to every key
agreement and ML-DSA-87 to every signature, derives with HKDF-SHA384, and names its strings ``ssmp/v2``; the lock
of its key deliveries also has a key from the device secret in it.
"""

import asyncio
import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import ssl
import threading
import time
import unicodedata
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

V = "ssmp/v1"  # prefix of every AAD string and the HKDF salt
KEY_BYTES = 32  # AES-256
IV_BYTES = 12  # GCM's recommended IV size
TAG_BYTES = 16  # full GCM tag
CHUNK_BYTES = 64 * 1024  # plaintext bytes per file chunk
SEALED_CHUNK_BYTES = IV_BYTES + CHUNK_BYTES + TAG_BYTES  # bytes per full encrypted chunk
PAIR_PREFIX = "ssmp1."  # pairing text (and QR content) prefix
TLS_NAME = "sealish"  # the name in Sealish's self-signed certificate (proxies verify it as the origin's name)
QR_TLS_PROXY = 0x01  # pairing flag: HTTPS ends at a proxy; the app checks the certificate against public CAs
QR_PASSPHRASE = 0x02  # pairing flag: pairing needs the passphrase; a 16-byte salt follows the flags byte
QR_POST_QUANTUM = 0x04  # pairing flag: Sealish offers post-quantum pairing; a 48-byte key fingerprint ends the text
QR_KNOWN_FLAGS = QR_TLS_PROXY | QR_PASSPHRASE | QR_POST_QUANTUM  # every flag defined; any other bit is refused
PQ_V = "ssmp/v2"  # post-quantum mode: prefix of its AAD and signed strings and its HKDF salt (binds the mode)
PQ_FINGERPRINT_BYTES = 48  # SHA-384 of Sealish's ML-KEM public key followed by its ML-DSA public key
MLKEM_PUBLIC_BYTES = 1568  # ML-KEM-1024 public key
MLKEM_CIPHERTEXT_BYTES = 1568  # ML-KEM-1024 ciphertext
MLDSA_PUBLIC_BYTES = 2592  # ML-DSA-87 public key
PQ_CAPS = ("ml-kem-1024", "ml-dsa-87")  # capabilities an app lists to pair in post-quantum mode (it needs both)
SALT_BYTES = 16  # passphrase salt
# The costs of the passphrase key (Argon2id). They are the protocol's: fixed here, read from no file, no setting
# and no request, so nobody can lower them. An app derives the same key from the same numbers.
PASSPHRASE_ARGON2_VERSION = 0x13  # Argon2 version 1.3 (RFC 9106), the only one the library computes
PASSPHRASE_MEMORY_KIB = 65536  # memory of one derivation: 64 MiB (every guess of the passphrase needs it)
PASSPHRASE_PASSES = 3  # passes over that memory
PASSPHRASE_LANES = 1  # lanes
PASSPHRASE_MIN = 8  # shortest passphrase accepted


def plain_ssl_context_class() -> type:
    """Python's own ``ssl.SSLContext``, even when a library replaced it process-wide for clients.

    Hermes injects ``truststore`` (the OS trust store) into ``ssl``; on macOS its context checks peers through
    the Security framework, which fails every server-side handshake. Its class subclasses the original one.
    """
    for cls in ssl.SSLContext.__mro__:
        if cls.__module__ == "ssl" and cls.__name__ == "SSLContext":
            return cls
    return ssl.SSLContext


async def https_self_check(host: str, port: int, cert_file: Path, timeout: float = 5.0,
                           psk: bytes = b"") -> Optional[str]:
    """One real HTTPS request to Sealish's own health endpoint; None when it answers with its own certificate,
    otherwise what failed, in words. Uses Python's own TLS (see [plain_ssl_context_class]), so a replaced
    ``ssl`` module cannot hide a server-side failure. ``psk``: the passphrase key, when a passphrase is set (the
    request then carries its token)."""
    target = "127.0.0.1" if host in ("", "0.0.0.0") else host
    try:
        # Default client checks: the chain must lead to Sealish's own certificate, and the name must be TLS_NAME.
        context = plain_ssl_context_class()(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile=str(cert_file))
    except (OSError, ssl.SSLError) as exc:
        return f"Sealish's certificate {cert_file} cannot be read: {exc}"
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(target, port, ssl=context, server_hostname=TLS_NAME), timeout)
    except ssl.SSLCertVerificationError as exc:
        return f"something else answers on {target}:{port}: its certificate is not Sealish's ({exc.verify_message})"
    except ssl.SSLError as exc:
        return f"the HTTPS handshake on {target}:{port} failed: {exc}"
    except (OSError, asyncio.TimeoutError) as exc:
        return f"nothing answers on {target}:{port} ({exc or 'timed out'})"
    try:
        token_line = "".join(f"{name}: {value}\r\n" for name, value in
                             token_headers(psk, "GET", "/v1/health", b"").items()) if psk else ""
        writer.write(f"GET /v1/health HTTP/1.1\r\nHost: {TLS_NAME}\r\n{token_line}Connection: close\r\n\r\n".encode())
        await writer.drain()
        answer = await asyncio.wait_for(reader.read(64 * 1024), timeout)
    except (OSError, ssl.SSLError, asyncio.TimeoutError) as exc:
        answer, failure = b"", exc or "timed out"
    else:
        failure = None
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout)
        except (OSError, ssl.SSLError, asyncio.TimeoutError):
            pass
    if not answer:
        # The macOS truststore case looks like this: the handshake passes, then the server drops the connection.
        return (f"the server on {target}:{port} accepted HTTPS but closed the connection without answering"
                f"{f' ({failure})' if failure else ''}; its TLS setup is broken")
    if not answer.startswith(b"HTTP/1.1 200") or b'"ssmp"' not in answer:
        status_line = answer.split(b"\r\n", 1)[0].decode(errors="replace")
        return f"unexpected answer from {target}:{port}: {status_line}"
    return None


class CryptoError(Exception):
    """A blob failed to decrypt (wrong key, changed bytes or wrong context)."""


# -- primitives -----------------------------------------------------------------------

def b64e(data: bytes) -> str:
    """Base64url without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64d(text: str) -> bytes:
    """Decode base64url with or without padding."""
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def new_key() -> bytes:
    """A random 256-bit key."""
    return secrets.token_bytes(KEY_BYTES)


def seal(key: bytes, plaintext: bytes, aad: str, iv: Optional[bytes] = None) -> bytes:
    """AES-256-GCM: IV | ciphertext | tag (``iv`` only for test vectors)."""
    iv = iv or os.urandom(IV_BYTES)
    return iv + AESGCM(key).encrypt(iv, plaintext, aad.encode())


def unseal(key: bytes, blob: bytes, aad: str) -> bytes:
    """Open a sealed blob; CryptoError if it was changed or the key or AAD differ."""
    if len(blob) < IV_BYTES + TAG_BYTES:
        raise CryptoError("too short")
    try:
        return AESGCM(key).decrypt(blob[:IV_BYTES], blob[IV_BYTES:], aad.encode())
    except Exception as exc:
        raise CryptoError("cannot decrypt") from exc


def hkdf(ikm: bytes, info: str) -> bytes:
    """HKDF-SHA256 (salt "ssmp/v1") → 32 bytes."""
    return HKDF(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=V.encode(), info=info.encode()).derive(ikm)


# -- envelopes: a per-item DEK wrapped with a KEK ------------------------------------------

def msg_aad(conversation_id: str, message_id: str, sender: str, mtype: str, kek_id: str) -> tuple[str, str]:
    """(body AAD, DEK AAD) of a message."""
    return (f"{V}|msg|{conversation_id}|{message_id}|{sender}|{mtype}|{kek_id}",
            f"{V}|dek|{message_id}|{kek_id}")


def title_aad(conversation_id: str, kek_id: str) -> tuple[str, str]:
    """(title AAD, DEK AAD) of a conversation title."""
    return f"{V}|title|{conversation_id}|{kek_id}", f"{V}|dek|title:{conversation_id}|{kek_id}"


def seal_envelope(kek_id: str, kek: bytes, plaintext: bytes, aads: Callable[[str], tuple[str, str]]) -> dict:
    """Encrypt with a fresh DEK and wrap the DEK with the KEK: {v, kek, dek, ct}."""
    body_aad, dek_aad = aads(kek_id)
    dek = new_key()
    return {"v": 1, "kek": kek_id, "dek": b64e(seal(kek, dek, dek_aad)), "ct": b64e(seal(dek, plaintext, body_aad))}


def open_envelope(env: Any, kek_for: Callable[[str], Optional[bytes]], aads: Callable[[str], tuple[str, str]]) -> bytes:
    """Decrypt an envelope; CryptoError if malformed, of an unknown KEK, or changed."""
    if not isinstance(env, dict) or env.get("v") != 1:
        raise CryptoError("not an envelope")
    kek_id = str(env.get("kek") or "")
    kek = kek_for(kek_id)
    if kek is None:
        raise CryptoError("unknown key")
    body_aad, dek_aad = aads(kek_id)
    try:
        dek = unseal(kek, b64d(str(env["dek"])), dek_aad)
        return unseal(dek, b64d(str(env["ct"])), body_aad)
    except (KeyError, ValueError) as exc:
        raise CryptoError("malformed envelope") from exc


def seal_json(kek_id: str, kek: bytes, value: Any, aads: Callable[[str], tuple[str, str]]) -> dict:
    """Envelope of a JSON value."""
    return seal_envelope(kek_id, kek, json.dumps(value, separators=(",", ":")).encode(), aads)


def open_json(env: Any, kek_for: Callable[[str], Optional[bytes]], aads: Callable[[str], tuple[str, str]]) -> Any:
    """JSON value of an envelope."""
    try:
        return json.loads(open_envelope(env, kek_for, aads))
    except (ValueError, RecursionError) as exc:  # RecursionError: JSON nested too deep
        raise CryptoError("not JSON") from exc


# -- files: 64 KB chunks, each sealed with the file key ---------------------------------------

def chunk_aad(file_id: str, index: int, last: bool) -> str:
    """AAD of one file chunk (its position and whether it is the last one)."""
    return f"{V}|file|{file_id}|{index}|{1 if last else 0}"


def seal_file(key: bytes, file_id: str, data: bytes) -> bytes:
    """Encrypt a file as consecutive sealed chunks (an empty file is one empty chunk)."""
    count = max(1, -(-len(data) // CHUNK_BYTES))
    return b"".join(seal(key, data[i * CHUNK_BYTES:(i + 1) * CHUNK_BYTES], chunk_aad(file_id, i, i == count - 1))
                    for i in range(count))


def unseal_file(key: bytes, file_id: str, blob: bytes) -> bytes:
    """Decrypt a chunked file; CryptoError if any chunk is changed, missing, reordered or the end is cut."""
    count = max(1, -(-len(blob) // SEALED_CHUNK_BYTES))
    parts = [unseal(key, blob[i * SEALED_CHUNK_BYTES:(i + 1) * SEALED_CHUNK_BYTES],
                    chunk_aad(file_id, i, i == count - 1)) for i in range(count)]
    return b"".join(parts)


# -- pairing handshake ---------------------------------------------------------------------------

def public_bytes(key: ec.EllipticCurvePrivateKey) -> bytes:
    """Uncompressed P-256 public point (65 bytes)."""
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def load_public(data: bytes) -> ec.EllipticCurvePublicKey:
    """P-256 public key from its uncompressed point."""
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), data)
    except ValueError as exc:
        raise CryptoError("bad public key") from exc


def ecdh(private: ec.EllipticCurvePrivateKey, public: ec.EllipticCurvePublicKey) -> bytes:
    """P-256 ECDH shared secret (x coordinate, 32 bytes)."""
    return private.exchange(ec.ECDH(), public)


def pair_req_aad(app_epk: str) -> str:
    """AAD of the app's pairing request."""
    return f"{V}|pair|req|{app_epk}"


def pair_resp_aad(app_epk: str, server_epk: str) -> str:
    """AAD of the server's pairing response."""
    return f"{V}|pair|resp|{app_epk}|{server_epk}"


def passphrase_key(passphrase: str, salt: bytes) -> bytes:
    """The pairing passphrase as a 32-byte key: Argon2id (no secret, no associated data) over the UTF-8 of its NFKC
    form without surrounding spaces, with the protocol's fixed costs. CryptoError for a salt that is not 16 bytes."""
    if len(salt) != SALT_BYTES:
        raise CryptoError("bad passphrase salt")
    text = unicodedata.normalize("NFKC", passphrase).strip().encode()
    return Argon2id(salt=salt, length=KEY_BYTES, iterations=PASSPHRASE_PASSES, lanes=PASSPHRASE_LANES,
                    memory_cost=PASSPHRASE_MEMORY_KIB).derive(text)


def token_key(psk: bytes) -> bytes:
    """Key of the token of unsigned calls when Sealish has a passphrase; derived from the passphrase key, so a
    token does not reveal the passphrase."""
    return hkdf(psk, "api-token")


def open_string(method: str, path: str, timestamp: str, nonce: str, body: bytes) -> str:
    """What the token of one unsigned call covers (the same in both modes); ``path`` is the path and query as sent."""
    return f"{PQ_V}|open|{method.upper()}|{path}|{timestamp}|{nonce}|{pq_body_hash(body)}"


def request_token(psk: bytes, method: str, path: str, timestamp: str, nonce: str, body: bytes) -> str:
    """The token of one unsigned call (``X-SSMP-Token``): HMAC-SHA384 under the token key. The time and the nonce
    are in it, so a token read on the path passes no other call."""
    return _hmac(token_key(psk), open_string(method, path, timestamp, nonce, body), hashlib.sha384)


def token_headers(psk: bytes, method: str, path: str, body: bytes) -> dict[str, str]:
    """The three headers an app adds to an unsigned call when the server has a passphrase."""
    timestamp, nonce = str(int(time.time())), b64e(secrets.token_bytes(NONCE_BYTES))
    return {"X-SSMP-Time": timestamp, "X-SSMP-Nonce": nonce,
            "X-SSMP-Token": request_token(psk, method, path, timestamp, nonce, body)}


def _hmac(key: bytes, text: str, digest: Any) -> str:
    """base64url HMAC of ``text``."""
    return b64e(hmac.new(key, text.encode(), digest).digest())


def device_secret(es: bytes, ee: bytes, psk: bytes = b"") -> bytes:
    """The device secret of a device paired with P-256: every secret of its pairing, the passphrase key last. Both
    sides keep it while the device is paired; it is never sent and never changes."""
    return hkdf(es + ee + psk, "device-secret")


def request_key(secret: bytes, psk: bytes, device_id: str, pq: bool = False) -> bytes:
    """The request key of a device: its device secret, the current passphrase key (empty without a passphrase) and
    its id (``pq``: HKDF-SHA384, for a post-quantum device). It is the key of the MAC of the device's calls and
    their answers, and uses no public-key algorithm after pairing. The current passphrase key is in it, so a
    passphrase change replaces the request key of every device."""
    return (pq_hkdf if pq else hkdf)(secret + psk + device_id.encode(), "request-key")


def salt_aad(device_id: str, pq: bool = False) -> str:
    """AAD of a passphrase salt that is sealed for one device."""
    return f"{PQ_V if pq else V}|salt|{device_id}"


def seal_salt(secret: bytes, device_id: str, salt: bytes, pq: bool = False, iv: Optional[bytes] = None) -> bytes:
    """The passphrase's salt sealed for one device, with a key from its device secret (an empty salt: Sealish has no
    passphrase). The salt is otherwise only in the QR; sealed, it stays unreadable on the network."""
    return seal((pq_hkdf if pq else hkdf)(secret, "salt"), salt, salt_aad(device_id, pq), iv)


def open_salt(secret: bytes, device_id: str, blob: bytes, pq: bool = False) -> bytes:
    """The salt that ``seal_salt`` sealed for this device."""
    return unseal((pq_hkdf if pq else hkdf)(secret, "salt"), blob, salt_aad(device_id, pq))


def passphrase_mark(salt: bytes) -> str:
    """The mark of one passphrase: the hex SHA-256 of its salt (of nothing, without a passphrase). It names a
    passphrase without giving its salt."""
    return hashlib.sha256(salt).hexdigest()


def mac(key: bytes, text: str) -> str:
    """MAC of a request or response string of a P-256 device: base64url HMAC-SHA256 under its request key."""
    return _hmac(key, text, hashlib.sha256)


def mac_ok(key: bytes, text: str, given: str, pq: bool) -> bool:
    """True when ``given`` is the MAC of ``text`` under ``key`` (compared in constant time)."""
    return hmac.compare_digest((pq_mac if pq else mac)(key, text).encode(), given.encode())


def pair_req_key(es: bytes, psk: bytes = b"") -> bytes:
    """Key of the app's pairing request (only the server's static key can derive it; with a passphrase, only
    someone who also knows it). ``psk``: the passphrase key, or empty."""
    return hkdf(es + psk, "pair-req")


def pair_resp_key(es: bytes, ee: bytes, psk: bytes = b"") -> bytes:
    """Key of Sealish's pairing answer, from both shared secrets (and the passphrase key, if any)."""
    return hkdf(es + ee + psk, "pair-resp")


def device_kek_aad(kek_id: str, device_id: str) -> str:
    """AAD of a KEK sent to one device, wrapped to its key-agreement key."""
    return f"{V}|kek|{kek_id}|{device_id}"


def kek_wrap_key(shared: bytes) -> bytes:
    """AES key that wraps KEKs for a device, from ECDH(one-time key, device's key-agreement key)."""
    return hkdf(shared, "kek")


def wrap_keks_for(agree_public: bytes, device_id: str, keks: list[tuple[str, bytes]]) -> dict[str, Any]:
    """KEKs locked to a device's key-agreement key (ECIES): {epk, keys: [{id, key}]}, a new one-time key per call."""
    eph = ec.generate_private_key(ec.SECP256R1())
    wrap = kek_wrap_key(ecdh(eph, load_public(agree_public)))
    return {"epk": b64e(public_bytes(eph)),
            "keys": [{"id": i, "key": b64e(seal(wrap, k, device_kek_aad(i, device_id)))} for i, k in keks]}


# -- signatures: the device signs every call with its hardware key, Sealish signs every answer with its pairing key --

REQUEST_WINDOW_S = 300  # a signed request is accepted this many seconds around Sealish's clock
NONCE_BYTES = 16  # random bytes of a request nonce
_ECDSA = ec.ECDSA(hashes.SHA256(), deterministic_signing=True)  # P-256 with SHA-256 (RFC 6979 nonces)


def body_hash(body: bytes) -> str:
    """base64url SHA-256 of a request or response body (empty body included)."""
    return b64e(hashlib.sha256(body).digest())


def request_string(method: str, path: str, timestamp: str, nonce: str, body: bytes) -> str:
    """What a request signature covers; ``path`` is the path and query exactly as sent."""
    return f"{V}|req|{method.upper()}|{path}|{timestamp}|{nonce}|{body_hash(body)}"


def response_string(nonce: str, status: int, body: bytes) -> str:
    """What an answer signature covers: the request's nonce, the HTTP status and the body."""
    return f"{V}|resp|{nonce}|{status}|{body_hash(body)}"


def ecdsa_sign(private: ec.EllipticCurvePrivateKey, text: str) -> str:
    """base64url DER ECDSA-P256-SHA256 signature of ``text``."""
    return b64e(private.sign(text.encode(), _ECDSA))


def ecdsa_ok(public: bytes, text: str, signature: str) -> bool:
    """True when ``signature`` (from :func:`ecdsa_sign` or an app) signs ``text`` for the uncompressed key ``public``."""
    try:
        load_public(public).verify(b64d(signature), text.encode(), ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


def pairing_text(app_address: str, code: str, server_public: bytes, tls_fingerprint: bytes, flags: int = 0,
                 salt: Optional[bytes] = None, pq_fingerprint: Optional[bytes] = None) -> str:
    """The text a QR carries, kept short so the QR stays small: ``ssmp1.`` + base64url of the bytes
    [address length][address, UTF-8][code, 9 ASCII bytes "XXXX-XXXX"][server public key, compressed, 33 bytes]
    [SHA-256 of the TLS certificate, 32 bytes][flags, 1 byte, only when not 0][passphrase salt, 16 bytes, only with
    [QR_PASSPHRASE]][post-quantum key fingerprint, 48 bytes, only with [QR_POST_QUANTUM]]. Without flags the app
    trusts only that certificate; with [QR_TLS_PROXY] it checks the certificate against public CAs for the
    address's host. ``salt`` (a passphrase is set) adds [QR_PASSPHRASE]; ``pq_fingerprint`` (this Sealish has the
    post-quantum algorithms, see [pq_fingerprint]) adds [QR_POST_QUANTUM]."""
    address = app_address.encode()
    if salt is not None:
        flags |= QR_PASSPHRASE
    if pq_fingerprint is not None:
        flags |= QR_POST_QUANTUM
    if (len(address) > 255 or len(code) != 9 or flags & ~QR_KNOWN_FLAGS
            or bool(flags & QR_PASSPHRASE) != (salt is not None and len(salt) == SALT_BYTES)
            or bool(flags & QR_POST_QUANTUM) != (pq_fingerprint is not None
                                                 and len(pq_fingerprint) == PQ_FINGERPRINT_BYTES)):
        raise ValueError("address too long, bad code, unknown flag, bad salt or bad fingerprint")
    key = load_public(server_public).public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    tail = bytes([flags]) + (salt or b"") + (pq_fingerprint or b"") if flags else b""
    return PAIR_PREFIX + b64e(bytes([len(address)]) + address + code.encode() + key + tls_fingerprint + tail)


def parse_pairing(text: str) -> dict[str, Any]:
    """The parts of a pairing text: {a: address, c: code, k: server key (uncompressed), t: certificate SHA-256,
    f: flags (0 when absent), s: passphrase salt (None without [QR_PASSPHRASE]), q: post-quantum key fingerprint
    (None without [QR_POST_QUANTUM])}."""
    if not text.startswith(PAIR_PREFIX):
        raise CryptoError("not a pairing text")
    try:
        raw = b64d(text[len(PAIR_PREFIX):])
    except ValueError as exc:
        raise CryptoError("damaged pairing text") from exc
    if not raw:
        raise CryptoError("damaged pairing text")
    n = raw[0]
    base = 1 + n + 9 + 33 + 32
    flags = raw[base] if len(raw) > base else 0
    if flags & ~QR_KNOWN_FLAGS:
        raise CryptoError("pairing text from a newer Sealish; update the app")
    salt_end = base + 1 + (SALT_BYTES if flags & QR_PASSPHRASE else 0)
    expected = (salt_end + (PQ_FINGERPRINT_BYTES if flags & QR_POST_QUANTUM else 0)) if flags else base
    if len(raw) != expected:
        raise CryptoError("damaged pairing text")
    key = load_public(raw[1 + n + 9:1 + n + 42]).public_bytes(serialization.Encoding.X962,
                                                               serialization.PublicFormat.UncompressedPoint)
    return {"a": raw[1:1 + n].decode(), "c": raw[1 + n:1 + n + 9].decode(), "k": key, "t": raw[base - 32:base],
            "f": flags, "s": raw[base + 1:salt_end] if flags & QR_PASSPHRASE else None,
            "q": raw[salt_end:] if flags & QR_POST_QUANTUM else None}


# -- post-quantum mode: ML-KEM-1024 and ML-DSA-87 next to P-256 (hybrid), HKDF-SHA384, strings under ssmp/v2 -----

def pq_available() -> bool:
    """True when this Python's ``cryptography`` has ML-KEM-1024 and ML-DSA-87 (it needs OpenSSL 3.5 or newer)."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
        mlkem.MLKEM1024PrivateKey.from_seed_bytes(bytes(64))
        mldsa.MLDSA87PrivateKey.from_seed_bytes(bytes(32))
        return True
    except Exception:
        return False


def mlkem_private(seed: bytes) -> Any:
    """An ML-KEM-1024 private key from its 64-byte seed."""
    from cryptography.hazmat.primitives.asymmetric import mlkem
    return mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed)


def mlkem_public(private: Any) -> bytes:
    """The raw public key (1568 bytes) of an ML-KEM-1024 private key."""
    return private.public_key().public_bytes_raw()


def mlkem_encapsulate(public: bytes) -> tuple[bytes, bytes]:
    """A new shared secret for the holder of an ML-KEM-1024 public key: (secret, 32 bytes; ciphertext, 1568 bytes)."""
    from cryptography.hazmat.primitives.asymmetric import mlkem
    if len(public) != MLKEM_PUBLIC_BYTES:
        raise CryptoError("bad ML-KEM public key")
    try:
        return mlkem.MLKEM1024PublicKey.from_public_bytes(public).encapsulate()
    except Exception as exc:
        raise CryptoError("bad ML-KEM public key") from exc


def mlkem_decapsulate(private: Any, ciphertext: bytes) -> bytes:
    """The shared secret inside an ML-KEM-1024 ciphertext."""
    if len(ciphertext) != MLKEM_CIPHERTEXT_BYTES:
        raise CryptoError("bad ML-KEM ciphertext")
    try:
        return private.decapsulate(ciphertext)
    except Exception as exc:
        raise CryptoError("bad ML-KEM ciphertext") from exc


def mldsa_private(seed: bytes) -> Any:
    """An ML-DSA-87 private key from its 32-byte seed."""
    from cryptography.hazmat.primitives.asymmetric import mldsa
    return mldsa.MLDSA87PrivateKey.from_seed_bytes(seed)


def mldsa_public(private: Any) -> bytes:
    """The raw public key (2592 bytes) of an ML-DSA-87 private key."""
    return private.public_key().public_bytes_raw()


def mldsa_sign(private: Any, text: str) -> str:
    """base64url ML-DSA-87 signature of ``text`` (no context string)."""
    return b64e(private.sign(text.encode()))


def mldsa_ok(public: bytes, text: str, signature: str) -> bool:
    """True when ``signature`` is a valid ML-DSA-87 signature of ``text`` (no context string) for ``public``."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        mldsa.MLDSA87PublicKey.from_public_bytes(public).verify(b64d(signature), text.encode())
        return True
    except Exception:
        return False


def pq_fingerprint(kem_public: bytes, dsa_public: bytes) -> bytes:
    """What the QR carries of Sealish's post-quantum keys: SHA-384 over the ML-KEM key followed by the ML-DSA key."""
    return hashlib.sha384(kem_public + dsa_public).digest()


def pq_hkdf(ikm: bytes | bytearray, info: str) -> bytes:
    """HKDF-SHA384 (salt "ssmp/v2") → 32 bytes: every key derived in post-quantum mode."""
    return HKDF(algorithm=hashes.SHA384(), length=KEY_BYTES, salt=PQ_V.encode(), info=info.encode()).derive(ikm)


def pq_digest(*parts: str) -> str:
    """base64url SHA-384 of the parts joined with "|": puts long values (ML-KEM keys and ciphertexts) into an AAD."""
    return b64e(hashlib.sha384("|".join(parts).encode()).digest())


def pq_pair_req_aad(app_epk: str, kem_ct: str, kem_epk: str) -> str:
    """AAD of the app's post-quantum pairing request: its one-time P-256 key, and a digest of the ML-KEM ciphertext
    for Sealish and of the app's one-time ML-KEM key (all base64url, as sent)."""
    return f"{PQ_V}|pair|req|{app_epk}|{pq_digest(kem_ct, kem_epk)}"


def pq_pair_resp_aad(app_epk: str, server_epk: str, kem_ct: str, kem_epk: str, server_kem_ct: str,
                     caps: list[str]) -> str:
    """AAD of Sealish's post-quantum pairing answer: both one-time P-256 keys and a digest of all ML-KEM values and
    of the capability list as Sealish read it from the request (joined with ","), so the app only opens an answer
    made for the capabilities it sent."""
    return f"{PQ_V}|pair|resp|{app_epk}|{server_epk}|{pq_digest(kem_ct, kem_epk, server_kem_ct, ','.join(caps))}"


def pq_pair_req_key(es: bytes, ps: bytes, psk: bytes = b"") -> bytes:
    """Key of the app's post-quantum pairing request: the P-256 secret ``es``, the ML-KEM secret ``ps`` (sealed to
    Sealish's ML-KEM key) and the passphrase key, if any. Reading it needs both of Sealish's private keys."""
    return pq_hkdf(es + ps + psk, "pair-req")


def pq_pair_resp_key(es: bytes, ee: bytes, ps: bytes, pe: bytes, psk: bytes = b"") -> bytes:
    """Key of Sealish's post-quantum pairing answer: both P-256 secrets, both ML-KEM secrets (``pe``: sealed to the
    app's one-time ML-KEM key) and the passphrase key, if any."""
    return pq_hkdf(es + ee + ps + pe + psk, "pair-resp")


def pq_device_secret(es: bytes, ee: bytes, ps: bytes, pe: bytes, psk: bytes = b"") -> bytes:
    """The device secret of a post-quantum device: all four secrets of its pairing and the passphrase key."""
    return pq_hkdf(es + ee + ps + pe + psk, "device-secret")


def pq_mac(key: bytes, text: str) -> str:
    """MAC of a request or response string of a post-quantum device: base64url HMAC-SHA384 under its request key."""
    return _hmac(key, text, hashlib.sha384)


def pq_device_kek_aad(kek_id: str, device_id: str) -> str:
    """AAD of a KEK sent to one post-quantum device."""
    return f"{PQ_V}|kek|{kek_id}|{device_id}"


def delivery_key(secret: bytes) -> bytearray:
    """The delivery key of a post-quantum device: HKDF-SHA384 of its device secret ``secret`` with the label
    "kek-delivery". The device secret is only ever an input to HKDF, with a label of its own for each job
    ("request-key", "salt", "kek-delivery"), never a key itself. Returned in a buffer that the caller overwrites
    after use ([wipe]); it is never stored."""
    key = bytearray(KEY_BYTES)
    # derive_into writes into the buffer: a ``bytes`` result could not be overwritten afterwards.
    HKDF(algorithm=hashes.SHA384(), length=KEY_BYTES, salt=PQ_V.encode(), info=b"kek-delivery").derive_into(secret, key)
    return key


def wipe(buffer: bytearray) -> None:
    """Overwrite a key buffer with zeros, in place."""
    buffer[:] = bytes(len(buffer))


def pq_kek_wrap_key(shared: bytes, kem_secret: bytes, secret: bytes) -> bytes:
    """AES key that wraps KEKs for a post-quantum device (the lock of a key delivery): HKDF-SHA384 over the P-256
    secret, the ML-KEM secret and the delivery key of the device secret ``secret``. With the delivery key in it,
    a recorded delivery does not open when both key agreements are broken. Both sides make the lock with this."""
    key = delivery_key(secret)
    ikm = bytearray(shared + kem_secret) + key
    try:
        return pq_hkdf(ikm, "kek")
    finally:  # the delivery key is overwritten, here and in the HKDF input (copies inside the library are not ours)
        wipe(key)
        wipe(ikm)


def pq_wrap_keks_for(agree_public: bytes, kem_public: bytes, device_id: str, secret: bytes,
                     keks: list[tuple[str, bytes]]) -> dict[str, Any]:
    """KEKs locked to a post-quantum device's two key-agreement keys and its device secret ``secret``:
    {epk, pq: {ct}, keys: [{id, key}]}, a new one-time P-256 key and a new ML-KEM ciphertext per call."""
    eph = ec.generate_private_key(ec.SECP256R1())
    kem_secret, ciphertext = mlkem_encapsulate(kem_public)
    wrap = pq_kek_wrap_key(ecdh(eph, load_public(agree_public)), kem_secret, secret)
    return {"epk": b64e(public_bytes(eph)), "pq": {"ct": b64e(ciphertext)},
            "keys": [{"id": i, "key": b64e(seal(wrap, k, pq_device_kek_aad(i, device_id)))} for i, k in keks]}


def pq_body_hash(body: bytes) -> str:
    """base64url SHA-384 of a request or response body (post-quantum mode)."""
    return b64e(hashlib.sha384(body).digest())


def pq_request_string(method: str, path: str, timestamp: str, nonce: str, body: bytes) -> str:
    """What both request signatures of a post-quantum device cover (ECDSA and ML-DSA sign the same string)."""
    return f"{PQ_V}|req|{method.upper()}|{path}|{timestamp}|{nonce}|{pq_body_hash(body)}"


def pq_response_string(nonce: str, status: int, body: bytes) -> str:
    """What both of Sealish's answer signatures cover for a post-quantum device."""
    return f"{PQ_V}|resp|{nonce}|{status}|{pq_body_hash(body)}"


# -- the server's keys ----------------------------------------------------------------------------

_KEYS_SCHEMA = """
CREATE TABLE IF NOT EXISTS keks (
    id TEXT PRIMARY KEY, wrapped BLOB NOT NULL, created REAL NOT NULL, retired REAL);
"""


def write_private(path: Path, data: bytes) -> None:
    """Write a file that only its owner may read (0600), replacing an existing one. The mode is set when the file
    is created, not afterwards: with write-then-chmod it is readable by others for a moment."""
    temp = path.with_name(f".{path.name}.{secrets.token_hex(8)}")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


class Keyring:
    """The deployment's server keys: master key (file), static pairing key (file) and the KEKs (in the DB).

    The master key wraps every KEK and every device key. The newest KEK encrypts new items; the older ones stay
    for the stored items, until a re-lock (``store.relock_all``) seals those again and deletes the older KEKs.
    """

    def __init__(self, folder: Path, db: sqlite3.Connection, lock: threading.Lock) -> None:
        self._folder = folder  # deployment folder (0700)
        self._db = db  # deployment database (shared with the device store)
        self._lock = lock  # the device store's write lock
        self._db.executescript(_KEYS_SCHEMA)
        if "retired" not in {r[1] for r in self._db.execute("PRAGMA table_info(keks)")}:  # a table from before
            try:
                self._db.execute("ALTER TABLE keks ADD COLUMN retired REAL")
            except sqlite3.OperationalError:  # another process (gateway or CLI) added it at the same moment
                pass
        from . import keyfile  # here, not at the top: keyfile imports this module
        # Wraps KEKs and device keys. On disk only sealed under the PIN (KeyFileError when no PIN is set or the
        # file cannot be opened: nothing below runs, and no key is made in its place).
        self._master = keyfile.master_key(folder)
        pem = self._secret_file("server_key.pem", lambda: ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.static = serialization.load_pem_private_key(pem, None)  # pairing key; its public half is in the QR
        self._cache: dict[str, bytes] = {}  # kek id → key, unwrapped
        self._pq: Optional[tuple[Any, Any]] = None  # (ML-KEM-1024, ML-DSA-87) private keys, loaded on first use
        if self.current() is None:
            self.rotate()

    def _secret_file(self, name: str, make: Callable[[], bytes]) -> bytes:
        """Read a secret file, creating it (0600) on first use; an existing one that others can read is set back
        to 0600."""
        path = self._folder / name
        if not path.exists():
            # Written under another name and linked into place: the file appears complete or not at all, so a
            # second process (another profile's plugin copy) never reads a half-written key.
            temp = self._folder / f".{name}.{secrets.token_hex(8)}"
            write_private(temp, make())
            try:
                os.link(temp, path)  # fails when the other process was first: its file is used
            except FileExistsError:
                pass
            finally:
                temp.unlink(missing_ok=True)
        if path.stat().st_mode & 0o077:
            path.chmod(0o600)
        return path.read_bytes()

    def _tls_file(self) -> Path:
        """``tls.pem`` (private key + self-signed certificate, 0600), created on first use."""
        path = self._folder / "tls.pem"
        # Made only when there is none: an existing file is served as it is, whatever its key, because apps pin
        # the hash of the whole certificate and a new one would make every paired phone pair again.
        if not path.exists():
            # P-384 with SHA-384: the kind of certificate the other SSMP server gives the apps.
            key = ec.generate_private_key(ec.SECP384R1())
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, TLS_NAME)])
            now = datetime.now(timezone.utc)
            cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                    .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
                    .not_valid_after(now + timedelta(days=3650))
                    .add_extension(x509.SubjectAlternativeName([x509.DNSName(TLS_NAME)]), critical=False)
                    .sign(key, hashes.SHA384()))
            pem = (key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()) + cert.public_bytes(serialization.Encoding.PEM))
            self._secret_file("tls.pem", lambda: pem)
        return path

    @property
    def tls_path(self) -> Path:
        """Where Sealish's certificate (and its key) is kept; created on first use."""
        return self._tls_file()

    def tls_context(self) -> ssl.SSLContext:
        """Server TLS context with Sealish's own certificate (apps pin it; no certificate authority)."""
        plain = plain_ssl_context_class()
        context = plain(ssl.PROTOCOL_TLS_SERVER)
        # TLS 1.3 only. Set through the C base class: ssl.py's own setter looks up the module's (possibly
        # replaced) SSLContext and recurses.
        super(plain, plain).minimum_version.__set__(context, ssl.TLSVersion.TLSv1_3)
        if context.minimum_version != ssl.TLSVersion.TLSv1_3:
            raise RuntimeError("sealish: this Python cannot limit HTTPS to TLS 1.3; Sealish needs TLS 1.3.")
        context.load_cert_chain(self._tls_file())
        return context

    @property
    def tls_fingerprint(self) -> bytes:
        """SHA-256 of the TLS certificate (DER), put in the pairing QR."""
        cert = x509.load_pem_x509_certificate(self._tls_file().read_bytes())
        return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).digest()

    @property
    def public(self) -> bytes:
        """The static pairing key's public point."""
        return public_bytes(self.static)

    def _pq_keys(self) -> tuple[Any, Any]:
        """Sealish's post-quantum private keys (ML-KEM-1024, ML-DSA-87); their seed files (0600, next to
        ``server_key.pem``) are created on first use."""
        if self._pq is None:
            self._pq = (mlkem_private(self._secret_file("server_mlkem.key", lambda: secrets.token_bytes(64))),
                        mldsa_private(self._secret_file("server_mldsa.key", lambda: secrets.token_bytes(32))))
        return self._pq

    @property
    def pq_kem(self) -> Any:
        """Sealish's ML-KEM-1024 private key: post-quantum pairing requests are sealed to it."""
        return self._pq_keys()[0]

    @property
    def pq_dsa(self) -> Any:
        """Sealish's ML-DSA-87 private key: signs every answer to a post-quantum device."""
        return self._pq_keys()[1]

    @property
    def pq_public(self) -> tuple[bytes, bytes]:
        """Sealish's post-quantum public keys (ML-KEM-1024, ML-DSA-87), as apps download them."""
        return mlkem_public(self.pq_kem), mldsa_public(self.pq_dsa)

    @property
    def pq_fingerprint(self) -> bytes:
        """SHA-384 of both post-quantum public keys, put in the pairing QR."""
        return pq_fingerprint(*self.pq_public)

    def wrap(self, value: bytes, aad: str) -> bytes:
        """Seal a secret with the master key."""
        return seal(self._master, value, aad)

    def unwrap(self, blob: bytes, aad: str) -> bytes:
        """Open a secret sealed with the master key."""
        return unseal(self._master, blob, aad)

    def rotate(self) -> str:
        """Start a new KEK for new items; returns its id. Stored items keep their KEK, and the older KEKs stay
        handed out for them (only ``store.relock_all`` seals stored items again and deletes the older KEKs)."""
        kek_id, kek = secrets.token_hex(8), new_key()
        with self._lock:
            # The newest KEK is the one with the latest time (``current``). After the machine's clock was set
            # back, the time now is earlier than a stored KEK's: the new one is then given a time just after
            # the latest stored (1 ms), in the same statement, so it is the current one.
            self._db.execute("INSERT INTO keks (id, wrapped, created) SELECT ?, ?, "
                             "MAX(?, COALESCE((SELECT MAX(created) FROM keks), 0) + 0.001)",
                             (kek_id, self.wrap(kek, f"{V}|kek|{kek_id}"), time.time()))
        self._cache[kek_id] = kek
        return kek_id

    @property
    def folder(self) -> Path:
        """The deployment folder (the KEK lock file lives there)."""
        return self._folder

    def delete(self, kek_id: str) -> bool:
        """Delete a KEK for good; never the current one. The caller has proved that nothing stored is locked with
        it (see ``store.relock_all``). Whatever is still sealed with it elsewhere (a copy of ``chats.db`` from
        before, recorded traffic) cannot be opened with this deployment's files afterwards: that is the purpose."""
        with self._lock:
            current = self.current()
            if current is None or current[0] == kek_id:
                return False
            done = self._db.execute("DELETE FROM keks WHERE id = ?", (kek_id,)).rowcount
        self._cache.pop(kek_id, None)
        return bool(done)

    def older(self) -> list[str]:
        """Ids of every KEK except the current one, oldest first (also one that an earlier version marked as
        retired: kept, not handed out)."""
        current = self.current()
        return [r[0] for r in self._db.execute("SELECT id FROM keks ORDER BY created, rowid")
                if current is None or r[0] != current[0]]

    def forget_deleted(self) -> None:
        """Empty the database's write-ahead log, where a deleted KEK could still be read; best effort (it is
        skipped while another connection reads)."""
        with self._lock:
            self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()

    def get(self, kek_id: str) -> Optional[bytes]:
        """A KEK by id, or None (a deleted one, or one never made here)."""
        # The table is asked every time, not only the cache: another process (a re-lock run from the CLI while the
        # gateway runs) may have deleted the KEK, and a deleted KEK must not stay usable from memory.
        row = self._db.execute("SELECT wrapped FROM keks WHERE id = ?", (kek_id,)).fetchone()
        if row is None:
            self._cache.pop(kek_id, None)
            return None
        if kek_id not in self._cache:
            self._cache[kek_id] = self.unwrap(bytes(row[0]), f"{V}|kek|{kek_id}")
        return self._cache[kek_id]

    def current(self) -> Optional[tuple[str, bytes]]:
        """(id, key) of the newest KEK (re-read each time, so a rotation by the CLI applies at once)."""
        row = self._db.execute("SELECT id FROM keks ORDER BY created DESC, rowid DESC LIMIT 1").fetchone()
        return (row[0], self.get(row[0])) if row else None

    def ids(self) -> list[str]:
        """Ids of the KEKs handed out to devices, oldest first (not one that an earlier version marked as
        retired)."""
        return [r[0] for r in self._db.execute("SELECT id FROM keks WHERE retired IS NULL ORDER BY created, rowid")]
