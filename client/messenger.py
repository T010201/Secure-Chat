"""client/messenger.py — E2EE: X3DH key agreement + Double Ratchet."""
from __future__ import annotations
import json, base64, hashlib, hmac, os, time
from typing import Optional

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ---------- utility ----------
def b64e(b: bytes) -> str: return base64.b64encode(b).decode()
def b64d(s: str) -> bytes: return base64.b64decode(s)

def pub_bytes(k) -> bytes:
    return k.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

def priv_bytes(k) -> bytes:
    return k.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )

def x_pub(b): return X25519PublicKey.from_public_bytes(b)
def x_priv(b): return X25519PrivateKey.from_private_bytes(b)
def e_pub(b): return Ed25519PublicKey.from_public_bytes(b)
def e_priv(b): return Ed25519PrivateKey.from_private_bytes(b)

def kdf(ikm: bytes, info: bytes, salt: bytes = b"", length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length,
                salt=salt or b"\x00" * 32, info=info).derive(ikm)


class SecurityError(Exception):
    """Authentication failure / detected key change (MITM)."""


# ---------- wire message ----------
class WireMessage:
    """Единственное, что видит сервер."""
    def __init__(self, sender, recipient, header, ciphertext, x3dh_init=None):
        self.sender = sender
        self.recipient = recipient
        self.header = header
        self.ciphertext = ciphertext
        self.x3dh_init = x3dh_init

    def serialize(self) -> bytes:
        d = {"sender": self.sender, "recipient": self.recipient,
             "header": self.header, "ciphertext": b64e(self.ciphertext)}
        if self.x3dh_init:
            d["x3dh_init"] = self.x3dh_init
        return json.dumps(d, separators=(",", ":")).encode()

    @classmethod
    def deserialize(cls, raw: bytes) -> "WireMessage":
        d = json.loads(raw)
        return cls(d["sender"], d["recipient"], d["header"],
                   b64d(d["ciphertext"]), d.get("x3dh_init"))


# ---------- Double Ratchet ----------
class DoubleRatchet:
    def __init__(self):
        self.RK = b""; self.CKs = b""; self.CKr = b""
        self.DHs_priv: Optional[X25519PrivateKey] = None
        self.DHs_pub = b""; self.DHr = b""
        self.Ns = self.Nr = self.PN = 0
        self.MKSKIPPED: dict = {}

    def _kdf_rk(self, rk, dh_out):
        return (kdf(dh_out, b"SecureChat-RK", rk), kdf(dh_out, b"SecureChat-CK", rk))

    def _kdf_ck(self, ck):
        return (hmac.new(ck, b"\x01", hashlib.sha256).digest(),
                hmac.new(ck, b"\x02", hashlib.sha256).digest())

    def init_initiator(self, sk, their_spk_pub):
        self.DHs_priv = X25519PrivateKey.generate()
        self.DHs_pub = pub_bytes(self.DHs_priv.public_key())
        self.DHr = their_spk_pub
        self.RK, self.CKs = self._kdf_rk(sk, self.DHs_priv.exchange(x_pub(their_spk_pub)))

    def init_responder(self, sk, our_spk_priv):
        self.DHs_priv = our_spk_priv
        self.DHs_pub = pub_bytes(our_spk_priv)
        self.RK = sk

    def _dh_ratchet(self, new_dhr):
        self.PN, self.Ns, self.Nr = self.Ns, 0, 0
        self.DHr = new_dhr
        self.RK, self.CKr = self._kdf_rk(self.RK, self.DHs_priv.exchange(x_pub(new_dhr)))
        self.DHs_priv = X25519PrivateKey.generate()
        self.DHs_pub = pub_bytes(self.DHs_priv)
        self.RK, self.CKs = self._kdf_rk(self.RK, self.DHs_priv.exchange(x_pub(new_dhr)))

    def _skip(self, until_n):
        if not self.CKr: return
        while self.Nr < until_n:
            mk, self.CKr = self._kdf_ck(self.CKr)
            self.MKSKIPPED[(b64e(self.DHr), self.Nr)] = mk
            self.Nr += 1

    def encrypt(self, plaintext, aad):
        if not self.CKs:
            if self.DHr: self._dh_ratchet(self.DHr)
            else: raise SecurityError("No receiving ratchet yet")
        mk, self.CKs = self._kdf_ck(self.CKs)
        header = {"dh": b64e(self.DHs_pub), "pn": self.PN, "n": self.Ns}
        self.Ns += 1
        nonce = os.urandom(12)
        return header, nonce + AESGCM(mk).encrypt(nonce, plaintext, aad)

    def decrypt(self, header, ciphertext, aad):
        their_dh = b64d(header["dh"]); n = header["n"]; pn = header["pn"]
        key = (header["dh"], n)
        if key in self.MKSKIPPED:
            return self._dec(mk := self.MKSKIPPED.pop(key), ciphertext, aad)
        if their_dh != self.DHr:
            self._skip(pn); self._dh_ratchet(their_dh)
        self._skip(n)
        mk, self.CKr = self._kdf_ck(self.CKr)
        self.Nr += 1
        return self._dec(mk, ciphertext, aad)

    @staticmethod
    def _dec(mk, ct, aad):
        return AESGCM(mk).decrypt(ct[:12], ct[12:], aad)

    def to_dict(self):
        return {
            "RK": b64e(self.RK) if self.RK else "",
            "CKs": b64e(self.CKs) if self.CKs else "",
            "CKr": b64e(self.CKr) if self.CKr else "",
            "DHs_priv": b64e(priv_bytes(self.DHs_priv)) if self.DHs_priv else "",
            "DHs_pub": b64e(self.DHs_pub) if self.DHs_pub else "",
            "DHr": b64e(self.DHr) if self.DHr else "",
            "Ns": self.Ns, "Nr": self.Nr, "PN": self.PN,
            "MKSKIPPED": {f"{k[0]}|{k[1]}": b64e(v) for k, v in self.MKSKIPPED.items()},
        }

    @classmethod
    def from_dict(cls, d):
        dr = cls()
        dr.RK = b64d(d["RK"]) if d["RK"] else b""
        dr.CKs = b64d(d["CKs"]) if d["CKs"] else b""
        dr.CKr = b64d(d["CKr"]) if d["CKr"] else b""
        dr.DHs_priv = x_priv(b64d(d["DHs_priv"])) if d["DHs_priv"] else None
        dr.DHs_pub = b64d(d["DHs_pub"]) if d["DHs_pub"] else b""
        dr.DHr = b64d(d["DHr"]) if d["DHr"] else b""
        dr.Ns, dr.Nr, dr.PN = d["Ns"], d["Nr"], d["PN"]
        for k, v in d["MKSKIPPED"].items():
            dh_b64, n = k.rsplit("|", 1)
            dr.MKSKIPPED[(dh_b64, int(n))] = b64d(v)
        return dr


# ---------- Messenger ----------
class Messenger:
    def __init__(self, user_id: str):
        self.user_id = user_id
        self._reset_identity()

    def _reset_identity(self):
        self.ik_priv = X25519PrivateKey.generate()
        self.ik_sig_priv = Ed25519PrivateKey.generate()
        self.spk_id = 0
        self.spk_priv = X25519PrivateKey.generate()
        self.spk_sig = self.ik_sig_priv.sign(pub_bytes(self.spk_priv.public_key()))
        self.opks: dict[int, X25519PrivateKey] = {
            i: X25519PrivateKey.generate() for i in range(1, 6)
        }
        self.sessions: dict[str, DoubleRatchet] = {}
        self.trusted: dict[str, dict] = {}
        self._pending_init: dict[str, dict] = {}

    # ---- bundle ----
    def publish_bundle(self) -> bytes:
        while len(self.opks) < 5:
            nid = max(self.opks.keys(), default=0) + 1
            self.opks[nid] = X25519PrivateKey.generate()
        opk_id = next(iter(self.opks))
        bundle = {
            "ik_pub":     b64e(pub_bytes(self.ik_priv.public_key())),
            "ik_sig_pub": b64e(pub_bytes(self.ik_sig_priv.public_key())),
            "spk_id":     self.spk_id,
            "spk_pub":    b64e(pub_bytes(self.spk_priv.public_key())),
            "spk_sig":    b64e(self.spk_sig),
            "opk_id":     opk_id,
            "opk_pub":    b64e(pub_bytes(self.opks[opk_id].public_key())),
        }
        return json.dumps(bundle, separators=(",", ":")).encode()

    def _parse_bundle(self, raw: bytes) -> dict:
        d = json.loads(raw)
        try:
            e_pub(b64d(d["ik_sig_pub"])).verify(b64d(d["spk_sig"]), b64d(d["spk_pub"]))
        except Exception:
            raise SecurityError("Invalid SPK signature — bundle tampered")
        return d

    def _combined_fingerprint(self, peer_id, bundle_dict) -> str:
        h = hashlib.sha256()
        h.update(peer_id.encode())
        h.update(b64d(bundle_dict["ik_pub"]))
        h.update(b64d(bundle_dict["ik_sig_pub"]))
        return h.hexdigest()

    def my_fingerprint(self) -> str:
        h = hashlib.sha256()
        h.update(self.user_id.encode())
        h.update(pub_bytes(self.ik_priv.public_key()))
        h.update(pub_bytes(self.ik_sig_priv.public_key()))
        return h.hexdigest()

    # ---- session ----
    def start_session(self, peer_id, peer_bundle_raw):
        bundle = self._parse_bundle(peer_bundle_raw)
        fp = self._combined_fingerprint(peer_id, bundle)
        if peer_id in self.trusted:
            if self.trusted[peer_id]["fingerprint"] != fp:
                raise SecurityError(f"⚠ KEY CHANGE для {peer_id}! Возможен MITM.")
            return
        self.trusted[peer_id] = {"fingerprint": fp, "since": time.time()}

        ik_a = self.ik_priv
        ek_a = X25519PrivateKey.generate()
        spk_b = x_pub(b64d(bundle["spk_pub"]))
        opk_b = x_pub(b64d(bundle["opk_pub"]))
        sk = kdf(
            ik_a.exchange(spk_b)
            + ek_a.exchange(x_pub(b64d(bundle["ik_pub"])))
            + ek_a.exchange(spk_b)
            + ek_a.exchange(opk_b),
            b"SecureChat-X3DH",
        )
        dr = DoubleRatchet(); dr.init_initiator(sk, b64d(bundle["spk_pub"]))
        self.sessions[peer_id] = dr
        self._pending_init[peer_id] = {
            "ik_pub": b64e(pub_bytes(ik_a.public_key())),
            "ek_pub": b64e(pub_bytes(ek_a.public_key())),
            "spk_id": bundle["spk_id"], "opk_id": bundle["opk_id"],
        }

    def _init_responder(self, peer_id, init):
        ik_a = x_pub(b64d(init["ik_pub"]))
        ek_a = x_pub(b64d(init["ek_pub"]))
        opk_id = init["opk_id"]
        if opk_id not in self.opks:
            raise SecurityError(f"Unknown/expired OPK {opk_id}")
        opk_b = self.opks.pop(opk_id)
        sk = kdf(
            self.spk_priv.exchange(ik_a)
            + self.ik_priv.exchange(ek_a)
            + self.spk_priv.exchange(ek_a)
            + opk_b.exchange(ek_a),
            b"SecureChat-X3DH",
        )
        fp = hashlib.sha256(peer_id.encode() + b64d(init["ik_pub"])).hexdigest()
        if peer_id not in self.trusted:
            self.trusted[peer_id] = {"fingerprint": fp, "since": time.time()}
        dr = DoubleRatchet(); dr.init_responder(sk, self.spk_priv)
        self.sessions[peer_id] = dr

    # ---- send / receive ----
    def send(self, peer_id, text) -> WireMessage:
        if peer_id not in self.sessions:
            raise SecurityError(f"No session with {peer_id}")
        aad = json.dumps({"from": self.user_id, "to": peer_id}).encode()
        header, ct = self.sessions[peer_id].encrypt(text.encode(), aad)
        return WireMessage(self.user_id, peer_id, header, ct,
                           self._pending_init.pop(peer_id, None))

    def receive(self, msg: WireMessage) -> str:
        aad = json.dumps({"from": msg.sender, "to": self.user_id}).encode()
        if msg.sender not in self.sessions:
            if not msg.x3dh_init:
                raise SecurityError(f"No session with {msg.sender}")
            self._init_responder(msg.sender, msg.x3dh_init)
        return self.sessions[msg.sender].decrypt(msg.header, msg.ciphertext, aad).decode()

    # ---- serialization ----
    def to_dict(self):
        return {
            "user_id": self.user_id,
            "ik_priv": b64e(priv_bytes(self.ik_priv)),
            "ik_sig_priv": b64e(priv_bytes(self.ik_sig_priv)),
            "spk_id": self.spk_id,
            "spk_priv": b64e(priv_bytes(self.spk_priv)),
            "spk_sig": b64e(self.spk_sig),
            "opks": {str(k): b64e(priv_bytes(v)) for k, v in self.opks.items()},
            "sessions": {p: d.to_dict() for p, d in self.sessions.items()},
            "trusted": self.trusted,
            "pending_init": self._pending_init,
        }

    @classmethod
    def from_dict(cls, d):
        m = cls.__new__(cls)
        m.user_id = d["user_id"]
        m.ik_priv = x_priv(b64d(d["ik_priv"]))
        m.ik_sig_priv = e_priv(b64d(d["ik_sig_priv"]))
        m.spk_id = d["spk_id"]
        m.spk_priv = x_priv(b64d(d["spk_priv"]))
        m.spk_sig = b64d(d["spk_sig"])
        m.opks = {int(k): x_priv(b64d(v)) for k, v in d["opks"].items()}
        m.sessions = {p: DoubleRatchet.from_dict(v) for p, v in d["sessions"].items()}
        m.trusted = d["trusted"]
        m._pending_init = d["pending_init"]
        return m
