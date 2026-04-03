import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
from dataclasses import dataclass
from typing import Dict, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

P_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
)

P = int(P_HEX, 16)
G = 2
NONCE_LEN = 32


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def _read_exact(conn: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = conn.recv(size - len(chunks))
        if not chunk:
            raise ConnectionError("Connection closed unexpectedly")
        chunks.extend(chunk)
    return bytes(chunks)


def send_message(conn: socket.socket, obj: Dict) -> None:
    payload = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    conn.sendall(len(payload).to_bytes(4, "big") + payload)


def recv_message(conn: socket.socket) -> Dict:
    length = int.from_bytes(_read_exact(conn, 4), "big")
    payload = _read_exact(conn, length)
    return json.loads(payload.decode("utf-8"))


def canonical_json(obj: Dict) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")


def generate_dh_keypair() -> Tuple[int, int]:
    private = secrets.randbelow(P - 3) + 2
    public = pow(G, private, P)
    return private, public


def validate_dh_public(value: int) -> bool:
    return 2 <= value <= (P - 2)


def dh_shared_secret(their_public: int, my_private: int) -> bytes:
    shared = pow(their_public, my_private, P)
    size = (P.bit_length() + 7) // 8
    return shared.to_bytes(size, "big")


@dataclass
class KeySchedule:
    client_write_key: bytes
    server_write_key: bytes
    client_iv: bytes
    server_iv: bytes
    client_finished_key: bytes
    server_finished_key: bytes


def derive_keys(shared_secret: bytes, client_nonce: bytes, server_nonce: bytes) -> KeySchedule:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=120,
        salt=hashlib.sha256(client_nonce + server_nonce).digest(),
        info=b"mini-tls-demo-v1",
    )
    out = hkdf.derive(shared_secret)
    return KeySchedule(
        client_write_key=out[0:16],
        server_write_key=out[16:32],
        client_iv=out[32:44],
        server_iv=out[44:56],
        client_finished_key=out[56:88],
        server_finished_key=out[88:120],
    )


def transcript_hash(*parts: bytes) -> bytes:
    digest = hashlib.sha256()
    for part in parts:
        digest.update(part)
    return digest.digest()


def finished_mac(finished_key: bytes, t_hash: bytes) -> bytes:
    return hmac.new(finished_key, t_hash, hashlib.sha256).digest()


def xor_seq_to_iv(iv: bytes, seq: int) -> bytes:
    seq_bytes = seq.to_bytes(len(iv), "big")
    return bytes(a ^ b for a, b in zip(iv, seq_bytes))


class RecordLayer:
    def __init__(self, write_key: bytes, write_iv: bytes, read_key: bytes, read_iv: bytes):
        self._writer = AESGCM(write_key)
        self._reader = AESGCM(read_key)
        self._write_iv = write_iv
        self._read_iv = read_iv
        self._send_seq = 0
        self._recv_seq = 0

    def encrypt_record(self, content_type: str, plaintext: bytes) -> Dict:
        nonce = xor_seq_to_iv(self._write_iv, self._send_seq)
        aad = content_type.encode("ascii") + self._send_seq.to_bytes(8, "big")
        ciphertext = self._writer.encrypt(nonce, plaintext, aad)
        record = {
            "msg_type": "Record",
            "content_type": content_type,
            "seq": self._send_seq,
            "ciphertext": b64e(ciphertext),
        }
        self._send_seq += 1
        return record

    def decrypt_record(self, record: Dict) -> Tuple[str, bytes]:
        if record.get("msg_type") != "Record":
            raise ValueError("Invalid record type")
        if record.get("seq") != self._recv_seq:
            raise ValueError("Record sequence mismatch")

        content_type = record["content_type"]
        nonce = xor_seq_to_iv(self._read_iv, self._recv_seq)
        aad = content_type.encode("ascii") + self._recv_seq.to_bytes(8, "big")
        ciphertext = b64d(record["ciphertext"])
        plaintext = self._reader.decrypt(nonce, ciphertext, aad)
        self._recv_seq += 1
        return content_type, plaintext


def load_private_key(path: str) -> Ed25519PrivateKey:
    with open(path, "rb") as fh:
        data = fh.read()
    return serialization.load_pem_private_key(data, password=None)


def load_public_key(path: str) -> Ed25519PublicKey:
    with open(path, "rb") as fh:
        data = fh.read()
    return serialization.load_pem_public_key(data)


def public_key_bytes(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def generate_nonce() -> bytes:
    return os.urandom(NONCE_LEN)
