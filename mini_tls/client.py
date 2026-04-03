import argparse
import base64
import json
import socket

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from mini_tls.protocol import (
    KeySchedule,
    RecordLayer,
    canonical_json,
    derive_keys,
    dh_shared_secret,
    finished_mac,
    generate_dh_keypair,
    generate_nonce,
    recv_message,
    send_message,
    transcript_hash,
    validate_dh_public,
)


def load_pinned_server_key(path: str) -> Ed25519PublicKey:
    with open(path, "rb") as fh:
        pem = fh.read()
    return serialization.load_pem_public_key(pem)


def do_handshake(conn: socket.socket, pinned_pubkey_path: str) -> RecordLayer:
    pinned_pub = load_pinned_server_key(pinned_pubkey_path)
    pinned_pub_pem = pinned_pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    client_priv, client_pub = generate_dh_keypair()
    client_nonce = generate_nonce()

    client_hello = {
        "msg_type": "ClientHello",
        "version": "mini-tls-1",
        "client_nonce": base64.b64encode(client_nonce).decode("ascii"),
        "dh_pub": str(client_pub),
    }
    send_message(conn, client_hello)

    server_hello = recv_message(conn)
    if server_hello.get("msg_type") != "ServerHello":
        raise ValueError("Expected ServerHello")

    server_dh_pub = int(server_hello["dh_pub"])
    if not validate_dh_public(server_dh_pub):
        raise ValueError("Invalid server DH public key")

    server_pub_pem_from_wire = server_hello["server_pubkey_pem"].encode("utf-8")
    if server_pub_pem_from_wire != pinned_pub_pem:
        raise ValueError("Server key pin mismatch")

    verify_key = serialization.load_pem_public_key(server_pub_pem_from_wire)
    signature = base64.b64decode(server_hello["signature"])

    server_hello_wo_sig = dict(server_hello)
    del server_hello_wo_sig["signature"]
    t_hash = transcript_hash(canonical_json(client_hello), canonical_json(server_hello_wo_sig))
    verify_key.verify(signature, t_hash)

    shared_secret = dh_shared_secret(server_dh_pub, client_priv)
    key_schedule: KeySchedule = derive_keys(
        shared_secret,
        client_nonce,
        base64.b64decode(server_hello["server_nonce"]),
    )

    record_layer = RecordLayer(
        write_key=key_schedule.client_write_key,
        write_iv=key_schedule.client_iv,
        read_key=key_schedule.server_write_key,
        read_iv=key_schedule.server_iv,
    )

    client_verify = finished_mac(key_schedule.client_finished_key, t_hash)
    client_finished_plain = json.dumps(
        {"verify_data": base64.b64encode(client_verify).decode("ascii")},
        separators=(",", ":"),
    ).encode("utf-8")
    send_message(conn, record_layer.encrypt_record("finished", client_finished_plain))

    server_finished_record = recv_message(conn)
    ct, server_finished_plain = record_layer.decrypt_record(server_finished_record)
    if ct != "finished":
        raise ValueError("Expected finished record from server")
    server_finished = json.loads(server_finished_plain.decode("utf-8"))

    expected_server_verify = finished_mac(key_schedule.server_finished_key, t_hash)
    got_server_verify = base64.b64decode(server_finished["verify_data"])
    if expected_server_verify != got_server_verify:
        raise ValueError("Server Finished MAC mismatch")

    return record_layer


def run_client(host: str, port: int, pinned_pubkey_path: str, message: str) -> None:
    with socket.create_connection((host, port)) as conn:
        print(f"[client] connected to {host}:{port}")
        record_layer = do_handshake(conn, pinned_pubkey_path)
        print("[client] handshake complete")

        payload = json.dumps({"message": message}, separators=(",", ":")).encode("utf-8")
        send_message(conn, record_layer.encrypt_record("application_data", payload))

        response_record = recv_message(conn)
        content_type, response_plain = record_layer.decrypt_record(response_record)
        if content_type != "application_data":
            raise ValueError("Expected application_data response")

        response = json.loads(response_plain.decode("utf-8"))
        print(f"[client] server response: {response.get('message')}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Mini TLS educational client")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=4443)
    parser.add_argument("--server-pub", default="keys/server_ed25519_public.pem")
    parser.add_argument("--message", default="hello")
    args = parser.parse_args()

    run_client(args.host, args.port, args.server_pub, args.message)
