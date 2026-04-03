import argparse
import base64
import json
import socket

from mini_tls.protocol import (
    KeySchedule,
    RecordLayer,
    canonical_json,
    derive_keys,
    dh_shared_secret,
    finished_mac,
    generate_dh_keypair,
    generate_nonce,
    load_private_key,
    public_key_bytes,
    recv_message,
    send_message,
    transcript_hash,
    validate_dh_public,
)


def do_handshake(conn: socket.socket, signing_key_path: str) -> RecordLayer:
    signing_key = load_private_key(signing_key_path)
    verify_key = signing_key.public_key()

    client_hello = recv_message(conn)
    if client_hello.get("msg_type") != "ClientHello":
        raise ValueError("Expected ClientHello")

    client_dh_pub = int(client_hello["dh_pub"])
    if not validate_dh_public(client_dh_pub):
        raise ValueError("Invalid client DH public key")

    server_priv, server_pub = generate_dh_keypair()
    server_nonce = generate_nonce()

    server_hello_wo_sig = {
        "msg_type": "ServerHello",
        "version": "mini-tls-1",
        "server_nonce": base64.b64encode(server_nonce).decode("ascii"),
        "dh_pub": str(server_pub),
        "server_pubkey_pem": public_key_bytes(verify_key).decode("utf-8"),
    }

    t_hash = transcript_hash(canonical_json(client_hello), canonical_json(server_hello_wo_sig))
    signature = signing_key.sign(t_hash)

    server_hello = dict(server_hello_wo_sig)
    server_hello["signature"] = base64.b64encode(signature).decode("ascii")
    send_message(conn, server_hello)

    shared_secret = dh_shared_secret(client_dh_pub, server_priv)
    key_schedule: KeySchedule = derive_keys(
        shared_secret,
        base64.b64decode(client_hello["client_nonce"]),
        server_nonce,
    )

    record_layer = RecordLayer(
        write_key=key_schedule.server_write_key,
        write_iv=key_schedule.server_iv,
        read_key=key_schedule.client_write_key,
        read_iv=key_schedule.client_iv,
    )

    client_finished_record = recv_message(conn)
    ct, plaintext = record_layer.decrypt_record(client_finished_record)
    if ct != "finished":
        raise ValueError("Expected finished record from client")

    client_finished = json.loads(plaintext.decode("utf-8"))
    expected_client_verify = finished_mac(key_schedule.client_finished_key, t_hash)
    got_client_verify = base64.b64decode(client_finished["verify_data"])
    if got_client_verify != expected_client_verify:
        raise ValueError("Client Finished MAC mismatch")

    server_verify = finished_mac(key_schedule.server_finished_key, t_hash)
    server_finished_plain = json.dumps(
        {"verify_data": base64.b64encode(server_verify).decode("ascii")},
        separators=(",", ":"),
    ).encode("utf-8")
    send_message(conn, record_layer.encrypt_record("finished", server_finished_plain))

    return record_layer


def run_server(host: str, port: int, signing_key_path: str) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(1)
        print(f"[server] listening on {host}:{port}")

        conn, addr = srv.accept()
        with conn:
            print(f"[server] connection from {addr}")
            record_layer = do_handshake(conn, signing_key_path)
            print("[server] handshake complete")

            app_record = recv_message(conn)
            content_type, plaintext = record_layer.decrypt_record(app_record)
            if content_type != "application_data":
                raise ValueError("Expected application_data record")

            msg = json.loads(plaintext.decode("utf-8"))
            incoming = msg.get("message", "")
            print(f"[server] received: {incoming}")

            response = {"message": f"echo:{incoming}"}
            response_plain = json.dumps(response, separators=(",", ":")).encode("utf-8")
            send_message(conn, record_layer.encrypt_record("application_data", response_plain))
            print("[server] response sent; closing")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Mini TLS educational server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=4443)
    parser.add_argument("--key", default="keys/server_ed25519_private.pem")
    args = parser.parse_args()

    run_server(args.host, args.port, args.key)
