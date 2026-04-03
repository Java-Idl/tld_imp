# Mini TLS (Educational)

This project is a **barebones, custom TLS-like protocol** built to understand the core math and cryptographic flow behind modern TLS.

## Important warning

- This is **not** TLS 1.2/1.3.
- It is **not production-safe** and should never be exposed to untrusted networks.
- It intentionally skips many hardening requirements from the OWASP TLS cheat sheet and RFCs.

## What this demonstrates

- Ephemeral Diffie-Hellman key agreement over a large finite field (`g^a mod p`)
- Server authentication with Ed25519 signature over handshake transcript
- Key schedule using HKDF-SHA256
- Encrypted record transport with AES-128-GCM and sequence-number-based nonces
- Finished MAC check to prove both parties derived the same keys

## Files

- `mini_tls/protocol.py` — cryptographic primitives, framing, record layer
- `mini_tls/server.py` — server handshake + encrypted echo
- `mini_tls/client.py` — client handshake + encrypted message
- `mini_tls/generate_server_identity.py` — generate server Ed25519 keypair

## Quick start

1. Install dependencies:

```bash
pip install -r requirements.txt
```

1. Generate server keypair:

```bash
python -m mini_tls.generate_server_identity --out keys
```

1. Start server:

```bash
python -m mini_tls.server --host 127.0.0.1 --port 4443 --key keys/server_ed25519_private.pem
```

1. Run client in another terminal:

```bash
python -m mini_tls.client --host 127.0.0.1 --port 4443 --server-pub keys/server_ed25519_public.pem --message "hello crypto"
```

Expected client output includes:

- handshake complete
- server response: `echo:hello crypto`

## Mapping to real TLS concepts

- `ClientHello` / `ServerHello` (simplified)
- ephemeral key exchange (similar goal to ECDHE)
- transcript-bound server authentication
- traffic key derivation
- authenticated encryption records
- finished verification

## Not implemented (on purpose)

- X.509 certificate chain validation
- Cipher suite negotiation
- Version negotiation/downgrade protection
- Session resumption, 0-RTT, alerts, renegotiation
- mTLS client certificates
- Robust anti-replay logic and full side-channel hardening

Use this repo as a learning bridge to understand why real TLS stacks are complex and why standards-compliant implementations are strongly recommended for actual security.
