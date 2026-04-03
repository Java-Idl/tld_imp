import argparse
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def generate_keypair(output_dir: str) -> None:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    (out / "server_ed25519_private.pem").write_bytes(private_pem)
    (out / "server_ed25519_public.pem").write_bytes(public_pem)

    print(f"[keys] wrote {(out / 'server_ed25519_private.pem').as_posix()}")
    print(f"[keys] wrote {(out / 'server_ed25519_public.pem').as_posix()}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate server signing identity")
    parser.add_argument("--out", default="keys")
    args = parser.parse_args()

    generate_keypair(args.out)
