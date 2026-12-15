"""Generate an Ed25519 keypair for an NHI.

Writes the private key as PEM to the given path (mode 0600 where supported) and
prints the base64 raw public key to register with the API or to use as
NHI_BOOTSTRAP_ADMIN_PUBKEY.

Usage: python scripts/keygen.py keys/admin.pem
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.hazmat.primitives import serialization  # noqa: E402

from app.client import generate_keypair  # noqa: E402


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(sys.argv[1])
    if out.exists():
        print(f"refusing to overwrite {out}", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    private_key, public_b64 = generate_keypair()
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    print(public_b64)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
