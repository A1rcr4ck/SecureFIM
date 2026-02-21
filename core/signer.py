# core/signer.py

from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PrivateFormat,
    PublicFormat,
    NoEncryption,
    BestAvailableEncryption,
    load_pem_private_key,
    load_pem_public_key,
)
from cryptography.hazmat.backends import default_backend


class RSASigner:
    """
    Handles RSA key generation, signing, and verification
    using RSA-2048 with PSS padding and SHA-256.
    """

    def __init__(self, key_dir: Path):
        self.key_dir = key_dir
        self.private_key_path = key_dir / "private_key.pem"
        self.public_key_path = key_dir / "public_key.pem"

    # -----------------------------
    # Key Generation
    # -----------------------------

    def generate_keys(self, passphrase: str = None):
        """
        Generate RSA 2048-bit key pair.
        Private key can optionally be encrypted with passphrase.
        """

        self.key_dir.mkdir(parents=True, exist_ok=True)

        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )

        public_key = private_key.public_key()

        # Private key encryption
        if passphrase:
            encryption = BestAvailableEncryption(passphrase.encode())
        else:
            encryption = NoEncryption()

        # Write private key
        with open(self.private_key_path, "wb") as f:
            f.write(
                private_key.private_bytes(
                    encoding=Encoding.PEM,
                    format=PrivateFormat.PKCS8,
                    encryption_algorithm=encryption,
                )
            )

        # Write public key
        with open(self.public_key_path, "wb") as f:
            f.write(
                public_key.public_bytes(
                    encoding=Encoding.PEM,
                    format=PublicFormat.SubjectPublicKeyInfo,
                )
            )

    # -----------------------------
    # Signing
    # -----------------------------

    def sign_file(self, file_path: Path, passphrase: str = None) -> bytes:
        """
        Sign a file using RSA-PSS and return signature bytes.
        """

        if not self.private_key_path.exists():
            raise FileNotFoundError("Private key not found.")

        with open(self.private_key_path, "rb") as key_file:
            private_key = load_pem_private_key(
                key_file.read(),
                password=passphrase.encode() if passphrase else None,
                backend=default_backend()
            )

        with open(file_path, "rb") as f:
            data = f.read()

        signature = private_key.sign(
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        return signature

    # -----------------------------
    # Verification
    # -----------------------------

    def verify_signature(self, file_path: Path, signature: bytes) -> bool:
        """
        Verify RSA-PSS signature.
        Returns True if valid, raises exception if invalid.
        """

        if not self.public_key_path.exists():
            raise FileNotFoundError("Public key not found.")

        with open(self.public_key_path, "rb") as key_file:
            public_key = load_pem_public_key(
                key_file.read(),
                backend=default_backend()
            )

        with open(file_path, "rb") as f:
            data = f.read()

        try:
            public_key.verify(
                signature,
                data,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True

        except Exception:
            raise ValueError("Signature verification failed.")