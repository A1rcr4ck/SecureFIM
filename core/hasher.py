# core/hasher.py

import hashlib
from pathlib import Path


class FileHasher:
    """
    Handles secure SHA-256 hashing of files.
    Designed for large file safety using chunked reads.
    """

    def __init__(self, chunk_size: int = 8192):
        self.chunk_size = chunk_size

    def hash_file(self, file_path: Path) -> str:
        """
        Compute SHA-256 hash of a file using chunked reading.
        Returns hex digest string.
        Raises exception if file cannot be read.
        """
        sha256 = hashlib.sha256()

        try:
            with file_path.open("rb") as f:
                while True:
                    chunk = f.read(self.chunk_size)
                    if not chunk:
                        break
                    sha256.update(chunk)

            return sha256.hexdigest()

        except Exception as e:
            raise RuntimeError(f"Hashing failed for {file_path}: {str(e)}")