# core/scanner.py

import os
from pathlib import Path
from datetime import datetime
from typing import Dict, Any

from core.hasher import FileHasher


class DirectoryScanner:
    """
    Scans a directory and produces structured metadata
    for all regular files.
    """

    def __init__(self, ignore_hidden: bool = True):
        self.ignore_hidden = ignore_hidden
        self.hasher = FileHasher()

    def _is_hidden(self, path: Path) -> bool:
        return path.name.startswith(".")

    def scan(self, directory: Path) -> Dict[str, Any]:
        """
        Recursively scans directory and returns structured
        file metadata dictionary.
        """
        if not directory.exists():
            raise FileNotFoundError(f"Directory not found: {directory}")

        if not directory.is_dir():
            raise NotADirectoryError(f"Not a directory: {directory}")

        results = {}

        base_path = directory.resolve()

        for root, dirs, files in os.walk(base_path):

            root_path = Path(root)

            for file_name in files:
                file_path = root_path / file_name

                # Skip symbolic links
                if file_path.is_symlink():
                    continue

                # Skip hidden files (optional)
                if self.ignore_hidden and self._is_hidden(file_path):
                    continue

                try:
                    relative_path = file_path.relative_to(base_path)
                    stat_info = file_path.stat()

                    file_metadata = {
                        "hash": self.hasher.hash_file(file_path),
                        "size": stat_info.st_size,
                        "modified_time": datetime.utcfromtimestamp(
                            stat_info.st_mtime
                        ).isoformat() + "Z"
                    }

                    results[str(relative_path)] = file_metadata

                except Exception as e:
                    raise RuntimeError(
                        f"Error scanning file {file_path}: {str(e)}"
                    )

        return results