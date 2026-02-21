# core/baseline_manager.py

import json
from pathlib import Path
from datetime import datetime
from typing import Dict, Any

from core.scanner import DirectoryScanner


class BaselineManager:
    """
    Handles baseline snapshot creation and storage.
    """

    def __init__(self, baseline_dir: Path):
        self.baseline_dir = baseline_dir
        self.scanner = DirectoryScanner()

    def create_baseline(self, target_directory: Path) -> Path:
        """
        Create timestamped baseline JSON snapshot.
        Returns path to created baseline file.
        """

        if not target_directory.exists():
            raise FileNotFoundError("Target directory does not exist.")

        if not target_directory.is_dir():
            raise NotADirectoryError("Target path is not a directory.")

        self.baseline_dir.mkdir(parents=True, exist_ok=True)

        # Scan directory
        scanned_files: Dict[str, Any] = self.scanner.scan(target_directory)

        # Metadata
        created_at = datetime.utcnow().isoformat() + "Z"
        absolute_directory = str(target_directory.resolve())

        baseline_data = {
            "created_at": created_at,
            "directory": absolute_directory,
            "files": scanned_files
        }

        # Timestamp-based filename (filesystem-safe)
        timestamp_str = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        baseline_filename = f"baseline_{timestamp_str}.json"
        baseline_path = self.baseline_dir / baseline_filename

        # Write JSON (sorted for deterministic signing)
        with open(baseline_path, "w", encoding="utf-8") as f:
            json.dump(
                baseline_data,
                f,
                indent=4,
                sort_keys=True
            )

        return baseline_path