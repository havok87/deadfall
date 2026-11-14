"""Read-only lookup of script resources in source, container and wheel installs."""

import os
from pathlib import Path


def script_dir():
    configured = os.getenv("DEADFALL_SCRIPT_DIR", "").strip()
    if configured:
        root = Path(configured).expanduser().resolve()
        if not root.is_dir():
            raise ValueError("DEADFALL_SCRIPT_DIR is not a directory")
        return root
    bundled = Path(__file__).resolve().parents[1] / "bundled" / "scripts"
    source = Path(__file__).resolve().parents[2] / "scripts"
    for root in (bundled, source):
        if root.is_dir():
            return root
    return None
