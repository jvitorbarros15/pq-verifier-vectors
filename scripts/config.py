"""Folders and programs, set by environment variables. Defaults: tools/ in this repository, forge and halmos from PATH."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = Path(os.environ.get("PQ_TOOLS", ROOT / "tools")).resolve()
FORGE = os.environ.get("FORGE", "forge")
HALMOS = os.environ.get("HALMOS", "halmos")
