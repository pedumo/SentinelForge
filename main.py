#!/usr/bin/env python3
"""Hunt entry point."""
import sys
from pathlib import Path

# Ensure the hunt package (this directory) is importable regardless of CWD.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from cli.main import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
