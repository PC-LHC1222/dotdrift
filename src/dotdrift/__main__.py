"""Allow running dotdrift via `python -m dotdrift`."""

from __future__ import annotations

import sys

from dotdrift.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
