#!/usr/bin/env python3
"""Old entry point: `run_scan.py A05|all TARGET [--brief]` → scan.py (text with --brief, else JSON; never fails on findings)."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # noqa: E401,E702
from scan import main  # noqa: E402
sys.exit(main([sys.argv[2], "-c", sys.argv[1], "--fail-on", "none", "--format", "text" if "--brief" in sys.argv else "json"]) if len(sys.argv) > 2 else __doc__)
