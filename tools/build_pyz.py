#!/usr/bin/env python3
"""Build dist/beldex-watchdog.pyz: the whole watchdog as one runnable file.

Uses only the standard library (zipapp). The result needs nothing but python3
on the node:

    python3 tools/build_pyz.py
    python3 dist/beldex-watchdog.pyz --version
"""

from __future__ import annotations

import hashlib
import os
import shutil
import sys
import tempfile
import zipapp

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.dirname(HERE)
PACKAGE = os.path.join(PROJECT, "beldex_watchdog")
TARGET = os.path.join(PROJECT, "dist", "beldex-watchdog.pyz")

MAIN = '''\
import sys

from beldex_watchdog.cli import main

sys.exit(main())
'''


def build() -> str:
    os.makedirs(os.path.dirname(TARGET), exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="bw-build-") as staging:
        shutil.copytree(PACKAGE, os.path.join(staging, "beldex_watchdog"), ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        with open(os.path.join(staging, "__main__.py"), "w", encoding="utf-8") as handle:
            handle.write(MAIN)
        zipapp.create_archive(staging, TARGET, interpreter="/usr/bin/env python3", compressed=True)
    os.chmod(TARGET, 0o755)
    return TARGET


if __name__ == "__main__":
    path = build()
    with open(path, "rb") as handle:
        digest = hashlib.sha256(handle.read()).hexdigest()
    print("Built %s (%d bytes)\nsha256 %s" % (os.path.relpath(path), os.path.getsize(path), digest))
    sys.exit(0)
