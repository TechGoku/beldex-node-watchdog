"""Tests for the Beldex node watchdog. Run: python3 -m unittest discover -s tests -t ."""

import logging

# The code under test logs every alert; keep test output readable.
logging.disable(logging.CRITICAL)
