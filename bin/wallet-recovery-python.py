#!/usr/bin/env python3
"""Executable entry point for the wallet recovery CLI."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

