"""Deterministic, standard-library recovery helpers and CLI entry point."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence

SEED_WORD_COUNTS = (12, 15, 18, 21, 24)
WORD_PATTERN = re.compile(r"[a-z]{3,8}")
