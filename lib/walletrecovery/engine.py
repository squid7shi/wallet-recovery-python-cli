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
