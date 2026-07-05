import base64
import tempfile
import unittest
from pathlib import Path

from walletrecovery.engine import (
    decrypt_vault,
    encrypt_vault,
    extract_private_keys,
