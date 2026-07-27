import base64
import tempfile
import unittest
from pathlib import Path

from walletrecovery.engine import (
    decrypt_vault,
    encrypt_vault,
    extract_private_keys,
    find_seed_phrases,
    recover_wallet_dat,
)


class RecoveryEngineTests(unittest.TestCase):
    def test_seed_and_key_extraction(self) -> None:
        words = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet", "kilo", "lima"]
