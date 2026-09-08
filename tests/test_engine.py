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
        text = "candidate seed: " + " ".join(words) + "\nprivkey=abcdef0123456789abcdef0123456789"
        seed_report = find_seed_phrases(text, words)
        self.assertEqual(seed_report.status, "found")
        self.assertIn(" ".join(words), seed_report.findings)
        key_report = extract_private_keys(text)
        self.assertEqual(key_report.findings, ["abcdef0123456789abcdef0123456789"])

    def test_vault_round_trip_and_wallet_dat(self) -> None:
        blob = encrypt_vault("recovered payload", "BTC", rounds=64)
        report = decrypt_vault(blob, "BTC", rounds=64)
        self.assertEqual(report.status, "decrypted")
        self.assertEqual(report.findings, ["recovered payload"])
        with tempfile.TemporaryDirectory() as tmp:
            wallet = Path(tmp) / "wallet.dat"
            wallet.write_bytes(b"\x00\x00\x00\x00\x01\x00\x00\x00" + base64.b64decode("AAAA"))
            result = recover_wallet_dat(wallet, ["candidate-one", "candidate-two"])
            self.assertEqual(result.status, "no-match")
            self.assertEqual(result.details["markers"], ["legacy-wallet-header"])


if __name__ == "__main__":
    unittest.main()
