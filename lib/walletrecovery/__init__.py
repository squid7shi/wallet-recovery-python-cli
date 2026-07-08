"""Wallet recovery toolkit package."""

from .engine import (
    RecoveryReport,
    decrypt_vault,
    extract_private_keys,
    find_seed_phrases,
    main,
    recover_wallet_dat,
)

__all__ = [
    "RecoveryReport",
    "decrypt_vault",
    "extract_private_keys",
    "find_seed_phrases",
    "main",
    "recover_wallet_dat",
]

__version__ = "1.0.0"
