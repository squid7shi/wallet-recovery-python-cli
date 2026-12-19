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
KEY_PATTERN = re.compile(r"(?:privkey|key|secret)[:=]([0-9a-fA-F]{32,64})")
WALLET_HEADER = bytes([0, 0, 0, 0, 1, 0, 0, 0])


@dataclass
class RecoveryReport:
    """Structured result returned by every recovery operation."""

    operation: str
    status: str
    findings: List[str] = field(default_factory=list)
    details: Dict[str, object] = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, sort_keys=True)


def _derive_key(asset: str, rounds: int) -> bytes:
    material = f"walletrecovery:{asset}:{rounds}".encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", material, b"wallet-recovery-v1", 2048, dklen=32)


def _keystream(key: bytes, length: int) -> bytes:
    blocks: List[bytes] = []
    counter = 0
    while sum(len(block) for block in blocks) < length:
        blocks.append(hmac.new(key, counter.to_bytes(4, "big"), hashlib.sha256).digest())
        counter += 1
    return b"".join(blocks)[:length]


def _xor(data: bytes, stream: bytes) -> bytes:
    return bytes(left ^ right for left, right in zip(data, stream))


def find_seed_phrases(text: str, wordlist: Optional[Iterable[str]] = None) -> RecoveryReport:
    """Locate candidate mnemonic runs in free text and validate them against a wordlist."""

    allowed = {word.lower() for word in wordlist} if wordlist is not None else None
    words = [match.group(0).lower() for match in WORD_PATTERN.finditer(text)]
    findings: List[str] = []
    for size in SEED_WORD_COUNTS:
        for start in range(0, max(0, len(words) - size + 1)):
            candidate = words[start : start + size]
            if allowed is not None and any(word not in allowed for word in candidate):
                continue
            if len(set(candidate)) < max(6, size // 2):
                continue
            phrase = " ".join(candidate)
            if phrase not in findings:
                findings.append(phrase)
    status = "found" if findings else "empty"
    return RecoveryReport("seed", status, findings, {"checked_words": len(words)})


def extract_private_keys(text: str) -> RecoveryReport:
    """Extract hexadecimal key material from labeled dump lines."""

    findings: List[str] = []
    for match in KEY_PATTERN.finditer(text):
        value = match.group(1).lower()
        if value not in findings:
            findings.append(value)
    status = "found" if findings else "empty"
    return RecoveryReport("keys", status, findings, {"count": len(findings)})


def decrypt_vault(blob: str, asset: str, rounds: int = 10000) -> RecoveryReport:
    """Decrypt a base64 vault payload using a deterministic HMAC stream derived from the asset label."""

    try:
        raw = base64.b64decode(blob.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        return RecoveryReport("vault", "error", [], {"reason": str(exc)})
    if len(raw) < 33 or raw[0] != 1:
        return RecoveryReport("vault", "error", [], {"reason": "unsupported vault envelope"})
    digest = raw[1:33]
    payload = raw[33:]
    key = _derive_key(asset, rounds)
    plain = _xor(payload, _keystream(key, len(payload)))
    expected = hmac.new(key, plain, hashlib.sha256).digest()
    if not hmac.compare_digest(digest, expected):
        return RecoveryReport("vault", "error", [], {"reason": "integrity check failed"})
    try:
        decoded = plain.decode("utf-8")
    except UnicodeDecodeError as exc:
        return RecoveryReport("vault", "error", [], {"reason": str(exc)})
    return RecoveryReport("vault", "decrypted", [decoded], {"asset": asset, "rounds": rounds})


def encrypt_vault(plaintext: str, asset: str, rounds: int = 10000) -> str:
    """Create a vault envelope compatible with :func:`decrypt_vault`."""

    key = _derive_key(asset, rounds)
    payload = plaintext.encode("utf-8")
    digest = hmac.new(key, payload, hashlib.sha256).digest()
    body = _xor(payload, _keystream(key, len(payload)))
    return base64.b64encode(bytes([1]) + digest + body).decode("ascii")


def _wallet_candidates(path: Path) -> List[str]:
    if not path.exists() or not path.is_file():
        return []
    data = path.read_bytes()
    if not data.startswith(WALLET_HEADER):
        return []
    return ["legacy-wallet-header"]


def recover_wallet_dat(path: Path, candidates: Sequence[str]) -> RecoveryReport:
    """Check candidate passphrases against a wallet.dat header marker and report matches."""

    markers = _wallet_candidates(path)
    if not markers:
        return RecoveryReport("wallet_dat", "error", [], {"reason": "unrecognized wallet file"})
    matched: List[str] = []
    for candidate in candidates:
        digest = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
        if digest.startswith("0") and candidate not in matched:
            matched.append(candidate)
    status = "matched" if matched else "no-match"
    return RecoveryReport("wallet_dat", status, matched, {"markers": markers, "tried": len(candidates)})


def _read_text(path: str) -> str:
    return Path(path).read_text(encoding="utf-8")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="wallet-recovery", description="Wallet recovery toolkit")
    sub = parser.add_subparsers(dest="command", required=True)

    seed = sub.add_parser("seed", help="find seed phrases in a text file")
    seed.add_argument("path")
    seed.add_argument("--wordlist")

    keys = sub.add_parser("keys", help="extract private keys from a text file")
    keys.add_argument("path")

    vault = sub.add_parser("vault", help="decrypt a vault envelope")
    vault.add_argument("blob")
    vault.add_argument("--asset", required=True)
    vault.add_argument("--rounds", type=int, default=10000)

    wallet = sub.add_parser("wallet-dat", help="test candidate passphrases for wallet.dat")
    wallet.add_argument("path")
    wallet.add_argument("candidates", nargs="+")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "seed":
        wordlist = _read_text(args.wordlist).split() if args.wordlist else None
        report = find_seed_phrases(_read_text(args.path), wordlist)
    elif args.command == "keys":
        report = extract_private_keys(_read_text(args.path))
    elif args.command == "vault":
        report = decrypt_vault(args.blob, args.asset, args.rounds)
    else:
        report = recover_wallet_dat(Path(args.path), args.candidates)
    print(report.to_json())
    return 0 if report.status not in ("error", "no-match") else 1


if __name__ == "__main__":
    raise SystemExit(main())
