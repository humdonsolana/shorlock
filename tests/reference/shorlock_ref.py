#!/usr/bin/env python3
"""Reference Shorlock protocol: vault address, account layout, instructions, signed digest.

Written from crates/interface/README.md, independently of the Rust crate, with the
Python standard library only. It generates the shared test vectors, and the Rust
code must reproduce them byte for byte (crates/interface/tests/vectors.rs).

Usage:
    python3 -I tests/reference/shorlock_ref.py --write crates/interface/tests/vectors.json
    python3 -I tests/reference/shorlock_ref.py --check crates/interface/tests/vectors.json

Falcon-512 itself is out of scope here: signatures enter as opaque 666-byte strings.
The on-chain verifier is checked against PQClean by its own authors, and the
program tests verify real PQClean signatures on the compiled program.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys

PREFIX = b"SHORLOCK-v1"
DOMAIN_KEY = 0x01
DOMAIN_WITHDRAWAL = 0x03
VAULT_SEED = b"vault"
PDA_MARKER = b"ProgramDerivedAddress"

PUBLIC_KEY_LEN = 897
SIGNATURE_LEN = 666
PREPARED_KEY_LEN = 1024
HEADER_LEN = 80
VAULT_LEN = HEADER_LEN + PREPARED_KEY_LEN
VAULT_DISCRIMINATOR = 1
VAULT_VERSION = 1
INITIALIZE_VAULT = 0
WITHDRAW = 1
U64_MAX = 2**64 - 1

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
TOKEN_2022_PROGRAM = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
ASSOCIATED_TOKEN_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"

# ---------------------------------------------------------------------------
# RFC 8032 section 6 "Ed25519 Python Illustration": the field and the point
# decompression (recover_x) verbatim, which is all an on-curve check needs.
# https://www.rfc-editor.org/rfc/rfc8032#section-6
# ---------------------------------------------------------------------------

# Base field Z_p
p = 2**255 - 19

def modp_inv(x):
    return pow(x, p-2, p)

# Curve constant
d = -121665 * modp_inv(121666) % p

# Square root of -1
modp_sqrt_m1 = pow(2, (p-1) // 4, p)

# Compute corresponding x-coordinate, with low bit corresponding to
# sign, or return None on failure
def recover_x(y, sign):
    if y >= p:
        return None
    x2 = (y*y-1) * modp_inv(d*y*y+1)
    if x2 == 0:
        if sign:
            return None
        else:
            return 0

    # Compute square root of x2
    x = pow(x2, (p+3) // 8, p)
    if (x*x - x2) % p != 0:
        x = x * modp_sqrt_m1 % p
    if (x*x - x2) % p != 0:
        return None

    if (x & 1) != sign:
        x = p - x
    return x

# ---------------------------------------------------------------------------
# End of RFC 8032 code.
# ---------------------------------------------------------------------------


def on_curve(data: bytes) -> bool:
    """True if 32 bytes are an ed25519 point, as Solana decides it for PDAs.

    Solana reads y from the low 255 bits, reduces it mod p and ignores the sign
    bit: the bytes are a point when (y^2 - 1) / (d y^2 + 1) is a square. RFC 8032
    decoding also rejects y >= p, and x = 0 with the sign bit set. Reducing y and
    asking recover_x for sign 0 gives Solana's answer on every input.
    """
    y = (int.from_bytes(data, "little") & ((1 << 255) - 1)) % p
    return recover_x(y, 0) is not None


def sha256(*parts: bytes) -> bytes:
    digest = hashlib.sha256()
    for part in parts:
        digest.update(part)
    return digest.digest()


def b58encode(data: bytes) -> str:
    """Base58 with the Bitcoin/Solana alphabet, no checksum."""
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58_ALPHABET[r] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


def b58decode32(text: str) -> bytes:
    """Decodes a base58 Solana address; it must be exactly 32 bytes."""
    n = 0
    for char in text:
        n = n * 58 + B58_ALPHABET.index(char)
    zeros = len(text) - len(text.lstrip("1"))
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    raw = b"\0" * zeros + body
    if len(raw) != 32:
        raise ValueError(f"{text} is {len(raw)} bytes, not 32")
    return raw


def u64(value: int) -> bytes:
    return value.to_bytes(8, "little")


def create_program_address(seeds: list[bytes], program_id: bytes) -> bytes | None:
    if len(seeds) > 16 or any(len(seed) > 32 for seed in seeds):
        raise ValueError("invalid seeds")
    address = sha256(*seeds, program_id, PDA_MARKER)
    return None if on_curve(address) else address


def find_program_address(seeds: list[bytes], program_id: bytes) -> tuple[bytes, int]:
    """Largest bump from 255 down to 1 whose address is off the curve."""
    for bump in range(255, 0, -1):
        address = create_program_address(seeds + [bytes([bump])], program_id)
        if address is not None:
            return address, bump
    raise ValueError("no viable bump")


def key_hash(public_key: bytes) -> bytes:
    assert len(public_key) == PUBLIC_KEY_LEN
    return sha256(PREFIX, bytes([DOMAIN_KEY]), public_key)


def vault_address(program_id: bytes, public_key: bytes, domain: bytes) -> tuple[bytes, int]:
    assert len(domain) == 32
    return find_program_address([VAULT_SEED, key_hash(public_key), domain], program_id)


def associated_token_address(owner: bytes, token_program: bytes, mint: bytes) -> bytes:
    return find_program_address([owner, token_program, mint], b58decode32(ASSOCIATED_TOKEN_PROGRAM))[0]


def vault_header(bump: int, counter: int, key: bytes, domain: bytes) -> bytes:
    out = bytes([VAULT_DISCRIMINATOR, VAULT_VERSION, bump]) + bytes(5) + u64(counter) + key + domain
    assert len(out) == HEADER_LEN
    return out


def initialize_vault_data(domain: bytes, public_key: bytes) -> bytes:
    return bytes([INITIALIZE_VAULT]) + domain + public_key


def withdraw_data(amount: int, expiry_slot: int, signature: bytes) -> bytes:
    assert len(signature) == SIGNATURE_LEN
    return bytes([WITHDRAW]) + u64(amount) + u64(expiry_slot) + signature


def withdrawal_digest(program_id, vault, token_program, mint, source, destination, recipient,
                      amount, decimals, counter, expiry_slot) -> bytes:
    return sha256(PREFIX, bytes([DOMAIN_WITHDRAWAL]), program_id, vault, token_program, mint,
                  source, destination, recipient, u64(amount), bytes([decimals]), u64(counter),
                  u64(expiry_slot))


def expand(label: str, length: int) -> bytes:
    """Deterministic filler bytes for the fixed vector inputs."""
    out = b""
    block = 0
    while len(out) < length:
        out += sha256(b"shorlock-vectors", label.encode(), block.to_bytes(4, "little"))
        block += 1
    return out[:length]


def vector(inputs: dict) -> dict:
    program_id = b58decode32(inputs["program_id"])
    token_program = b58decode32(inputs["token_program"])
    mint = b58decode32(inputs["mint"])
    recipient = b58decode32(inputs["recipient"])
    domain = bytes.fromhex(inputs["domain"])
    public_key = bytes.fromhex(inputs["public_key"])
    signature = bytes.fromhex(inputs["signature"])
    amount, counter, expiry_slot = inputs["amount"], inputs["counter"], inputs["expiry_slot"]
    decimals = inputs["decimals"]
    for value in (amount, counter, expiry_slot):
        assert 0 <= value <= U64_MAX
    assert 0 <= decimals <= 255

    key = key_hash(public_key)
    vault, bump = vault_address(program_id, public_key, domain)
    source = associated_token_address(vault, token_program, mint)
    destination = associated_token_address(recipient, token_program, mint)
    digest = withdrawal_digest(program_id, vault, token_program, mint, source, destination,
                               recipient, amount, decimals, counter, expiry_slot)
    return {
        **inputs,
        "key_hash": key.hex(),
        "vault": b58encode(vault),
        "vault_bump": bump,
        "source": b58encode(source),
        "destination": b58encode(destination),
        "vault_header": vault_header(bump, counter, key, domain).hex(),
        "initialize_vault_data": initialize_vault_data(domain, public_key).hex(),
        "withdraw_data": withdraw_data(amount, expiry_slot, signature).hex(),
        "digest": digest.hex(),
    }


def case(label: str, token_program: str, amount: int, decimals: int, counter: int,
         expiry_slot: int, domain: bytes | None = None, program_id: str | None = None) -> dict:
    public_key = bytes([0x09]) + expand(label + "/public-key", PUBLIC_KEY_LEN - 1)
    signature = bytes([0x39]) + expand(label + "/signature", SIGNATURE_LEN - 1)
    return {
        "label": label,
        "program_id": program_id or b58encode(expand(label + "/program", 32)),
        "domain": (domain if domain is not None else expand(label + "/domain", 32)).hex(),
        "public_key": public_key.hex(),
        "token_program": token_program,
        "mint": b58encode(expand(label + "/mint", 32)),
        "recipient": b58encode(expand(label + "/recipient", 32)),
        "amount": amount,
        "decimals": decimals,
        "counter": counter,
        "expiry_slot": expiry_slot,
        "signature": signature.hex(),
    }


# Genesis hashes of Solana mainnet-beta and devnet, the domains real clients use.
MAINNET_GENESIS = b58decode32("5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d")
DEVNET_GENESIS = b58decode32("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG")


def generate() -> list[dict]:
    shared = b58encode(expand("shared/program", 32))
    other = b58encode(expand("other/program", 32))
    inputs = [
        case("spl-token-first-withdrawal", TOKEN_PROGRAM, 100_000_000, 6, 0, 1_000, MAINNET_GENESIS, shared),
        case("spl-token-same-key-other-domain", TOKEN_PROGRAM, 100_000_000, 6, 0, 1_000, DEVNET_GENESIS, shared),
        case("spl-token-same-key-other-deployment", TOKEN_PROGRAM, 100_000_000, 6, 0, 1_000, MAINNET_GENESIS, other),
        case("token-2022-later-withdrawal", TOKEN_2022_PROGRAM, 42, 9, 7, 350_000_000),
        case("largest-values", TOKEN_PROGRAM, U64_MAX, 255, U64_MAX - 1, U64_MAX),
        case("smallest-values", TOKEN_2022_PROGRAM, 1, 0, 0, 0, bytes(32)),
    ]
    # The first key again, in another domain and then under another deployment of
    # the program: each gives it a different vault.
    for again in inputs[1:3]:
        again["public_key"] = inputs[0]["public_key"]
    cases = [vector(item) for item in inputs]
    assert cases[0]["vault"] != cases[1]["vault"]
    assert cases[0]["vault"] != cases[2]["vault"]
    return cases


def self_test() -> None:
    """Known answers from outside this file, so the address code is checked on every run."""
    owner = b58decode32("4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T")
    usdc = b58decode32("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v")
    ata = associated_token_address(owner, b58decode32(TOKEN_PROGRAM), usdc)
    # The USDC account of that owner, as Solana's own derivation gives it.
    assert b58encode(ata) == "F8biqkCRK2tHR6EncrcXDGgVTkGRrtojqyW39w41Qspn", "ATA derivation"
    # The ed25519 base point is on the curve; a PDA never is.
    assert on_curve(bytes.fromhex("58" + "66" * 31)), "base point"
    assert not on_curve(ata), "PDA off curve"


INPUT_FIELDS = ("label", "program_id", "domain", "public_key", "token_program", "mint",
                "recipient", "amount", "decimals", "counter", "expiry_slot", "signature")


def check(path: str) -> int:
    with open(path, encoding="utf-8") as handle:
        cases = json.load(handle)
    if not cases:
        print(f"{path}: no vectors", file=sys.stderr)
        return 1
    for stored in cases:
        fresh = vector({field: stored[field] for field in INPUT_FIELDS})
        if fresh != stored:
            for field in fresh:
                if fresh.get(field) != stored.get(field):
                    print(f"mismatch in {stored['label']}: {field}", file=sys.stderr)
            return 1
    print(f"{len(cases)} vectors ok")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", metavar="PATH", help="write fresh vectors to PATH")
    group.add_argument("--check", metavar="PATH", help="recompute the vectors in PATH and compare")
    args = parser.parse_args()
    self_test()
    if args.write:
        with open(args.write, "w", encoding="utf-8") as handle:
            json.dump(generate(), handle, indent=2)
            handle.write("\n")
        return 0
    return check(args.check)


if __name__ == "__main__":
    sys.exit(main())
