#!/usr/bin/env python3
"""Derive Polyseed's 32-byte key from hash hex and public metadata.

Usage: polyseed_keygen.py HASH_HEX COIN_INDEX BIRTHDAY_INDEX FEATURES
Example: polyseed_keygen.py dd76e7359a0ded37cd0ff0f3c829a5ae016733 0 1 0
"""

import argparse
import hashlib


def bounded_int(maximum):
    def parse(value):
        try:
            number = int(value, 0)
        except ValueError as exc:
            raise argparse.ArgumentTypeError("expected an integer") from exc
        if not 0 <= number <= maximum:
            raise argparse.ArgumentTypeError(f"must be in range 0..{maximum}")
        return number
    return parse


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hash_hex", help="hash hex; at least 19 bytes are required")
    parser.add_argument("coin", type=bounded_int(2047), help="coin index (Monero = 0)")
    parser.add_argument("birthday", type=bounded_int(1023), help="birthday index")
    parser.add_argument("features", type=bounded_int(7), help="user feature bits")
    args = parser.parse_args()

    try:
        digest = bytes.fromhex(args.hash_hex)
    except ValueError:
        parser.error("HASH_HEX must be valid hexadecimal")
    if len(digest) < 19:
        parser.error("HASH_HEX must contain at least 19 bytes")

    secret = bytearray(digest[:19])
    secret[18] &= 0x3F
    password = bytes(secret).ljust(32, b"\0")

    salt = bytearray(32)
    salt[:12] = b"POLYSEED key"
    salt[13:16] = b"\xff\xff\xff"
    salt[16:20] = args.coin.to_bytes(4, "little")
    salt[20:24] = args.birthday.to_bytes(4, "little")
    salt[24:28] = args.features.to_bytes(4, "little")

    key = hashlib.pbkdf2_hmac(
        "sha256", password, bytes(salt), 10_000, dklen=32
    )
    print(key.hex())


if __name__ == "__main__":
    main()
