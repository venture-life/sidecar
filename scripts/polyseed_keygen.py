#!/usr/bin/env python3
"""Prompt for a Polyseed secret and metadata, then derive its 32-byte key."""

import argparse
import getpass
import hashlib
import sys


def prompt_line(prompt):
    print(prompt, end="", file=sys.stderr, flush=True)
    line = sys.stdin.readline()
    if not line:
        raise EOFError
    return line.rstrip("\r\n")


def prompt_int(prompt, maximum, default=None):
    raw = prompt_line(prompt).strip()
    if not raw and default is not None:
        return default
    try:
        value = int(raw, 0)
    except ValueError:
        sys.exit(f"error: expected an integer in 0..{maximum}")
    if not 0 <= value <= maximum:
        sys.exit(f"error: value must be in range 0..{maximum}")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()

    try:
        if sys.stdin.isatty():
            hash_hex = getpass.getpass("Hash hex (at least 19 bytes): ")
        else:
            hash_hex = prompt_line("Hash hex (at least 19 bytes): ")
        birthday = prompt_int("Birthday index (0..1023): ", 1023)
        coin = prompt_int("Coin index (0..2047) [0]: ", 2047, default=0)
        features = prompt_int("User feature bits (0..7) [0]: ", 7, default=0)
    except (EOFError, KeyboardInterrupt):
        print(file=sys.stderr)
        sys.exit(1)

    cleaned = hash_hex.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    try:
        digest = bytes.fromhex(cleaned)
    except ValueError:
        sys.exit("error: hash hex must be valid hexadecimal")
    if len(digest) < 19:
        sys.exit("error: hash hex must contain at least 19 bytes")

    secret = bytearray(digest[:19])
    secret[18] &= 0x3F
    password = bytes(secret).ljust(32, b"\0")

    salt = bytearray(32)
    salt[:12] = b"POLYSEED key"
    salt[13:16] = b"\xff\xff\xff"
    salt[16:20] = coin.to_bytes(4, "little")
    salt[20:24] = birthday.to_bytes(4, "little")
    salt[24:28] = features.to_bytes(4, "little")
    
    
    key = hashlib.pbkdf2_hmac(
        "sha256", password, bytes(salt), 10_000, dklen=32
    )
    print(secret.hex())
    print(key.hex())


if __name__ == "__main__":
    main()
