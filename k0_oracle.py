#!/usr/bin/env python3
"""RFC 8452 verifier for the synthetic DEF CON 34 K0 confirmation vector."""

import argparse
import hashlib
import hmac
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


NONCE = bytes.fromhex("000102030405060708090a0b")
RESPONSE = bytes.fromhex(
    "ea61da70d69c6f834d36268073267e59"
    "2d3229531626a868332c53430592cc9e"
)
EXPECTED_SHA256_PREFIX = bytes.fromhex("dca9ea49")
POLY = (1 << 128) | (1 << 127) | (1 << 126) | (1 << 121) | 1
X_NEG_128 = int.from_bytes(bytes.fromhex("01000000000000000000000000000492"), "little")


def aes_block(key: bytes, block: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(block) + encryptor.finalize()


def gf_mul(a: int, b: int) -> int:
    product = 0
    for bit in range(128):
        if (b >> bit) & 1:
            product ^= a << bit
    for bit in range(254, 127, -1):
        if (product >> bit) & 1:
            product ^= POLY << (bit - 128)
    return product


def dot(a: int, b: int) -> int:
    return gf_mul(gf_mul(a, b), X_NEG_128)


def polyval(auth_key: bytes, blocks: bytes) -> bytes:
    if len(blocks) % 16:
        raise ValueError("POLYVAL input must contain whole blocks")
    h_value = int.from_bytes(auth_key, "little")
    state = 0
    for offset in range(0, len(blocks), 16):
        block = int.from_bytes(blocks[offset : offset + 16], "little")
        state = dot(state ^ block, h_value)
    return state.to_bytes(16, "little")


def derive_keys(master_key: bytes, nonce: bytes) -> tuple[bytes, bytes]:
    material = b"".join(
        aes_block(master_key, struct.pack("<I", counter) + nonce)[:8]
        for counter in range(6)
    )
    return material[:16], material[16:48]


def pad16(data: bytes) -> bytes:
    return data + b"\0" * (-len(data) % 16)


def synthetic_tag_input(auth_key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    lengths = struct.pack("<QQ", len(aad) * 8, len(plaintext) * 8)
    state = bytearray(polyval(auth_key, pad16(aad) + pad16(plaintext) + lengths))
    for index in range(12):
        state[index] ^= nonce[index]
    state[15] &= 0x7F
    return bytes(state)


def aes_ctr_le32(key: bytes, initial_counter: bytes, data: bytes) -> bytes:
    counter = bytearray(initial_counter)
    output = bytearray()
    for offset in range(0, len(data), 16):
        stream = aes_block(key, bytes(counter))
        block = data[offset : offset + 16]
        output.extend(left ^ right for left, right in zip(block, stream))
        value = struct.unpack("<I", counter[:4])[0]
        counter[:4] = struct.pack("<I", (value + 1) & 0xFFFFFFFF)
    return bytes(output)


def encrypt(master_key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    auth_key, encryption_key = derive_keys(master_key, nonce)
    tag = aes_block(encryption_key, synthetic_tag_input(auth_key, nonce, plaintext, aad))
    counter = bytearray(tag)
    counter[15] |= 0x80
    return aes_ctr_le32(encryption_key, bytes(counter), plaintext) + tag


def decrypt(master_key: bytes, nonce: bytes, record: bytes, aad: bytes = b"") -> bytes | None:
    if len(master_key) != 32 or len(nonce) != 12 or len(record) < 16:
        return None
    ciphertext, supplied_tag = record[:-16], record[-16:]
    auth_key, encryption_key = derive_keys(master_key, nonce)
    counter = bytearray(supplied_tag)
    counter[15] |= 0x80
    plaintext = aes_ctr_le32(encryption_key, bytes(counter), ciphertext)
    expected_tag = aes_block(
        encryption_key,
        synthetic_tag_input(auth_key, nonce, plaintext, aad),
    )
    return plaintext if hmac.compare_digest(expected_tag, supplied_tag) else None


def verify_k0(key: bytes) -> bytes:
    """Authenticate a candidate K0 and return its 16-byte gamete plaintext.

    Acceptance requires the SHA-256 commitment and the full
    AES-256-GCM-SIV tag. The final shape check matches a DC34 gamete record.
    """
    if len(key) != 32:
        raise ValueError("K0 must be exactly 32 bytes")
    digest_prefix = hashlib.sha256(key).digest()[:4]
    if digest_prefix != EXPECTED_SHA256_PREFIX:
        raise ValueError(
            "K0 SHA-256 prefix mismatch: "
            f"{digest_prefix.hex()} != {EXPECTED_SHA256_PREFIX.hex()}"
        )
    plaintext = decrypt(key, NONCE, RESPONSE)
    if plaintext is None:
        raise ValueError("K0 failed AES-256-GCM-SIV authentication")
    if (
        len(plaintext) != 16
        or plaintext[0] > 6
        or plaintext[9:15] != bytes(6)
        or plaintext[15] > 7
    ):
        raise ValueError(f"authenticated oracle plaintext has invalid shape: {plaintext.hex()}")
    return plaintext


def require_equal(actual: object, expected: object, label: str) -> None:
    if actual != expected:
        raise RuntimeError(f"self-test failed: {label}")


def self_test() -> None:
    rfc_key = bytes.fromhex("01" + "00" * 31)
    rfc_nonce = bytes.fromhex("03" + "00" * 11)
    auth_key, encryption_key = derive_keys(rfc_key, rfc_nonce)
    require_equal(auth_key.hex(), "b5d3c529dfafac43136d2d11be284d7f", "RFC auth key")
    require_equal(
        encryption_key.hex(),
        "b914f4742be9e1d7a2f84addbf96dec3"
        "456e3c6c05ecc157cdbf0700fedad222",
        "RFC encryption key",
    )
    require_equal(
        encrypt(rfc_key, rfc_nonce, b"").hex(),
        "07f5f4169bbf55a8400cd47ea6fd400f",
        "RFC empty plaintext",
    )
    require_equal(
        encrypt(rfc_key, rfc_nonce, bytes.fromhex("0100000000000000")).hex(),
        "c2ef328e5c71c83b843122130f7364b761e0b97427e3df28",
        "RFC eight-byte plaintext",
    )

    key = bytes(range(32))
    plaintext = bytes(range(16))
    record = bytes.fromhex(
        "6975cab434aa436d5f5655293a3ee81e"
        "31f75ea404d6c6a263c74025a90dbe52"
    )
    require_equal(encrypt(key, NONCE, plaintext), record, "synthetic encryption")
    require_equal(decrypt(key, NONCE, record), plaintext, "synthetic decryption")
    tampered = record[:-1] + bytes([record[-1] ^ 1])
    require_equal(decrypt(key, NONCE, tampered), None, "tampered tag rejection")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("key", nargs="?", help="candidate K0 as 64 hexadecimal characters")
    parser.add_argument("--self-test", action="store_true", help="run RFC and synthetic vectors")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        print("all AES-256-GCM-SIV reference tests passed")
        if args.key is None:
            return 0
    if args.key is None:
        parser.error("provide a candidate key or --self-test")
    try:
        key = bytes.fromhex(args.key)
    except ValueError:
        parser.error("key must be hexadecimal")
    if len(key) != 32:
        parser.error("key must decode to exactly 32 bytes")

    try:
        plaintext = verify_k0(key)
    except ValueError as error:
        print(f"invalid: {error}")
        return 1

    print(f"plaintext gamete: {plaintext.hex()}")
    print(f"SHA-256 prefix confirmed: {EXPECTED_SHA256_PREFIX.hex()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
