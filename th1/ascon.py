# ascon.py - Ascon AEAD decrypt/verify (CAESAR-style)
# Supports:
#   - Ascon-128  : rate=8,  a=12, b=6,  IV=0x80400c0600000000, padding 0x80
#   - Ascon-128a : rate=16, a=12, b=8,  IV=0x80800c0800000000, padding 0x80
#
# API:
#   ascon_decrypt(key, nonce, ad, ciphertext_with_tag, variant="Ascon-128a") -> plaintext|None

from __future__ import annotations
from typing import Optional

MASK64 = (1 << 64) - 1


def _rotr(x: int, n: int) -> int:
    return ((x >> n) | ((x << (64 - n)) & MASK64)) & MASK64


def _load64_be(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _store64_be(x: int) -> bytes:
    return int.to_bytes(x & MASK64, 8, "big")


def _ascon_permutation(S: list[int], rounds: int) -> None:
    # round constants (12..1) placed in MSB byte (<<56)
    RC = [0xF0, 0xE1, 0xD2, 0xC3, 0xB4, 0xA5, 0x96, 0x87, 0x78, 0x69, 0x5A, 0x4B]
    start = 12 - rounds

    for r in range(start, 12):
        S[2] ^= (RC[r] << 56)

        x0, x1, x2, x3, x4 = S

        # S-box
        x0 ^= x4
        x4 ^= x3
        x2 ^= x1

        t0 = (~x0) & x1
        t1 = (~x1) & x2
        t2 = (~x2) & x3
        t3 = (~x3) & x4
        t4 = (~x4) & x0

        x0 ^= t1
        x1 ^= t2
        x2 ^= t3
        x3 ^= t4
        x4 ^= t0

        x1 ^= x0
        x0 ^= x4
        x3 ^= x2
        x2 = (~x2) & MASK64

        # linear diffusion
        x0 ^= _rotr(x0, 19) ^ _rotr(x0, 28)
        x1 ^= _rotr(x1, 61) ^ _rotr(x1, 39)
        x2 ^= _rotr(x2, 1) ^ _rotr(x2, 6)
        x3 ^= _rotr(x3, 10) ^ _rotr(x3, 17)
        x4 ^= _rotr(x4, 7) ^ _rotr(x4, 41)

        S[0], S[1], S[2], S[3], S[4] = (
            x0 & MASK64,
            x1 & MASK64,
            x2 & MASK64,
            x3 & MASK64,
            x4 & MASK64,
        )


def _pad80_to_rate(rem: bytes, rate: int) -> bytes:
    # CAESAR padding: rem + 0x80 + zeros
    # returns exactly 'rate' bytes
    if len(rem) >= rate:
        raise ValueError("rem must be < rate")
    return rem + b"\x80" + b"\x00" * (rate - 1 - len(rem))


def ascon_decrypt(
    key: bytes,
    nonce: bytes,
    ad: bytes,
    ciphertext_with_tag: bytes,
    *,
    variant: str = "Ascon-128a",
) -> Optional[bytes]:
    if len(key) != 16 or len(nonce) != 16:
        raise ValueError("Key/nonce must be 16 bytes.")
    if len(ciphertext_with_tag) < 16:
        return None

    ct = ciphertext_with_tag[:-16]
    tag = ciphertext_with_tag[-16:]

    if variant == "Ascon-128":
        rate = 8
        a = 12
        b = 6
        IV = 0x80400C0600000000
    elif variant == "Ascon-128a":
        rate = 16
        a = 12
        b = 8
        IV = 0x80800C0800000000
    else:
        raise ValueError("Unsupported variant. Use 'Ascon-128' or 'Ascon-128a'.")

    k0 = _load64_be(key[:8])
    k1 = _load64_be(key[8:])
    n0 = _load64_be(nonce[:8])
    n1 = _load64_be(nonce[8:])

    # Init: S = IV || K || N
    S = [IV, k0, k1, n0, n1]
    _ascon_permutation(S, a)
    S[3] ^= k0
    S[4] ^= k1

    # Absorb AD
    if ad:
        i = 0
        if rate == 8:
            while i + 8 <= len(ad):
                S[0] ^= _load64_be(ad[i : i + 8])
                _ascon_permutation(S, b)
                i += 8
            rem = ad[i:]
            pad = _pad80_to_rate(rem, 8) if rem else (b"\x80" + b"\x00" * 7)
            S[0] ^= _load64_be(pad)
            _ascon_permutation(S, b)
        else:  # rate=16 -> S[0],S[1]
            while i + 16 <= len(ad):
                S[0] ^= _load64_be(ad[i : i + 8])
                S[1] ^= _load64_be(ad[i + 8 : i + 16])
                _ascon_permutation(S, b)
                i += 16
            rem = ad[i:]
            if rem:
                pad = _pad80_to_rate(rem, 16)
            else:
                pad = b"\x80" + b"\x00" * 15
            S[0] ^= _load64_be(pad[:8])
            S[1] ^= _load64_be(pad[8:16])
            _ascon_permutation(S, b)

    # Domain separation
    S[4] ^= 1

    # Decrypt ciphertext
    pt = bytearray()
    i = 0

    if rate == 8:
        while i + 8 <= len(ct):
            cblk = ct[i : i + 8]
            pt += bytes(a ^ b for a, b in zip(_store64_be(S[0]), cblk))
            S[0] = _load64_be(cblk)
            _ascon_permutation(S, b)
            i += 8

        rem = ct[i:]
        if rem:
            s0 = bytearray(_store64_be(S[0]))
            pt += bytes(s0[j] ^ rem[j] for j in range(len(rem)))
            for j in range(len(rem)):
                s0[j] = rem[j]
            s0[len(rem)] ^= 0x80
            S[0] = _load64_be(bytes(s0))
        else:
            S[0] ^= _load64_be(b"\x80" + b"\x00" * 7)

    else:  # rate == 16
        while i + 16 <= len(ct):
            c0 = ct[i : i + 8]
            c1 = ct[i + 8 : i + 16]
            pt += bytes(a ^ b for a, b in zip(_store64_be(S[0]), c0))
            pt += bytes(a ^ b for a, b in zip(_store64_be(S[1]), c1))
            S[0] = _load64_be(c0)
            S[1] = _load64_be(c1)
            _ascon_permutation(S, b)
            i += 16

        rem = ct[i:]
        if rem:
            sbytes = bytearray(_store64_be(S[0]) + _store64_be(S[1]))
            pt += bytes(sbytes[j] ^ rem[j] for j in range(len(rem)))
            for j in range(len(rem)):
                sbytes[j] = rem[j]
            sbytes[len(rem)] ^= 0x80
            S[0] = _load64_be(bytes(sbytes[:8]))
            S[1] = _load64_be(bytes(sbytes[8:16]))
        else:
            # empty last block padding at start of rate
            S[0] ^= _load64_be(b"\x80" + b"\x00" * 7)

    # Finalize
    S[1] ^= k0
    S[2] ^= k1
    _ascon_permutation(S, a)
    S[3] ^= k0
    S[4] ^= k1

    tag_calc = _store64_be(S[3]) + _store64_be(S[4])
    if tag_calc != tag:
        return None

    return bytes(pt)
