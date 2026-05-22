# ascon_decrypt.py
# Decrypt compatible with ascon-c: crypto_aead/asconaead128/opt32 (ESP32C3 build)
# Uses IV = ASCON_128A_IV when rate=16 (as in aead.c)
# Permutation rounds P12 + P8 with RC0..RCb (as in constants.h)

from __future__ import annotations

MASK64 = 0xFFFFFFFFFFFFFFFF

def _load_u64_le(b: bytes) -> int:
    return int.from_bytes(b, "little") & MASK64

def _store_u64_le(x: int) -> bytes:
    return (x & MASK64).to_bytes(8, "little")

def _loadbytes_le(b: bytes) -> int:
    # matches LOADBYTES() in word.h on little-endian
    x = 0
    for i, v in enumerate(b):
        x |= (v & 0xFF) << (8 * i)
    return x & MASK64

def _clear(w: int, n: int) -> int:
    # CLEAR(w,n) in word.h
    mask = ((-1) << (8 * n)) & MASK64
    return w & mask

def _pad(i: int) -> int:
    # PAD(i) in word.h
    return (1 << (8 * i)) & MASK64

def _dsep() -> int:
    # DSEP() in word.h
    return (0x80 << 56) & MASK64

# RC0..RCb in constants.h
_RC = [0xF0,0xE1,0xD2,0xC3,0xB4,0xA5,0x96,0x87,0x78,0x69,0x5A,0x4B]

def _round_cstyle(S: list[int], C: int) -> None:
    """
    EXACT port of ROUND() in ascon-c opt32/round.h
    """
    x0, x1, x2, x3, x4 = S

    # round constant
    x2 ^= (C & 0xFF)

    # s-box layer (exact as round.h)
    x0 ^= x4
    x4 ^= x3
    x2 ^= x1

    xtemp = x0 & (~x4 & MASK64)
    x0 ^= x2 & (~x1 & MASK64)
    x2 ^= x4 & (~x3 & MASK64)
    x4 ^= x1 & (~x0 & MASK64)
    x1 ^= x3 & (~x2 & MASK64)
    x3 ^= xtemp

    x1 ^= x0
    x3 ^= x2
    x0 ^= x4
    x2 = (~x2) & MASK64

    # linear layer (exact style in round.h)
    x0 ^= ((x0 >> 19) ^ ((x0 << 45) & MASK64) ^ (x0 >> 28) ^ ((x0 << 36) & MASK64)) & MASK64
    x1 ^= ((x1 >> 61) ^ ((x1 <<  3) & MASK64) ^ (x1 >> 39) ^ ((x1 << 25) & MASK64)) & MASK64
    x2 ^= ((x2 >>  1) ^ ((x2 << 63) & MASK64) ^ (x2 >>  6) ^ ((x2 << 58) & MASK64)) & MASK64
    x3 ^= ((x3 >> 10) ^ ((x3 << 54) & MASK64) ^ (x3 >> 17) ^ ((x3 << 47) & MASK64)) & MASK64
    x4 ^= ((x4 >>  7) ^ ((x4 << 57) & MASK64) ^ (x4 >> 41) ^ ((x4 << 23) & MASK64)) & MASK64

    S[0], S[1], S[2], S[3], S[4] = x0 & MASK64, x1 & MASK64, x2 & MASK64, x3 & MASK64, x4 & MASK64

def _permute(S: list[int], nr: int) -> None:
    # P(s,nr): use RC(12-nr) .. RCb
    start = 12 - nr
    for C in _RC[start:]:
        _round_cstyle(S, C)

# From your ascon-c opt32/constants.h
ASCON_128A_IV = 0x00001000808C0001
RATE = 16
A = 12
B = 8

def ascon_aead128_decrypt_asconc(key: bytes, nonce: bytes, ad: bytes, ct: bytes, tag: bytes) -> bytes:
    if len(key) != 16:
        raise ValueError("key must be 16 bytes")
    if len(nonce) != 16:
        raise ValueError("nonce must be 16 bytes")
    if len(tag) != 16:
        raise ValueError("tag must be 16 bytes")

    # key words like ascon-c: LOAD(k,8)
    k0 = _loadbytes_le(key[0:8])
    k1 = _loadbytes_le(key[8:16])

    # nonce words: LOAD(npub,8)
    n0 = _loadbytes_le(nonce[0:8])
    n1 = _loadbytes_le(nonce[8:16])

    # init: x0=IV (rate16 => ASCON_128A_IV), x1=k0, x2=k1, x3=n0, x4=n1
    S = [ASCON_128A_IV, k0, k1, n0, n1]

    # P12
    _permute(S, A)

    # 2nd key xor (rate16): x3^=k0, x4^=k1
    S[3] ^= k0
    S[4] ^= k1

    # absorb AD (ascon_adata)
    if ad:
        off = 0
        adlen = len(ad)
        while adlen >= RATE:
            S[0] ^= _loadbytes_le(ad[off:off+8])
            S[1] ^= _loadbytes_le(ad[off+8:off+16])
            _permute(S, B)
            off += RATE
            adlen -= RATE

        px = 0
        if adlen >= 8:
            S[0] ^= _loadbytes_le(ad[off:off+8])
            px = 1
            off += 8
            adlen -= 8

        S[px] ^= _pad(adlen)
        if adlen:
            S[px] ^= _loadbytes_le(ad[off:off+adlen])
        _permute(S, B)

    # domain separation
    S[4] ^= _dsep()

    # decrypt ciphertext (ascon_decrypt)
    m = bytearray()
    off = 0
    clen = len(ct)

    while clen >= RATE:
        cx0 = _loadbytes_le(ct[off:off+8])
        S[0] ^= cx0
        m += _store_u64_le(S[0])
        S[0] = cx0

        cx1 = _loadbytes_le(ct[off+8:off+16])
        S[1] ^= cx1
        m += _store_u64_le(S[1])
        S[1] = cx1

        _permute(S, B)
        off += RATE
        clen -= RATE

    px = 0
    if clen >= 8:
        cx0 = _loadbytes_le(ct[off:off+8])
        S[0] ^= cx0
        m += _store_u64_le(S[0])
        S[0] = cx0
        px = 1
        off += 8
        clen -= 8

    S[px] ^= _pad(clen)
    if clen:
        cx = _loadbytes_le(ct[off:off+clen])
        S[px] ^= cx
        block = _store_u64_le(S[px])
        m += block[:clen]
        S[px] = _clear(S[px], clen)
        S[px] ^= cx

    # finalization (ascon_final) rate16, keybytes16:
    S[2] ^= k0
    S[3] ^= k1
    _permute(S, A)
    S[3] ^= k0
    S[4] ^= k1

    t_calc = _store_u64_le(S[3]) + _store_u64_le(S[4])
    if t_calc != tag:
        raise ValueError("tag verify failed")

    return bytes(m)
