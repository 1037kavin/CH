"""
Manual Pure-Python Implementation of Scrypt Key Derivation Function (RFC 7914).

Scrypt consists of:
1. PBKDF2-HMAC-SHA256 initial key expansion
2. Salsa20/8 core permutation engine
3. scryptBlockMix block mixing function
4. scryptROMix sequential memory-hard function
5. PBKDF2-HMAC-SHA256 final key derivation
"""

import hashlib
import struct

def _rot32(x: int, n: int) -> int:
    """32-bit left rotate."""
    return ((x << n) & 0xFFFFFFFF) | (x >> (32 - n))

def salsa20_8_words(y: list[int]) -> None:
    """
    Salsa20/8 core permutation function.
    Modifies input 16 uint32 array y in-place.
    Performs 8 rounds (4 double-rounds) of quarter-round operations.
    """
    x = list(y)
    for _ in range(4): # 4 double rounds = 8 rounds total
        # Column rounds
        y[ 4] ^= _rot32((y[ 0] + y[12]) & 0xFFFFFFFF,  7)
        y[ 8] ^= _rot32((y[ 4] + y[ 0]) & 0xFFFFFFFF,  9)
        y[12] ^= _rot32((y[ 8] + y[ 4]) & 0xFFFFFFFF, 13)
        y[ 0] ^= _rot32((y[12] + y[ 8]) & 0xFFFFFFFF, 18)

        y[ 9] ^= _rot32((y[ 5] + y[ 1]) & 0xFFFFFFFF,  7)
        y[13] ^= _rot32((y[ 9] + y[ 5]) & 0xFFFFFFFF,  9)
        y[ 1] ^= _rot32((y[13] + y[ 9]) & 0xFFFFFFFF, 13)
        y[ 5] ^= _rot32((y[ 1] + y[13]) & 0xFFFFFFFF, 18)

        y[14] ^= _rot32((y[10] + y[ 6]) & 0xFFFFFFFF,  7)
        y[ 2] ^= _rot32((y[14] + y[10]) & 0xFFFFFFFF,  9)
        y[ 6] ^= _rot32((y[ 2] + y[14]) & 0xFFFFFFFF, 13)
        y[10] ^= _rot32((y[ 6] + y[ 2]) & 0xFFFFFFFF, 18)

        y[ 3] ^= _rot32((y[15] + y[11]) & 0xFFFFFFFF,  7)
        y[ 7] ^= _rot32((y[ 3] + y[15]) & 0xFFFFFFFF,  9)
        y[11] ^= _rot32((y[ 7] + y[ 3]) & 0xFFFFFFFF, 13)
        y[15] ^= _rot32((y[11] + y[ 7]) & 0xFFFFFFFF, 18)

        # Row rounds
        y[ 1] ^= _rot32((y[ 0] + y[ 3]) & 0xFFFFFFFF,  7)
        y[ 2] ^= _rot32((y[ 1] + y[ 0]) & 0xFFFFFFFF,  9)
        y[ 3] ^= _rot32((y[ 2] + y[ 1]) & 0xFFFFFFFF, 13)
        y[ 0] ^= _rot32((y[ 3] + y[ 2]) & 0xFFFFFFFF, 18)

        y[ 6] ^= _rot32((y[ 5] + y[ 4]) & 0xFFFFFFFF,  7)
        y[ 7] ^= _rot32((y[ 6] + y[ 5]) & 0xFFFFFFFF,  9)
        y[ 4] ^= _rot32((y[ 7] + y[ 6]) & 0xFFFFFFFF, 13)
        y[ 5] ^= _rot32((y[ 4] + y[ 7]) & 0xFFFFFFFF, 18)

        y[11] ^= _rot32((y[10] + y[ 9]) & 0xFFFFFFFF,  7)
        y[ 8] ^= _rot32((y[11] + y[10]) & 0xFFFFFFFF,  9)
        y[ 9] ^= _rot32((y[ 8] + y[11]) & 0xFFFFFFFF, 13)
        y[10] ^= _rot32((y[ 9] + y[ 8]) & 0xFFFFFFFF, 18)

        y[12] ^= _rot32((y[15] + y[14]) & 0xFFFFFFFF,  7)
        y[13] ^= _rot32((y[12] + y[15]) & 0xFFFFFFFF,  9)
        y[14] ^= _rot32((y[13] + y[12]) & 0xFFFFFFFF, 13)
        y[15] ^= _rot32((y[14] + y[13]) & 0xFFFFFFFF, 18)

    for i in range(16):
        y[i] = (y[i] + x[i]) & 0xFFFFFFFF

def scrypt_block_mix_words(B: list[int], r: int) -> list[int]:
    """
    scryptBlockMix algorithm operating on 32*r uint32 words.
    """
    num_words = 32 * r
    X = list(B[-16:])
    Y = [0] * num_words

    for i in range(2 * r):
        Bi = B[i * 16 : (i + 1) * 16]
        for k in range(16):
            X[k] ^= Bi[k]
        salsa20_8_words(X)
        dest = (i // 2) if (i % 2 == 0) else (r + i // 2)
        Y[dest * 16 : (dest + 1) * 16] = X

    return Y

def scrypt_ro_mix_words(B_bytes: bytes, N: int, r: int) -> bytes:
    """
    scryptROMix sequential memory-hard loop operating on N iterations with block parameter r.
    """
    num_words = 32 * r
    words = list(struct.unpack(f'<{num_words}I', B_bytes))
    V = []
    X = words

    # Pass 1: Fill matrix V
    for _ in range(N):
        V.append(list(X))
        X = scrypt_block_mix_words(X, r)

    # Pass 2: Pseudo-random access into V
    last_block_offset = (2 * r - 1) * 16
    for _ in range(N):
        j = X[last_block_offset] % N
        Vj = V[j]
        for k in range(num_words):
            X[k] ^= Vj[k]
        X = scrypt_block_mix_words(X, r)

    return struct.pack(f'<{num_words}I', *X)

def manual_scrypt(password: str | bytes, salt: str | bytes, N: int = 16, r: int = 8, p: int = 1, dkLen: int = 32) -> bytes:
    """
    Pure Python Manual Implementation of Scrypt (RFC 7914).
    """
    if isinstance(password, str):
        password = password.encode('utf-8')
    if isinstance(salt, str):
        salt = salt.encode('utf-8')

    if N < 2 or (N & (N - 1)) != 0:
        raise ValueError("N must be a power of 2 greater than 1")

    block_len = 128 * r
    B = bytearray(hashlib.pbkdf2_hmac('sha256', password, salt, 1, p * block_len))

    for i in range(p):
        chunk = bytes(B[i * block_len : (i + 1) * block_len])
        mixed = scrypt_ro_mix_words(chunk, N, r)
        B[i * block_len : (i + 1) * block_len] = mixed

    return hashlib.pbkdf2_hmac('sha256', password, bytes(B), 1, dkLen)
