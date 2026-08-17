"""
Inbuilt Python hashlib.scrypt Wrapper.
"""

import hashlib

def inbuilt_scrypt(password: str | bytes, salt: str | bytes, N: int = 16, r: int = 8, p: int = 1, dkLen: int = 32) -> bytes:
    """
    Inbuilt Python Scrypt using hashlib.scrypt (C implementation).
    """
    if isinstance(password, str):
        password = password.encode('utf-8')
    if isinstance(salt, str):
        salt = salt.encode('utf-8')

    return hashlib.scrypt(password, salt=salt, n=N, r=r, p=p, maxmem=0, dklen=dkLen)
