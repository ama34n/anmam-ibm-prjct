import time
import hmac
import hashlib
import struct
import base64
import secrets

TIME_STEP = 30
DIGITS = 6

def base32_to_bytes(b32: str) -> bytes:
    b32 = b32.strip().replace(' ', '').upper()
    padding = '=' * ((8 - len(b32) % 8) % 8)
    return base64.b32decode(b32 + padding)

def int_to_bytes(i: int) -> bytes:
    return struct.pack(">Q", i)

def truncate(hmac_digest: bytes) -> int:
    offset = hmac_digest[-1] & 0x0F
    truncated = hmac_digest[offset:offset+4]
    code = struct.unpack(">I", truncated)[0] & 0x7fffffff
    return code

def generate_totp(secret_b32: str, for_time: int = None) -> str:
    if for_time is None:
        for_time = int(time.time())
    key = base32_to_bytes(secret_b32)
    counter = int(for_time // TIME_STEP)
    hm = hmac.new(key, int_to_bytes(counter), hashlib.sha1).digest()
    code_int = truncate(hm)
    return str(code_int % (10 ** DIGITS)).zfill(DIGITS)

def validate_totp(secret_b32: str, otp: str, allowed_drift: int = 1) -> bool:
    now = int(time.time())
    for drift in range(-allowed_drift, allowed_drift + 1):
        t = now + drift * TIME_STEP
        if generate_totp(secret_b32, for_time=t) == otp:
            return True
    return False

def generate_secret():
    raw = secrets.token_bytes(20)
    return base64.b32encode(raw).decode().replace("=", "")
