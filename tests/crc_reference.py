"""Independent CRC32C reference for SDKs without the optional CRT."""
import base64


def entry(value):
    for _ in range(8):
        value = (value >> 1) ^ (0x82F63B78 if value & 1 else 0)
    return value


table = tuple(map(entry, range(256)))


def crc32c(data):
    value = 0xFFFFFFFF
    for byte in data:
        value = table[(value ^ byte) & 255] ^ (value >> 8)
    return value ^ 0xFFFFFFFF


def encode(value):
    return base64.b64encode(value.to_bytes(4, "big")).decode()
