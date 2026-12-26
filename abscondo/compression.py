"""Compression helpers for the payload.

Kept separate from the cipher so the encryption code stays 'bytes in, bytes
out'. The chosen method is recorded in the container header (see encrypter.py)
so the decoder never has to guess.
"""
import zlib

COMPRESSION_NONE = 0
COMPRESSION_ZLIB = 1


def compress(data: bytes) -> tuple[int, bytes]:
    """Return ``(method, data)``.

    Compression is only worth it if it actually shrinks the data; otherwise we
    store the original bytes and mark the payload uncompressed.
    """
    compressed = zlib.compress(data, level=9)
    if len(compressed) < len(data):
        return COMPRESSION_ZLIB, compressed
    return COMPRESSION_NONE, data


def decompress(method: int, data: bytes) -> bytes:
    if method == COMPRESSION_NONE:
        return data
    if method == COMPRESSION_ZLIB:
        return zlib.decompress(data)
    raise ValueError(f'unknown compression method: {method}')
