import hashlib
import os
import struct
from getpass import getpass
from pathlib import Path

from Crypto.Cipher import AES

from .compression import compress, decompress

try:
    from dotenv import load_dotenv
except ImportError:  # dotenv is optional; env var / prompt still work without it
    load_dotenv = None

# .env lives at the project root, one level above the package
_ENV_FILE = Path(__file__).resolve().parent.parent / '.env'

# --- Container format (version 2) ---------------------------------------
#   off  size  field
#   0    4     magic      b'ABSC'
#   4    1     version    0x02
#   5    1     comp       compression method (0 = none, 1 = zlib)
#   6    16    salt       (scrypt)
#   22   12    nonce      (GCM)
#   34   4     ct_len     (big-endian uint32)
#   38   N     ciphertext
#   38+N 16    GCM tag
#
# The header (magic..ct_len) is fed to GCM as associated data, so tampering
# with any header field - including the compression method - is detected.
MAGIC = b'ABSC'
VERSION = 2
SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
HEADER_LEN = 4 + 1 + 1 + SALT_LEN + NONCE_LEN + 4  # 38

# scrypt parameters: N=2**14, r=8, p=1 (~16 MiB, ~0.1s). Interactive-grade.
SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SCRYPT_MAXMEM = 64 * 1024 * 1024

PASSPHRASE_ENV_VAR = 'ABSCONDO_PASSPHRASE'


class AuthenticationError(Exception):
    """Raised when a container fails its integrity/authenticity checks."""


def resolve_passphrase():
    """Return the passphrase from .env or the environment, else prompt for it.

    A real environment variable wins over .env (load_dotenv uses
    override=False), so CI/shell exports still take precedence.
    """
    if load_dotenv is not None:
        load_dotenv(_ENV_FILE, override=False)

    passphrase = os.environ.get(PASSPHRASE_ENV_VAR)
    if passphrase:
        return passphrase
    return getpass('Passphrase: ')


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        passphrase.encode('utf-8'),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        maxmem=SCRYPT_MAXMEM,
        dklen=SCRYPT_DKLEN,
    )


class Encrypter:
    def __init__(self, passphrase):
        self.passphrase = passphrase

    def encrypt(self, payload: bytes) -> bytes:
        method, data = compress(payload)

        salt = os.urandom(SALT_LEN)
        nonce = os.urandom(NONCE_LEN)
        key = _derive_key(self.passphrase, salt)

        header = MAGIC + bytes([VERSION, method]) + salt + nonce + struct.pack('>I', len(data))

        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        cipher.update(header)
        ciphertext, tag = cipher.encrypt_and_digest(data)
        return header + ciphertext + tag

    def decrypt(self, container: bytes) -> bytes:
        if len(container) < HEADER_LEN + TAG_LEN:
            raise AuthenticationError('container is truncated')

        if container[:4] != MAGIC:
            raise AuthenticationError('bad magic (not an abscondo container)')

        version = container[4]
        if version != VERSION:
            raise AuthenticationError(f'unsupported container version {version}')

        method = container[5]
        salt = container[6:6 + SALT_LEN]
        nonce_start = 6 + SALT_LEN
        nonce = container[nonce_start:nonce_start + NONCE_LEN]
        len_start = nonce_start + NONCE_LEN
        (ct_len,) = struct.unpack('>I', container[len_start:len_start + 4])

        header = container[:HEADER_LEN]
        body = container[HEADER_LEN:]
        if len(body) != ct_len + TAG_LEN:
            raise AuthenticationError('container length mismatch')

        ciphertext, tag = body[:ct_len], body[ct_len:]
        key = _derive_key(self.passphrase, salt)

        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        cipher.update(header)
        try:
            data = cipher.decrypt_and_verify(ciphertext, tag)
        except ValueError as exc:
            raise AuthenticationError('wrong passphrase or corrupted container') from exc

        return decompress(method, data)
