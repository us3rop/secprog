"""Authenticated envelopes. Version 1 remains readable, all writes use version 2."""
import base64
from contextlib import contextmanager

from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF, scrypt
from Crypto.Random import get_random_bytes

from sfm import records
from sfm.errors import AuthenticationError, VaultError
from sfm.memory import locked, wipe
from sfm.records import pack
from sfm.storage import MAX_VAULT

AUTH_ERROR = 'wrong password or corrupted vault'


def encode(value):
    return base64.b64encode(value).decode('ascii')


def decode(value, length=None):
    if not isinstance(value, str):
        raise ValueError()
    raw = base64.b64decode(value, validate=True)
    if length is not None and len(raw) != length:
        raise ValueError()
    return raw


def header_for(version, salt):
    return {'version': version, 'kdf': 'scrypt', 'N': 2**17, 'r': 8, 'p': 1,
            'salt': encode(salt)}


def derive(password, salt):
    return scrypt(password, salt, 32, N=2**17, r=8, p=1)


@contextmanager
def key_from(function, *args, **kwargs):
    with locked(32) as key:
        key[:] = function(*args, **kwargs)
        yield key


def seal(key, plaintext, aad):
    cipher = AES.new(key, AES.MODE_GCM, nonce=get_random_bytes(12))
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return {'nonce': encode(cipher.nonce), 'data': encode(ciphertext), 'tag': encode(tag)}


def open_into(key, envelope, ciphertext, aad, out):
    cipher = AES.new(key, AES.MODE_GCM, nonce=decode(envelope['nonce'], 12))
    cipher.update(aad)
    cipher.decrypt_and_verify(ciphertext, decode(envelope['tag'], 16), output=out)


def payload_key(master, salt, version):
    return key_from(HKDF, master, 32, salt, SHA256, context=f'sfm-payload-v{version}'.encode())


def encrypt(password, master, entries):
    salt = get_random_bytes(16)
    header = header_for(2, salt)
    aad = pack(header)
    with key_from(derive, password, salt) as key:
        wrapped = seal(key, master, aad)
    with payload_key(master, salt, 2) as key:
        plain = records.serialize(entries)
        try:
            payload = seal(key, plain, aad)
        finally:
            wipe(plain)
    result = pack({'header': header, 'wrapped_key': wrapped, 'payload': payload})
    if len(result) > MAX_VAULT:
        raise VaultError()
    return result


def decrypt(password, raw, master):
    """Write the verified master key into the session-owned locked buffer."""
    try:
        if len(raw) > MAX_VAULT:
            raise ValueError()
        env = records.parse_json(raw)
        if not isinstance(env, dict) or set(env) != {'header', 'wrapped_key', 'payload'}:
            raise ValueError()
        header = env['header']
        version = header['version']
        if type(version) is not int or version not in (1, 2):
            raise ValueError()
        salt = decode(header['salt'], 16)
        aad = pack(header)
        if aad != pack(header_for(version, salt)):
            raise ValueError()
        for part in (env['wrapped_key'], env['payload']):
            if not isinstance(part, dict) or set(part) != {'nonce', 'data', 'tag'}:
                raise ValueError()
        with key_from(derive, password, salt) as key:
            wrapped = env['wrapped_key']
            open_into(key, wrapped, decode(wrapped['data'], 32), aad, master)
        with payload_key(master, salt, version) as key:
            payload = env['payload']
            # The envelope is bounded before either decoding or allocating.
            ciphertext = decode(payload['data'])
            plain = bytearray(len(ciphertext))
            try:
                open_into(key, payload, ciphertext, aad, plain)
                entries = records.legacy(plain) if version == 1 else records.deserialize(plain)
                return entries
            finally:
                wipe(plain)
    except (TypeError, ValueError, KeyError, RecursionError, IndexError):
        wipe(master)
        raise AuthenticationError(AUTH_ERROR) from None
    except BaseException:
        wipe(master)
        raise
