"""LanDrop's pinned TLS and challenge-signing identity. No CA or peer store."""

from __future__ import annotations

import base64
import ctypes as ct
import hashlib
import os
import ssl
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec


def _keychain(account: bytes, new_key: bytes | None) -> bytes:
    """Add only on first use; never replace or recreate an inaccessible item."""
    security = ct.CDLL('/System/Library/Frameworks/Security.framework/Security')
    service = b'LanDrop Identity v1'
    args = (None, len(service), service, len(account), account)
    types = [ct.c_void_p, ct.c_uint32, ct.c_char_p, ct.c_uint32, ct.c_char_p]
    if new_key is not None:
        add = security.SecKeychainAddGenericPassword
        add.argtypes = types + [ct.c_uint32, ct.c_char_p, ct.c_void_p]
        status = add(*args, len(new_key), new_key, None)
        if status:
            raise RuntimeError(f'Cannot create LanDrop Keychain item (OSStatus {status})')
        return new_key

    find = security.SecKeychainFindGenericPassword
    find.argtypes = types + [ct.POINTER(ct.c_uint32), ct.POINTER(ct.c_void_p), ct.c_void_p]
    free = security.SecKeychainItemFreeContent
    free.argtypes = [ct.c_void_p, ct.c_void_p]
    length, data = ct.c_uint32(), ct.c_void_p()
    status = find(*args, ct.byref(length), ct.byref(data), None)
    if status:
        raise RuntimeError(f'Cannot read LanDrop Keychain item (OSStatus {status})')
    try:
        return ct.string_at(data, length.value)
    finally:
        free(None, data)


def _dpapi(data: bytes, account: bytes, *, protect: bool) -> bytes:
    """Current-user DPAPI with the resolved identity directory as entropy."""
    class Blob(ct.Structure):
        _fields_ = [('length', ct.c_uint32), ('data', ct.c_void_p)]

    crypt = ct.WinDLL('crypt32', use_last_error=True)
    local_free = ct.WinDLL('kernel32').LocalFree
    local_free.argtypes = [ct.c_void_p]
    local_free.restype = ct.c_void_p
    transform = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    transform.argtypes = [ct.POINTER(Blob), ct.c_void_p, ct.POINTER(Blob), ct.c_void_p,
                          ct.c_void_p, ct.c_uint32, ct.POINTER(Blob)]
    source = Blob(len(data), ct.cast(ct.c_char_p(data), ct.c_void_p))
    entropy = Blob(len(account), ct.cast(ct.c_char_p(account), ct.c_void_p))
    result = Blob()
    # CRYPTPROTECT_UI_FORBIDDEN, deliberately not CRYPTPROTECT_LOCAL_MACHINE.
    if not transform(ct.byref(source), None, ct.byref(entropy), None, None, 1, ct.byref(result)):
        raise ct.WinError(ct.get_last_error())
    try:
        return ct.string_at(result.data, result.length)
    finally:
        ct.memset(result.data, 0, result.length)
        local_free(result.data)


def _stored_key(directory: Path, new_key: bytes | None) -> bytes:
    account = hashlib.sha256(os.fsencode(os.path.normcase(directory))).hexdigest().encode('ascii')
    if sys.platform == 'darwin':
        return _keychain(account, new_key)
    if sys.platform == 'win32':
        path = directory / 'identity.dpapi'
        if new_key is None:
            return _dpapi(path.read_bytes(), account, protect=False)
        wrapped = _dpapi(new_key, account, protect=True)
        with path.open('xb') as stream:
            stream.write(wrapped)
        return new_key
    raise RuntimeError('LanDrop requires macOS Keychain or Windows DPAPI')


def _generate():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'LanDrop')])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=36500))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return key, cert


def _context(key: ec.EllipticCurvePrivateKey, cert: x509.Certificate) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_NONE
    # ssl requires a filesystem path. Even a crash leaves only encrypted PKCS#8.
    password = os.urandom(32).hex().encode('ascii')
    encrypted = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
                                  ser.BestAvailableEncryption(password))
    with tempfile.TemporaryDirectory(prefix='landrop-') as folder:
        with tempfile.NamedTemporaryFile(dir=folder, delete=False) as pem:
            pem.write(cert.public_bytes(ser.Encoding.PEM))
            pem.write(encrypted)
        context.load_cert_chain(pem.name, password=password)
    return context


class Identity:
    def __init__(self, directory: Path):
        directory = Path(directory).resolve()
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = directory / 'identity.der'
        # The public certificate is also the marker that a protected key MUST exist.
        # Exclusive creation on both sides prevents silently rotating a partial pair.
        try:
            der = path.read_bytes()
        except FileNotFoundError:
            key, cert = _generate()
            _stored_key(directory, key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8,
                                                     ser.NoEncryption()))
            with path.open('xb') as stream:
                stream.write(cert.public_bytes(ser.Encoding.DER))
        else:
            cert = x509.load_der_x509_certificate(der)
            key = ser.load_der_private_key(_stored_key(directory, None), password=None)
            if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
                raise ValueError('Invalid LanDrop identity key')
            public = cert.public_key()
            if (not isinstance(public, ec.EllipticCurvePublicKey)
                    or public.public_numbers() != key.public_key().public_numbers()):
                raise ValueError('LanDrop certificate and protected key do not match')
        self._initialize(key, cert)

    @classmethod
    def ephemeral(cls) -> Identity:
        identity = cls.__new__(cls)
        identity._initialize(*_generate())
        return identity

    def _initialize(self, key: ec.EllipticCurvePrivateKey, cert: x509.Certificate) -> None:
        self._key = key
        self.fingerprint = cert.fingerprint(hashes.SHA256()).hex()
        self.certificate = base64.b64encode(cert.public_bytes(ser.Encoding.DER)).decode('ascii')
        self.server_context = _context(key, cert)

    def sign(self, challenge: str) -> str:
        signature = self._key.sign(challenge.encode('ascii'), ec.ECDSA(hashes.SHA256()))
        return base64.b64encode(signature).decode('ascii')

    @staticmethod
    def verify(certificate: str, expected_fingerprint: str, challenge: str, signature: str) -> bool:
        if not all(isinstance(value, str) for value in (certificate, expected_fingerprint, challenge, signature)):
            return False
        try:
            der = base64.b64decode(certificate, validate=True)
            if hashlib.sha256(der).hexdigest() != expected_fingerprint:
                return False
            public = x509.load_der_x509_certificate(der).public_key()
            if not isinstance(public, ec.EllipticCurvePublicKey) or not isinstance(public.curve, ec.SECP256R1):
                return False
            public.verify(base64.b64decode(signature, validate=True), challenge.encode('ascii'),
                          ec.ECDSA(hashes.SHA256()))
            return True
        except (ValueError, InvalidSignature, UnsupportedAlgorithm):
            return False
