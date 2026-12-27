"""INTENTIONALLY VULNERABLE. Test data for QrypSol.

This docstring mentions hashlib.md5() and eval(), which must not be reported.
"""
import hashlib
import ssl
from hashlib import sha1 as fingerprint

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from Crypto.Cipher import ARC4
from fastapi.middleware.cors import CORSMiddleware

SIGNING_SECRET = "f4K9z1Qw8Xr3Tn6Vb2Ls7Hd5"
GITHUB_TOKEN = "ghp_a8Kd02mZqL4xVt7Rb1Nc9Wf3Yh6Js5Pe0Gu2"


def add_cors(app):
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
    )


def signing_key():
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )


def device_key():
    return ec.generate_private_key(ec.SECP256R1())


def session_keys():
    # x25519 is strong today, but it is recordable now and breakable later.
    return ed25519.Ed25519PrivateKey.generate(), x25519.X25519PrivateKey.generate()


def issue(payload, private_key):
    return jwt.encode(
        payload,
        private_key,
        algorithm="ES256",
    )


def wrap(public_key, data):
    return public_key.encrypt(data, padding.OAEP(mgf=None, algorithm=None, label=None))


def password_digest(password):
    return hashlib.md5(password.encode()).hexdigest()


def cache_key(body):
    return hashlib.md5(body, usedforsecurity=False).hexdigest()


def certificate_id(der):
    return fingerprint(der).hexdigest()


def stream(key):
    return ARC4.new(key)


def calculate(expression):
    return eval(expression)


def context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx
