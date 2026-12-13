"""طبقة المعالجة: التجزئة، التشفير AES-256-GCM، والتوقيع Ed25519."""
import hashlib
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def md5_hex(data: bytes) -> str:
    # للتوافق مع الأدوات الجنائية فقط؛ الاعتماد الفعلي على SHA-256
    return hashlib.md5(data).hexdigest()


def encrypt(data: bytes, key: bytes):
    nonce = os.urandom(12)                      # nonce جديد لكل ملف
    return AESGCM(key).encrypt(nonce, data, None), nonce


def decrypt(ciphertext: bytes, nonce: bytes, key: bytes) -> bytes:
    return AESGCM(key).decrypt(nonce, ciphertext, None)   # يرفع استثناء إذا تغيّر أي بايت


def load_encryption_key(keys_dir: str) -> bytes:
    """المفتاح من متغير البيئة EVIDENCE_KEY، وإلا من ملف خارج قاعدة البيانات."""
    env = os.environ.get("EVIDENCE_KEY")
    if env:
        return bytes.fromhex(env)
    os.makedirs(keys_dir, exist_ok=True)
    path = os.path.join(keys_dir, "evidence.key")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(os.urandom(32).hex())
    with open(path) as f:
        return bytes.fromhex(f.read().strip())


def load_signing_key(keys_dir: str) -> Ed25519PrivateKey:
    os.makedirs(keys_dir, exist_ok=True)
    path = os.path.join(keys_dir, "sign_private.pem")
    if not os.path.exists(path):
        key = Ed25519PrivateKey.generate()
        with open(path, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        with open(os.path.join(keys_dir, "sign_public.pem"), "wb") as f:
            f.write(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo))
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def sign_hex(private_key, data: bytes) -> str:
    return private_key.sign(data).hex()


def verify_hex(public_key, data: bytes, signature_hex: str) -> bool:
    try:
        public_key.verify(bytes.fromhex(signature_hex), data)
        return True
    except (InvalidSignature, ValueError):
        return False
