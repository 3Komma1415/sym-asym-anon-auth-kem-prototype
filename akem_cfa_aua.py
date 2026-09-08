from __future__ import annotations
from dataclasses import dataclass
import hmac
from typing import Iterable, Mapping
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:  # Support both ``python implementation/...`` and package imports.
    from .tagging import aes256_prf, encode_parts, hash_bytes, split_exact, xor_bytes
except ImportError:  # pragma: no cover - exercised by the benchmark entry point
    from tagging import aes256_prf, encode_parts, hash_bytes, split_exact, xor_bytes


KEM_CIPHERTEXT_SIZE = 32
PUBLIC_KEY_HASH_SIZE = 32
SIGNATURE_SIZE = 64
MASKED_PAYLOAD_SIZE = PUBLIC_KEY_HASH_SIZE + SIGNATURE_SIZE
SHARED_KEY_SIZE = 32


def _raw_public(key: x25519.X25519PublicKey | ed25519.Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


@dataclass(frozen=True, slots=True)
class PublicKey:
    kem_public_key: x25519.X25519PublicKey
    signature_public_key: ed25519.Ed25519PublicKey

    def to_bytes(self) -> bytes:
        return _raw_public(self.kem_public_key) + _raw_public(self.signature_public_key)

    @property
    def key_hash(self) -> bytes:
        return hash_bytes("cfa-aua/public-key/v1", self.to_bytes())


@dataclass(frozen=True, slots=True)
class SecretKey:
    kem_secret_key: x25519.X25519PrivateKey
    signature_secret_key: ed25519.Ed25519PrivateKey
    public_key_hash: bytes
    public_key: PublicKey


@dataclass(frozen=True, slots=True)
class Ciphertext:
    kem_ciphertext: bytes
    masked_payload: bytes

    def __post_init__(self) -> None:
        if len(self.kem_ciphertext) != KEM_CIPHERTEXT_SIZE:
            raise ValueError("invalid hashed-DH ciphertext length")
        if len(self.masked_payload) != MASKED_PAYLOAD_SIZE:
            raise ValueError("invalid CFA/AUA masked payload length")

    def to_bytes(self) -> bytes:
        return b"CFA1" + self.kem_ciphertext + self.masked_payload


@dataclass(frozen=True, slots=True)
class DecapsulationResult:
    sender_public_key: PublicKey
    pre_shared_key: None
    key: bytes


SenderDirectory = Mapping[bytes, PublicKey]


def build_sender_directory(public_keys: Iterable[PublicKey]) -> dict[bytes, PublicKey]:
    """Precompute the paper's mapping from public-key hashes to public keys."""

    directory: dict[bytes, PublicKey] = {}
    for public_key in public_keys:
        key_hash = public_key.key_hash
        if key_hash in directory:
            raise ValueError("duplicate sender public-key hash")
        directory[key_hash] = public_key
    return directory


def _kem_encapsulate(public_key: x25519.X25519PublicKey) -> tuple[bytes, bytes]:
    ephemeral_secret = x25519.X25519PrivateKey.generate()
    ephemeral_public = _raw_public(ephemeral_secret.public_key())
    receiver_public = _raw_public(public_key)
    shared_secret = ephemeral_secret.exchange(public_key)
    kem_key = HKDF(
        algorithm=hashes.SHA256(),
        length=SHARED_KEY_SIZE,
        salt=None,
        info=encode_parts("cfa-aua/hashed-dh-kem/v1", ephemeral_public, receiver_public),
    ).derive(shared_secret)
    return kem_key, ephemeral_public


def _kem_decapsulate(secret_key: SecretKey, kem_ciphertext: bytes) -> bytes:
    ephemeral_public = x25519.X25519PublicKey.from_public_bytes(kem_ciphertext)
    receiver_public = _raw_public(secret_key.public_key.kem_public_key)
    shared_secret = secret_key.kem_secret_key.exchange(ephemeral_public)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=SHARED_KEY_SIZE,
        salt=None,
        info=encode_parts("cfa-aua/hashed-dh-kem/v1", kem_ciphertext, receiver_public),
    ).derive(shared_secret)


def generate_key_pair() -> tuple[SecretKey, PublicKey]:
    kem_secret = x25519.X25519PrivateKey.generate()
    signature_secret = ed25519.Ed25519PrivateKey.generate()
    public_key = PublicKey(kem_secret.public_key(), signature_secret.public_key())
    secret_key = SecretKey(
        kem_secret,
        signature_secret,
        public_key.key_hash,
        public_key,
    )
    return secret_key, public_key


def encapsulate(
    sender_secret_key: SecretKey,
    receiver_public_key: PublicKey,
    associated_data: bytes = b"",
) -> tuple[bytes, Ciphertext]:
    kem_key, kem_ciphertext = _kem_encapsulate(receiver_public_key.kem_public_key)
    signature_message = encode_parts(
        kem_ciphertext,
        sender_secret_key.public_key_hash,
        associated_data,
    )
    signature = sender_secret_key.signature_secret_key.sign(signature_message)
    plaintext = sender_secret_key.public_key_hash + signature
    otp = aes256_prf(kem_key, "cfa-aua/otp", length=len(plaintext))
    ciphertext = Ciphertext(kem_ciphertext, xor_bytes(plaintext, otp))
    key = aes256_prf(
        kem_key,
        "cfa-aua/key",
        sender_secret_key.public_key.to_bytes(),
        receiver_public_key.to_bytes(),
        ciphertext.to_bytes(),
        associated_data,
        length=SHARED_KEY_SIZE,
    )
    return key, ciphertext


def _recover_sender_material(
    receiver_secret_key: SecretKey,
    ciphertext: Ciphertext,
) -> tuple[bytes, bytes, bytes] | None:
    try:
        kem_key = _kem_decapsulate(receiver_secret_key, ciphertext.kem_ciphertext)
        otp = aes256_prf(kem_key, "cfa-aua/otp", length=MASKED_PAYLOAD_SIZE)
        sender_hash, signature = split_exact(
            xor_bytes(ciphertext.masked_payload, otp),
            PUBLIC_KEY_HASH_SIZE,
            SIGNATURE_SIZE,
        )
        return kem_key, sender_hash, signature
    except ValueError:
        return None


def _finish_decapsulation(
    receiver_secret_key: SecretKey,
    sender_public_key: PublicKey | None,
    associated_data: bytes,
    ciphertext: Ciphertext,
    kem_key: bytes,
    sender_hash: bytes,
    signature: bytes,
) -> DecapsulationResult | None:
    if sender_public_key is None:
        return None
    try:
        sender_public_key.signature_public_key.verify(
            signature,
            encode_parts(ciphertext.kem_ciphertext, sender_hash, associated_data),
        )
    except InvalidSignature:
        return None
    return _derive_decapsulation_result(
        receiver_secret_key,
        sender_public_key,
        associated_data,
        ciphertext,
        kem_key,
    )


def _derive_decapsulation_result(
    receiver_secret_key: SecretKey,
    sender_public_key: PublicKey,
    associated_data: bytes,
    ciphertext: Ciphertext,
    kem_key: bytes,
) -> DecapsulationResult:
    key = aes256_prf(
        kem_key,
        "cfa-aua/key",
        sender_public_key.to_bytes(),
        receiver_secret_key.public_key.to_bytes(),
        ciphertext.to_bytes(),
        associated_data,
        length=SHARED_KEY_SIZE,
    )
    return DecapsulationResult(sender_public_key, None, key)


def decapsulate(
    receiver_secret_key: SecretKey,
    sender_directory: SenderDirectory,
    associated_data: bytes,
    ciphertext: Ciphertext,
) -> DecapsulationResult | None:
    recovered = _recover_sender_material(receiver_secret_key, ciphertext)
    if recovered is None:
        return None
    kem_key, sender_hash, signature = recovered
    sender_public_key = sender_directory.get(sender_hash)
    return _finish_decapsulation(
        receiver_secret_key,
        sender_public_key,
        associated_data,
        ciphertext,
        kem_key,
        sender_hash,
        signature,
    )


def decapsulate_trial(
    receiver_secret_key: SecretKey,
    candidate_senders: Iterable[PublicKey],
    associated_data: bytes,
    ciphertext: Ciphertext,
) -> DecapsulationResult | None:
    recovered = _recover_sender_material(receiver_secret_key, ciphertext)
    if recovered is None:
        return None
    kem_key, sender_hash, signature = recovered
    signature_message = encode_parts(
        ciphertext.kem_ciphertext, sender_hash, associated_data
    )
    for candidate in candidate_senders:
        try:
            candidate.signature_public_key.verify(signature, signature_message)
        except InvalidSignature:
            continue
        if not hmac.compare_digest(candidate.key_hash, sender_hash):
            return None
        return _derive_decapsulation_result(
            receiver_secret_key,
            candidate,
            associated_data,
            ciphertext,
            kem_key,
        )
    return None


__all__ = [
    "Ciphertext",
    "DecapsulationResult",
    "PublicKey",
    "SecretKey",
    "SenderDirectory",
    "build_sender_directory",
    "decapsulate",
    "decapsulate_trial",
    "encapsulate",
    "generate_key_pair",
]
