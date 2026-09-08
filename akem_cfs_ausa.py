from __future__ import annotations
from dataclasses import dataclass
import hmac
import os
from typing import Iterable, Mapping
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

try:  # Support both script and package imports.
    from .tagging import (
        Tag,
        TaggingMechanism,
        TaggingState,
        aes256_prf,
        encode_parts,
        hash_bytes,
        split_exact,
        xor_bytes,
    )
except ImportError:  # pragma: no cover
    from tagging import (
        Tag,
        TaggingMechanism,
        TaggingState,
        aes256_prf,
        encode_parts,
        hash_bytes,
        split_exact,
        xor_bytes,
    )


NONCE_SIZE = 32
PUBLIC_KEY_HASH_SIZE = 32
SIGNATURE_SIZE = 64
AUTH_TAG_SIZE = 16
MASKED_PAYLOAD_SIZE = PUBLIC_KEY_HASH_SIZE + SIGNATURE_SIZE + AUTH_TAG_SIZE
SHARED_KEY_SIZE = 32


def _raw_public(key: ed25519.Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _validate_psk(pre_shared_key: bytes) -> None:
    if len(pre_shared_key) != SHARED_KEY_SIZE:
        raise ValueError("pre-shared keys must contain exactly 32 bytes")


@dataclass(frozen=True, slots=True)
class PublicKey:
    signature_public_key: ed25519.Ed25519PublicKey

    def to_bytes(self) -> bytes:
        return _raw_public(self.signature_public_key)

    @property
    def key_hash(self) -> bytes:
        return hash_bytes("cfs-ausa/public-key/v1", self.to_bytes())


@dataclass(frozen=True, slots=True)
class SecretKey:
    signature_secret_key: ed25519.Ed25519PrivateKey
    public_key_hash: bytes
    public_key: PublicKey


@dataclass(frozen=True, slots=True)
class Ciphertext:
    nonce: bytes
    key_tag: Tag
    masked_payload: bytes

    def __post_init__(self) -> None:
        if len(self.nonce) != NONCE_SIZE:
            raise ValueError("invalid CFS/AUSA nonce length")
        if len(self.masked_payload) != MASKED_PAYLOAD_SIZE:
            raise ValueError("invalid CFS/AUSA masked payload length")

    def to_bytes(self) -> bytes:
        return b"CFS1" + self.nonce + self.key_tag.to_bytes() + self.masked_payload


@dataclass(frozen=True, slots=True)
class PrecomputedState:
    tagging_state: TaggingState
    psk_by_tagging_key: Mapping[bytes, bytes]


@dataclass(frozen=True, slots=True)
class DecapsulationResult:
    sender_public_key: PublicKey
    pre_shared_key: bytes
    key: bytes


SenderDirectory = Mapping[bytes, PublicKey]


def build_sender_directory(public_keys: Iterable[PublicKey]) -> dict[bytes, PublicKey]:
    directory: dict[bytes, PublicKey] = {}
    for public_key in public_keys:
        key_hash = public_key.key_hash
        if key_hash in directory:
            raise ValueError("duplicate sender public-key hash")
        directory[key_hash] = public_key
    return directory


def generate_key_pair() -> tuple[SecretKey, PublicKey]:
    signature_secret = ed25519.Ed25519PrivateKey.generate()
    public_key = PublicKey(signature_secret.public_key())
    secret_key = SecretKey(signature_secret, public_key.key_hash, public_key)
    return secret_key, public_key


def encapsulate(
    sender_secret_key: SecretKey,
    pre_shared_key: bytes,
    associated_data: bytes = b"",
) -> tuple[bytes, Ciphertext]:
    _validate_psk(pre_shared_key)
    nonce = os.urandom(NONCE_SIZE)
    tagging_key = aes256_prf(pre_shared_key, "cfs-ausa/tag-key", length=32)
    key_tag = TaggingMechanism.tag(tagging_key)
    signature = sender_secret_key.signature_secret_key.sign(
        encode_parts(
            nonce,
            key_tag.to_bytes(),
            sender_secret_key.public_key_hash,
            associated_data,
        )
    )
    otp = aes256_prf(
        pre_shared_key,
        "cfs-ausa/otp",
        nonce,
        length=MASKED_PAYLOAD_SIZE,
    )
    authentication_key = aes256_prf(
        pre_shared_key, "cfs-ausa/mac-key", length=32
    )
    authentication_tag = aes256_prf(
        authentication_key,
        "cfs-ausa/mac",
        nonce,
        key_tag.to_bytes(),
        sender_secret_key.public_key_hash,
        signature,
        associated_data,
        length=AUTH_TAG_SIZE,
    )
    plaintext = sender_secret_key.public_key_hash + signature + authentication_tag
    ciphertext = Ciphertext(nonce, key_tag, xor_bytes(plaintext, otp))
    key = aes256_prf(
        pre_shared_key,
        "cfs-ausa/key",
        ciphertext.to_bytes(),
        associated_data,
        length=SHARED_KEY_SIZE,
    )
    return key, ciphertext


def precompute_psks(pre_shared_keys: Iterable[bytes]) -> PrecomputedState:
    tagging_keys: list[bytes] = []
    psk_by_tagging_key: dict[bytes, bytes] = {}
    for psk in pre_shared_keys:
        psk = bytes(psk)
        _validate_psk(psk)
        tagging_key = aes256_prf(psk, "cfs-ausa/tag-key", length=32)
        if tagging_key in psk_by_tagging_key:
            raise ValueError("duplicate pre-shared or derived tagging key")
        tagging_keys.append(tagging_key)
        psk_by_tagging_key[tagging_key] = psk
    return PrecomputedState(
        TaggingMechanism.precompute(tagging_keys),
        psk_by_tagging_key,
    )


def _decapsulate_with_psk(
    candidate_senders: SenderDirectory,
    pre_shared_key: bytes,
    associated_data: bytes,
    ciphertext: Ciphertext,
) -> DecapsulationResult | None:
    try:
        _validate_psk(pre_shared_key)
        otp = aes256_prf(
            pre_shared_key,
            "cfs-ausa/otp",
            ciphertext.nonce,
            length=MASKED_PAYLOAD_SIZE,
        )
        sender_hash, signature, authentication_tag = split_exact(
            xor_bytes(ciphertext.masked_payload, otp),
            PUBLIC_KEY_HASH_SIZE,
            SIGNATURE_SIZE,
            AUTH_TAG_SIZE,
        )
        authentication_key = aes256_prf(
            pre_shared_key, "cfs-ausa/mac-key", length=32
        )
        expected_tag = aes256_prf(
            authentication_key,
            "cfs-ausa/mac",
            ciphertext.nonce,
            ciphertext.key_tag.to_bytes(),
            sender_hash,
            signature,
            associated_data,
            length=AUTH_TAG_SIZE,
        )
        if not hmac.compare_digest(authentication_tag, expected_tag):
            return None
        sender_public_key = candidate_senders.get(sender_hash)
        if sender_public_key is None:
            return None
        sender_public_key.signature_public_key.verify(
            signature,
            encode_parts(
                ciphertext.nonce,
                ciphertext.key_tag.to_bytes(),
                sender_hash,
                associated_data,
            ),
        )
    except (InvalidSignature, ValueError):
        return None

    key = aes256_prf(
        pre_shared_key,
        "cfs-ausa/key",
        ciphertext.to_bytes(),
        associated_data,
        length=SHARED_KEY_SIZE,
    )
    return DecapsulationResult(sender_public_key, pre_shared_key, key)


def decapsulate(
    candidate_senders: SenderDirectory | Iterable[PublicKey],
    state: PrecomputedState,
    associated_data: bytes,
    ciphertext: Ciphertext,
) -> DecapsulationResult | None:
    directory = (
        candidate_senders
        if isinstance(candidate_senders, Mapping)
        else build_sender_directory(candidate_senders)
    )
    tagging_key = TaggingMechanism.detect(state.tagging_state, ciphertext.key_tag)
    if tagging_key is None:
        return None
    pre_shared_key = state.psk_by_tagging_key.get(tagging_key)
    if pre_shared_key is None:
        return None
    return _decapsulate_with_psk(directory, pre_shared_key, associated_data, ciphertext)


def decapsulate_trial(
    candidate_senders: SenderDirectory | Iterable[PublicKey],
    candidate_psks: Iterable[bytes],
    associated_data: bytes,
    ciphertext: Ciphertext,
) -> DecapsulationResult | None:
    directory = (
        candidate_senders
        if isinstance(candidate_senders, Mapping)
        else build_sender_directory(candidate_senders)
    )
    for pre_shared_key in candidate_psks:
        result = _decapsulate_with_psk(
            directory, pre_shared_key, associated_data, ciphertext
        )
        if result is not None:
            return result
    return None


__all__ = [
    "Ciphertext",
    "DecapsulationResult",
    "PrecomputedState",
    "PublicKey",
    "SecretKey",
    "build_sender_directory",
    "decapsulate",
    "decapsulate_trial",
    "encapsulate",
    "generate_key_pair",
    "precompute_psks",
]