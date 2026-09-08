from __future__ import annotations
from dataclasses import dataclass
import hmac
import os
from typing import Iterable, Mapping
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:  # Support both script and package imports.
    from .tagging import (
        Tag,
        TaggingMechanism,
        TaggingState,
        aes256_prf,
        dual_prg,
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
        dual_prg,
        encode_parts,
        hash_bytes,
        split_exact,
        xor_bytes,
    )


KEM_CIPHERTEXT_SIZE = 32
NONCE_SIZE = 32
PUBLIC_KEY_HASH_SIZE = 32
SIGNATURE_SIZE = 64
AUTH_TAG_SIZE = 16
MASKED_TAG_SIZE = 48
MASKED_PAYLOAD_SIZE = PUBLIC_KEY_HASH_SIZE + SIGNATURE_SIZE + AUTH_TAG_SIZE
SHARED_KEY_SIZE = 32


def _raw_public(key: x25519.X25519PublicKey | ed25519.Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _validate_psk(pre_shared_key: bytes) -> None:
    if len(pre_shared_key) != SHARED_KEY_SIZE:
        raise ValueError("pre-shared keys must contain exactly 32 bytes")


@dataclass(frozen=True, slots=True)
class PublicKey:
    kem_public_key: x25519.X25519PublicKey
    signature_public_key: ed25519.Ed25519PublicKey

    def to_bytes(self) -> bytes:
        return _raw_public(self.kem_public_key) + _raw_public(self.signature_public_key)

    @property
    def key_hash(self) -> bytes:
        return hash_bytes("cfsa-ausa/public-key/v1", self.to_bytes())


@dataclass(frozen=True, slots=True)
class SecretKey:
    kem_secret_key: x25519.X25519PrivateKey
    signature_secret_key: ed25519.Ed25519PrivateKey
    public_key_hash: bytes
    public_key: PublicKey


@dataclass(frozen=True, slots=True)
class Ciphertext:
    kem_ciphertext: bytes
    nonce: bytes
    masked_key_tag: bytes
    masked_payload: bytes

    def __post_init__(self) -> None:
        if len(self.kem_ciphertext) != KEM_CIPHERTEXT_SIZE:
            raise ValueError("invalid hashed-DH ciphertext length")
        if len(self.nonce) != NONCE_SIZE:
            raise ValueError("invalid CFSA/AUSA nonce length")
        if len(self.masked_key_tag) != MASKED_TAG_SIZE:
            raise ValueError("invalid CFSA/AUSA masked tag length")
        if len(self.masked_payload) != MASKED_PAYLOAD_SIZE:
            raise ValueError("invalid CFSA/AUSA masked payload length")

    def to_bytes(self) -> bytes:
        return (
            b"CSA1"
            + self.kem_ciphertext
            + self.nonce
            + self.masked_key_tag
            + self.masked_payload
        )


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


def _kem_encapsulate(public_key: x25519.X25519PublicKey) -> tuple[bytes, bytes]:
    ephemeral_secret = x25519.X25519PrivateKey.generate()
    ephemeral_public = _raw_public(ephemeral_secret.public_key())
    receiver_public = _raw_public(public_key)
    shared_secret = ephemeral_secret.exchange(public_key)
    kem_key = HKDF(
        algorithm=hashes.SHA256(),
        length=SHARED_KEY_SIZE,
        salt=None,
        info=encode_parts("cfsa-ausa/hashed-dh-kem/v1", ephemeral_public, receiver_public),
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
        info=encode_parts("cfsa-ausa/hashed-dh-kem/v1", kem_ciphertext, receiver_public),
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
    pre_shared_key: bytes,
    receiver_public_key: PublicKey,
    associated_data: bytes = b"",
) -> tuple[bytes, Ciphertext]:
    _validate_psk(pre_shared_key)
    kem_key, kem_ciphertext = _kem_encapsulate(receiver_public_key.kem_public_key)
    nonce = os.urandom(NONCE_SIZE)
    tagging_key = aes256_prf(pre_shared_key, "cfsa-ausa/tag-key", length=32)
    key_tag = TaggingMechanism.tag(tagging_key)
    otp1 = aes256_prf(kem_key, "cfsa-ausa/otp1", length=MASKED_TAG_SIZE)
    signature = sender_secret_key.signature_secret_key.sign(
        encode_parts(
            kem_ciphertext,
            nonce,
            key_tag.to_bytes(),
            sender_secret_key.public_key_hash,
            associated_data,
        )
    )

    first_mix_key = aes256_prf(kem_key, "cfsa-ausa/mix", length=32)
    second_mix_key = aes256_prf(pre_shared_key, "cfsa-ausa/mix", length=32)
    mixed_key = dual_prg(first_mix_key, second_mix_key)
    authentication_tag = aes256_prf(
        mixed_key,
        "cfsa-ausa/mac",
        kem_ciphertext,
        nonce,
        key_tag.to_bytes(),
        sender_secret_key.public_key_hash,
        signature,
        associated_data,
        length=AUTH_TAG_SIZE,
    )
    otp2 = aes256_prf(mixed_key, "cfsa-ausa/otp2", length=MASKED_PAYLOAD_SIZE)
    plaintext = sender_secret_key.public_key_hash + signature + authentication_tag
    ciphertext = Ciphertext(
        kem_ciphertext,
        nonce,
        xor_bytes(key_tag.to_bytes(), otp1),
        xor_bytes(plaintext, otp2),
    )
    key = aes256_prf(
        mixed_key,
        "cfsa-ausa/key",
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
        tagging_key = aes256_prf(psk, "cfsa-ausa/tag-key", length=32)
        if tagging_key in psk_by_tagging_key:
            raise ValueError("duplicate pre-shared or derived tagging key")
        tagging_keys.append(tagging_key)
        psk_by_tagging_key[tagging_key] = psk
    return PrecomputedState(
        TaggingMechanism.precompute(tagging_keys),
        psk_by_tagging_key,
    )


def _recover_kem_key_and_tag(
    receiver_secret_key: SecretKey,
    ciphertext: Ciphertext,
) -> tuple[bytes, Tag]:
    kem_key = _kem_decapsulate(receiver_secret_key, ciphertext.kem_ciphertext)
    otp1 = aes256_prf(kem_key, "cfsa-ausa/otp1", length=MASKED_TAG_SIZE)
    key_tag = Tag.from_bytes(xor_bytes(ciphertext.masked_key_tag, otp1))
    return kem_key, key_tag


def _decapsulate_after_kem(
    candidate_senders: SenderDirectory,
    pre_shared_key: bytes,
    associated_data: bytes,
    ciphertext: Ciphertext,
    kem_key: bytes,
    key_tag: Tag,
) -> DecapsulationResult | None:
    try:
        _validate_psk(pre_shared_key)
        first_mix_key = aes256_prf(kem_key, "cfsa-ausa/mix", length=32)
        second_mix_key = aes256_prf(pre_shared_key, "cfsa-ausa/mix", length=32)
        mixed_key = dual_prg(first_mix_key, second_mix_key)
        otp2 = aes256_prf(
            mixed_key, "cfsa-ausa/otp2", length=MASKED_PAYLOAD_SIZE
        )
        sender_hash, signature, authentication_tag = split_exact(
            xor_bytes(ciphertext.masked_payload, otp2),
            PUBLIC_KEY_HASH_SIZE,
            SIGNATURE_SIZE,
            AUTH_TAG_SIZE,
        )
        expected_tag = aes256_prf(
            mixed_key,
            "cfsa-ausa/mac",
            ciphertext.kem_ciphertext,
            ciphertext.nonce,
            key_tag.to_bytes(),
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
                ciphertext.kem_ciphertext,
                ciphertext.nonce,
                key_tag.to_bytes(),
                sender_hash,
                associated_data,
            ),
        )
    except (InvalidSignature, ValueError):
        return None

    key = aes256_prf(
        mixed_key,
        "cfsa-ausa/key",
        ciphertext.to_bytes(),
        associated_data,
        length=SHARED_KEY_SIZE,
    )
    return DecapsulationResult(sender_public_key, pre_shared_key, key)


def decapsulate(
    receiver_secret_key: SecretKey,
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
    try:
        kem_key, key_tag = _recover_kem_key_and_tag(receiver_secret_key, ciphertext)
    except ValueError:
        return None
    tagging_key = TaggingMechanism.detect(state.tagging_state, key_tag)
    if tagging_key is None:
        return None
    pre_shared_key = state.psk_by_tagging_key.get(tagging_key)
    if pre_shared_key is None:
        return None
    return _decapsulate_after_kem(
        directory,
        pre_shared_key,
        associated_data,
        ciphertext,
        kem_key,
        key_tag,
    )


def _decapsulate_candidate(
    receiver_secret_key: SecretKey,
    candidate_senders: SenderDirectory,
    pre_shared_key: bytes,
    associated_data: bytes,
    ciphertext: Ciphertext,
) -> DecapsulationResult | None:
    try:
        kem_key, key_tag = _recover_kem_key_and_tag(receiver_secret_key, ciphertext)
    except ValueError:
        return None
    return _decapsulate_after_kem(
        candidate_senders,
        pre_shared_key,
        associated_data,
        ciphertext,
        kem_key,
        key_tag,
    )


def decapsulate_trial(
    receiver_secret_key: SecretKey,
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
        result = _decapsulate_candidate(
            receiver_secret_key,
            directory,
            pre_shared_key,
            associated_data,
            ciphertext,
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