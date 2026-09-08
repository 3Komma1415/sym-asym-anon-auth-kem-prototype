from __future__ import annotations
from dataclasses import dataclass
import hashlib
import hmac
import os
from typing import Iterable
from cryptography.hazmat.primitives import cmac
from cryptography.hazmat.primitives.ciphers import algorithms


AES_256_KEY_SIZE = 32
TAG_NONCE_SIZE = 32
TAG_VALUE_SIZE = 16


def encode_parts(*parts: bytes | bytearray | memoryview | str | int) -> bytes:
    encoded = bytearray()
    for part in parts:
        if isinstance(part, str):
            marker = b"s"
            value = part.encode("utf-8")
        elif isinstance(part, int):
            if part < 0:
                raise ValueError("integers must be non-negative")
            marker = b"i"
            value = part.to_bytes(8, "big")
        elif isinstance(part, (bytes, bytearray, memoryview)):
            marker = b"b"
            value = bytes(part)
        else:
            raise TypeError(f"unsupported encoded part: {type(part)!r}")
        encoded.extend(marker)
        encoded.extend(len(value).to_bytes(8, "big"))
        encoded.extend(value)
    return bytes(encoded)


def aes256_prf(
    key: bytes,
    *context: bytes | bytearray | memoryview | str | int,
    length: int = 32,
) -> bytes:
    if len(key) != AES_256_KEY_SIZE:
        raise ValueError("AES-256 PRF keys must contain exactly 32 bytes")
    if length < 0:
        raise ValueError("PRF output length must be non-negative")
    if length == 0:
        return b""

    output = bytearray()
    counter = 1
    while len(output) < length:
        evaluator = cmac.CMAC(algorithms.AES(key))
        evaluator.update(
            encode_parts(
                "anonymous-akem/aes256-cmac-prf/v1",
                length,
                counter,
                *context,
            )
        )
        output.extend(evaluator.finalize())
        counter += 1
    return bytes(output[:length])


def hash_bytes(*parts: bytes | str | int) -> bytes:
    return hashlib.sha256(encode_parts(*parts)).digest()


def dual_prg(first_key: bytes, second_key: bytes) -> bytes:
    if len(first_key) != 32 or len(second_key) != 32:
        raise ValueError("dual PRG inputs must each contain 32 bytes")
    return hash_bytes("anonymous-akem/dual-prg/v1", first_key, second_key)


def xor_bytes(left: bytes, right: bytes) -> bytes:
    if len(left) != len(right):
        raise ValueError("XOR inputs must have the same length")
    return bytes(a ^ b for a, b in zip(left, right, strict=True))


def split_exact(data: bytes, *sizes: int) -> tuple[bytes, ...]:
    if len(data) != sum(sizes):
        raise ValueError("encoded value has an invalid length")
    result: list[bytes] = []
    offset = 0
    for size in sizes:
        result.append(data[offset : offset + size])
        offset += size
    return tuple(result)


@dataclass(frozen=True, slots=True)
class Tag:
    nonce: bytes
    value: bytes

    def __post_init__(self) -> None:
        if len(self.nonce) != TAG_NONCE_SIZE:
            raise ValueError(f"tag nonce must contain {TAG_NONCE_SIZE} bytes")
        if len(self.value) != TAG_VALUE_SIZE:
            raise ValueError(f"tag value must contain {TAG_VALUE_SIZE} bytes")

    def to_bytes(self) -> bytes:
        return self.nonce + self.value

    @classmethod
    def from_bytes(cls, encoded: bytes) -> Tag:
        nonce, value = split_exact(encoded, TAG_NONCE_SIZE, TAG_VALUE_SIZE)
        return cls(nonce, value)


@dataclass(frozen=True, slots=True)
class TaggingState:
    candidate_keys: tuple[bytes, ...]


class TaggingMechanism:
    @staticmethod
    def tag(key: bytes) -> Tag:
        nonce = os.urandom(TAG_NONCE_SIZE)
        value = aes256_prf(key, "tag", nonce, length=TAG_VALUE_SIZE)
        return Tag(nonce, value)

    @staticmethod
    def precompute(keys: Iterable[bytes]) -> TaggingState:
        candidates = tuple(bytes(key) for key in keys)
        if any(len(key) != AES_256_KEY_SIZE for key in candidates):
            raise ValueError("tagging keys must each contain exactly 32 bytes")
        return TaggingState(candidates)

    @staticmethod
    def detect(state: TaggingState, tag: Tag) -> bytes | None:
        for candidate in state.candidate_keys:
            expected = aes256_prf(
                candidate, "tag", tag.nonce, length=TAG_VALUE_SIZE
            )
            if hmac.compare_digest(expected, tag.value):
                return candidate
        return None


__all__ = [
    "AES_256_KEY_SIZE",
    "TAG_NONCE_SIZE",
    "TAG_VALUE_SIZE",
    "Tag",
    "TaggingMechanism",
    "TaggingState",
    "aes256_prf",
    "dual_prg",
    "encode_parts",
    "hash_bytes",
    "split_exact",
    "xor_bytes",
]