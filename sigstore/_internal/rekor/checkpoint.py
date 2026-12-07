# Copyright 2023 The Sigstore Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
Rekor Checkpoint machinery.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import struct
import typing
from dataclasses import dataclass

from pydantic import BaseModel, StrictStr

from sigstore._utils import KeyID
from sigstore.errors import VerificationError

if typing.TYPE_CHECKING:
    from sigstore._internal.trust import RekorKeyring
    from sigstore.models import TransparencyLogEntry

_SHA256_DIGEST_SIZE = hashlib.sha256().digest_size


def _b64decode_canonical(raw: str, error_msg: str) -> bytes:
    """Decode canonical standard Base64 without ignoring non-zero padding bits."""
    try:
        decoded = base64.b64decode(raw, validate=True)
    except binascii.Error:
        raise VerificationError(error_msg)
    if base64.b64encode(decoded).decode() != raw:
        raise VerificationError(error_msg)
    return decoded


@dataclass(frozen=True)
class RekorSignature:
    """
    Represents a `RekorSignature` containing:

    - the name of the signature, e.g. "rekor.sigstage.dev"
    - the signature hash
    - the base64 signature
    """

    name: str
    sig_hash: bytes
    signature: bytes


class LogCheckpoint(BaseModel):
    """
    Represents a Rekor `LogCheckpoint` containing:

    - an origin, e.g. "rekor.sigstage.dev - 8050909264565447525"
    - the size of the log,
    - the hash of the log,
    - and any optional ancillary constants, e.g. "Timestamp: 1679349379012118479"

    See: <https://github.com/transparency-dev/formats/blob/main/log/README.md>
    """

    origin: StrictStr
    log_size: int
    log_hash: StrictStr
    other_content: list[str]

    @classmethod
    def from_text(cls, text: str) -> LogCheckpoint:
        """
        Serialize from the text header ("note") of a SignedNote.
        """

        lines = text.removesuffix("\n").split("\n")
        if len(lines) < 3:
            raise VerificationError("malformed LogCheckpoint: too few items in header")

        origin = lines[0]
        if len(origin) == 0 or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in origin):
            raise VerificationError("malformed LogCheckpoint: empty origin")

        if (
            not lines[1].isascii()
            or not lines[1].isdigit()
            or (len(lines[1]) > 1 and lines[1].startswith("0"))
        ):
            raise VerificationError("malformed LogCheckpoint: invalid log size")

        try:
            log_size = int(lines[1])
        except ValueError:
            raise VerificationError("malformed LogCheckpoint: invalid log size")

        root_hash_bytes = _b64decode_canonical(
            lines[2], "malformed LogCheckpoint: invalid root hash"
        )
        if len(root_hash_bytes) != _SHA256_DIGEST_SIZE:
            raise VerificationError("malformed LogCheckpoint: invalid root hash")
        root_hash = root_hash_bytes.hex()

        return LogCheckpoint(
            origin=origin,
            log_size=log_size,
            log_hash=root_hash,
            other_content=lines[3:],
        )

    @classmethod
    def to_text(self) -> str:
        """
        Serialize a `LogCheckpoint` into text format.
        See class definition for a prose description of the format.
        """
        return "\n".join(
            [self.origin, str(self.log_size), self.log_hash, *self.other_content]
        )


@dataclass(frozen=True)
class SignedNote:
    """
    Represents a "signed note" containing a note and its corresponding list of signatures.
    """

    note: str
    signatures: list[RekorSignature]

    @classmethod
    def from_text(cls, text: str) -> SignedNote:
        """
        Deserialize from a bundled text 'note'.

        A note contains:
        - a name, a string associated with the signer,
        - a separator blank line,
        - and signature(s), each signature takes the form
            `\u2014 NAME SIGNATURE\n`
          (where \u2014 == em dash).

        This is derived from Rekor's `UnmarshalText`:
        <https://github.com/sigstore/rekor/blob/4b1fa6661cc6dfbc844b4c6ed9b1f44e7c5ae1c0/pkg/util/signed_note.go#L141>
        """

        separator: str = "\n\n"
        if text.count(separator) != 1:
            raise VerificationError(
                "note must contain one blank line, delineating the text from the signature block"
            )
        split = text.index(separator)

        header: str = text[: split + 1]
        data: str = text[split + len(separator) :]

        if len(data) == 0:
            raise VerificationError(
                "malformed Note: must contain at least one signature"
            )
        if data[-1] != "\n":
            raise VerificationError(
                "malformed Note: data section must end with newline"
            )

        sig_parser = re.compile(r"\u2014 (\S+) (\S+)")
        signatures: list[RekorSignature] = []
        for line in data[:-1].split("\n"):
            match = sig_parser.fullmatch(line)
            if match is None:
                raise VerificationError("malformed Note: invalid signature line")

            name, raw_signature = match.groups()
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
                raise VerificationError("malformed Note: invalid signature line")

            signature_bytes = _b64decode_canonical(
                raw_signature, "malformed Note: invalid signature encoding"
            )

            if len(signature_bytes) < 5:
                raise VerificationError(
                    "malformed Note: signature contains too few bytes"
                )

            signatures.append(
                RekorSignature(
                    name=name,
                    sig_hash=struct.unpack(">4s", signature_bytes[0:4])[0],
                    signature=base64.b64encode(signature_bytes[4:]),
                )
            )

        return cls(note=header, signatures=signatures)

    def verify(self, rekor_keyring: RekorKeyring, key_id: KeyID) -> None:
        """
        Verify the `SignedNote` using the given RekorKeyring and KeyID.
        """

        note = str.encode(self.note)

        for sig in self.signatures:
            if sig.sig_hash == key_id[:4]:
                try:
                    rekor_keyring.verify(
                        key_id=key_id,
                        signature=base64.b64decode(sig.signature),
                        data=note,
                    )
                    return
                except VerificationError as sig_err:
                    raise VerificationError(f"checkpoint: invalid signature: {sig_err}")

        raise VerificationError(
            f"checkpoint: Signature not found for log ID {key_id.hex()}"
        )


@dataclass(frozen=True)
class SignedCheckpoint:
    """
    Represents a *signed* `Checkpoint`: a `LogCheckpoint` and its corresponding `SignedNote`.
    """

    signed_note: SignedNote
    checkpoint: LogCheckpoint

    @classmethod
    def from_text(cls, text: str) -> SignedCheckpoint:
        """
        Create a new `SignedCheckpoint` from the text representation.
        """

        signed_note = SignedNote.from_text(text)
        checkpoint = LogCheckpoint.from_text(signed_note.note)
        return cls(signed_note=signed_note, checkpoint=checkpoint)


def verify_checkpoint(rekor_keyring: RekorKeyring, entry: TransparencyLogEntry) -> None:
    """
    Verify the inclusion proof's checkpoint.
    """

    inclusion_proof = entry._inner.inclusion_proof
    if inclusion_proof.checkpoint is None:
        raise VerificationError("Inclusion proof does not contain a checkpoint")

    # verification occurs in three stages:
    # 1) verify the signature on the checkpoint
    # 2) verify the tree size in the checkpoint matches the inclusion proof's tree size
    # 3) verify the root hash in the checkpoint matches the root hash from the inclusion proof.
    signed_checkpoint = SignedCheckpoint.from_text(inclusion_proof.checkpoint.envelope)
    signed_checkpoint.signed_note.verify(
        rekor_keyring,
        KeyID(entry._inner.log_id.key_id),
    )

    checkpoint_size = signed_checkpoint.checkpoint.log_size
    if checkpoint_size != inclusion_proof.tree_size:
        raise VerificationError(
            "Inclusion proof contains invalid tree size: "
            f"expected {checkpoint_size}, got {inclusion_proof.tree_size}"
        )

    if checkpoint_size <= 0 or not (0 <= inclusion_proof.log_index < checkpoint_size):
        raise VerificationError(
            "Inclusion proof contains out-of-bounds log index: "
            f"got {inclusion_proof.log_index} for tree size {checkpoint_size}"
        )

    checkpoint_hash = signed_checkpoint.checkpoint.log_hash
    root_hash = inclusion_proof.root_hash.hex()

    if checkpoint_hash != root_hash:
        raise VerificationError(
            "Inclusion proof contains invalid root hash signature: "
            f"expected {checkpoint_hash} got {root_hash}"
        )
