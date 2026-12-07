# Copyright 2025 The Sigstore Authors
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

import base64

import pytest

from sigstore._internal.rekor.checkpoint import (
    LogCheckpoint,
    SignedNote,
    verify_checkpoint,
)
from sigstore._internal.trust import KeyringPurpose
from sigstore.errors import VerificationError
from sigstore.models import TrustedRoot
from sigstore.verify import Verifier


class TestLogCheckpoint:
    def test_from_text_roundtrip(self):
        root_hash = base64.b64encode(b"\x00" * 32).decode()
        text = f"rekor.example - 123\n42\n{root_hash}\nTimestamp: 1\n"
        checkpoint = LogCheckpoint.from_text(text)
        assert checkpoint.origin == "rekor.example - 123"
        assert checkpoint.log_size == 42
        assert checkpoint.log_hash == (b"\x00" * 32).hex()
        assert checkpoint.other_content == ["Timestamp: 1"]

    def test_from_text_zero_log_size(self):
        root_hash = base64.b64encode(b"\x00" * 32).decode()
        checkpoint = LogCheckpoint.from_text(f"rekor.example - 123\n0\n{root_hash}\n")
        assert checkpoint.log_size == 0

    def test_from_text_too_few_lines(self):
        with pytest.raises(VerificationError, match="too few items"):
            LogCheckpoint.from_text("rekor.example - 123\n42\n")

    def test_from_text_rejects_leading_blank_line(self):
        root_hash = base64.b64encode(b"\x00" * 32).decode()
        with pytest.raises(VerificationError, match="empty origin"):
            LogCheckpoint.from_text(f"\nrekor.example - 123\n42\n{root_hash}\n")

    @pytest.mark.parametrize(
        "bad_size", ["NOTANINT", "-5", "+42", "042", " 42", "9" * 5000]
    )
    def test_from_text_invalid_log_size(self, bad_size):
        # A non-canonical or non-integer log size must surface as a VerificationError
        # rather than being accepted or leaking a raw ValueError.
        root_hash = base64.b64encode(b"\x00" * 32).decode()
        with pytest.raises(VerificationError, match="invalid log size"):
            LogCheckpoint.from_text(f"rekor.example - 123\n{bad_size}\n{root_hash}\n")

    @pytest.mark.parametrize(
        "bad_hash",
        [
            "!!!notbase64!!!",
            "A" * 20 + "!!!" + "A" * 23 + "=",
            "",
            "AAAA",
            "A" * 42 + "B=",
        ],
    )
    def test_from_text_invalid_root_hash(self, bad_hash):
        # An undecodable or non-strict base64 root hash must surface as a VerificationError.
        with pytest.raises(VerificationError, match="invalid root hash"):
            LogCheckpoint.from_text(f"rekor.example - 123\n42\n{bad_hash}\n")


class TestSignedNote:
    def test_from_text_multiple_signatures(self):
        sig1 = base64.b64encode(b"\x01\x02\x03\x04sig1").decode()
        sig2 = base64.b64encode(b"\x05\x06\x07\x08sig2").decode()
        text = (
            f"origin\n42\nAAAA\n\n"
            f"\u2014 rekor.example {sig1}\n"
            f"\u2014 witness.example {sig2}\n"
        )
        note = SignedNote.from_text(text)
        assert [s.name for s in note.signatures] == [
            "rekor.example",
            "witness.example",
        ]

    def test_from_text_rejects_malformed_signature_line(self):
        valid_sig = base64.b64encode(b"\x01\x02\x03\x04sig").decode()
        text = f"origin\n42\nAAAA\n\ngarbage line\n\u2014 rekor.example {valid_sig}\n"
        with pytest.raises(VerificationError, match="invalid signature line"):
            SignedNote.from_text(text)

    def test_from_text_rejects_empty_signature_line(self):
        with pytest.raises(VerificationError, match="invalid signature line"):
            SignedNote.from_text("origin\n42\nAAAA\n\n\n")

    def test_from_text_rejects_control_char_in_signer_name(self):
        valid_sig = base64.b64encode(b"\x01\x02\x03\x04sig").decode()
        text = f"origin\n42\nAAAA\n\n\u2014 rekor\x1b.example {valid_sig}\n"
        with pytest.raises(VerificationError, match="invalid signature line"):
            SignedNote.from_text(text)

    @pytest.mark.parametrize("bad_sig", ["AAAAA", "!!!===", "AAAAAAAAAB=="])
    def test_from_text_rejects_invalid_signature_encoding(self, bad_sig):
        text = f"origin\n42\nAAAA\n\n\u2014 rekor.example {bad_sig}\n"
        with pytest.raises(VerificationError, match="invalid signature encoding"):
            SignedNote.from_text(text)


class TestVerifyCheckpoint:
    def test_verify_checkpoint_rejects_tree_size_mismatch(
        self, signing_bundle, tuf_asset, null_policy
    ):
        file, bundle = signing_bundle("bundle.txt")
        trusted_root = TrustedRoot.from_file(
            str(tuf_asset.target_path("trusted_root.json"))
        )
        verifier = Verifier(trusted_root=trusted_root)

        # Modify tree_size and log_index to a smaller tree with the same (inner, border)
        # decomposition so Merkle inclusion hashing still produces the signed root hash,
        # while disagreeing with the signed checkpoint's log_size.
        inclusion_proof = bundle.log_entry._inner.inclusion_proof
        inclusion_proof.log_index = (1 << 11) - 1
        inclusion_proof.tree_size = 1 << 11

        with pytest.raises(
            VerificationError,
            match="Inclusion proof contains invalid tree size: expected 7376159, got 2048",
        ):
            verifier.verify_artifact(file.read_bytes(), bundle, null_policy)

    def test_verify_checkpoint_rejects_injected_signature_line(
        self, signing_bundle, tuf_asset, null_policy
    ):
        file, bundle = signing_bundle("bundle.txt")
        trusted_root = TrustedRoot.from_file(
            str(tuf_asset.target_path("trusted_root.json"))
        )
        verifier = Verifier(trusted_root=trusted_root)

        envelope = bundle.log_entry._inner.inclusion_proof.checkpoint.envelope
        header, sig_block = envelope.split("\n\n", 1)
        bundle.log_entry._inner.inclusion_proof.checkpoint.envelope = (
            f"{header}\n\nmalformed line\n{sig_block}"
        )

        with pytest.raises(VerificationError, match="invalid signature line"):
            verifier.verify_artifact(file.read_bytes(), bundle, null_policy)

    def test_verify_checkpoint_rejects_root_hash_mismatch(
        self, signing_bundle, tuf_asset
    ):
        _, bundle = signing_bundle("bundle.txt")
        trusted_root = TrustedRoot.from_file(
            str(tuf_asset.target_path("trusted_root.json"))
        )
        keyring = trusted_root.rekor_keyring(KeyringPurpose.VERIFY)
        bundle.log_entry._inner.inclusion_proof.root_hash = b"\x00" * 32

        with pytest.raises(
            VerificationError,
            match="Inclusion proof contains invalid root hash signature: expected ",
        ) as exc_info:
            verify_checkpoint(keyring, bundle.log_entry)

        assert len(exc_info.value.args) == 1

    @pytest.mark.parametrize("bad_index", [-1, 7376159])
    def test_verify_checkpoint_rejects_out_of_bounds_log_index(
        self, signing_bundle, tuf_asset, bad_index
    ):
        _, bundle = signing_bundle("bundle.txt")
        trusted_root = TrustedRoot.from_file(
            str(tuf_asset.target_path("trusted_root.json"))
        )
        keyring = trusted_root.rekor_keyring(KeyringPurpose.VERIFY)
        bundle.log_entry._inner.inclusion_proof.log_index = bad_index

        with pytest.raises(
            VerificationError,
            match="Inclusion proof contains out-of-bounds log index",
        ):
            verify_checkpoint(keyring, bundle.log_entry)
