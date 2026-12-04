# Copyright 2024 The Sigstore Authors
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
import hashlib

import pretend
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from sigstore_models.common.v1 import HashAlgorithm

from sigstore._cli import _hash_detached_artifact, _parser
from sigstore.hashes import Hashed


@pytest.mark.parametrize(
    ("algorithm", "hash_file", "signature_hash"),
    [
        (HashAlgorithm.SHA2_256, hashlib.sha256, hashes.SHA256()),
        (HashAlgorithm.SHA2_384, hashlib.sha384, hashes.SHA384()),
    ],
)
def test_p384_detached_artifact_digest(tmp_path, algorithm, hash_file, signature_hash):
    artifact = tmp_path / "artifact"
    contents = b"artifact contents"
    artifact.write_bytes(contents)
    key = ec.generate_private_key(ec.SECP384R1())
    signature = key.sign(contents, ec.ECDSA(signature_hash))
    cert = pretend.stub(public_key=key.public_key)
    assert _hash_detached_artifact(artifact, cert, signature) == Hashed(
        algorithm=algorithm,
        digest=hash_file(contents).digest(),
    )


@pytest.mark.parametrize(
    ("prefix", "algorithm", "size"),
    [
        ("sha256", HashAlgorithm.SHA2_256, 32),
        ("sha384", HashAlgorithm.SHA2_384, 48),
    ],
)
def test_parse_verification_digest(prefix, algorithm, size):
    parser = _parser()
    command = [
        "verify",
        "identity",
        "--cert-identity",
        "user@example.com",
        "--cert-oidc-issuer",
        "https://example.com",
    ]
    digest = b"\xab" * size
    args = parser.parse_args([*command, f"{prefix}:{digest.hex()}"])
    assert args.files_or_digest == [Hashed(algorithm=algorithm, digest=digest)]

    with pytest.raises(SystemExit, match="2"):
        parser.parse_args([*command, f"{prefix}:{digest[:-1].hex()}"])


@pytest.mark.staging
def test_regression_verify_legacy_bundle(capsys, caplog, asset_integration, sigstore):
    # Check that verification continues to work when legacy bundle is present (*.sigstore) and
    # no cert, sig and normal bundle (*.sigstore.json) are present.
    artifact_filename = "bundle_v3.txt"
    artifact = asset_integration(artifact_filename)
    legacy_bundle = asset_integration(f"{artifact_filename}.sigstore")

    sig = asset_integration(f"{artifact_filename}.sig")
    cert = asset_integration(f"{artifact_filename}.crt")
    bundle = asset_integration(f"{artifact_filename}.sigstore.json")
    assert not cert.is_file()
    assert not sig.is_file()
    assert not bundle.is_file()

    sigstore(
        "--staging",
        "verify",
        "identity",
        str(artifact),
        "--cert-identity",
        "william@yossarian.net",
        "--cert-oidc-issuer",
        "https://github.com/login/oauth",
    )

    captures = capsys.readouterr()
    assert captures.err == f"OK: {artifact.absolute()}\n"

    assert len(caplog.records) == 1
    assert (
        caplog.records[0].message
        == f"{artifact.absolute()}: {legacy_bundle.absolute()} should be named {bundle.absolute()}. Support for discovering 'bare' .sigstore inputs will be deprecated in a future release."
    )
