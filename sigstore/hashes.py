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
Hashing APIs.
"""

import rekor_types
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from pydantic import BaseModel
from sigstore_models.common.v1 import HashAlgorithm

from sigstore.errors import Error

_HASH_ALGORITHMS: dict[HashAlgorithm, type[hashes.HashAlgorithm]] = {
    HashAlgorithm.SHA2_256: hashes.SHA256,
    HashAlgorithm.SHA2_384: hashes.SHA384,
    HashAlgorithm.SHA2_512: hashes.SHA512,
}
_HASH_ALGORITHMS_BY_NAME = {
    implementation().name: algorithm
    for algorithm, implementation in _HASH_ALGORITHMS.items()
}


def _hash_algorithm(algorithm: HashAlgorithm) -> hashes.HashAlgorithm:
    implementation = _HASH_ALGORITHMS.get(algorithm)
    if implementation is None:
        raise Error(f"unknown hash algorithm: {algorithm}")
    return implementation()


class Hashed(BaseModel, frozen=True):
    """
    Represents a hashed value.
    """

    algorithm: HashAlgorithm
    """
    The digest algorithm uses to compute the digest.
    """

    digest: bytes
    """
    The digest representing the hash value.
    """

    def _as_hashedrekord_algorithm(self) -> rekor_types.hashedrekord.Algorithm:
        """
        Returns an appropriate `hashedrekord.Algorithm` for this `Hashed`.
        """
        return rekor_types.hashedrekord.Algorithm(_hash_algorithm(self.algorithm).name)

    def _as_prehashed(self) -> Prehashed:
        """
        Returns an appropriate Cryptography `Prehashed` for this `Hashed`.
        """
        return Prehashed(_hash_algorithm(self.algorithm))

    def __str__(self) -> str:
        """
        Returns a str representation of this `Hashed`.
        """
        return f"{self.algorithm.value}:{self.digest.hex()}"
