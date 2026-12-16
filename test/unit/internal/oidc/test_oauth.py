# Copyright 2026 The Sigstore Authors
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

from types import SimpleNamespace
from typing import cast

from sigstore._internal.oidc.oauth import _OAuthFlow
from sigstore.oidc import Issuer


def test_oauth_flow_closes_redirect_server_socket() -> None:
    issuer = cast(
        Issuer,
        SimpleNamespace(
            oidc_config=SimpleNamespace(
                authorization_endpoint="http://localhost/auth",
                token_endpoint="http://localhost/token",
            )
        ),
    )

    with _OAuthFlow("sigstore", "", issuer) as server:
        assert server.socket.fileno() != -1

    # shutdown() stops serve_forever(), but only server_close() releases
    # the listening socket; without it, Python emits a ResourceWarning
    # for the unclosed socket when it is garbage collected.
    assert server.socket.fileno() == -1
