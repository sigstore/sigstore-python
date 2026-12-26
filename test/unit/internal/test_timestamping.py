# Copyright 2022 The Sigstore Authors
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
import pretend
import pytest
import rfc3161_client
import urllib3

from sigstore._internal.timestamp import TimestampAuthorityClient, TimestampError


class TestTimestampAuthorityClient:
    def test_sign_request(self, asset, monkeypatch):
        ts_bytes = asset("tsa/issue1482-timestamp-with-no-cert").read_bytes()
        ts = rfc3161_client.decode_timestamp_response(ts_bytes)
        response = urllib3.HTTPResponse(body=ts_bytes, status=200)
        req = pretend.stub(
            as_bytes=lambda: b"req",
            nonce=ts.tst_info.nonce,
            message_imprint=pretend.stub(
                hash_algorithm=ts.tst_info.message_imprint.hash_algorithm,
                message=ts.tst_info.message_imprint.message,
            ),
        )
        monkeypatch.setattr(
            rfc3161_client.TimestampRequestBuilder, "build", lambda self: req
        )

        tsa = TimestampAuthorityClient("http://fake-url")
        request = pretend.call_recorder(lambda *a, **kw: response)
        monkeypatch.setattr(tsa._http, "request", request)

        result = tsa.request_timestamp(b"hello")
        assert request.calls == [pretend.call("POST", "http://fake-url", body=b"req")]
        assert result
        assert (
            result.tst_info.message_imprint.message
            == ts.tst_info.message_imprint.message
        )
        assert (
            result.tst_info.message_imprint.hash_algorithm.dotted_string
            == "2.16.840.1.101.3.4.2.1"
        )  # SHA256 OID

    def test_sign_request_invalid_url(self, monkeypatch):
        tsa = TimestampAuthorityClient("http://fake-url")
        monkeypatch.setattr(
            tsa._http,
            "request",
            pretend.raiser(urllib3.exceptions.HTTPError("connection failed")),
        )

        with pytest.raises(TimestampError, match="error while sending"):
            tsa.request_timestamp(b"hello")

    def test_sign_request_invalid_request(self, monkeypatch):
        tsa = TimestampAuthorityClient("http://fake-url")
        monkeypatch.setattr(
            tsa._http,
            "request",
            pretend.raiser(AssertionError("unexpected HTTP request")),
        )
        with pytest.raises(TimestampError, match="invalid request"):
            tsa.request_timestamp(b"")  # empty value here

    def test_http_error_response(self, monkeypatch):
        response = urllib3.HTTPResponse(body=b"", status=500)
        tsa = TimestampAuthorityClient("http://fake-url")
        monkeypatch.setattr(tsa._http, "request", lambda *a, **kw: response)

        with pytest.raises(
            TimestampError, match="error while sending the request to the TSA: HTTP 500"
        ):
            tsa.request_timestamp(b"hello")

    def test_invalid_response(self, monkeypatch):
        response = urllib3.HTTPResponse(body=b"invalid-response", status=200)
        tsa = TimestampAuthorityClient("http://fake-url")
        monkeypatch.setattr(tsa._http, "request", lambda *a, **kw: response)

        with pytest.raises(TimestampError, match="invalid response"):
            tsa.request_timestamp(b"hello")

    def test_non_granted_response(self, monkeypatch):
        # DER-encoded TimeStampResp with PKIStatus = 2 (REJECTION) and no TimeStampToken:
        rejection_der = bytes.fromhex("30053003020102")
        response = urllib3.HTTPResponse(body=rejection_der, status=200)
        tsa = TimestampAuthorityClient("http://fake-url")
        monkeypatch.setattr(tsa._http, "request", lambda *a, **kw: response)

        with pytest.raises(
            TimestampError, match="invalid response: PKIStatus is REJECTION"
        ):
            tsa.request_timestamp(b"hello")

    def test_nonce_mismatch(self, asset, monkeypatch):
        ts_bytes = asset("tsa/issue1482-timestamp-with-no-cert").read_bytes()
        response = urllib3.HTTPResponse(body=ts_bytes, status=200)
        tsa = TimestampAuthorityClient("http://fake-url")
        monkeypatch.setattr(tsa._http, "request", lambda *a, **kw: response)

        with pytest.raises(TimestampError, match="invalid response: nonce mismatch"):
            tsa.request_timestamp(b"hello")

    def test_message_imprint_mismatch(self, asset, monkeypatch):
        ts_bytes = asset("tsa/issue1482-timestamp-with-no-cert").read_bytes()
        ts = rfc3161_client.decode_timestamp_response(ts_bytes)
        response = urllib3.HTTPResponse(body=ts_bytes, status=200)
        req = pretend.stub(
            as_bytes=lambda: b"req",
            nonce=ts.tst_info.nonce,
            message_imprint=pretend.stub(
                hash_algorithm=ts.tst_info.message_imprint.hash_algorithm,
                message=b"wrong-digest",
            ),
        )
        monkeypatch.setattr(
            rfc3161_client.TimestampRequestBuilder, "build", lambda self: req
        )

        tsa = TimestampAuthorityClient("http://fake-url")
        monkeypatch.setattr(tsa._http, "request", lambda *a, **kw: response)

        with pytest.raises(
            TimestampError, match="invalid response: message imprint mismatch"
        ):
            tsa.request_timestamp(b"hello")
