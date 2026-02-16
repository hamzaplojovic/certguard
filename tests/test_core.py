"""Tests for certguard core logic."""

from __future__ import annotations

import socket
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest

from certguard.core import (
    CertResult,
    check_certificates,
    get_certificate,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

MOCK_CERT = {
    "subject": ((("commonName", "example.com"),),),
    "issuer": ((("commonName", "Let's Encrypt Authority X3"),),),
    "notBefore": "Jan  1 00:00:00 2025 GMT",
    "notAfter": (datetime.now(tz=UTC) + timedelta(days=90)).strftime(
        "%b %d %H:%M:%S %Y GMT"
    ),
    "serialNumber": "ABC123",
}

EXPIRED_CERT = {
    **MOCK_CERT,
    "notAfter": "Jan  1 00:00:00 2020 GMT",
}


@pytest.fixture
def mock_ssl_socket():
    """Patch ssl and socket to return a mock certificate."""
    mock_ssock = MagicMock()
    mock_ssock.getpeercert.return_value = MOCK_CERT
    mock_ssock.__enter__ = MagicMock(return_value=mock_ssock)
    mock_ssock.__exit__ = MagicMock(return_value=False)

    mock_sock = MagicMock()
    mock_sock.__enter__ = MagicMock(return_value=mock_sock)
    mock_sock.__exit__ = MagicMock(return_value=False)

    mock_ctx = MagicMock()
    mock_ctx.wrap_socket.return_value = mock_ssock

    with (
        patch("certguard.core.socket.create_connection", return_value=mock_sock),
        patch("certguard.core.ssl.create_default_context", return_value=mock_ctx),
    ):
        yield mock_ssock


@pytest.fixture
def mock_expired_ssl():
    """Patch ssl and socket to return an expired certificate."""
    mock_ssock = MagicMock()
    mock_ssock.getpeercert.return_value = EXPIRED_CERT
    mock_ssock.__enter__ = MagicMock(return_value=mock_ssock)
    mock_ssock.__exit__ = MagicMock(return_value=False)

    mock_sock = MagicMock()
    mock_sock.__enter__ = MagicMock(return_value=mock_sock)
    mock_sock.__exit__ = MagicMock(return_value=False)

    mock_ctx = MagicMock()
    mock_ctx.wrap_socket.return_value = mock_ssock

    with (
        patch("certguard.core.socket.create_connection", return_value=mock_sock),
        patch("certguard.core.ssl.create_default_context", return_value=mock_ctx),
    ):
        yield mock_ssock


# ---------------------------------------------------------------------------
# get_certificate
# ---------------------------------------------------------------------------


class TestGetCertificate:
    def test_returns_cert_info(self, mock_ssl_socket):  # noqa: ARG002
        info = get_certificate("example.com")
        assert info.subject == "example.com"
        assert info.issuer == "Let's Encrypt Authority X3"
        assert info.serial_number == "ABC123"
        assert info.days_remaining > 0
        assert info.is_expired is False

    def test_custom_port(self, mock_ssl_socket):  # noqa: ARG002
        info = get_certificate("example.com", port=8443)
        assert info.subject == "example.com"

    def test_expired_certificate(self, mock_expired_ssl):  # noqa: ARG002
        info = get_certificate("example.com")
        assert info.is_expired is True
        assert info.days_remaining < 0

    def test_connection_timeout(self):
        with (
            patch(
                "certguard.core.socket.create_connection",
                side_effect=TimeoutError("timed out"),
            ),
            pytest.raises(TimeoutError),
        ):
            get_certificate("example.com", timeout=1.0)

    def test_dns_failure(self):
        with (
            patch(
                "certguard.core.socket.create_connection",
                side_effect=socket.gaierror("Name or service not known"),
            ),
            pytest.raises(socket.gaierror),
        ):
            get_certificate("nonexistent.invalid")

    def test_connection_refused(self):
        with (
            patch(
                "certguard.core.socket.create_connection",
                side_effect=ConnectionRefusedError("Connection refused"),
            ),
            pytest.raises(ConnectionRefusedError),
        ):
            get_certificate("example.com", port=12345)


# ---------------------------------------------------------------------------
# check_certificates
# ---------------------------------------------------------------------------


class TestCheckCertificates:
    def test_batch_check(self, mock_ssl_socket):  # noqa: ARG002
        results = check_certificates(["example.com", "google.com"])
        assert len(results) == 2
        assert all(r.ok for r in results)
        assert results[0].host == "example.com"
        assert results[1].host == "google.com"

    def test_custom_port_in_host(self, mock_ssl_socket):  # noqa: ARG002
        results = check_certificates(["example.com:8443"])
        assert len(results) == 1
        assert results[0].port == 8443

    def test_error_handling(self):
        with patch(
            "certguard.core.socket.create_connection",
            side_effect=ConnectionRefusedError("Connection refused"),
        ):
            results = check_certificates(["example.com"])
            assert len(results) == 1
            assert results[0].ok is False
            assert results[0].error is not None
            assert results[0].cert_info is None

    def test_mixed_results(self):
        """One host succeeds, one fails."""
        call_count = 0

        mock_ssock = MagicMock()
        mock_ssock.getpeercert.return_value = MOCK_CERT
        mock_ssock.__enter__ = MagicMock(return_value=mock_ssock)
        mock_ssock.__exit__ = MagicMock(return_value=False)

        mock_sock = MagicMock()
        mock_sock.__enter__ = MagicMock(return_value=mock_sock)
        mock_sock.__exit__ = MagicMock(return_value=False)

        mock_ctx = MagicMock()
        mock_ctx.wrap_socket.return_value = mock_ssock

        def side_effect(*args, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count == 2:
                raise ConnectionRefusedError("Connection refused")
            return mock_sock

        with (
            patch(
                "certguard.core.socket.create_connection",
                side_effect=side_effect,
            ),
            patch(
                "certguard.core.ssl.create_default_context",
                return_value=mock_ctx,
            ),
        ):
            results = check_certificates(["good.com", "bad.com"])
            assert results[0].ok is True
            assert results[1].ok is False

    def test_expired_in_batch(self, mock_expired_ssl):  # noqa: ARG002
        results = check_certificates(["expired.com"])
        assert len(results) == 1
        assert results[0].ok is False
        assert results[0].cert_info is not None
        assert results[0].cert_info.is_expired is True


# ---------------------------------------------------------------------------
# CertResult serialization
# ---------------------------------------------------------------------------


class TestCertResult:
    def test_to_dict_with_cert(self, mock_ssl_socket):  # noqa: ARG002
        results = check_certificates(["example.com"])
        data = results[0].to_dict()
        assert data["host"] == "example.com"
        assert data["port"] == 443
        assert data["ok"] is True
        assert data["error"] is None
        assert "cert" in data
        assert data["cert"]["subject"] == "example.com"

    def test_to_dict_with_error(self):
        result = CertResult(
            host="bad.com",
            port=443,
            cert_info=None,
            error="Connection refused",
            ok=False,
        )
        data = result.to_dict()
        assert data["ok"] is False
        assert data["error"] == "Connection refused"
        assert "cert" not in data

    def test_to_json(self, mock_ssl_socket):  # noqa: ARG002
        results = check_certificates(["example.com"])
        json_str = results[0].to_json()
        assert '"host": "example.com"' in json_str
        assert '"ok": true' in json_str
