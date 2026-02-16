"""Tests for certguard CLI."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from typer.testing import CliRunner

from certguard.cli import app
from certguard.core import CertInfo, CertResult

runner = CliRunner()

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_NOW = datetime.now(tz=UTC)


def _ok_result(host: str = "example.com", port: int = 443) -> CertResult:
    return CertResult(
        host=host,
        port=port,
        cert_info=CertInfo(
            subject=host,
            issuer="Let's Encrypt Authority X3",
            not_before=_NOW - timedelta(days=30),
            not_after=_NOW + timedelta(days=60),
            serial_number="ABC123",
            days_remaining=60,
            is_expired=False,
        ),
        error=None,
        ok=True,
    )


def _error_result(host: str = "bad.com", port: int = 443) -> CertResult:
    return CertResult(
        host=host,
        port=port,
        cert_info=None,
        error="Connection refused",
        ok=False,
    )


def _expiring_result(host: str = "expiring.com", port: int = 443) -> CertResult:
    return CertResult(
        host=host,
        port=port,
        cert_info=CertInfo(
            subject=host,
            issuer="Let's Encrypt Authority X3",
            not_before=_NOW - timedelta(days=80),
            not_after=_NOW + timedelta(days=10),
            serial_number="DEF456",
            days_remaining=10,
            is_expired=False,
        ),
        error=None,
        ok=True,
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestCheckCommand:
    def test_single_host(self):
        with patch(
            "certguard.cli.check_certificates",
            return_value=[_ok_result()],
        ):
            result = runner.invoke(app, ["check", "example.com"])
            assert result.exit_code == 0
            output = _strip_ansi(result.output)
            assert "example.com" in output
            assert "OK" in output

    def test_multiple_hosts(self):
        with patch(
            "certguard.cli.check_certificates",
            return_value=[_ok_result("example.com"), _ok_result("google.com")],
        ):
            result = runner.invoke(app, ["check", "example.com", "google.com"])
            assert result.exit_code == 0
            output = _strip_ansi(result.output)
            assert "example.com" in output
            assert "google.com" in output

    def test_json_output(self):
        with patch(
            "certguard.cli.check_certificates",
            return_value=[_ok_result()],
        ):
            result = runner.invoke(app, ["check", "example.com", "--json"])
            assert result.exit_code == 0
            output = _strip_ansi(result.output)
            assert '"host": "example.com"' in output
            assert '"ok": true' in output

    def test_file_input(self, tmp_path):
        hosts_file = tmp_path / "hosts.txt"
        hosts_file.write_text("example.com\ngoogle.com\n# comment\n\n")
        with patch(
            "certguard.cli.check_certificates",
            return_value=[_ok_result("example.com"), _ok_result("google.com")],
        ):
            result = runner.invoke(app, ["check", "--file", str(hosts_file)])
            assert result.exit_code == 0

    def test_file_not_found(self, tmp_path):
        result = runner.invoke(app, ["check", "--file", str(tmp_path / "nope.txt")])
        assert result.exit_code == 1
        assert "not found" in _strip_ansi(result.output)

    def test_no_hosts(self):
        result = runner.invoke(app, ["check"])
        assert result.exit_code == 1
        assert "No hosts" in _strip_ansi(result.output)

    def test_error_result_exits_one(self):
        with patch(
            "certguard.cli.check_certificates",
            return_value=[_error_result()],
        ):
            result = runner.invoke(app, ["check", "bad.com"])
            assert result.exit_code == 1
            output = _strip_ansi(result.output)
            assert "ERROR" in output

    def test_expiring_cert_exits_one(self):
        with patch(
            "certguard.cli.check_certificates",
            return_value=[_expiring_result()],
        ):
            result = runner.invoke(app, ["check", "expiring.com", "--warn-days", "30"])
            assert result.exit_code == 1
            output = _strip_ansi(result.output)
            assert "EXPIRING" in output

    def test_version_flag(self):
        result = runner.invoke(app, ["--version"])
        assert result.exit_code == 0
        assert "0.1.0" in _strip_ansi(result.output)

    def test_hosts_combined_with_file(self, tmp_path):
        hosts_file = tmp_path / "hosts.txt"
        hosts_file.write_text("google.com\n")
        with patch(
            "certguard.cli.check_certificates",
            return_value=[_ok_result("example.com"), _ok_result("google.com")],
        ):
            result = runner.invoke(
                app,
                ["check", "example.com", "--file", str(hosts_file)],
            )
            assert result.exit_code == 0
