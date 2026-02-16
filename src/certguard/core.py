"""Core SSL certificate checking logic. No CLI dependencies."""

from __future__ import annotations

import json
import socket
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime


@dataclass
class CertInfo:
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    serial_number: str
    days_remaining: int
    is_expired: bool


@dataclass
class CertResult:
    host: str
    port: int
    cert_info: CertInfo | None
    error: str | None
    ok: bool

    def to_dict(self) -> dict:
        result: dict = {
            "host": self.host,
            "port": self.port,
            "ok": self.ok,
            "error": self.error,
        }
        if self.cert_info is not None:
            result["cert"] = {
                "subject": self.cert_info.subject,
                "issuer": self.cert_info.issuer,
                "not_before": self.cert_info.not_before.isoformat(),
                "not_after": self.cert_info.not_after.isoformat(),
                "serial_number": self.cert_info.serial_number,
                "days_remaining": self.cert_info.days_remaining,
                "is_expired": self.cert_info.is_expired,
            }
        return result

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)


def _parse_cert_name(name_tuples: tuple) -> str:
    """Extract the common name from a certificate subject/issuer tuple."""
    for rdn in name_tuples:
        for attr_type, attr_value in rdn:
            if attr_type == "commonName":
                return attr_value
    return ""


def get_certificate(
    host: str,
    port: int = 443,
    timeout: float = 10.0,
) -> CertInfo:
    """Connect to a host and retrieve its SSL certificate info.

    Raises:
        TimeoutError: If connection times out.
        socket.gaierror: If DNS resolution fails.
        ConnectionRefusedError: If the connection is refused.
        ssl.SSLError: If there's an SSL handshake error.
    """
    context = ssl.create_default_context()

    with (
        socket.create_connection((host, port), timeout=timeout) as sock,
        context.wrap_socket(sock, server_hostname=host) as ssock,
    ):
        cert = ssock.getpeercert()

    if cert is None:
        msg = f"No certificate returned by {host}:{port}"
        raise ssl.SSLError(msg)

    subject = _parse_cert_name(cert.get("subject", ()))
    issuer = _parse_cert_name(cert.get("issuer", ()))

    not_before = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=UTC
    )
    not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=UTC
    )

    now = datetime.now(tz=UTC)
    delta = not_after - now
    days_remaining = delta.days
    is_expired = days_remaining < 0

    serial_number = cert.get("serialNumber", "")

    return CertInfo(
        subject=subject,
        issuer=issuer,
        not_before=not_before,
        not_after=not_after,
        serial_number=serial_number,
        days_remaining=days_remaining,
        is_expired=is_expired,
    )


def check_certificates(
    hosts: list[str],
    port: int = 443,
    timeout: float = 10.0,
) -> list[CertResult]:
    """Check SSL certificates for a list of hosts.

    Each host can optionally include a port as host:port.
    """
    results: list[CertResult] = []

    for host_entry in hosts:
        host, entry_port = _parse_host_port(host_entry, default_port=port)

        try:
            cert_info = get_certificate(host, port=entry_port, timeout=timeout)
            results.append(
                CertResult(
                    host=host,
                    port=entry_port,
                    cert_info=cert_info,
                    error=None,
                    ok=not cert_info.is_expired,
                )
            )
        except (
            TimeoutError,
            socket.gaierror,
            ConnectionRefusedError,
            ssl.SSLError,
            OSError,
        ) as exc:
            results.append(
                CertResult(
                    host=host,
                    port=entry_port,
                    cert_info=None,
                    error=str(exc),
                    ok=False,
                )
            )

    return results


def _parse_host_port(
    host_entry: str,
    default_port: int = 443,
) -> tuple[str, int]:
    """Parse a host:port string, returning (host, port)."""
    if ":" in host_entry:
        parts = host_entry.rsplit(":", 1)
        try:
            return parts[0], int(parts[1])
        except ValueError:
            return host_entry, default_port
    return host_entry, default_port
