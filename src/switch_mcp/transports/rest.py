"""AOS-CX REST transport (``/rest/v10.xx``), read-only.

Command strings are REST reads, ``"GET /system/interfaces?depth=2"``, relative to
the API version prefix. Anything else (a CLI ``show ...``) is handed to the
optional CLI fallback transport (SSH), so one batch can mix both and results
come back in the original order.

Per batch: discover the version prefix (cached), log in (session cookie), GET
each path, and **always** log out. AOS-CX caps concurrent REST sessions; a
leaked session counts against that cap until it times out.

TLS: AOS-CX ships a self-signed certificate (``CN=switch``), so CA validation
can't succeed. Unless ``SWITCH_TLS_CA`` is set, the switch's own certificate
is pinned on first use and trusted as the only anchor for that host: a changed
certificate fails the TLS handshake *before* credentials are sent.
``SWITCH_TLS_PIN_POLICY``: ``tofu`` (default), ``strict`` (pin must already
exist), ``insecure`` (no verification; lab only).
"""

from __future__ import annotations

import hashlib
import json
import os
import ssl
import sys
from pathlib import Path
from typing import Any, Final

import httpx
from node804_mcp_toolkit import TlsConfig

from .._redact import redact_exception
from .base import CommandResult, OutputFormat, Transport, TransportError

PREFERRED_API: Final = ("v10.08", "v10.04")
"""Pinned schema versions, in order: every CX switch seen supports both, so one
parser set covers the fleet. The switch's 'latest' is used only if neither exists."""
PIN_POLICIES: Final = ("tofu", "strict", "insecure")


def default_pin_dir() -> Path:
    raw = os.environ.get("SWITCH_TLS_PIN_DIR", "").strip()
    return Path(raw) if raw else Path.home() / ".config" / "switch-mcp" / "tls_pins"


def is_rest_command(command: str) -> bool:
    return command.startswith("GET /")


class CertPinStore:
    """One PEM per host: the certificate trusted for that host."""

    def __init__(self, directory: Path | None = None) -> None:
        self.dir = directory or default_pin_dir()

    def _path(self, host: str, port: int) -> Path:
        safe = "".join(c if c.isalnum() or c in ".-" else "_" for c in host)
        return self.dir / f"{safe}_{port}.pem"

    def get(self, host: str, port: int) -> str | None:
        try:
            return self._path(host, port).read_text(encoding="ascii")
        except OSError:
            return None

    def put(self, host: str, port: int, pem: str) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        self._path(host, port).write_text(pem, encoding="ascii")

    @staticmethod
    def fingerprint(pem: str) -> str:
        der = ssl.PEM_cert_to_DER_cert(pem)
        return hashlib.sha256(der).hexdigest()


def pinned_context(pem: str) -> ssl.SSLContext:
    """Trust exactly this (self-signed) certificate; hostname is not checked
    because AOS-CX certs all say CN=switch."""
    ctx = ssl.create_default_context(cadata=pem)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return ctx


class RestTransport(Transport):
    """AOS-CX REST reads, with CLI commands delegated to ``cli`` (SSH)."""

    name = "rest"

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        *,
        port: int = 443,
        tls: TlsConfig | None = None,
        timeout: float = 30.0,
        cli: Transport | None = None,
        pin_policy: str | None = None,
        pin_store: CertPinStore | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.host, self.port = host, port
        self.base = f"https://{host}:{port}"
        self._username, self._password = username, password
        self._timeout = timeout
        self._tls = tls
        self.cli = cli
        policy = (pin_policy or os.environ.get("SWITCH_TLS_PIN_POLICY", "tofu")).lower()
        if policy not in PIN_POLICIES:
            print(
                f"[switch-mcp] WARNING: unknown SWITCH_TLS_PIN_POLICY '{policy}', using 'tofu'",
                file=sys.stderr,
            )
            policy = "tofu"
        self.pin_policy = policy
        self.pins = pin_store or CertPinStore()
        self._mock = transport  # tests: bypasses TLS entirely
        self._prefix: str | None = None

    # -- TLS ---------------------------------------------------------------------

    def _verify(self) -> Any:
        if self._mock is not None:
            return True
        if self._tls is not None and self._tls.ca_bundle:
            return str(self._tls.ca_path)  # operator-supplied CA wins
        if self.pin_policy == "insecure":
            print(
                f"[switch-mcp] WARNING: TLS verification disabled for {self.host} "
                "(SWITCH_TLS_PIN_POLICY=insecure)",
                file=sys.stderr,
            )
            return False
        pem = self.pins.get(self.host, self.port)
        if pem is None:
            if self.pin_policy == "strict":
                raise TransportError(
                    f"No pinned TLS certificate for {self.host} and SWITCH_TLS_PIN_POLICY=strict. "
                    "Run 'node804-switch-setup test <name>' with policy 'tofu' once to pin it."
                )
            try:
                pem = ssl.get_server_certificate((self.host, self.port), timeout=self._timeout)
            except (OSError, ssl.SSLError) as err:
                raise TransportError(
                    f"REST API unreachable at {self.base}: {redact_exception(err)}",
                    retryable_with_other_transport=True,
                ) from err
            self.pins.put(self.host, self.port, pem)
            print(
                f"[switch-mcp] Pinned TLS certificate for {self.host} "
                f"(sha256 {CertPinStore.fingerprint(pem)[:16]}...)",
                file=sys.stderr,
            )
        return pinned_context(pem)

    def _client(self) -> httpx.Client:
        return httpx.Client(
            base_url=self.base,
            timeout=self._timeout,
            verify=self._verify(),
            transport=self._mock,
            headers={"Accept": "application/json"},
        )

    # -- protocol ------------------------------------------------------------------

    def _discover_prefix(self, client: httpx.Client) -> str:
        if self._prefix:
            return self._prefix
        resp = self._get(client, "/rest")
        if resp.status_code == 404:
            raise TransportError(
                f"No REST API at {self.base}/rest (HTTP 404). Enable it with "
                "'https-server vrf <vrf>' on the switch.",
                retryable_with_other_transport=True,
            )
        try:
            versions = resp.json()
        except ValueError as err:
            raise TransportError("REST /rest returned non-JSON") from err
        for ver in PREFERRED_API:
            entry = versions.get(ver) if isinstance(versions, dict) else None
            if isinstance(entry, dict) and entry.get("prefix"):
                self._prefix = str(entry["prefix"])
                return self._prefix
        latest = versions.get("latest") if isinstance(versions, dict) else None
        if isinstance(latest, dict) and latest.get("prefix"):
            self._prefix = str(latest["prefix"])
            return self._prefix
        raise TransportError("REST /rest lists no usable API version")

    def _get(self, client: httpx.Client, path: str) -> httpx.Response:
        try:
            return client.get(path)
        except httpx.ConnectError as err:
            msg = redact_exception(err)
            if "CERTIFICATE_VERIFY_FAILED" in msg:
                raise TransportError(
                    f"TLS certificate for {self.host} does NOT match the pinned one — "
                    f"refusing to connect. If the switch was replaced or its certificate "
                    f"regenerated, delete {self.pins._path(self.host, self.port)} and re-test."
                ) from err
            raise TransportError(
                f"REST API unreachable at {self.base}: {msg}",
                retryable_with_other_transport=True,
            ) from err
        except httpx.TimeoutException as err:
            raise TransportError(
                f"REST API timed out at {self.base}", retryable_with_other_transport=True
            ) from err
        except httpx.HTTPError as err:
            raise TransportError(f"REST transport error: {redact_exception(err)}") from err

    def _login(self, client: httpx.Client, prefix: str) -> None:
        try:
            resp = client.post(
                f"{prefix}/login",
                data={"username": self._username, "password": self._password},
            )
        except httpx.HTTPError as err:
            raise TransportError(f"REST login failed: {redact_exception(err)}") from err
        if resp.status_code == 401:
            raise TransportError(f"REST API rejected the credentials for {self.host} (HTTP 401)")
        if resp.status_code in (429, 503) or (
            resp.status_code >= 400 and "session" in resp.text.lower()
        ):
            raise TransportError(
                f"REST login refused by {self.host} (HTTP {resp.status_code}): the switch's "
                "REST session limit may be reached; sessions expire after their idle timeout."
            )
        if resp.status_code >= 400:
            raise TransportError(f"REST login returned HTTP {resp.status_code}")

    def _logout(self, client: httpx.Client, prefix: str) -> None:
        try:
            client.post(f"{prefix}/logout")
        except httpx.HTTPError as err:
            print(
                f"[switch-mcp] WARNING: REST logout from {self.host} failed "
                f"({redact_exception(err)}); the session will expire on its own.",
                file=sys.stderr,
            )

    def _rest_batch(self, commands: list[str]) -> list[CommandResult]:
        with self._client() as client:
            prefix = self._discover_prefix(client)
            self._login(client, prefix)
            try:
                return [self._one(client, prefix, cmd) for cmd in commands]
            finally:
                self._logout(client, prefix)

    def _one(self, client: httpx.Client, prefix: str, command: str) -> CommandResult:
        path = command[len("GET ") :].strip()
        resp = self._get(client, f"{prefix}{path}")
        if resp.status_code == 404:
            return CommandResult(command=command, error="Not found (HTTP 404)", error_code=404)
        if resp.status_code >= 400:
            return CommandResult(
                command=command, error=f"HTTP {resp.status_code}", error_code=resp.status_code
            )
        try:
            data = resp.json()
        except ValueError:
            return CommandResult(command=command, output=resp.text, error="non-JSON response")
        return CommandResult(command=command, output=json.dumps(data), data=data)

    def run(self, commands: list[str], *, fmt: OutputFormat = "text") -> list[CommandResult]:
        if not commands:
            return []
        rest_idx = [i for i, c in enumerate(commands) if is_rest_command(c)]
        cli_idx = [i for i, c in enumerate(commands) if not is_rest_command(c)]
        out: list[CommandResult | None] = [None] * len(commands)
        if rest_idx:
            results = self._rest_batch([commands[i] for i in rest_idx])
            for i, res in zip(rest_idx, results, strict=True):
                out[i] = res
        if cli_idx:
            if self.cli is None:
                raise TransportError(
                    "CLI commands need the SSH transport, which is not configured for this switch."
                )
            results = self.cli.run([commands[i] for i in cli_idx], fmt=fmt)
            for i, res in zip(cli_idx, results, strict=True):
                out[i] = res
        return [r for r in out if r is not None]

    def close(self) -> None:
        if self.cli is not None:
            self.cli.close()


__all__ = [
    "PIN_POLICIES",
    "PREFERRED_API",
    "CertPinStore",
    "RestTransport",
    "default_pin_dir",
    "is_rest_command",
    "pinned_context",
]
