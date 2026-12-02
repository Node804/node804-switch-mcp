"""JSON-RPC transport for FSOS ``service rpc-api``.

Protocol (FS S5850C/S5460C configuration guide §2.11, S5850 / S8050 RPC API
guides)::

    POST http(s)://<switch>:<port>/command-api      (HTTP Basic auth)
    {"jsonrpc": "2.0", "method": "executeCmds", "id": "<uuid>",
     "params": [{"format": "text"|"json", "version": 1, "cmds": ["show ...", ...]}]}

    -> {"jsonrpc": "2.0", "id": "...", "result": [
          {"sourceDetails": "<cli text>", "errorCode": -3002, "errorDesc": "...",
           "warnings": "...", ...formatted JSON when available...},
          ...one object per command...]}

Commands run in privileged EXEC mode (``#``). Default port 80, plain HTTP on
the S5850C (some FSOS builds also offer HTTPS). A bad username/password comes
back as HTTP 401. Switch-side setup::

    Switch(config)# username mcp password <pw> privilege 4
    Switch(config)# service rpc-api auth-mode basic
    Switch(config)# service rpc-api enable
"""

from __future__ import annotations

import uuid
from typing import Any, Final

import httpx
from node804_mcp_toolkit import TlsConfig

from .._redact import redact_exception
from .base import CommandResult, OutputFormat, Transport, TransportError

RPC_PATH: Final = "/command-api"

# Documented RPC-API error codes (S5850 RPC API guide §2.5-2.6).
RPC_ERROR_CODES: Final[dict[int, str]] = {
    -32700: "Parse error",
    -32600: "Invalid Request",
    -32601: "Method not found",
    -32602: "Invalid param",
    -32603: "Internal error",
    -1000: "General error",
    -2001: "Unsupported API version",
    -2002: "Must specify 'params' with 'cmds'",
    -2003: "Unsupported command response format",
    -3001: "Command execution timed out",
    -3002: "Unsupported command",
    -3003: "Unauthorized command",
    -3004: "Command does not match any command in current mode",
    -3005: "Can't convert output to JSON format",
    -3006: "Command list too short",
    -3007: "Command list too long",
}

# Keys the switch uses for its own envelope; everything else in a per-command
# result object is the "formatted JSON" payload when format=json.
_ENVELOPE_KEYS: Final = {"sourceDetails", "errorCode", "errorDesc", "warnings"}


class RpcTransport(Transport):
    """FSOS JSON-RPC ``executeCmds`` client (stateless; one POST per batch)."""

    name = "rpc"

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        *,
        port: int | None = None,
        scheme: str = "http",
        tls: TlsConfig | None = None,
        timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        scheme = scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError("scheme must be 'http' or 'https'")
        default_port = 443 if scheme == "https" else 80
        self.url = f"{scheme}://{host}:{port or default_port}{RPC_PATH}"
        verify: Any = True
        if scheme == "https" and tls is not None:
            verify = str(tls.ca_path) if tls.ca_bundle else tls.verify
        self._client = httpx.Client(
            auth=httpx.BasicAuth(username, password),
            timeout=timeout,
            verify=verify,
            transport=transport,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )

    def run(self, commands: list[str], *, fmt: OutputFormat = "text") -> list[CommandResult]:
        if not commands:
            return []
        body = {
            "jsonrpc": "2.0",
            "method": "executeCmds",
            "id": str(uuid.uuid4()),
            "params": [{"format": fmt, "version": 1, "cmds": list(commands)}],
        }
        try:
            resp = self._client.post(self.url, json=body)
        except httpx.ConnectError as err:
            raise TransportError(
                f"RPC API unreachable at {self.url}: {redact_exception(err)}",
                retryable_with_other_transport=True,
            ) from err
        except httpx.TimeoutException as err:
            raise TransportError(
                f"RPC API timed out at {self.url}", retryable_with_other_transport=True
            ) from err
        except httpx.HTTPError as err:
            raise TransportError(
                f"RPC API transport error: {redact_exception(err)}",
                retryable_with_other_transport=True,
            ) from err

        if resp.status_code == 401:
            raise TransportError(
                "RPC API rejected the credentials (HTTP 401). Check the username/password "
                "and that 'service rpc-api auth-mode basic' was applied (it needs a "
                "service restart or reboot to take effect)."
            )
        if resp.status_code == 404:
            raise TransportError(
                f"No RPC API at {self.url} (HTTP 404) — is 'service rpc-api enable' set?",
                retryable_with_other_transport=True,
            )
        if resp.status_code >= 400:
            raise TransportError(f"RPC API returned HTTP {resp.status_code}")

        try:
            payload = resp.json()
        except ValueError as err:
            raise TransportError("RPC API returned a non-JSON response") from err

        if not isinstance(payload, dict):
            raise TransportError("RPC API returned an unexpected JSON shape")
        if payload.get("error"):
            err_obj = payload["error"]
            if isinstance(err_obj, dict):
                code = err_obj.get("code")
                msg = err_obj.get("message") or RPC_ERROR_CODES.get(int(code or 0), "error")
                raise TransportError(f"RPC API error {code}: {msg}")
            raise TransportError(f"RPC API error: {err_obj}")

        results = payload.get("result")
        if not isinstance(results, list):
            raise TransportError("RPC API response has no 'result' list")
        return [
            _to_result(cmd, results[i] if i < len(results) else None, fmt)
            for i, cmd in enumerate(commands)
        ]

    def close(self) -> None:
        self._client.close()


def _to_result(command: str, raw: Any, fmt: OutputFormat) -> CommandResult:
    if raw is None:
        return CommandResult(command=command, error="No result returned for this command")
    if not isinstance(raw, dict):
        return CommandResult(command=command, output=str(raw))
    code = raw.get("errorCode")
    error: str | None = None
    code_int: int | None = None
    if code not in (None, 0, "0"):
        try:
            code_int = int(str(code))
        except (TypeError, ValueError):
            code_int = None
        error = str(raw.get("errorDesc") or RPC_ERROR_CODES.get(code_int or 0, f"error {code}"))
    data: Any = None
    if fmt == "json":
        extra = {k: v for k, v in raw.items() if k not in _ENVELOPE_KEYS}
        data = extra or None
    return CommandResult(
        command=command,
        output=str(raw.get("sourceDetails") or ""),
        data=data,
        error=error,
        error_code=code_int,
        warnings=raw.get("warnings") or None,
    )


__all__ = ["RPC_ERROR_CODES", "RPC_PATH", "RpcTransport"]
