"""Secret redaction for switch configuration and CLI output (all vendors).

Applied by every driver's running-config parser **and** to every
``run_show_command`` result, so a config shown through the escape hatch is
redacted the same way as one shown through ``get_running_config``.

Covers the forms seen across FSOS, ArubaOS-Switch, AOS-CX and Cisco-like CLIs:

* ``password``/``secret``/``key``/``passphrase``/``pre-shared-key``/... followed by an
  optional type token (``7``, ``8``, ``sha1``, ``ciphertext``, ``plaintext`` ...)
  and the value
* ArubaOS-Switch ``password manager|operator [user-name X] <alg> <hash>``
* SNMP communities and SNMPv3 ``auth``/``priv`` (and ``auth-pass``/``priv-pass``)
  values
* AOS-CX ``ciphertext``/``plaintext`` blobs anywhere

Redaction errs on the side of hiding. One exception keeps show-command tables
readable: a bare ``key`` followed by a short number (LACP keys, key-chain IDs)
is left alone; ``password``/``secret`` values are always hidden.
"""

from __future__ import annotations

import re
from typing import Final

MASK: Final = "<redacted>"
_SP: Final = r"[ \t]+"  # never let a match run across a line break
# A value is never a separator (":" in "Admin Key : 0"), the next keyword of an
# SNMPv3 line ("auth sha auth-pass ciphertext X"), or an algorithm name.
_VALUE: Final = r'(?![:|=]|(?:auth|priv)-pass|(?:sha\d*|md5|aes\d*|3?des|hmac-\S+)\b)("[^"]*"|\S+)'
_TYPE: Final = (
    r"(?:(?:\d{1,2}|sha\d*|md5|des|3des|aes\d*|hmac-sha\d*|ciphertext|plaintext|encrypted|hashed)"
    + _SP
    + r")?"
)

_RULES: Final[tuple[re.Pattern[str], ...]] = (
    # ArubaOS-Switch: password manager user-name admin sha1 <hash>
    re.compile(
        rf"(?im)^([ \t]*password{_SP}(?:manager|operator|port-access)\b"
        rf"(?:{_SP}user-name{_SP}\S+)?{_SP}(?:(?:sha1|sha256|plaintext){_SP})?)(\S+)"
    ),
    # '<something>-key <id> <alg> [type] <value>': NTP / OSPF / routing auth keys
    # (ntp authentication-key 1 md5 X, ip ospf message-digest-key 1 md5 X).
    re.compile(
        rf"(?i)(\b[\w-]*-key{_SP}\d+{_SP}(?:md5|sha\d*|hmac-sha\d*|cmac-aes){_SP}{_TYPE}){_VALUE}"
    ),
    # ArubaOS-Switch NTP: key-value [plaintext|encrypted] <value>
    re.compile(rf"(?i)(\bkey-value{_SP}{_TYPE}){_VALUE}"),
    # SNMPv3: auth sha "<pw>" priv aes "<pw>" / auth-pass ciphertext X / priv-pass ...
    re.compile(rf"(?i)(\b(?:auth|priv)(?:-pass(?:word)?)?{_SP}{_TYPE}{_TYPE}){_VALUE}"),
    # SNMP communities
    re.compile(rf"(?i)(\bcommunity{_SP}){_VALUE}"),
    # AOS-CX blobs
    re.compile(rf"(?i)(\b(?:ciphertext|plaintext){_SP})(\S+)"),
    # password / secret / passphrase / psk ... always hidden
    re.compile(
        rf"(?i)(\b(?:enable{_SP})?(?:password|secret|passphrase|pre-shared-key|psk|"
        rf"auth-key|md5-key|key-string|tacacs-key|radius-key){_SP}"
        rf"(?!(?:manager|operator|port-access)\b){_TYPE}){_VALUE}"
    ),
)
# Bare 'key <value>' (not part of a hyphenated keyword): hidden unless the value
# is a short bare number with no type token (LACP keys, key-chain ids).
_KEY_RULE: Final = re.compile(rf"(?i)((?<![\w-])key{_SP}{_TYPE}){_VALUE}")


def _mask_key(m: re.Match[str]) -> str:
    value = m.group(2)
    typed = m.group(1).strip().lower() != "key"
    if value.isdigit() and len(value) <= 5 and not typed:
        return m.group(0)
    return f"{m.group(1)}{MASK}"


def redact_config(text: str) -> str:
    """Mask secret values in configuration / CLI text. Idempotent."""
    if not text:
        return text
    for rule in _RULES:
        text = rule.sub(lambda m: f"{m.group(1)}{MASK}" if m.group(2) != MASK else m.group(0), text)
    return _KEY_RULE.sub(lambda m: m.group(0) if m.group(2) == MASK else _mask_key(m), text)


__all__ = ["MASK", "redact_config"]
