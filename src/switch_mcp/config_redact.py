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
* Comware / Huawei ``cipher``/``irreversible-cipher``/``simple``/``hash`` values,
  FortiOS ``ENC`` values (``set password ENC ...``, ``set psksecret ENC ...``)
* RouterOS ``name=value`` secrets (``password=``, ``secret=``, ``*-key=``)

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
# The token after a secret keyword is always masked, even when it is followed by
# ':' or '='. In "Community Name : public" that also masks the label word "Name"
# (the label rule masks "public"); skipping such tokens instead would let
# "community public : ro" leak "public". Cosmetic loss beats a leak.
_VALUE: Final = (
    r"(?![:|=]|(?:auth|priv)-pass|(?:sha\d*|md5|aes\d*|3?des|hmac-\S+)\b)"
    r'("[^"]*"|\S+)'
)
_TYPE: Final = (
    r"(?:(?:\d{1,2}|sha\d*|md5|des|3des|aes\d*|hmac-sha\d*|ciphertext|plaintext|encrypted|hashed|"
    r"irreversible-cipher|cipher|simple|hash|enc)" + _SP + r")?"
)

_RULES: Final[tuple[re.Pattern[str], ...]] = (
    # ArubaOS-Switch: password manager user-name admin sha1 <hash> (anywhere on a line,
    # e.g. inside other show output, not only at its start).
    re.compile(
        rf"(?i)((?<![\w-])password{_SP}(?:manager|operator|port-access)\b"
        rf"(?:{_SP}user-name{_SP}\S+)?+{_SP}(?:(?:sha1|sha256|plaintext){_SP})?+)"
        rf"(?!{MASK})(\S+)"
    ),
    # 'label : value' / 'label = value' where the label names a secret (show output,
    # e.g. "Community Name : public", "Auth Password = x"). Everything after the
    # separator to end of line is hidden.
    re.compile(
        r"(?im)^([ \t]*[\w ()/.-]*?\b(?:community|password|passphrase|secret|"
        r"pre-shared[ -]key|psk|auth(?:entication)?[ -]key|priv(?:acy)?[ -]key|key[ -]string)"
        r"\b[\w ()/.-]*?[ \t]*[:=][ \t]*)(?!<redacted>)(\S.*?)[ \t]*$"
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
    # SNMP communities (Comware / Huawei: community read|write [simple|cipher] <value>)
    re.compile(
        rf"(?i)(\bcommunity{_SP}(?:(?:read|write|notify){_SP})?(?:(?:simple|cipher){_SP})?)"
        + _VALUE
    ),
    # AOS-CX blobs; Comware / Huawei cipher text; FortiOS 'ENC <value>'
    re.compile(rf"(?i)(\b(?:ciphertext|plaintext|irreversible-cipher|cipher){_SP})(\S+)"),
    re.compile(rf"(\bENC{_SP})(\S+)"),
    # RouterOS name=value secrets (/export, print detail)
    re.compile(
        r"(?i)((?<![\w-])[\w-]*(?:password|passwd|secret|passphrase|psk|-key)=)"
        r'("[^"]*"|\S+)'
    ),
    # password / secret / passphrase / psk ... always hidden
    re.compile(
        rf"(?i)(\b(?:enable{_SP})?(?:password|passwd|secret|psksecret|passphrase|pre-shared-key|"
        rf"psk|auth-key|authentication-key|md5-key|key-string|tacacs-key|radius-key){_SP}"
        rf"(?!(?:manager|operator|port-access)\b){_TYPE}){_VALUE}"
    ),
)
# Bare 'key <value>' (not part of a hyphenated keyword): hidden by default. The only
# exception is a short bare number in a known ID context: a key-chain entry alone on
# its line ("key 1") or a LACP key ("lacp key 10", "admin key 0"). A numeric RADIUS /
# TACACS key ("radius-server host x key 1234") is still masked.
_KEY_RULE: Final = re.compile(rf"(?i)((?<![\w-])key{_SP}{_TYPE}){_VALUE}")
_ID_CONTEXT: Final = frozenset({"lacp", "admin", "oper", "actor", "partner", "port"})


def _mask_key(m: re.Match[str]) -> str:
    value = m.group(2)
    typed = m.group(1).strip().lower() != "key"
    if value.isdigit() and len(value) <= 5 and not typed:
        line_start = m.string.rfind("\n", 0, m.start()) + 1
        line_end = m.string.find("\n", m.end())
        before = m.string[line_start : m.start()].split()
        rest = m.string[m.end() : None if line_end < 0 else line_end].strip()
        alone = not before and not rest  # "key 1" in a key chain
        if alone or (before and before[-1].lower() in _ID_CONTEXT):
            return m.group(0)
    return f"{m.group(1)}{MASK}"


# PEM private keys (FortiOS 'set private-key', RouterOS exports, ...). Multi-line, so
# no line rule holds them: the whole block goes, or everything after an unterminated
# BEGIN when the output was cut off.
_PEM_KEY_RE: Final = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
    re.DOTALL,
)


def redact_config(text: str) -> str:
    """Mask secret values in configuration / CLI text. Idempotent."""
    if not text:
        return text
    text = _PEM_KEY_RE.sub(MASK, text)
    # A value already starting with MASK ("<redacted>;" in Junos) stays as it is.
    for rule in _RULES:
        text = rule.sub(
            lambda m: m.group(0) if m.group(2).startswith(MASK) else f"{m.group(1)}{MASK}", text
        )
    return _KEY_RULE.sub(
        lambda m: m.group(0) if m.group(2).startswith(MASK) else _mask_key(m), text
    )


__all__ = ["MASK", "redact_config"]
