"""Secret redaction: shared by every driver's running-config and by run_show_command."""

from __future__ import annotations

import json
from typing import Any

import pytest

from switch_mcp.config_redact import MASK, redact_config
from switch_mcp.drivers import base as caps
from switch_mcp.drivers import get_driver
from switch_mcp.transports.base import CommandResult

from .test_tools import fake  # noqa: F401  (pytest fixture)

SECRETS = [
    # (config line, secret that must not survive)
    ("username admin privilege 4 password 8 $1$abcdEFGH$xyz", "$1$abcdEFGH$xyz"),  # FSOS
    ("enable password 7 0822455D0A16", "0822455D0A16"),
    ('snmp-server community "public" operator', "public"),  # ArubaOS-Switch
    ("snmp-server community s3cr3tRO ro", "s3cr3tRO"),
    ("password manager user-name admin sha1 0123abcdef", "0123abcdef"),
    ('snmpv3 user "nms" auth sha "authPW1" priv aes "privPW1"', "authPW1"),
    ('snmpv3 user "nms" auth sha "authPW1" priv aes "privPW1"', "privPW1"),
    (
        "snmpv3 user nms auth sha auth-pass ciphertext AQBapA== priv aes priv-pass ciphertext AQBapB==",
        "AQBapA==",
    ),  # AOS-CX
    (
        "snmpv3 user nms auth sha auth-pass ciphertext AQBapA== priv aes priv-pass ciphertext AQBapB==",
        "AQBapB==",
    ),
    ("user admin group administrators password ciphertext AQBapXYZ", "AQBapXYZ"),
    ("radius-server host 10.0.0.5 key plaintext s3cret", "s3cret"),
    ("tacacs-server host 10.0.0.6 key 7 094F471A1A0A", "094F471A1A0A"),
    ("crypto isakmp key MyPsk address 1.2.3.4", "MyPsk"),
    # '<x>-key <id> <alg> <value>' forms: the id must not be taken as a harmless number
    ("ntp authentication-key 1 md5 S3cret", "S3cret"),
    ("ip ospf message-digest-key 1 md5 0SPFpw", "0SPFpw"),
    ("ntp authentication-key 2 sha1 plaintext AbCdEf", "AbCdEf"),
    ("ntp authentication key-id 1 authentication-mode md5 key-value plaintext Ntp9w", "Ntp9w"),
    # third security review: mid-line Aruba hash, numeric RADIUS key, 'label : value'
    ("  user x  password manager user-name admin sha1 0123abcd", "0123abcd"),
    ("radius-server host 10.0.0.5 key 1234", "1234"),
    ("tacacs-server host 10.0.0.6 key 99", " 99"),
    ("Community Name : public", "public"),
    ("  Auth Password = s3cr3tPW", "s3cr3tPW"),
    ("Pre-shared key: abc123", "abc123"),
    # a secret followed by ':' must still be masked (fourth review)
    ("snmp-server community public : ro", "public"),
]


@pytest.mark.parametrize(("line", "secret"), SECRETS)
def test_secrets_are_masked(line: str, secret: str) -> None:
    out = redact_config(line)
    assert secret not in out and MASK in out
    assert redact_config(out) == out  # idempotent


@pytest.mark.parametrize(
    "line",
    [
        "   E1      Active    Trk1      Up        Yes       Success   0       962",  # LACP table
        "lacp key 10",
        "Admin Key   : 0",
        "ip ssh key-size 2048",
        "key 1",  # key-chain id alone on its line
    ],
)
def test_non_secrets_are_left_alone(line: str) -> None:
    assert redact_config(line) == line


def test_snmpv3_keeps_structure() -> None:
    out = redact_config(
        "snmpv3 user nms auth sha auth-pass ciphertext AQBapA== priv aes priv-pass ciphertext B"
    )
    assert (
        out
        == f"snmpv3 user nms auth sha auth-pass ciphertext {MASK} priv aes priv-pass ciphertext {MASK}"
    )


@pytest.mark.parametrize("platform", ["fsos", "arubaos-switch", "aoscx"])
def test_every_driver_redacts_running_config(platform: str) -> None:
    driver = get_driver(platform)
    assert driver is not None
    cap = driver.capability(caps.RUNNING_CONFIG)
    assert cap is not None and cap.parse is not None, f"{platform} returns config unredacted"
    text = cap.parse(
        [
            CommandResult(
                command="show running-config", output="\n".join(line for line, _ in SECRETS)
            )
        ],
        {},
    )
    for _, secret in SECRETS:
        assert secret not in text


async def test_run_show_command_escape_hatch_is_redacted(fake: Any) -> None:  # noqa: F811
    from switch_mcp import server

    fake({"show running-config": "hostname lab\nusername admin privilege 4 password 8 $1$SeCrEt\n"})
    result = await server.mcp.call_tool("run_show_command", {"command": "show running-config"})
    payload: dict[str, Any] = json.loads(
        result[0][0].text if isinstance(result, tuple) else result[0].text
    )
    assert "$1$SeCrEt" not in payload["output"] and MASK in payload["output"]
    assert "hostname lab" in payload["output"]


def test_matches_never_cross_a_line_break() -> None:
    text = "\n".join(["password", "hostname lab", "enable secret", "snmp-server location TR1"])
    assert redact_config(text) == text


@pytest.mark.parametrize(
    "command",
    [
        "show snmp-server",
        "show snmpv3 user",
        "show snmp community",
        "show crypto key",
        "show tech all",
        # CLI abbreviations must not slip past (fourth review)
        "show snm",
        "show snmp-s",
        "show cry key",
        "show te",
    ],
)
@pytest.mark.parametrize("platform", ["fsos", "arubaos-switch", "aoscx", "netmiko:cisco_ios"])
def test_credential_listing_commands_are_refused_everywhere(platform: str, command: str) -> None:
    driver = get_driver(platform)
    assert driver is not None
    cmd, err = driver.validate_read_command(command)
    assert cmd is None and err


def test_display_vendors_refuse_snmp_too() -> None:
    driver = get_driver("huawei")
    assert driver is not None
    assert driver.validate_read_command("display snmp-agent community")[0] is None


@pytest.mark.parametrize(
    "command", ["show sntp", "show system", "show telnet", "show lacp", "show running-config"]
)
def test_similar_commands_are_still_allowed(command: str) -> None:
    driver = get_driver("arubaos-switch")
    assert driver is not None
    assert driver.validate_read_command(command)[0] == command
