# Default platform should be `auto`, not `fsos`

**Milestone:** 1.5.0 · **Labels:** bug, config

## Problem

When a switch's platform isn't specified, it silently becomes `fsos`:

- `node804-switch-setup add <name> <host>` defaults `--platform` to `fsos`.
- A `switches.json` entry with no `platform` (and no `defaults.platform`)
  loads as `fsos`.
- The single-switch env setup (`SWITCH_HOST` / `SWITCH_USERNAME` /
  `SWITCH_PASSWORD`) uses `fsos` unless `SWITCH_PLATFORM` is set.
- `drivers.registry.DEFAULT_PLATFORM` is `fsos`.

The project began as an FS.com-only server, which is where this default comes
from. It now supports three drivers plus Netmiko. An Aruba, Cisco or other
switch added without `--platform` gets the FSOS driver: the FSOS JSON-RPC/SSH
transports and FSOS parsers. It then fails in confusing ways ("could not be
parsed", wrong prompt, RPC probe errors) instead of working.

## Proposal

Make `auto` the default everywhere:

- **`setup add`**: `--platform` defaults to `auto`. The switch is detected over
  SSH at add time and the **detected** platform is saved, so normal operation
  never re-detects. Detection runs Netmiko SSHDetect, then our own
  `show version` signatures. This path already exists behind
  `--platform auto`.
- **Runtime** (config entry with no platform, `defaults.platform: auto`, or the
  env setup without `SWITCH_PLATFORM`): detect once on first use with that
  switch's login. The result is cached in memory for the life of the server.
  `list_switches` / `server_status` show `auto → <detected>`. If detection
  fails, the error asks the operator to set `platform`; it never falls back to
  a guess.
- `DEFAULT_PLATFORM = "auto"`. Detection code moves from `setup.py` to a shared
  module used by both setup and the server.

## Compatibility

A config that left `platform` unset on purpose to mean FSOS still works: FSOS
is detected by our own banner signature (`FS|FSOS|Fiberstore Software,`). The
first call to each such switch costs one extra SSH login for detection.
Configs with explicit platforms (everything `setup add` has written) are
unaffected.

## Acceptance criteria

- [ ] `setup add` without `--platform` detects and saves the real platform.
- [ ] A config entry without `platform` is detected on first use, and the
      detected driver is cached.
- [ ] A failed detection gives a clear error naming the fix (`platform`).
- [ ] No code path defaults to `fsos`.
- [ ] Tests cover default resolution and the runtime detect/cache path
      (detection mocked).
- [ ] README updated.
