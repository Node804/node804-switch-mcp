"""OS-agnostic read tools. Each one asks the switch's driver for a capability.

Nothing here knows any CLI syntax — that lives in the drivers — so these
tools work unchanged for every switch OS a driver is written for.
"""

from __future__ import annotations

from typing import Annotated, Any

from node804_mcp_toolkit import FieldsList, Mode, Pagination, Pattern, VerboseFlag
from pydantic import Field

from ..drivers import base as caps
from ._common import SwitchParam, ToolContext, run_capability

InterfaceArg = Annotated[
    str,
    Field(min_length=1, max_length=32, description="Interface name, e.g. 'eth-0-1' or 'agg1'."),
]
OptInterfaceArg = Annotated[
    str | None,
    Field(default=None, max_length=32, description="Optional interface filter, e.g. 'eth-0-1'."),
]
VlanArg = Annotated[int | None, Field(default=None, ge=1, le=4094, description="VLAN ID filter.")]
MacArg = Annotated[
    str | None,
    Field(
        default=None,
        pattern=r"^[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}$",
        description="MAC address filter in switch format 'aaaa.bbbb.cccc'.",
    ),
]
TextPattern = Annotated[
    str | None,
    Field(
        default=None,
        max_length=100,
        description="Case-insensitive substring; keep only matching lines.",
    ),
]
LinePage = Annotated[
    Pagination,
    Field(description="Line-based paging over the text output (limit = lines)."),
]


def register_read_tools(ctx: ToolContext) -> None:
    gate, mcp = ctx.gate, ctx.mcp

    @gate.tool(mcp, required=Mode.READ)
    async def get_version(
        switch: SwitchParam = None, verbose: VerboseFlag = False
    ) -> dict[str, Any]:
        """Model, software version, serial, uptime, and image of the switch."""
        return await run_capability(ctx, switch, caps.VERSION, verbose=verbose)

    @gate.tool(mcp, required=Mode.READ)
    async def get_interfaces(
        switch: SwitchParam = None,
        status: Annotated[
            str | None,
            Field(default=None, description="Filter by status, e.g. 'up', 'down', 'admin down'."),
        ] = None,
        verbose: VerboseFlag = False,
        fields: FieldsList = None,
        pattern: Pattern = None,
        pagination: Pagination = Pagination(),
    ) -> dict[str, Any]:
        """Port status table: link state, speed, duplex, mode (access/trunk), media, description.

        ``pattern`` matches the port name. Use get_interface_detail for counters/errors.
        """
        result = await run_capability(
            ctx,
            switch,
            caps.INTERFACES,
            verbose=verbose,
            fields=fields,
            pattern=pattern,
            pagination=None if status else pagination,
        )
        if status and "items" in result:
            want = status.casefold()
            items = [i for i in result["items"] if str(i.get("status", "")).casefold() == want]
            page = items[pagination.offset : pagination.offset + pagination.limit]
            result.update(total=len(items), count=len(page), items=page)
        return result

    @gate.tool(mcp, required=Mode.READ)
    async def get_interface_detail(
        interface: InterfaceArg, switch: SwitchParam = None, verbose: VerboseFlag = False
    ) -> dict[str, Any]:
        """One interface in depth: state, MAC, speed/duplex, MTU, rates, and in/out
        counters (errors, CRC, drops). ``verbose`` adds the raw CLI text."""
        return await run_capability(
            ctx, switch, caps.INTERFACE_DETAIL, {"interface": interface}, verbose=verbose
        )

    @gate.tool(mcp, required=Mode.READ)
    async def get_vlans(
        switch: SwitchParam = None,
        verbose: VerboseFlag = False,
        fields: FieldsList = None,
        pattern: Pattern = None,
        pagination: Pagination = Pagination(),
    ) -> dict[str, Any]:
        """VLANs with their untagged and tagged member ports. ``pattern`` matches the VLAN name."""
        return await run_capability(
            ctx,
            switch,
            caps.VLANS,
            verbose=verbose,
            fields=fields,
            pattern=pattern,
            pagination=pagination,
        )

    @gate.tool(mcp, required=Mode.READ)
    async def get_mac_table(
        switch: SwitchParam = None,
        vlan: VlanArg = None,
        interface: OptInterfaceArg = None,
        mac: MacArg = None,
        fields: FieldsList = None,
        pattern: Pattern = None,
        pagination: Pagination = Pagination(),
    ) -> dict[str, Any]:
        """MAC address table (vlan, mac, type, port). Filter on the switch by ONE of
        ``mac`` > ``interface`` > ``vlan``; ``pattern`` then matches the port name.
        Use this to find which port a device is on."""
        return await run_capability(
            ctx,
            switch,
            caps.MAC_TABLE,
            {"vlan": vlan, "interface": interface, "mac": mac},
            fields=fields,
            pattern=pattern,
            pagination=pagination,
        )

    @gate.tool(mcp, required=Mode.READ)
    async def get_lldp_neighbors(
        switch: SwitchParam = None,
        verbose: VerboseFlag = False,
        fields: FieldsList = None,
        pattern: Pattern = None,
        pagination: Pagination = Pagination(),
    ) -> dict[str, Any]:
        """LLDP neighbors per local port (remote system name, port, chassis ID, mgmt address).
        ``pattern`` matches the remote system name."""
        return await run_capability(
            ctx,
            switch,
            caps.LLDP_NEIGHBORS,
            verbose=verbose,
            fields=fields,
            pattern=pattern,
            pagination=pagination,
        )

    @gate.tool(mcp, required=Mode.READ)
    async def get_transceivers(
        switch: SwitchParam = None,
        interface: OptInterfaceArg = None,
        alarms_only: Annotated[
            bool, Field(default=False, description="Only optics with a DDM warning/alarm flag.")
        ] = False,
        verbose: VerboseFlag = False,
        fields: FieldsList = None,
        pagination: Pagination = Pagination(),
    ) -> dict[str, Any]:
        """Optics inventory and DDM (temperature, voltage, bias current, Tx/Rx power in dBm)
        with alarm flags. ``verbose`` adds per-reading alarm/warn thresholds."""
        result = await run_capability(
            ctx,
            switch,
            caps.TRANSCEIVERS,
            {"interface": interface},
            verbose=verbose,
            fields=fields,
            pagination=None if alarms_only else pagination,
        )
        if alarms_only and "items" in result:
            items = [i for i in result["items"] if i.get("alarms")]
            page = items[pagination.offset : pagination.offset + pagination.limit]
            result.update(total=len(items), count=len(page), items=page)
        return result

    @gate.tool(mcp, required=Mode.READ)
    async def get_environment(
        switch: SwitchParam = None, verbose: VerboseFlag = False
    ) -> dict[str, Any]:
        """Fans, power supplies, and temperature sensors, with a ``healthy`` flag and an
        ``alerts`` list. Call this first for "is the switch OK?"."""
        return await run_capability(ctx, switch, caps.ENVIRONMENT, verbose=verbose)

    @gate.tool(mcp, required=Mode.READ)
    async def get_port_channels(
        switch: SwitchParam = None, pattern: Pattern = None, pagination: Pagination = Pagination()
    ) -> dict[str, Any]:
        """Link aggregation groups: mode, protocol (LACP/static), members and whether each
        member is bundled."""
        return await run_capability(
            ctx, switch, caps.PORT_CHANNELS, pattern=pattern, pagination=pagination
        )

    @gate.tool(mcp, required=Mode.READ)
    async def get_ip_interfaces(
        switch: SwitchParam = None, pattern: Pattern = None, pagination: Pagination = Pagination()
    ) -> dict[str, Any]:
        """Layer-3 interfaces (SVIs, routed ports, loopbacks) with IP and status."""
        return await run_capability(
            ctx, switch, caps.IP_INTERFACES, pattern=pattern, pagination=pagination
        )

    @gate.tool(mcp, required=Mode.READ)
    async def get_arp_table(
        switch: SwitchParam = None, pattern: Pattern = None, pagination: Pagination = Pagination()
    ) -> dict[str, Any]:
        """ARP table (IP -> MAC -> interface). ``pattern`` matches the IP."""
        return await run_capability(ctx, switch, caps.ARP, pattern=pattern, pagination=pagination)

    @gate.tool(mcp, required=Mode.READ)
    async def get_routes(
        switch: SwitchParam = None, pattern: Pattern = None, pagination: Pagination = Pagination()
    ) -> dict[str, Any]:
        """IPv4 routing table: code, prefix, next hops (with distance/metric). ``pattern``
        matches the prefix, e.g. '10.20.'."""
        return await run_capability(
            ctx, switch, caps.ROUTES, pattern=pattern, pagination=pagination
        )

    @gate.tool(mcp, required=Mode.READ)
    async def get_spanning_tree(
        switch: SwitchParam = None, pattern: TextPattern = None, pagination: LinePage = Pagination()
    ) -> dict[str, Any]:
        """Spanning-tree status (root bridge, port roles/states) as CLI text."""
        return await run_capability(
            ctx, switch, caps.SPANNING_TREE, pattern=pattern, pagination=pagination
        )

    @gate.tool(mcp, required=Mode.READ)
    async def get_logs(
        switch: SwitchParam = None,
        lines: Annotated[int, Field(default=50, ge=1, le=1000, description="Newest N lines.")] = 50,
        pattern: TextPattern = None,
    ) -> dict[str, Any]:
        """Recent lines from the switch's log buffer (newest last). ``pattern`` filters lines."""
        return await run_capability(ctx, switch, caps.LOGS, {"lines": lines}, pattern=pattern)

    @gate.tool(mcp, required=Mode.READ)
    async def get_running_config(
        switch: SwitchParam = None,
        interface: OptInterfaceArg = None,
        pattern: TextPattern = None,
        pagination: LinePage = Pagination(limit=300),
    ) -> dict[str, Any]:
        """Running configuration as text, optionally for one interface. Large — prefer
        ``interface`` or ``pattern``, and page with ``pagination`` (line-based)."""
        return await run_capability(
            ctx,
            switch,
            caps.RUNNING_CONFIG,
            {"interface": interface},
            pattern=pattern,
            pagination=pagination,
        )

    @gate.tool(mcp, required=Mode.READ)
    async def get_ntp_status(switch: SwitchParam = None) -> dict[str, Any]:
        """NTP associations (sync state, peers) as CLI text."""
        return await run_capability(ctx, switch, caps.NTP)

    @gate.tool(mcp, required=Mode.READ)
    async def get_management_ip(switch: SwitchParam = None) -> dict[str, Any]:
        """Out-of-band management interface address and gateway."""
        return await run_capability(ctx, switch, caps.MANAGEMENT_IP)


__all__ = ["register_read_tools"]
