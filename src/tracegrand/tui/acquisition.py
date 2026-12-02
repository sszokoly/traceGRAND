"""Local acquisition setup without device writes or UI dependencies."""

import asyncio
from collections.abc import Callable
import ipaddress
from pathlib import Path
import socket
from urllib.parse import urlsplit


class TraceSetupError(Exception):
    """An actionable setup failure whose message contains no device secrets."""


async def local_io[T](operation: Callable[[], T]) -> T:
    """Run local work off-loop and settle it before cancellation completes."""
    task = asyncio.create_task(asyncio.to_thread(operation))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        await asyncio.gather(task, return_exceptions=True)
        raise


def discover_syslog_destination(ata_url: str) -> str:
    """Find the concrete IPv4 address used to reach the configured ATA.

    UDP connect selects the route without sending a payload. The dashboard's
    receiver uses IPv4, so an IPv6-only route cannot supply its destination.
    Never include the URL, credentials, or raw resolver error in UI errors.
    """
    try:
        host = urlsplit(ata_url).hostname
        if not host:
            raise ValueError("missing ATA host")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect((host, 514))
            address = ipaddress.IPv4Address(probe.getsockname()[0])
        if address.is_unspecified or address.is_multicast or int(address) == 0xFFFFFFFF:
            raise ValueError("not a concrete local address")
    except (OSError, ValueError, OverflowError):
        raise TraceSetupError(
            "Cannot determine this PC's ATA-facing IPv4 address. "
            "Check --ata-url and the IPv4 route, or use --no-discovery for local-only tracing."
        ) from None
    return str(address)


def validate_live_output(input_path: Path | None, output_path: Path) -> None:
    """Refuse input aliases and paths the receiver could rotate or prune."""
    if input_path is None:
        return
    source, target = input_path.resolve(), output_path.resolve()
    conflict = source == target
    if not conflict:
        try:
            conflict = input_path.samefile(output_path)
        except FileNotFoundError:
            pass
    # Check both the resolved file and its named entry: rotation renames/prunes
    # directory entries, whereas appending follows symlinks to their targets.
    sources = {source, input_path.parent.resolve() / input_path.name}
    outputs = {target, output_path.parent.resolve() / output_path.name}
    for source in sources:
        for target in outputs:
            suffix = source.name.removeprefix(target.name + ".")
            conflict |= (
                source.parent == target.parent and source.name.startswith(target.name + ".")
                and len(suffix) == 14 and suffix.isdigit()
            )
    if conflict:
        raise TraceSetupError(
            "Live output conflicts with the input file. Choose a separate --output path."
        )
