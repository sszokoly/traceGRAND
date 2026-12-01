"""Click entry point for printing parsed Grandstream FXS and SIP events."""

import asyncio
from pathlib import Path

import click

from .events import FXSEvent, SIPEvent
from .syslog_file import iter_syslog_events


def format_event(event: FXSEvent | SIPEvent) -> str:
    """Return one stable, human-readable line for a built-in event."""
    if isinstance(event, FXSEvent):
        return (
            f"{event.ts.isoformat()} {event.dir.upper()} "
            f"{event.src} -> {event.dst} {event.label}: {event.descr}"
        )
    if isinstance(event, SIPEvent):
        source, destination = (
            (event.src, "ATA") if event.dir == "in" else ("ATA", event.dst)
        )
        return (
            f"{event.ts.isoformat()} {event.dir.upper()} "
            f"{source} -> {destination}: {event.descr}"
        )
    raise TypeError(f"unsupported event type: {type(event).__name__}")


async def _print_events(path: Path, *, follow: bool) -> None:
    """Print parser output in arrival order without owning a producer task."""
    async for event in iter_syslog_events(path, follow=follow):
        click.echo(format_event(event))


@click.command()
@click.argument("syslog_path", type=click.Path(path_type=Path))
@click.option(
    "--follow",
    is_flag=True,
    help="Print matching events appended after the command starts.",
)
def main(syslog_path: Path, follow: bool) -> None:
    """Print canonical FXS and SIP events from SYSLOG_PATH."""
    try:
        asyncio.run(_print_events(syslog_path, follow=follow))
    except OSError as error:
        detail = error.strerror or str(error)
        raise click.ClickException(
            f"cannot read {syslog_path}: {detail}"
        ) from error
