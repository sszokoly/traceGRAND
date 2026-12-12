"""Argument parsing and application wiring for the traceGRAND dashboard."""

import argparse
from pathlib import Path

from .._version import __version__
from .app import TraceApp
from .registration import positive_seconds


def _update_seconds(value: str) -> float:
    try:
        return positive_seconds(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def main() -> None:
    """Preload optional input, then allow UDP capture to a separate live log."""
    parser = argparse.ArgumentParser(
        prog="traceGRAND", description="Textual SIP / analog event ladder.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("input_path", nargs="?", type=Path, help="Read-only syslog file to preload on launch.")
    parser.add_argument("--output", type=Path, default=Path("syslog.log"), help="Live syslog output (default: syslog.log); must not alias the input.")
    parser.add_argument("--model", help="Optional initial layout override (normally inferred from input); skips startup discovery, e.g. HT818V2.")
    parser.add_argument("--primary", help="Primary SIP server IP; otherwise learn peers from events.")
    parser.add_argument("--failover", help="Optional failover SIP server IP.")
    parser.add_argument("--ata-url", help="ATA base URL for hardware discovery and capture controls, plus registration and trace syslog setup.")
    parser.add_argument("--no-discovery", action="store_true", help="Disable all ATA access, including capture controls.")
    parser.add_argument("--update-secs", type=_update_seconds, default=None, help="FXS registration refresh interval in positive seconds (default: global UPDATE_SECS, initially 10); only polls while tracing.")
    args = parser.parse_args()
    TraceApp(
        args.output,
        input_path=args.input_path,
        model=args.model,
        primary=args.primary,
        failover=args.failover,
        discover=not args.no_discovery,
        ata_url=args.ata_url,
        update_secs=args.update_secs,
    ).run()


__all__ = ["TraceApp", "main"]
