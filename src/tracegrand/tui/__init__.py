"""Launch the Textual SIP/analog ladder without changing the text CLI."""

import argparse
from pathlib import Path

from .app import TraceApp


def main() -> None:
    """Run the UDP capture and file-follow dashboard."""
    parser = argparse.ArgumentParser(description="Textual SIP / analog event ladder.")
    parser.add_argument("syslog_path", nargs="?", type=Path, default=Path("syslog.log"))
    parser.add_argument("--model", help="Hardware layout override (skip discovery), e.g. HT818V2.")
    parser.add_argument("--primary", help="Primary SIP server IP; otherwise learn peers from events.")
    parser.add_argument("--failover", help="Optional failover SIP server IP.")
    parser.add_argument("--ata-url", help="ATA base URL for read-only hardware discovery.")
    parser.add_argument("--no-discovery", action="store_true", help="Do not connect to the ATA.")
    args = parser.parse_args()
    TraceApp(
        args.syslog_path,
        model=args.model,
        primary=args.primary,
        failover=args.failover,
        discover=not args.no_discovery,
        ata_url=args.ata_url,
    ).run()


__all__ = ["TraceApp", "main"]
