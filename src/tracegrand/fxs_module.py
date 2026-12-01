"""Immediate mixed-pipeline adapter for the canonical FXS matcher."""

import re

from .event_modules import CaptureFragment, IdleResult
from .fxs import filter_fxs


_DEVICE_EPOCH_CANDIDATE = re.compile(r"\A[+-]?[0-9]{9,}(?:\.|\s)")


class FXSModule:
    """Emit the existing FXS event for one timestamp-qualified fragment."""

    def accept(self, fragment: CaptureFragment) -> IdleResult:
        if fragment.header is None:
            return None

        if fragment.ts is None and _DEVICE_EPOCH_CANDIDATE.match(fragment.payload):
            return None

        timestamp = (
            fragment.ts
            or fragment.header.rfc3164_ts
            or fragment.header.collector_ts
        )
        if timestamp is None:
            return None

        events = filter_fxs(
            {
                "payload": fragment.payload,
                "tag": fragment.header.tag,
                "ts": timestamp,
            }
        )
        return events[0] if events else None
