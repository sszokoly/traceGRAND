"""Canonical, source-independent matching of analog FXS syslog events."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
import re
from typing import Literal

from .events import FXSEvent


@dataclass(frozen=True, slots=True)
class _Rule:
    """A canonical full-message pattern with a required literal candidate hint."""

    pattern: re.Pattern[str]
    dir: Literal["in", "out"]
    label: str
    hint: str

    def __post_init__(self) -> None:
        if not isinstance(self.hint, str) or not self.hint:
            raise ValueError("Rule hint must be a nonempty string")


def _candidate_hints(rules: tuple[_Rule, ...]) -> tuple[str, ...]:
    """Derive unique hints in rule order when initializing the group."""
    return tuple(dict.fromkeys(rule.hint for rule in rules))


_DEVICE_EPOCH = re.compile(r"\A[0-9]{9,}\.[0-9]+[ \t]+")
_RULES = (
    _Rule(
        re.compile(
            r"Nuvoton::run\(\), DTMF_DIGIT event received on port "
            r"(?P<port>[0-9]+):(?P<channel>[0-9]+), "
            r"digit (?P<raw_digit>[0-9]+), mapped to (?P<symbol>[0-9*#A-D]), "
            r"local 1, network 0, source 0, attr (?P<attr>[0-9]+)"
        ),
        "in",
        "Digit {symbol}",
        hint="Nuvoton::",
    ),
    _Rule(
        re.compile(
            r"Nuvoton::processEvent, Phone at port (?P<port>[0-9]+) is off-hook"
        ),
        "in",
        "Off-hook",
        hint="Nuvoton::",
    ),
    _Rule(
        re.compile(
            r"Nuvoton::processEvent, Phone at port (?P<port>[0-9]+) is on-hook"
        ),
        "in",
        "On-hook",
        hint="Nuvoton::",
    ),
    _Rule(
        re.compile(r"Nuvoton::processEvent, Phone at port (?P<port>[0-9]+) flashed"),
        "in",
        "Flash",
        hint="Nuvoton::",
    ),
    _Rule(
        re.compile(r"Polarity reversal on port (?P<port>[0-9]+)"),
        "out",
        "PolReverse",
        hint="Polarity",
    ),
    _Rule(
        re.compile(r"ATACtrl Polarity revert to normal on port (?P<port>[0-9]+)"),
        "out",
        "PolNormal",
        hint="Polarity",
    ),
    _Rule(
        re.compile(
            r"Nuvoton::startRing with CID, Attempting to deliver CID "
            r"(?P<cid_number>[^,\r\n]+), (?P<cid_name>[^\r\n]*) "
            r"on port (?P<port>[0-9]+)"
        ),
        "out",
        "startRing",
        hint="Nuvoton::",
    ),
    _Rule(
        re.compile(r"Nuvoton::stopRing, stopRing on port (?P<port>[0-9]+)"),
        "out",
        "stopRing",
        hint="Nuvoton::",
    ),
    _Rule(
        re.compile(
            r"Nuvoton::run\(\), CID_TX_SEQ_END detected on port (?P<port>[0-9]+), "
            r"cw_tone_active:(?P<cw_tone_active>[0-9]+)"
        ),
        "in",
        "CID TX end",
        hint="Nuvoton::",
    ),
    _Rule(
        re.compile(
            r"Nuvoton::playTone, Play tone (?P<tone_id>[0-9]+) "
            r"on port (?P<port>[0-9]+), direction (?P<raw_direction>[0-9]+)"
        ),
        "out",
        "playTone",
        hint="Nuvoton::",
    ),
    _Rule(
        re.compile(
            r"Nuvoton::stopTone, Stop tone on port (?P<port>[0-9]+), "
            r"direction (?P<raw_direction>[0-9]+)"
        ),
        "out",
        "stopTone",
        hint="Nuvoton::",
    ),
    _Rule(
        re.compile(
            r"GSDSP::playDTMF, play digit (?P<symbol>[0-9*#A-D]) "
            r"on port (?P<port>[0-9]+)"
        ),
        "out",
        "Play digit {symbol}",
        hint="GSDSP::",
    ),
)
_CANDIDATE_HINTS = _candidate_hints(_RULES)


def _port_name(raw_port: str) -> str | None:
    try:
        return f"PORT{int(raw_port) + 1}"
    except ValueError:
        return None


def filter_fxs(record: Mapping[str, object]) -> list[FXSEvent]:
    """Match one in-memory record, returning [] or a list with one FXSEvent.

    Require only a string ``payload`` and a datetime ``ts``.
    Pass ``ts`` through unchanged; missing or invalid timestamps return [].
    A leading device epoch is removed only for message matching, never as a
    timestamp fallback. Optional ``tag`` and other metadata are ignored.
    Rule-derived literal hints reject noncandidates before normalization;
    a complete canonical regex match is still required to emit an event.
    Descriptions omit a leading ``Nuvoton::...,`` through its first comma
    and any following whitespace; other message prefixes are preserved.
    Matching does not modify the record, perform I/O, parse times, or track
    state across records.
    """
    if not isinstance(record, Mapping):
        return []
    payload = record.get("payload")
    timestamp = record.get("ts")
    if not isinstance(payload, str) or not isinstance(timestamp, datetime):
        return []
    if not any(hint in payload for hint in _CANDIDATE_HINTS):
        return []
    message = _DEVICE_EPOCH.sub("", payload.strip(), count=1)
    for rule in _RULES:
        match = rule.pattern.fullmatch(message)
        if match is None:
            continue
        port = _port_name(match["port"])
        if port is None:
            return []
        src, dst = (port, "ATA") if rule.dir == "in" else ("ATA", port)
        descr = message
        if message.startswith("Nuvoton::"):
            _, comma, remainder = message.partition(",")
            if comma:
                descr = remainder.lstrip()
        return [
            FXSEvent(
                dir=rule.dir,
                label=rule.label.format_map(match.groupdict()),
                src=src,
                dst=dst,
                descr=descr,
                ts=timestamp,
            )
        ]
    return []
