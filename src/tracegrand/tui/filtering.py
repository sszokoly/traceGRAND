"""Display-only filter language; parsing never executes a shell or a regex.

Regex compilation/search is a separate worker-callable operation. The UI may
use ``parse_filter`` and the cheap predicate, but must isolate regex work.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import re


class FilterError(ValueError):
    """A literal, user-facing error that must not be rendered as markup."""


@dataclass(frozen=True, slots=True)
class FilterSettings:
    source: str = ""
    users: tuple[str, ...] = ()
    patterns: tuple[str, ...] = ()
    no_register: bool = False
    no_options: bool = False
    no_analog: bool = False


@dataclass(frozen=True, slots=True)
class _Token:
    value: str
    quoted: bool


def _tokens(source: str) -> list[_Token]:
    """Recognize quotes without shell expansion or consuming regex escapes."""
    tokens: list[_Token] = []
    index = 0
    while index < len(source):
        if source[index].isspace():
            index += 1
            continue
        value: list[str] = []
        quote = ""
        quoted = False
        while index < len(source):
            char = source[index]
            if char == "\\" and index + 1 < len(source):
                following = source[index + 1]
                if following == quote or (not quote and following in "'\""):
                    value.append(following)
                    index += 2
                    continue
                # In particular, \b, \d, \\, and \. reach re unchanged.
                value.extend((char, following))
                index += 2
                continue
            if quote:
                if char == quote:
                    quote = ""
                else:
                    value.append(char)
            elif char in "'\"":
                quote = char
                quoted = True
            elif char.isspace():
                break
            else:
                value.append(char)
            index += 1
        if quote:
            raise FilterError("Error: unfinished quote")
        tokens.append(_Token("".join(value), quoted))
    return tokens


def parse_filter(source: str) -> FilterSettings:
    """Parse the five supported options atomically; regex validation is isolated."""
    tokens = _tokens(source)
    users: list[str] = []
    patterns: list[str] = []
    exclusions: set[str] = set()
    index = 0
    while index < len(tokens):
        option = tokens[index].value
        if option not in {"-u", "-r", "-nr", "-no", "-nx"}:
            if option.startswith("-"):
                raise FilterError(f"Error: invalid filter {option}")
            raise FilterError("Error: unexpected argument")
        index += 1
        if option in {"-nr", "-no", "-nx"}:
            exclusions.add(option)
            continue
        if index == len(tokens) or (
            tokens[index].value.startswith("-") and not tokens[index].quoted
        ):
            raise FilterError(f"Error: missing pattern for {option}")
        value = tokens[index].value
        index += 1
        if not value:
            raise FilterError(f"Error: empty pattern for {option}")
        if option == "-u":
            alternatives = value.split("|")
            if any(not alternative for alternative in alternatives):
                raise FilterError("Error: empty user alternative")
            users.extend(alternatives)
        else:
            patterns.append(value)
    return FilterSettings(
        source if tokens else "", tuple(users), tuple(patterns),
        "-nr" in exclusions, "-no" in exclusions, "-nx" in exclusions,
    )


@dataclass(frozen=True, slots=True)
class SIPFields:
    users: tuple[str, ...] = ()
    method: str | None = None


def _uri_user(uri: str) -> str | None:
    """Read literal SIP/SIPS USER, excluding passwords and URI host/parameters."""
    if not re.match(r"(?i:sips?):", uri) or any(char.isspace() for char in uri):
        return None
    remainder = uri.split(":", 1)[1]
    userinfo, at, host = remainder.partition("@")
    if not at or not host or "@" in host or any(char in uri for char in '<>"'):
        return None
    user = userinfo.split(":", 1)[0]
    return user or None


def _address_user(value: str) -> str | None:
    """Find a name-address URI outside quoted display names, or a bare URI."""
    quoted = escaped = False
    opening = closing = -1
    for index, char in enumerate(value):
        if escaped:
            escaped = False
        elif char == "\\" and quoted:
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif not quoted and char == "<":
            if opening != -1:
                return None
            opening = index
        elif not quoted and char == ">":
            if closing != -1 or opening == -1:
                return None
            closing = index
    if quoted:
        return None
    if opening != -1:
        return _uri_user(value[opening + 1:closing].strip()) if closing > opening else None
    # Unbracketed display-name text is not a URI. Never search it for sip:.
    parts = value.strip().split()
    return _uri_user(parts[0]) if parts else None


def inspect_sip(wire: str) -> SIPFields:
    """Inspect canonical wire text without normalizing it or validating SIP."""
    header = re.split(r"\r?\n\r?\n", wire, maxsplit=1)[0].splitlines()
    if not header:
        return SIPFields()
    start = header[0].split()
    users: list[str] = []
    method = None
    request = len(start) == 3 and start[-1].upper() == "SIP/2.0"
    if request:
        method = start[0].upper()
        if user := _uri_user(start[1]):
            users.append(user)
    unfolded: list[str] = []
    for line in header[1:]:
        if line.startswith((" ", "\t")) and unfolded:
            unfolded[-1] += " " + line.strip()
        else:
            unfolded.append(line)
    fields: dict[str, list[str]] = {}
    for line in unfolded:
        name, colon, value = line.partition(":")
        if colon:
            name = name.strip().lower()
            name = {"f": "from", "t": "to"}.get(name, name)
            fields.setdefault(name, []).append(value.strip())
    for name in ("from", "to"):
        values = fields.get(name, [])
        if len(values) == 1 and (user := _address_user(values[0])):
            users.append(user)
    if not request and start and start[0].upper() == "SIP/2.0":
        values = fields.get("cseq", [])
        if len(values) == 1:
            match = re.fullmatch(r"\d+\s+([A-Za-z][A-Za-z0-9.!%*_+`'~-]*)", values[0])
            if match:
                method = match[1].upper()
    return SIPFields(tuple(users), method)


def cheap_match(settings: FilterSettings, fields: SIPFields | None) -> bool | None:
    """Return eligibility, or None when an isolated regex search is required.

    ``fields is None`` denotes an analog event, not a malformed SIP message.
    Exclusions are always evaluated before positive-clause short circuits.
    """
    if fields is None:
        return not settings.no_analog
    if (settings.no_register and fields.method == "REGISTER") or (
        settings.no_options and fields.method == "OPTIONS"
    ):
        return False
    if not settings.users and not settings.patterns:
        return True
    if any(pattern in user for user in fields.users for pattern in settings.users):
        return True
    return None if settings.patterns else False


@lru_cache(maxsize=4)
def compiled_patterns(patterns: tuple[str, ...]) -> tuple[re.Pattern[str], ...]:
    """Bounded worker-local cache. Never call with user input in the UI loop."""
    try:
        return tuple(re.compile(pattern) for pattern in patterns)
    except (re.error, OverflowError, RecursionError, ValueError):
        # Do not put pattern text in worker diagnostics or logs.
        raise FilterError("Error: invalid regular expression") from None


def regex_matches(patterns: tuple[str, ...], wire: str) -> bool:
    """Worker-only full-wire search with independent, OR-combined expressions."""
    return any(pattern.search(wire) is not None for pattern in compiled_patterns(patterns))
