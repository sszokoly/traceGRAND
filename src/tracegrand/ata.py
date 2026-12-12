"""Asynchronous control client for Grandstream ATA diagnostic endpoints.

The client deliberately exposes only the ATA operations supported by
traceGRAND.  It owns an :class:`httpx2.AsyncClient` unless one is injected for
testing or application-level connection management.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import ipaddress
from pathlib import Path
import re
import tempfile
from typing import Any, Mapping
from types import MappingProxyType

import aiofiles
import httpx2


DEFAULT_BASE_URL = "http://192.168.2.1"
DEFAULT_USERNAME = "admin"
DEFAULT_PASSWORD = "Netagen143"

_SYSLOG_LEVELS = {
    "NONE": "0",
    "DEBUG": "1",
    "INFO": "2",
    "WARNING": "3",
    "ERROR": "4",
    "EXTRA DEBUG": "5",
}

_PORT_STATUS_FIELDS_BY_MODEL = {
    "HT801": ("P4901", "P35", "P4921", "sip_port_0"),
    "HT802": (
        "P4901",
        "P35",
        "P4921",
        "sip_port_0",
        "P4902",
        "P735",
        "P4061",
        "P4922",
        "sip_port_1",
    ),
    "HT812": (
        "P4901",
        "P4060",
        "P4921",
        "sip_port_0",
        "P4902",
        "P735",
        "P4061",
        "P4922",
        "sip_port_1",
    ),
    "HT814": (
        "P4901",
        "P4060",
        "P4921",
        "sip_port_0",
        "P4902",
        "P735",
        "P4061",
        "P4922",
        "sip_port_1",
        "P4903",
        "P4062",
        "P4923",
        "sip_port_2",
        "P4904",
        "P4063",
        "P4924",
        "sip_port_3",
    ),
    "HT818": tuple(
        field
        for port in range(8)
        for field in (
            f"P{4901 + port}",
            f"P{4060 + port}",
            f"P{4921 + port}",
            f"sip_port_{port}",
        )
    ),
}
_FALLBACK_PORT_STATUS_FIELDS = tuple(
    dict.fromkeys(field for fields in _PORT_STATUS_FIELDS_BY_MODEL.values() for field in fields)
)


class ATAError(Exception):
    """Base class for ATA client failures."""


class ATAConnectionError(ATAError):
    """Raised when the ATA cannot be reached or returns an HTTP failure."""


class ATAProtocolError(ATAError):
    """Raised when the ATA returns an unexpected response format."""


class ATAAuthenticationError(ATAError):
    """Raised when ATA authentication or session validation fails."""


class ATACaptureUnavailableError(ATAError):
    """Raised when a requested ATA diagnostic file is unavailable."""


class ATADownloadError(ATAError):
    """Raised when a diagnostic download cannot be written completely."""


@dataclass(frozen=True, slots=True)
class CaptureState:
    """Current diagnostic-capture state as reported by the ATA."""

    state: str
    exists: bool


@dataclass(frozen=True, slots=True)
class FXSRecordingState:
    """Current FXS recording state, available file flag, and active port."""

    state: str
    exists: bool
    port: int | None


@dataclass(frozen=True, slots=True)
class PortStatusSnapshot:
    """Unnormalized firmware status fields and available ATA model metadata."""

    model: str | None
    fields: Mapping[str, str]


class ATAClient:
    """Manage a session-authenticated HTTP connection to one ATA.

    Parameters default to the ATA's factory web endpoint and credentials.
    Passing an existing ``httpx2.AsyncClient`` leaves that client's lifecycle
    under the caller's control.
    """

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_BASE_URL,
        username: str = DEFAULT_USERNAME,
        password: str = DEFAULT_PASSWORD,
        timeout: httpx2.TimeoutTypes = 10.0,
        verify: bool = True,
        client: httpx2.AsyncClient | None = None,
    ) -> None:
        normalized_url = base_url.rstrip("/")
        if not normalized_url:
            raise ValueError("base_url must not be empty")

        self.base_url = normalized_url
        self.username = username
        self._password = password
        self.timeout = timeout
        self.verify = verify
        self._session_token: str | None = None
        self._client = client or httpx2.AsyncClient(timeout=timeout, verify=verify)
        self._owns_client = client is None
        self._closed = False

    async def __aenter__(self) -> ATAClient:
        """Return this client for use in an async context manager."""
        if self._closed:
            raise RuntimeError("ATAClient is closed")
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: Any,
    ) -> None:
        """Close owned HTTP resources when leaving an async context."""
        await self.aclose()

    @property
    def is_closed(self) -> bool:
        """Whether :meth:`aclose` has been called."""
        return self._closed

    async def aclose(self) -> None:
        """Release client-owned HTTP resources exactly once."""
        if self._closed:
            return
        self._closed = True
        if self._owns_client:
            await self._client.aclose()

    def _url(self, path: str) -> str:
        """Return an absolute ATA URL for an endpoint path."""
        return f"{self.base_url}/{path.lstrip('/')}"

    async def packet_capture_status(self) -> CaptureState:
        """Return current packet-capture activity and file availability."""
        payload = await self._get_json("/cgi-bin/api-get_pcapstate")
        return self._capture_state_from_payload(payload)

    async def packet_capture_start(self) -> None:
        """Start packet capture with secret-key information disabled."""
        await self._packet_capture_command(start=True)

    async def packet_capture_stop(self) -> None:
        """Stop capture while preserving its current secret-key option."""
        await self._packet_capture_command(start=False)

    async def packet_capture_delete(self) -> None:
        """Explicitly delete the ATA capture; download never does this itself."""
        payload = await self._post_form("/cgi-bin/delete_pcap", {})
        self._require_success(payload)

    async def packet_capture_download(
        self, destination: str | Path
    ) -> Path:
        """Stream original ATA bytes to ``destination`` atomically.

        No dashboard validation, extraction, serial naming, public read grant,
        or automatic Delete is performed by this raw-download API.
        """
        state = await self.packet_capture_status()
        if not state.exists:
            raise ATACaptureUnavailableError("ATA packet capture is unavailable")
        return await self._download(
            "/cgi-bin/download_pcap", Path(destination), "packet capture"
        )

    async def system_serial_number(self) -> str:
        """Read the nonblank System Info serial without changing ATA settings."""
        values = await self._values_get(("serial_number",))
        serial = values.get("serial_number")
        if not isinstance(serial, str) or not serial.strip():
            raise ATAProtocolError("ATA did not return a valid system serial number")
        return serial

    async def fxs_recording_status(self) -> FXSRecordingState:
        """Return current FXS recording activity and file availability."""
        payload = await self._get_json("/cgi-bin/api-get_recordstate")
        results = payload.get("results")
        if not isinstance(results, list) or not results or not isinstance(results[0], Mapping):
            raise ATAProtocolError("ATA returned invalid FXS recording state")
        state = results[0].get("state")
        exists = results[0].get("exist")
        if (
            not isinstance(state, str) or not isinstance(exists, (str, bool))
            or str(exists).lower() not in ("true", "false")
        ):
            raise ATAProtocolError("ATA returned invalid FXS recording state")
        _, separator, port_text = state.partition(",")
        match = re.fullmatch(r"(?:FXS(?: port )?)?([1-9][0-9]*)", port_text) if separator else None
        try:
            port = int(match[1]) if match else None
        except ValueError:
            port = None
        return FXSRecordingState(
            state=state,
            exists=str(exists).lower() == "true",
            port=port,
        )

    async def fxs_recording_start(self, *, port: int = 1) -> None:
        """Start FXS recording on ``port``, replacing prior ATA data if needed."""
        await self._fxs_recording_command(start=True, port=port)

    async def fxs_recording_stop(self, *, port: int = 1) -> None:
        """Stop FXS recording on ``port``."""
        await self._fxs_recording_command(start=False, port=port)

    async def fxs_recording_delete(self) -> None:
        """Explicitly discard the ATA recording; raw download never deletes it."""
        payload = await self._post_form("/cgi-bin/delete_debugrecord", {})
        self._require_success(payload)

    async def fxs_recording_download(self, destination: str | Path) -> Path:
        """Stream the available FXS recording to ``destination`` atomically."""
        state = await self.fxs_recording_status()
        if not state.exists:
            raise ATACaptureUnavailableError("ATA FXS recording is unavailable")
        return await self._download(
            "/cgi-bin/download_debugrecord", Path(destination), "FXS recording"
        )

    async def syslog_disable(self) -> None:
        """Clear the syslog destination and apply NONE, preserving other settings.

        This is explicit: closing a client never resets device configuration.
        Errors are surfaced to callers without automatically replaying the write.
        """
        payload = await self._post_form(
            "/cgi-bin/api.values.post", {"P207": "", "P208": "0", "apply": "1"}
        )
        self._require_success(payload)

    async def syslog_enable(
        self,
        destination: str,
        *,
        level: str = "DEBUG",
        include_sip: bool = True,
    ) -> None:
        """Configure UDP syslog with RFC3164 headers on the ATA.

        ``destination`` must be a concrete host address rather than an
        unspecified receiver bind address such as ``0.0.0.0``.
        """
        self._validate_syslog_destination(destination)
        try:
            level_value = _SYSLOG_LEVELS[level.upper()]
        except (AttributeError, KeyError):
            allowed_levels = ", ".join(_SYSLOG_LEVELS)
            raise ValueError(f"level must be one of: {allowed_levels}") from None

        values = await self._values_get(("P207", "P208", "P8402", "P8723", "P1387"))
        form = {
            field: str(values[field])
            for field in ("P207", "P208", "P8402", "P8723", "P1387")
            if field in values
        }
        form.update(
            {
                "P207": destination,
                "P208": level_value,
                "P8402": "0",
                "P8723": "1",
                "P1387": "1" if include_sip else "0",
                "apply": "1",
            }
        )
        payload = await self._post_form("/cgi-bin/api.values.post", form)
        self._require_success(payload)

    async def port_status(self) -> PortStatusSnapshot:
        """Return immutable, unnormalized firmware fields and model metadata.

        Verified profiles include all eight HT818/HT818V2 ports. Registration
        interpretation belongs to callers; unknown returned fields are retained.
        """
        base_info = await self._post_form("/cgi-bin/api-get_system_base_info", {})
        model = self._model_from_payload(base_info)
        values = await self._values_get(self._port_status_fields(model))
        return PortStatusSnapshot(
            model=model,
            fields=MappingProxyType({str(key): str(value) for key, value in values.items()}),
        )

    @staticmethod
    def _model_from_payload(payload: Mapping[str, Any]) -> str | None:
        """Return model metadata from common ATA base-info response shapes."""
        candidates: list[Mapping[str, Any]] = [payload]
        body = payload.get("body")
        if isinstance(body, Mapping):
            candidates.append(body)
        results = payload.get("results")
        if isinstance(results, list) and results and isinstance(results[0], Mapping):
            candidates.append(results[0])

        for mapping in candidates:
            for field in ("model", "Model", "product", "product_name"):
                value = mapping.get(field)
                if isinstance(value, str) and value:
                    return value
        return None

    @staticmethod
    def _port_status_fields(model: str | None) -> tuple[str, ...]:
        """Select the discovered field profile for a model or safe fallback."""
        if model is not None:
            normalized = model.upper().removesuffix("V2")
            fields = _PORT_STATUS_FIELDS_BY_MODEL.get(normalized)
            if fields is not None:
                return fields
        return _FALLBACK_PORT_STATUS_FIELDS

    @staticmethod
    def _validate_syslog_destination(destination: str) -> None:
        """Reject empty and unspecified IP destinations before ATA mutation."""
        if not destination or destination.strip() != destination:
            raise ValueError("destination must be a non-empty host address")
        try:
            address = ipaddress.ip_address(destination)
        except ValueError:
            return
        if address.is_unspecified:
            raise ValueError("destination must not be an unspecified bind address")

    async def _fxs_recording_command(self, *, start: bool, port: int) -> None:
        """Send the ATA FXS recording start or stop command."""
        if port < 1:
            raise ValueError("port must be at least 1")
        payload = await self._post_form(
            "/cgi-bin/api-port_record",
            {
                "record_port_id": str(port),
                "auto_del_old_files": "1",
                "gnke": "0b82",
                "start": "1" if start else "0",
            },
        )
        self._require_success(payload)

    async def _packet_capture_command(self, *, start: bool) -> None:
        """Send the ATA packet-capture start or stop command."""
        capture_option = "0"
        if not start:
            values = await self._values_get(("P22419",))
            capture_option = values.get("P22419")
            if not isinstance(capture_option, str):
                raise ATAProtocolError("ATA did not return packet-capture settings")
        payload = await self._post_form(
            "/cgi-bin/api-pcap",
            {
                "P22419": capture_option,
                "gnke": "0b82",
                "start": "1" if start else "0",
            },
        )
        self._require_success(payload)

    @staticmethod
    def _capture_state_from_payload(payload: Mapping[str, Any]) -> CaptureState:
        """Decode one ATA diagnostics-state response."""
        results = payload.get("results")
        if not isinstance(results, list) or not results or not isinstance(results[0], Mapping):
            raise ATAProtocolError("ATA returned invalid capture state")
        state = results[0].get("state")
        exists = results[0].get("exist")
        if not isinstance(state, str) or not isinstance(exists, (str, bool)):
            raise ATAProtocolError("ATA returned invalid capture state")
        return CaptureState(state=state, exists=str(exists).lower() == "true")

    async def _download(self, path: str, destination: Path, label: str) -> Path:
        """Stream an authenticated ATA download into an atomic destination."""
        token = await self._ensure_session()
        temporary_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                delete=False,
                dir=destination.parent,
                prefix=f".{destination.name}.",
                suffix=".part",
            ) as stream:
                temporary_path = Path(stream.name)

            async with self._client.stream(
                "GET",
                self._url(path),
                params={"session_token": token},
            ) as response:
                if response.is_error:
                    if response.status_code in {401, 403}:
                        raise ATAAuthenticationError("ATA authentication failed")
                    raise ATADownloadError(
                        f"ATA {label} download returned HTTP status {response.status_code}"
                    )
                async with aiofiles.open(temporary_path, "wb") as stream:
                    async for chunk in response.aiter_bytes():
                        await stream.write(chunk)

            temporary_path.replace(destination)
            return destination
        except ATAError:
            raise
        except (OSError, httpx2.HTTPError):
            raise ATADownloadError(f"ATA {label} download failed") from None
        finally:
            if temporary_path is not None:
                try:
                    temporary_path.unlink(missing_ok=True)
                except OSError:
                    pass

    async def _ensure_session(self) -> str:
        """Return a valid session token, logging in lazily when needed."""
        if self._session_token is None:
            await self._login()
        if self._session_token is None:
            raise ATAAuthenticationError("ATA authentication failed")
        return self._session_token

    async def _login(self) -> None:
        """Authenticate against the ATA form-login endpoint."""
        encoded_password = base64.b64encode(self._password.encode("utf-8")).decode("ascii")
        payload = await self._request_json(
            "POST",
            "/cgi-bin/dologin",
            data={"username": self.username, "P2": encoded_password},
            authenticated=False,
        )
        token = self._token_from_payload(payload)
        if self._is_error_payload(payload) or token is None:
            raise ATAAuthenticationError("ATA authentication failed")
        self._session_token = token

    async def _post_form(
        self, path: str, data: Mapping[str, str]
    ) -> dict[str, Any]:
        """POST an authenticated form and return its decoded JSON response."""
        token = await self._ensure_session()
        form = dict(data)
        form["session_token"] = token
        return await self._request_json("POST", path, data=form, authenticated=True)

    async def _get_json(self, path: str) -> dict[str, Any]:
        """GET an authenticated ATA endpoint and return its decoded JSON response."""
        token = await self._ensure_session()
        return await self._request_json(
            "GET", path, params={"session_token": token}, authenticated=True
        )

    async def _values_get(self, fields: tuple[str, ...]) -> dict[str, Any]:
        """Return ATA configuration values for the requested field identifiers."""
        if not fields:
            raise ValueError("at least one ATA field is required")
        payload = await self._post_form(
            "/cgi-bin/api.values.get", {"request": ":".join(fields)}
        )
        self._require_success(payload)
        body = payload.get("body")
        if not isinstance(body, dict):
            raise ATAProtocolError("ATA returned invalid configuration values")
        return body

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        data: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
        authenticated: bool,
    ) -> dict[str, Any]:
        """Perform one ATA request and decode its JSON object response."""
        if self._closed:
            raise RuntimeError("ATAClient is closed")
        try:
            response = await self._client.request(
                method, self._url(path), data=data, params=params
            )
        except httpx2.HTTPError:
            raise ATAConnectionError("ATA request failed") from None

        if response.is_error:
            if authenticated and response.status_code in {401, 403}:
                raise ATAAuthenticationError("ATA authentication failed")
            raise ATAConnectionError(f"ATA returned HTTP status {response.status_code}")

        try:
            payload = response.json()
        except (ValueError, TypeError):
            raise ATAProtocolError("ATA returned invalid JSON") from None
        if not isinstance(payload, dict):
            raise ATAProtocolError("ATA returned an invalid JSON response")

        token = self._token_from_payload(payload)
        if token is not None and authenticated:
            self._session_token = token
        return payload

    @staticmethod
    def _token_from_payload(payload: Mapping[str, Any]) -> str | None:
        """Extract a session token from supported ATA response shapes."""
        for mapping in (payload, payload.get("body")):
            if not isinstance(mapping, Mapping):
                continue
            for field in ("session_token", "token"):
                token = mapping.get(field)
                if isinstance(token, str) and token:
                    return token
        return None

    @staticmethod
    def _is_error_payload(payload: Mapping[str, Any]) -> bool:
        """Return whether an ATA JSON response has an explicit error status."""
        return payload.get("response") == "error"

    @classmethod
    def _require_success(cls, payload: Mapping[str, Any]) -> None:
        """Raise a protocol error when an ATA command reports failure."""
        if cls._is_error_payload(payload) or payload.get("response") != "success":
            raise ATAProtocolError("ATA reported a request failure")


__all__ = [
    "ATACaptureUnavailableError",
    "ATAAuthenticationError",
    "ATAClient",
    "ATAConnectionError",
    "ATADownloadError",
    "ATAError",
    "ATAProtocolError",
    "CaptureState",
    "DEFAULT_BASE_URL",
    "DEFAULT_PASSWORD",
    "DEFAULT_USERNAME",
    "FXSRecordingState",
    "PortStatusSnapshot",
]
