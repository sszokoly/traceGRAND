"""Bounded hardware evidence, independent of events, HTTP work, and rendering.

Recorded profiles select preload topology; connected profiles are physical
registration authority. A ready trace can contribute additional display
profiles. Display evidence is monotonic for one app, not reset by Clear/Stop.
"""

from collections.abc import Mapping
import re

from ..ata import PortStatusSnapshot


# Stable parser PORTn order is physical analog order, not SIP account order.
_PORT_LAYOUTS: dict[str, tuple[str, ...]] = {
    "HT801": ("FXS1",),
    "HT802": ("FXS1", "FXS2"),
    "HT812": ("FXS1", "FXS2"),
    "HT814": tuple(f"FXS{number}" for number in range(1, 5)),
    "HT818": tuple(f"FXS{number}" for number in range(1, 9)),
    "HT503": ("FXS1", "FXO1"),
    "HT813": ("FXS1", "FXO1"),
}


def known_model(value: str | None) -> str | None:
    """Normalize only supported models, preserving safe V2 provenance."""
    model = re.sub(r"[\s_-]", "", (value or "").upper()).removeprefix("GRANDSTREAM")
    return model if model.removesuffix("V2") in _PORT_LAYOUTS else None


def model_ports(model: str | None) -> dict[str, str]:
    """Return a fresh mapping without inferring hardware from port traffic."""
    name = known_model(model)
    return {
        f"PORT{index}": label
        for index, label in enumerate(
            _PORT_LAYOUTS[name.removesuffix("V2")] if name is not None else (), start=1,
        )
    }


def port_labels(snapshot: PortStatusSnapshot) -> dict[str, str]:
    """Import-compatible adapter for immutable raw ATA snapshots."""
    return model_ports(snapshot.model)


class HardwareLayout:
    """Own known model sets only; never retain raw headers or unknown strings."""

    def __init__(self, *, input_supplied: bool = False, override: str | None = None) -> None:
        self.input_supplied = input_supplied
        self.overridden = override is not None
        self.override = known_model(override)
        self.connected_model: str | None = None
        self.live_ready = False
        self._capture_models: set[str] = set()
        self._live_models: set[str] = set()
        self._display_models: set[str] = {self.override} if self.override is not None else set()

    @property
    def capture_models(self) -> frozenset[str]:
        return frozenset(self._capture_models)

    def observe_capture(self, value: str) -> bool:
        model = known_model(value)
        if model is None or model in self._capture_models:
            return False
        self._capture_models.add(model)
        if not self.overridden:
            self._display_models.add(model)
        return True

    def observe_connected(self, value: str | None) -> bool:
        model = known_model(value)
        if model == self.connected_model:
            return False
        self.connected_model = model
        if model is not None and (
            self.live_ready or (not self.input_supplied and not self.overridden)
        ):
            self._display_models.add(model)
        elif self.live_ready:
            self._display_models.update(self._live_models)
        return True

    def observe_live(self, value: str) -> bool:
        model = known_model(value)
        if model is None or model in self._live_models:
            return False
        self._live_models.add(model)
        if self.live_ready and self.connected_model is None:
            self._display_models.add(model)
        return True

    def begin_live(self) -> None:
        """New follower generation: old display lanes survive, pending evidence does not."""
        self.live_ready = False
        self._live_models.clear()

    def activate_live(self) -> None:
        """Called only after acquisition and enabled ATA setup are ready."""
        self.live_ready = True
        if self.connected_model is not None:
            self._display_models.add(self.connected_model)
        else:
            self._display_models.update(self._live_models)

    def stop_live(self) -> None:
        self.live_ready = False
        self._live_models.clear()

    def _assignments(self) -> dict[str, set[str]]:
        assignments: dict[str, set[str]] = {}
        for model in self._display_models:
            for key, label in model_ports(model).items():
                assignments.setdefault(key, set()).add(label)
        return assignments

    @property
    def ports(self) -> dict[str, str]:
        """Compatible union; a contradictory FXS/FXO slot stays explicitly unknown."""
        return {
            key: next(iter(labels)) if len(labels) == 1 else f"Analog {key[4:]}?"
            for key, labels in sorted(self._assignments().items(), key=lambda item: int(item[0][4:]))
        }

    @property
    def has_conflicts(self) -> bool:
        return any(len(labels) > 1 for labels in self._assignments().values())

    def registration_ports(self, displayed: Mapping[str, str]) -> dict[str, str]:
        """Only physical API evidence authorizes registration, never a display seed."""
        return {
            key: label for key, label in model_ports(self.connected_model).items()
            if label.startswith("FXS") and displayed.get(key) == label
        }

    def recording_ports(self, displayed: Mapping[str, str]) -> dict[str, str]:
        """Live evidence takes precedence; an explicit model can select candidates."""
        model = self.connected_model or self.override
        return {
            key: label for key, label in model_ports(model).items()
            if label.startswith("FXS") and displayed.get(key) == label
        }

    @property
    def notice(self) -> str:
        """Safe provenance without echoing unknown model text or device identities."""
        connected = self.connected_model or "unknown"
        if self.input_supplied:
            capture = ", ".join(sorted(self._capture_models)) or "unknown"
            text = f"Capture: {capture} | Live: {connected}"
            if self.overridden:
                text += f" | Layout override: {self.override or 'unknown'}"
            if any(key not in model_ports(self.connected_model) for key in self.ports):
                text += " | historical-only ports: registration blank"
        elif self.overridden:
            text = self.override or "Unknown model · analog types unknown"
            if self.connected_model is not None and self.connected_model != self.override:
                text += f" | Live: {connected}"
        else:
            text = self.connected_model or "Hardware unknown"
        if self._live_models and self.connected_model is None:
            text += " | Live log: " + ", ".join(sorted(self._live_models))
        if self.has_conflicts:
            text += " | analog type conflict"
        return text
