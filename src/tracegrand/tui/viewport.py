"""Terminal-cell pane geometry and coordinated horizontal viewports."""

from __future__ import annotations

from dataclasses import dataclass


MINIMUM_WIDTH = 80
TIMESTAMP_WIDTH = 12
FRAME_WIDTH = 2
SCROLLBAR_WIDTH = 1


@dataclass(frozen=True, slots=True)
class PaneGeometry:
    """Coordinates inside the frame, excluding the reserved vertical scrollbar.

    Reserve descriptions from the full outer window width, not from its
    remaining content width. All panes use half-open terminal-cell intervals.
    The arrow region takes the space left after descriptions, time, and chrome.
    """

    window_width: int
    content_width: int
    entity_width: int
    description_width: int
    timestamp_width: int = TIMESTAMP_WIDTH

    @classmethod
    def for_window(cls, width: int) -> PaneGeometry:
        """Compute a supported layout; smaller windows use the app's size gate."""
        if width < MINIMUM_WIDTH:
            raise ValueError(f"window must be at least {MINIMUM_WIDTH} columns wide")
        content_width = width - FRAME_WIDTH - SCROLLBAR_WIDTH
        description_width = (width + 2) // 3
        entity_width = content_width - TIMESTAMP_WIDTH - 2 - description_width
        return cls(width, content_width, entity_width, description_width)

    @property
    def entity_start(self) -> int:
        return self.timestamp_width + 1

    @property
    def entity_end(self) -> int:
        return self.entity_start + self.entity_width

    @property
    def description_start(self) -> int:
        return self.entity_end + 1

    @property
    def description_end(self) -> int:
        return self.description_start + self.description_width


@dataclass(slots=True)
class HorizontalViewport:
    """One coordinator for entity-world and description-cell offsets.

    Entity offsets measure the cells between the outer entity lifelines.
    Leading/trailing title space may extend over the otherwise blank headers
    above the timestamp and description panes, centering outer titles/controls
    over the shared pane dividers.
    Descriptions may pan only when entities are at their right-hand limit.
    A gesture never spends leftover movement in the other viewport.
    """

    geometry: PaneGeometry
    entity_extent: int = 0
    description_extent: int = 0
    entity_offset: int = 0
    description_offset: int = 0
    entity_leading: int = 0
    entity_trailing: int = 0

    @property
    def header_start(self) -> int:
        return max(0, self.geometry.entity_start - self.entity_leading)

    @property
    def header_end(self) -> int:
        return min(
            self.geometry.window_width - FRAME_WIDTH,
            self.geometry.entity_end + self.entity_trailing,
        )

    @property
    def header_width(self) -> int:
        return self.header_end - self.header_start

    @property
    def header_crop(self) -> int:
        """Title-world cells clipped by the outer frame, before entity panning."""
        return max(0, self.entity_leading - self.geometry.entity_start)

    @property
    def max_entity_offset(self) -> int:
        return max(0, self.entity_extent - self.geometry.entity_width)

    @property
    def max_description_offset(self) -> int:
        return max(0, self.description_extent - self.geometry.description_width)

    def configure(
        self,
        *,
        geometry: PaneGeometry | None = None,
        entity_extent: int | None = None,
        description_extent: int | None = None,
        entity_leading: int | None = None,
        entity_trailing: int | None = None,
    ) -> None:
        """Recompute bounds, returning to entities if a new right edge is hidden."""
        if geometry is not None:
            self.geometry = geometry
        if entity_extent is not None:
            self.entity_extent = max(0, entity_extent)
        if description_extent is not None:
            self.description_extent = max(0, description_extent)
        if entity_leading is not None:
            self.entity_leading = max(0, entity_leading)
        if entity_trailing is not None:
            self.entity_trailing = max(0, entity_trailing)
        self.entity_offset = max(0, min(self.entity_offset, self.max_entity_offset))
        self.description_offset = max(
            0, min(self.description_offset, self.max_description_offset)
        )
        if self.entity_offset < self.max_entity_offset:
            self.description_offset = 0

    def pan(self, amount: int) -> bool:
        """Apply one left/right gesture, returning whether any offset changed."""
        before = self.entity_offset, self.description_offset
        if amount > 0:
            if self.entity_offset < self.max_entity_offset:
                self.entity_offset = min(self.entity_offset + amount, self.max_entity_offset)
            else:
                self.description_offset = min(
                    self.description_offset + amount, self.max_description_offset
                )
        elif amount < 0:
            if self.description_offset:
                self.description_offset = max(0, self.description_offset + amount)
            else:
                self.entity_offset = max(0, self.entity_offset + amount)
        return before != (self.entity_offset, self.description_offset)

    def reveal_entity(self, start: int, end: int) -> bool:
        """Reveal a focused entity slot without creating a private control offset."""
        before = self.entity_offset, self.description_offset
        start -= self.header_crop
        end -= self.header_crop
        if start < self.entity_offset:
            self.entity_offset = start
        elif end > self.entity_offset + self.header_width:
            self.entity_offset = end - self.header_width
        self.configure()
        return before != (self.entity_offset, self.description_offset)
