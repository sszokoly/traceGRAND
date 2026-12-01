"""Bounded, terminable regex execution for display-only projections.

One owner submits at most one 128-entry batch. Waiting events belong to the
authoritative buffer, never an executor queue. No worker receives a widget,
parser, receiver, or mutable application state. Errors omit search text and
wire payloads. Cheap filters never create a process.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from contextlib import redirect_stderr
from dataclasses import dataclass
import multiprocessing
from multiprocessing.process import BaseProcess
import os

from ..events import SIPEvent
from .buffer import EventBuffer, RetainedEntry
from .filtering import FilterError, FilterSettings, cheap_match, compiled_patterns


# These execution budgets are independent of event capacity. The candidate
# budget includes lock handoff, process startup/validation, and admitted tails.
BATCH_SIZE = 128
BATCH_SECONDS = 1.0
APPLICATION_SECONDS = 10.0


@dataclass(frozen=True, slots=True)
class RegexResult:
    matches: tuple[bool, ...]
    pid: int
    cache_hits: int


def _regex_batch(patterns: tuple[str, ...], messages: tuple[str, ...]) -> RegexResult:
    """Spawn-safe entry point; compiling an empty batch still validates patterns."""
    compiled = compiled_patterns(patterns)
    return RegexResult(
        tuple(any(pattern.search(message) is not None for pattern in compiled)
              for message in messages),
        os.getpid(), compiled_patterns.cache_info().hits,
    )


def _reap(processes: tuple[BaseProcess, ...]) -> None:
    for process in processes:
        process.join(timeout=1)
        if process.is_alive():
            process.kill()
            process.join()


class RegexWorker:
    """Lazy process ownership; cancellation interrupts computation, not just wait."""

    def __init__(self) -> None:
        self._executor: ProcessPoolExecutor | None = None
        self._inflight: asyncio.Future[RegexResult] | None = None
        self.last_result: RegexResult | None = None

    async def _call(self, patterns: tuple[str, ...], messages: tuple[str, ...]) -> tuple[bool, ...]:
        if self._inflight is not None:
            raise RuntimeError("only one regex batch may be in flight")
        try:
            async with asyncio.timeout(BATCH_SECONDS):
                # Textual's captured stderr has fileno() == -1. Python's spawn
                # resource tracker forwards that descriptor unless supplied a
                # real one. Restore the stream before any await/UI processing;
                # do not eagerly start a process for cheap-only applications.
                with open(os.devnull, "w") as stderr, redirect_stderr(stderr):
                    if self._executor is None:
                        self._executor = ProcessPoolExecutor(
                            max_workers=1, mp_context=multiprocessing.get_context("spawn"),
                        )
                    self._inflight = asyncio.wrap_future(
                        self._executor.submit(_regex_batch, patterns, messages),
                    )
                self.last_result = await self._inflight
                return self.last_result.matches
        except asyncio.CancelledError:
            await self.close()
            raise
        except FilterError:
            raise
        except TimeoutError:
            await self.close()
            raise FilterError("Error: filter evaluation timed out") from None
        except Exception:
            await self.close()
            raise FilterError("Error: filter evaluation failed") from None
        finally:
            self._inflight = None

    async def validate(self, settings: FilterSettings) -> None:
        if settings.patterns:
            await self._call(settings.patterns, ())
        else:
            await asyncio.sleep(0)

    async def match(
        self, settings: FilterSettings, entries: tuple[RetainedEntry, ...],
    ) -> tuple[bool, ...]:
        if len(entries) > BATCH_SIZE:
            raise ValueError("matching batch exceeds BATCH_SIZE")
        decisions = [cheap_match(settings, entry.sip) for entry in entries]
        unresolved = [index for index, decision in enumerate(decisions) if decision is None]
        if unresolved:
            messages = []
            for index in unresolved:
                event = entries[index].event
                assert isinstance(event, SIPEvent)
                messages.append(event.body)
            results = await self._call(settings.patterns, tuple(messages))
            for index, result in zip(unresolved, results, strict=True):
                decisions[index] = result
        else:
            await asyncio.sleep(0)
        return tuple(bool(decision) for decision in decisions)

    async def close(self) -> None:
        executor, self._executor = self._executor, None
        if executor is None:
            return
        # The public termination API releases its process references. Retain
        # handles before calling it so exit can also await actual process reaping.
        processes = tuple(dict(executor._processes or {}).values())
        executor.terminate_workers()
        await asyncio.to_thread(_reap, processes)
        executor.shutdown(wait=True, cancel_futures=True)


class ProjectionCoordinator:
    """Versioned projection ownership with one candidate and one live cursor.

    Snapshots/visible lists contain references, bounded by buffer capacity.
    Each result is paired with epoch + filter/submission generations and entry
    keys. A lock hands worker ownership from canceled work to its successor only
    after cancellation has terminated/reaped the old computation.

    ``error`` freezes a failed live cursor (never silently discarding entries).
    ``candidate_error`` rejects only a draft. Successful application or Clear
    recovers pending entries; failed/canceled drafts resume the confirmed cursor.
    Callbacks run synchronously at checked commit points in the owning UI loop.
    """

    def __init__(
        self, buffer: EventBuffer, *,
        replace: Callable[[tuple[RetainedEntry, ...]], None],
        append: Callable[[tuple[RetainedEntry, ...]], None],
        status: Callable[[], None] = lambda: None,
    ) -> None:
        self.buffer = buffer
        self.replace = replace
        self.append = append
        self.status = status
        self.worker = RegexWorker()
        self.settings = FilterSettings()
        self.filter_generation = 0
        self.submission_generation = 0
        self.cursor = 0
        self.visible: list[RetainedEntry] = []
        self.error = ""
        self.candidate_error = ""
        self._operation = asyncio.Lock()
        self._live_task: asyncio.Task[None] | None = None
        self._candidate_task: asyncio.Task[bool] | None = None
        self._retiring: set[asyncio.Task] = set()
        self._closed = False

    @property
    def token(self) -> tuple[int, int, int]:
        return self.buffer.epoch, self.filter_generation, self.submission_generation

    def _current(self, token: tuple[int, int, int]) -> bool:
        return not self._closed and self.token == token

    def kick(self) -> None:
        if self._closed or self._candidate_task is not None or self._live_task is not None or self.error:
            return
        if self.cursor >= len(self.buffer):
            return
        if self.settings == FilterSettings():
            # No evaluation is needed at all in the default view. Preserve
            # synchronous batching for existing ingestion/Stop flush callers.
            entries = self.buffer.slice(self.cursor)
            self.cursor += len(entries)
            self.visible.extend(entries)
            self.append(entries)
            return
        self._live_task = asyncio.create_task(self._live(self.token))

    async def _live(self, token: tuple[int, int, int]) -> None:
        try:
            async with self._operation:
                while self._current(token) and self.cursor < len(self.buffer):
                    entries = self.buffer.slice(self.cursor, self.cursor + BATCH_SIZE)
                    matches = await self.worker.match(self.settings, entries)
                    if not self._current(token):
                        return
                    visible = tuple(entry for entry, match in zip(entries, matches, strict=True) if match)
                    self.cursor += len(entries)
                    self.visible.extend(visible)
                    if visible:
                        self.append(visible)
                    self.status()
        except FilterError as error:
            if self._current(token):
                self.error = str(error)
                self.status()
        finally:
            if self._live_task is asyncio.current_task():
                self._live_task = None

    def _cancel_jobs(self) -> None:
        self.submission_generation += 1
        for task in (self._candidate_task, self._live_task):
            if task is not None:
                task.cancel()
                self._retiring.add(task)
                task.add_done_callback(self._retiring.discard)
        self._candidate_task = self._live_task = None

    def submit(self, settings: FilterSettings) -> asyncio.Task[bool]:
        self._cancel_jobs()
        self.candidate_error = ""
        self._candidate_task = asyncio.create_task(self._candidate(settings, self.token))
        return self._candidate_task

    async def _candidate(self, settings: FilterSettings, token: tuple[int, int, int]) -> bool:
        try:
            async with asyncio.timeout(APPLICATION_SECONDS):
                async with self._operation:
                    await self.worker.validate(settings)
                    cursor = 0
                    visible: list[RetainedEntry] = []
                    while self._current(token) and cursor < len(self.buffer):
                        # A bounded immutable snapshot chunk, then the admitted
                        # tail. No yield occurs between caught-up check/commit.
                        entries = self.buffer.slice(cursor, cursor + BATCH_SIZE)
                        matches = await self.worker.match(settings, entries)
                        if not self._current(token):
                            return False
                        visible.extend(entry for entry, match in zip(entries, matches, strict=True) if match)
                        cursor += len(entries)
                    if not self._current(token):
                        return False
                    self.settings = settings
                    self.filter_generation += 1
                    self.cursor = cursor
                    self.visible = visible
                    self.error = ""
                    self.replace(tuple(visible))
                    self.status()
                    return True
        except (FilterError, TimeoutError) as error:
            if self._current(token):
                self.candidate_error = (
                    str(error) if isinstance(error, FilterError)
                    else "Error: filter application timed out"
                )
                self.status()
            return False
        finally:
            if self._candidate_task is asyncio.current_task():
                self._candidate_task = None
                self.kick()

    def cancel_candidate(self) -> None:
        self._cancel_jobs()
        self.candidate_error = ""
        self.kick()

    def clear(self) -> None:
        self._cancel_jobs()
        self.buffer.clear()
        self.visible.clear()
        self.cursor = 0
        self.error = self.candidate_error = ""
        self.replace(())
        self.status()

    async def close(self) -> None:
        self._closed = True
        self._cancel_jobs()
        await asyncio.gather(*self._retiring, return_exceptions=True)
        await self.worker.close()
