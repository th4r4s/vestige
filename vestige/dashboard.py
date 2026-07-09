"""Animated live-scan dashboard built on :mod:`rich.live`.

A single self-refreshing panel shown while the live crawler runs, instead of a
scrolling list of URLs:

- a cyan spinner + a colour progress bar that fills toward the page cap,
- a per-category found tally that turns **green** the moment a kind has a hit,
- the page currently being scanned,
- a live feed of the most recent discoveries,
- the page count and an elapsed clock.

The panel keeps animating (spinner, clock) between page callbacks because
:class:`rich.live.Live` auto-refreshes in the background.
"""

from __future__ import annotations

from collections import deque
from urllib.parse import urlsplit

from rich.console import Group
from rich.live import Live
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text

_ICON = {
    "email": "📧",
    "phone": "📞",
    "social": "🔗",
    "crypto": "🪙",
    "geo": "📍",
}
_ORDER = ("email", "phone", "social", "crypto", "geo")


def _short(url: str, width: int = 64) -> str:
    if not url:
        return ""
    parts = urlsplit(url)
    shown = (parts.netloc + parts.path) or url
    return shown if len(shown) <= width else shown[: width - 1] + "…"


class LiveScanDashboard:
    """Context-managed live dashboard driven by an ``on_page`` callback."""

    def __init__(self, *, title: str, categories: set[str], total: int) -> None:
        self.title = title
        self.categories = [k for k in _ORDER if k in categories]
        self.counts: dict[str, int] = {}
        self.current = ""
        self.index = 0
        self.recent: deque[tuple[str, str]] = deque(maxlen=6)
        self.progress = Progress(
            SpinnerColumn(style="cyan"),
            BarColumn(
                bar_width=30,
                style="grey37",
                complete_style="cyan",
                finished_style="green",
                pulse_style="cyan",
            ),
            TextColumn("[bold]📄 {task.completed:.0f}[/]"),
            TimeElapsedColumn(),
        )
        self.task = self.progress.add_task("", total=max(1, total))
        self._live = Live(self._render(), refresh_per_second=12, transient=False)

    # -- renderables ------------------------------------------------------
    def _counts_text(self) -> Text:
        text = Text()
        for i, kind in enumerate(self.categories):
            if i:
                text.append("    ")
            n = self.counts.get(kind, 0)
            text.append(f"{_ICON.get(kind, kind)} {n}", style="bold green" if n else "dim")
        return text

    def _finds(self) -> Table:
        grid = Table.grid(padding=(0, 1))
        grid.add_column(no_wrap=True)
        grid.add_column(no_wrap=True, overflow="ellipsis")
        for kind, value in self.recent:
            grid.add_row(_ICON.get(kind, kind), Text(_short(value, 60), style="cyan"))
        return grid

    def _render(self) -> Panel:
        current = Text("→ ", style="dim")
        current.append(_short(self.current), style="dim italic")
        group = Group(self.progress, self._counts_text(), current, self._finds())
        return Panel(group, title=self.title, border_style="cyan", padding=(0, 1))

    # -- driving ----------------------------------------------------------
    def update(self, url: str, index: int, counts: dict[str, int], new_finds=()) -> None:
        self.current = url
        self.index = index
        self.counts = counts
        for kind, value in new_finds:
            self.recent.appendleft((kind, value))
        self.progress.update(self.task, completed=min(index, int(self.progress.tasks[0].total or index)))
        self._live.update(self._render())

    def finish(self) -> None:
        done = max(self.index, 1)
        self.progress.update(self.task, total=done, completed=done)
        self._live.update(self._render())

    def __enter__(self) -> "LiveScanDashboard":
        self._live.__enter__()
        return self

    def __exit__(self, *exc) -> None:
        self._live.__exit__(*exc)
