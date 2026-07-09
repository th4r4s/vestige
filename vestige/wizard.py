"""Interactive wizard: language → source → domain → depth → grouped report.

This is the default experience when ``vestige`` is run with no arguments. It
walks the analyst through a few numbered choices instead of requiring flags:

1. Interface language — English / Русский / Türkçe (shown trilingually so it can
   be picked before we know the user's language).
2. Data source — the *current* live site, the *previous* archived history, or
   *both*.
3. The target domain.
4. For live crawling, how deep to follow links (0-10).

It then scans the selected source(s) and prints a categorised, localized report
(email / phone / social / crypto / people) plus a CSV, reusing the same engine
and extractors as the flag-based CLI.
"""

from __future__ import annotations

import logging
import sys
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import requests

from vestige import audit, report, sources
from vestige.cdx import DEFAULT_USER_AGENT
from vestige.translations import available_languages, t
from vestige.live import MAX_DEPTH, MIN_DEPTH

log = logging.getLogger(__name__)

#: Endonyms shown in the language menu (which is displayed before a language is
#: chosen, so it can't be localized itself).
_LANG_NAMES = {"en": "English", "ru": "Русский", "tr": "Türkçe"}

_DEFAULT_DEPTH = 2

#: Page cap for the live crawl — also the live progress bar's nominal total.
_LIVE_MAX_PAGES = 300


def _prompt(msg: str = "> ") -> str:
    """Read one line. Propagates EOFError so the caller can abort cleanly."""
    return input(msg).strip()


def _menu(title: str, options: list[tuple[str, str]], invalid_msg: str) -> str:
    """Show a numbered menu of ``(key, label)`` and return the chosen key."""
    print(title)
    for i, (_key, label) in enumerate(options, 1):
        print(f"  [{i}] {label}")
    while True:
        raw = _prompt("> ")
        if raw.isdigit() and 1 <= int(raw) <= len(options):
            return options[int(raw) - 1][0]
        print(f"  {invalid_msg}")


def _choose_language() -> str:
    langs = available_languages()
    options = [(code, _LANG_NAMES.get(code, code)) for code in langs]
    # Trilingual prompt so the user can find their language first.
    return _menu("Language / Язык / Dil:", options, "?")


def _choose_source(lang: str) -> str:
    return _menu(
        "\n" + t(lang, "choose_source") + ":",
        [
            ("current", t(lang, "source_current")),
            ("archive", t(lang, "source_archive")),
            ("both", t(lang, "source_both")),
        ],
        t(lang, "invalid_choice"),
    )


def _choose_depth(lang: str) -> int:
    print("\n" + t(lang, "depth_hint"))
    while True:
        raw = _prompt(t(lang, "enter_depth") + f" [{MIN_DEPTH}-{MAX_DEPTH}] ({_DEFAULT_DEPTH}): ")
        if raw == "":
            return _DEFAULT_DEPTH
        if raw.isdigit() and MIN_DEPTH <= int(raw) <= MAX_DEPTH:
            return int(raw)
        print("  " + t(lang, "invalid_choice"))


#: Selectable identifier categories, in menu order. Keys match ``Contact.kind``
#: and the ``cat_<kind>`` translation keys.
_CATEGORIES = ("email", "phone", "social", "crypto", "geo")


def _choose_categories(lang: str) -> set[str]:
    """Let the user pick which identifier categories to surface.

    Numbered multi-select: the user types the wanted numbers comma-separated
    (e.g. ``1,4`` = only emails + crypto). An empty line means "all".
    """
    print("\n" + t(lang, "choose_categories"))
    for i, kind in enumerate(_CATEGORIES, 1):
        print(f"  [{i}] {t(lang, 'cat_' + kind)}")
    print("  " + t(lang, "categories_hint"))
    while True:
        raw = _prompt("> ")
        if raw == "":
            return set(_CATEGORIES)
        picks: set[str] = set()
        valid = True
        for part in raw.replace(" ", "").split(","):
            if part.isdigit() and 1 <= int(part) <= len(_CATEGORIES):
                picks.add(_CATEGORIES[int(part) - 1])
            else:
                valid = False
                break
        if valid and picks:
            return picks
        print("  " + t(lang, "invalid_choice"))


def _normalize_domain(raw: str) -> str | None:
    """Turn free-form input ('https://x.com/page', 'X.COM') into a bare host."""
    raw = raw.strip()
    if not raw:
        return None
    candidate = raw if "//" in raw else "//" + raw
    host = urlparse(candidate).hostname
    if not host or "." not in host:
        return None
    return host.lower()


def _ask_domain(lang: str) -> str:
    while True:
        domain = _normalize_domain(_prompt("\n" + t(lang, "enter_domain") + ": "))
        if domain:
            return domain
        print("  " + t(lang, "invalid_domain"))


def _force_utf8_io() -> None:
    """Make stdout/stderr UTF-8 so Cyrillic/Turkish never raise on Windows.

    A default Windows console is cp1252/cp866; printing "Русский" or Turkish
    glyphs there would raise ``UnicodeEncodeError`` and abort the wizard.
    ``reconfigure`` is best-effort — it silently no-ops on streams that don't
    support it (already-wrapped pipes, redirects).
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001 — never let I/O setup break the wizard
            pass


def run_wizard() -> int:
    """Run the full interactive flow. Returns a process exit code."""
    _force_utf8_io()
    try:
        lang = _choose_language()
        print(f"\n{t(lang, 'app_tagline')}")
        source = _choose_source(lang)
        categories = _choose_categories(lang)
        domain = _ask_domain(lang)
        depth = _choose_depth(lang) if source in ("current", "both") else _DEFAULT_DEPTH
    except EOFError:
        print("\n" + t("en", "cancelled"), file=sys.stderr)
        return 130

    return run_scan(lang, source, categories, domain, depth)


def run_scan(
    lang: str,
    source: str,
    categories: set[str],
    domain: str,
    depth: int,
    *,
    as_json: bool = False,
    csv_path_override: "Path | None" = None,
    no_csv: bool = False,
) -> int:
    """Scan the selected source(s) and render the grouped report.

    Shared by the interactive wizard and the one-shot CLI flags
    (``--current-site`` / ``--archive-scan`` / ``--both``), so both paths produce
    the identical grouped output, CSV, audit record and completion summary.

    ``as_json`` emits ``grouped_to_dict`` as JSON on stdout (and suppresses the
    live dashboard / text report so stdout stays clean). ``csv_path_override``
    writes the CSV to a chosen path; ``no_csv`` skips the CSV entirely.
    """
    session = requests.Session()
    session.headers.setdefault("User-Agent", DEFAULT_USER_AGENT)

    groups: list[tuple[str, list]] = []
    pages_scanned = 0
    scan_start = time.monotonic()
    try:
        if source in ("current", "both"):
            if as_json:
                # JSON output must keep stdout clean — no live dashboard.
                current = sources.scan_current(
                    domain, depth=depth, session=session,
                    max_pages=_LIVE_MAX_PAGES, kinds=categories,
                )
            else:
                from vestige.dashboard import LiveScanDashboard

                # An animated live dashboard: spinner, filling colour bar, a
                # per-category tally that turns green on a hit, the current page,
                # a feed of recent discoveries, the page count and a clock.
                with LiveScanDashboard(
                    title=t(lang, "scanning_current"),
                    categories=categories,
                    total=_LIVE_MAX_PAGES,
                ) as dash:
                    current = sources.scan_current(
                        domain,
                        depth=depth,
                        session=session,
                        max_pages=_LIVE_MAX_PAGES,
                        kinds=categories,
                        on_page=dash.update,
                    )
                    dash.finish()
                pages_scanned += dash.index
            groups.append(("current", current))

        if source in ("archive", "both"):
            if not as_json:
                print("\n" + t(lang, "scanning_archive"))
            result = sources.scan_archive(domain, session=session, progress=not as_json, lang=lang)
            pages_scanned += result.snapshots_fetched
            # The archive pipeline extracts every kind; keep only what was picked.
            archived = [s for s in result.sightings if s.contact.kind in categories]
            groups.append(("archive", archived))
    except KeyboardInterrupt:
        # Preserve whatever was gathered before Ctrl+C and still report it.
        print("\n" + t(lang, "cancelled"), file=sys.stderr)
    except Exception as exc:  # noqa: BLE001 — surface any scan failure to the user
        # Report the failure but DON'T discard results already collected — e.g.
        # a successful live pass before the archive step raised. Fall through to
        # render/save whatever is in ``groups``.
        log.debug("scan failed", exc_info=True)
        print(t(lang, "error_generic", err=str(exc)), file=sys.stderr)

    has_any = any(sightings for _, sightings in groups)
    csv_path: Path | None = None
    if has_any and not no_csv:
        if csv_path_override is not None:
            csv_path = Path(csv_path_override)
        else:
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            csv_path = Path.cwd() / f"{report._sanitize_filename(domain)}_{stamp}.csv"
        report.write_grouped_csv(csv_path, groups)

    # Chain-of-custody: record exactly what was queried, what URLs were touched,
    # and a SHA-256 of the exported CSV for tamper-evidence. Best-effort.
    audit.record(
        {
            "action": "scan",
            "domain": domain,
            "source": source,
            "categories": sorted(categories),
            "depth": depth if source in ("current", "both") else None,
            "counts": {key: len(grp) for key, grp in groups},
            "urls_touched": sorted(
                {s.source_url for _key, grp in groups for s in grp}
            )[:1000],
            "csv_path": str(csv_path) if csv_path else None,
            "csv_sha256": audit.sha256_file(csv_path) if csv_path else None,
        }
    )

    if as_json:
        import json as _json

        payload = report.grouped_to_dict(domain, groups)
        if csv_path:
            payload["csv_path"] = str(csv_path)
        print(_json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    report.render_grouped_text(lang, domain, groups, csv_path=csv_path)

    # If a live-only scan wanted email/phone but found none, the site is very
    # likely JavaScript-rendered (that data isn't in the served HTML) — point
    # the analyst at the archive, which usually still has an older,
    # server-rendered copy. aztu.edu.az is the canonical example: social links
    # sit in the static HTML, but the email/phone are injected by JS.
    if source == "current":
        found_kinds = {
            s.contact.kind for key, grp in groups if key == "current" for s in grp
        }
        wanted_contact = categories & {"email", "phone"}
        if wanted_contact and not (found_kinds & {"email", "phone"}):
            print("\n" + t(lang, "hint_try_archive"))

    _completion_notice(lang, groups, pages_scanned, time.monotonic() - scan_start)
    return 0


def _completion_notice(lang: str, groups, pages: int, elapsed: float) -> None:
    """Ring the terminal bell and print a green one-line completion summary."""
    from rich.console import Console

    total = sum(len(report._aggregate_sightings(s)) for _, s in groups)
    try:
        sys.stdout.write("\a")  # terminal bell — audible "done" cue
        sys.stdout.flush()
    except Exception:  # noqa: BLE001
        pass
    summary = t(lang, "scan_summary", n=total, pages=pages, secs=int(elapsed))
    Console().print(f"\n[bold green]✓[/] {t(lang, 'done')}  [green]{summary}[/]")


def run_headless(
    domain: str,
    *,
    source: str,
    depth: int | None = None,
    lang: str = "en",
    categories: set[str] | None = None,
    as_json: bool = False,
    csv_path_override: "Path | None" = None,
    no_csv: bool = False,
) -> int:
    """One-shot, non-interactive scan for the CLI flags — no prompts.

    Drives the exact same engine and output as the wizard, so
    ``vestige aztu.edu.az --current-site --depth 2 --lang tr`` produces the same
    grouped report + CSV as walking the wizard by hand. ``--json`` / ``--csv`` /
    ``--no-csv`` are honoured. Returns a process exit code (2 on a bad
    domain/args).
    """
    _force_utf8_io()
    norm = _normalize_domain(domain)
    if not norm:
        print(t(lang, "invalid_domain"), file=sys.stderr)
        return 2
    if source not in ("current", "archive", "both"):
        print(f"error: unknown source {source!r}", file=sys.stderr)
        return 2
    cats = set(categories) if categories else set(_CATEGORIES)
    resolved_depth = _DEFAULT_DEPTH if depth is None else max(MIN_DEPTH, min(MAX_DEPTH, int(depth)))
    try:
        return run_scan(
            lang, source, cats, norm, resolved_depth,
            as_json=as_json, csv_path_override=csv_path_override, no_csv=no_csv,
        )
    except KeyboardInterrupt:
        print("\n" + t(lang, "cancelled"), file=sys.stderr)
        return 130
