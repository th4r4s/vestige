"""Unified scan sources: the *current* live site and the *archived* history.

vestige grew a second data source. The original engine mines
``web.archive.org`` snapshots (the *archive*); the new :mod:`vestige.live`
crawler reads the site as it exists *now* (the *current* state). Both feed the
same extractors and produce the same :class:`~vestige.pipeline.ContactSighting`
records, so the reporting layer treats them uniformly.

- :func:`scan_current` crawls the live site to a chosen depth and extracts every
  identifier kind from each page.
- :func:`scan_archive` is a thin wrapper over the existing
  :func:`vestige.pipeline.scan_domain` (which already runs ``extract_all`` per
  snapshot), returning its :class:`ScanResult`.

The wizard picks one or both depending on the user's "current / previous / both"
choice.
"""

from __future__ import annotations

import logging
from typing import Callable, Iterable

import requests

from vestige.cdx import DEFAULT_USER_AGENT
from vestige.calibration import Calibration
from vestige.extractors import ALL_KINDS, extract_all
from vestige.live import crawl_live
from vestige.pipeline import ContactSighting, ScanResult, _regions_for_domain, scan_domain

log = logging.getLogger(__name__)

#: Same locale default the archive path uses.
DEFAULT_REGIONS = ("RU", "BY", "UA", "KZ", "US", "GB", "DE", "FR")


def _session_with_ua(session: requests.Session | None) -> requests.Session:
    sess = session or requests.Session()
    sess.headers.setdefault("User-Agent", DEFAULT_USER_AGENT)
    return sess


def scan_current(
    domain: str,
    *,
    depth: int = 2,
    session: requests.Session | None = None,
    rate_limit_per_sec: float = 4.0,
    max_pages: int = 300,
    regions: Iterable[str] = DEFAULT_REGIONS,
    kinds: Iterable[str] = ALL_KINDS,
    on_page: Callable[[str, int, dict[str, int], list], None] | None = None,
) -> list[ContactSighting]:
    """Crawl the live site and extract every identifier kind from each page.

    Returns a flat list of :class:`ContactSighting` with an empty ``timestamp``
    (there is no capture date for a live page) and ``snapshot_url`` set to the
    live page URL, so the reporting/aggregation layer can consume it exactly
    like archive sightings.

    ``on_page(url, index, counts, new_finds)`` is called after each page is
    extracted: ``counts`` maps each kind to the number of DISTINCT values found
    so far, and ``new_finds`` is the list of ``(kind, value)`` newly discovered
    on this page — so a caller can animate a live tally and a discovery feed.
    """
    sess = _session_with_ua(session)
    # Prioritise the region implied by the domain's ccTLD, exactly like the
    # archive path (pipeline.scan_domain). Without this the live scan parses an
    # ambiguous number with the plain default order — e.g. a Baku landline
    # ``012 436 74 10`` gets mis-read as a French ``+33 1 24 36 74 10`` because
    # FR sits in the defaults and AZ does not.
    regions = _regions_for_domain(domain, tuple(regions))
    kinds = tuple(kinds)
    sightings: list[ContactSighting] = []
    distinct: dict[str, set[str]] = {}
    index = 0
    # Ctrl+C mid-crawl must PRESERVE what was already collected (the analyst
    # watched it scroll by and chose to stop early) — so catch it and return
    # the partial list instead of unwinding it away.
    try:
        for url, html in crawl_live(
            domain,
            depth=depth,
            session=sess,
            rate_limit_per_sec=rate_limit_per_sec,
            max_pages=max_pages,
        ):
            index += 1
            new_finds: list[tuple[str, str]] = []
            try:
                page_contacts = extract_all(
                    html, default_regions=regions, base_url=url, kinds=kinds
                )
            except Exception as exc:  # noqa: BLE001 — one bad page must not stop the crawl
                log.debug("live extraction failed for %s: %s", url, exc)
                page_contacts = []
            for contact in page_contacts:
                sightings.append(
                    ContactSighting(
                        contact=contact,
                        snapshot_url=url,
                        timestamp="",
                        source_url=url,
                    )
                )
                bucket = distinct.setdefault(contact.kind, set())
                if contact.value not in bucket:
                    bucket.add(contact.value)
                    new_finds.append((contact.kind, contact.value))
            if on_page is not None:
                on_page(url, index, {k: len(v) for k, v in distinct.items()}, new_finds)
    except KeyboardInterrupt:
        pass
    return sightings


def scan_archive(
    domain: str,
    *,
    timeout_seconds: float = 300.0,
    force_all: bool = False,
    calibration: Calibration | None = None,
    session: requests.Session | None = None,
    regions: Iterable[str] = DEFAULT_REGIONS,
    max_workers: int = 4,
    rate_limit_per_sec: float = 4.0,
    progress: bool = False,
    verbose: bool = False,
    lang: str = "en",
) -> ScanResult:
    """Scan the Wayback archive via the existing planner-driven pipeline.

    A thin adapter over :func:`vestige.pipeline.scan_domain`; the heavy
    lifting (CDX planning, probe-skip, deadline handling) is unchanged. Because
    ``_absorb_contacts`` now calls ``extract_all``, the returned sightings
    already include social / crypto / person kinds, not just email + phone.
    """
    sess = _session_with_ua(session)
    return scan_domain(
        domain,
        timeout_seconds=timeout_seconds,
        force_all=force_all,
        calibration=calibration,
        session=sess,
        default_phone_regions=tuple(regions),
        max_workers=max_workers,
        rate_limit_per_sec=rate_limit_per_sec,
        progress=progress,
        verbose=verbose,
        lang=lang,
    )
