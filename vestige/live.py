"""Live-site crawler for the "current state" scan mode.

Where :mod:`vestige.cdx` + :mod:`vestige.fetcher` reconstruct a site from
the Wayback archive, this module walks the site *as it exists right now* over
the public internet. It performs a polite best-first crawl starting from a
domain (or URL), staying on the same registrable site, and yields the raw HTML
of each page so the existing extractors (:mod:`vestige.extractors` et al.)
can mine identifiers from the current front-end.

Design goals mirror the rest of the toolkit:

- **Polite** — a single global rate limit (monotonic-clock throttle) and the
  shared :data:`~vestige.cdx.DEFAULT_USER_AGENT`.
- **Focused** — a GLOBAL best-first frontier (not level-by-level BFS): likely
  contact / team / about pages are fetched first *regardless of how deep they
  sit*, and low-value pages (``/tag``, ``/category``, ``/search``, blog feeds)
  are fetched last. So even a high ``depth`` with a bounded ``max_pages`` lands
  on the identifier-rich pages before wandering into noise.
- **Robust** — any per-URL request failure is logged at debug and skipped; the
  generator never raises on network errors.

No third-party dependencies beyond ``requests`` (HTTP) and ``bs4`` (link
extraction); everything else is stdlib.
"""

from __future__ import annotations

import heapq
import itertools
import logging
import time
import re
from typing import Callable, Iterator
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit

import requests
from bs4 import BeautifulSoup

from vestige.cdx import DEFAULT_USER_AGENT
from vestige.classifier import score_url

log = logging.getLogger(__name__)

#: Hard bounds on the link-hop depth. ``depth`` is clamped into this range so a
#: caller can't accidentally launch an unbounded (or negative) crawl.
MIN_DEPTH = 0
MAX_DEPTH = 10

#: Path-substring hints (case-insensitive) for pages that most often carry
#: contact identifiers. Multilingual on purpose — the archive/live targets are
#: frequently Russian / Turkish / German / Central-European small businesses.
_PRIORITY_HINTS = (
    "contact",
    "contacts",
    "kontakt",
    "kontakty",
    "iletisim",
    "elaqe",       # Azerbaijani "əlaqə" (contact)
    "əlaqə",
    "bize",        # Turkish/Azerbaijani "bize ulaşın"
    "svyaz",
    "связь",
    "контакты",
    "contacto",    # Spanish
    "contatti",    # Italian
    "impressum",
    "about",
    "hakkimizda",
    "haqqimizda",  # Azerbaijani "about us"
    "o-nas",
    "о-нас",
    "team",
    "komanda",
    "команда",
    "staff",
    "people",
    "employees",
    "kadro",
)

#: File extensions that are never HTML pages worth crawling. Matched on the URL
#: path suffix before the request is ever issued.
_ASSET_EXTENSIONS = frozenset(
    {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf",
        ".csv", ".txt", ".xml", ".json", ".rss",
        ".jpg", ".jpeg", ".png", ".gif", ".svg", ".webp", ".bmp", ".ico",
        ".tif", ".tiff", ".avif",
        ".css", ".js", ".mjs", ".map",
        ".woff", ".woff2", ".ttf", ".otf", ".eot",
        ".mp4", ".webm", ".mov", ".avi", ".mkv", ".mp3", ".wav", ".ogg", ".flac",
        ".zip", ".rar", ".7z", ".gz", ".tar", ".bz2",
        ".exe", ".dmg", ".apk", ".bin", ".iso",
    }
)

#: URL schemes we are willing to fetch. Everything else (mailto:, tel:,
#: javascript:, data:, ftp:, …) is ignored during link extraction.
_HTTP_SCHEMES = frozenset({"http", "https"})


def _strip_www(host: str) -> str:
    """Lowercase a host and drop a single leading ``www.``."""
    host = (host or "").strip().strip(".").lower()
    return host[4:] if host.startswith("www.") else host


def same_site(url: str, root_host: str) -> bool:
    """True if ``url``'s host is the target host itself or a subdomain of it.

    We match ONLY the exact host or a subdomain (``www.`` treated as equal to
    the bare host) — NOT the "registrable domain". An earlier last-two-labels
    heuristic wrongly collapsed unrelated organizations under a multi-label
    public suffix (``foo.edu.az`` == ``aztu.edu.az``, ``a.com.tr`` == ``b.com.tr``,
    ``x.co.uk`` == ``y.co.uk``), letting the crawler wander off the target and
    attribute third-party identifiers to it. Exact-or-subdomain keeps the crawl
    correctly scoped without needing a public-suffix list.
    """
    try:
        host = _strip_www(urlsplit(url).hostname or "")
    except ValueError:
        return False
    root = _strip_www(root_host)
    if not host or not root:
        return False
    # Exact host or a subdomain of the target ONLY. We must NOT match the
    # target's PARENT/apex — targeting ``blog.example.com`` (or a multi-tenant
    # ``user.wordpress.com``) must not let the crawler wander up to
    # ``example.com`` / ``wordpress.com``. (``www.`` is already stripped from
    # both, so a ``www``-prefixed target still matches via ``host == root``.)
    return host == root or host.endswith("." + root)


def _normalize_url(url: str) -> str:
    """Canonical dedup key for a URL.

    Drops the fragment, lowercases scheme+host, strips a leading ``www.`` and a
    default port (80/443), and removes a trailing slash from the path. The
    query string is preserved (distinct queries are distinct pages).
    """
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]

    port = None
    try:
        port = parts.port
    except ValueError:
        port = None
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    netloc = host if (port is None or default_port) else f"{host}:{port}"

    path = parts.path or "/"
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def _is_asset(url: str) -> bool:
    """True if the URL path ends in a known non-HTML asset extension."""
    path = urlsplit(url).path.lower()
    dot = path.rfind(".")
    if dot == -1 or "/" in path[dot:]:
        return False
    return path[dot:] in _ASSET_EXTENSIONS


def _is_priority(url: str) -> bool:
    """True if the URL path looks like a contact / team / about page.

    The path is URL-decoded first so percent-encoded non-ASCII hints match —
    real hrefs write ``/əlaqə`` as ``/%C9%99laq%C9%99`` and ``/контакты`` as
    ``/%D0%BA...``; without decoding, the Azerbaijani/Cyrillic hints would never
    fire on live URLs.
    """
    path = unquote(urlsplit(url).path).lower()
    return any(hint in path for hint in _PRIORITY_HINTS)


def _priority_score(url: str) -> int:
    """Crawl priority for ``url`` — higher is fetched first (best-first order).

    Built on the shared :func:`~vestige.classifier.score_url` heuristic (which
    rewards ``/contact`` / ``/about`` / ``/impressum``-style paths and *penalises*
    low-value ones like ``/tag`` / ``/category`` / ``/search``) plus a bonus for
    the live crawler's extra AZ/TR/multilingual hints (``əlaqə``, ``haqqimizda``,
    ``iletisim``, …) that the classifier's ASCII-leaning slug set can miss. The
    net effect: contact/team/about pages are crawled BEFORE generic pages no
    matter how deep they sit, and blog/tag/search noise is crawled last.
    """
    score = score_url(url)
    if _is_priority(url):
        score += 10
    return score


def _root_url(start: str) -> tuple[str, str, bool]:
    """Normalize ``start`` to a root URL.

    Returns ``(root_url, host, scheme_defaulted)``. A bare domain gets an
    ``https://`` scheme (the caller can fall back to ``http://`` if the https
    fetch fails — hence ``scheme_defaulted``). A full URL keeps its scheme but
    is collapsed to the site root ``/``.
    """
    start = (start or "").strip()
    scheme_defaulted = False
    if "://" not in start:
        start = "https://" + start
        scheme_defaulted = True
    parts = urlsplit(start)
    scheme = (parts.scheme or "https").lower()
    host = (parts.hostname or "").lower()
    root = urlunsplit((scheme, parts.netloc, "/", "", ""))
    return root, host, scheme_defaulted


def _fetch(session: requests.Session, url: str, timeout: int) -> str | None:
    """Fetch one URL. Return HTML text on a 200 HTML response, else ``None``.

    Never raises: any request exception is logged at debug and swallowed.
    """
    try:
        resp = session.get(url, timeout=timeout, allow_redirects=True)
    except requests.RequestException as exc:
        log.debug("live: skip %s (%s)", url, exc)
        return None
    if resp.status_code != 200:
        log.debug("live: skip %s (HTTP %s)", url, resp.status_code)
        return None
    ctype = resp.headers.get("Content-Type", "").lower()
    if ctype and "html" not in ctype:
        log.debug("live: skip %s (non-html %s)", url, ctype)
        return None
    return resp.text


def _fetch_text(session: requests.Session, url: str, timeout: int) -> str | None:
    """Fetch a non-HTML text resource (robots.txt / sitemap.xml). Never raises."""
    try:
        resp = session.get(url, timeout=timeout, allow_redirects=True)
    except requests.RequestException as exc:
        log.debug("live: seed skip %s (%s)", url, exc)
        return None
    if resp.status_code != 200 or len(resp.content) > 5_000_000:
        return None
    return resp.text


_SITEMAP_LOC = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)


def _seed_urls(
    root_url: str,
    root_host: str,
    session: requests.Session,
    timeout: int,
    throttle: Callable[[], None],
    cap: int = 500,
) -> list[str]:
    """Discover extra same-site page URLs from ``robots.txt`` and sitemaps.

    Anchor-only crawling misses pages that a big institutional site never links
    from its homepage but does list in ``sitemap.xml`` (staff directories,
    department contact pages). ``robots.txt`` ``Disallow`` lines also name
    interesting hidden surfaces. This returns same-site, non-asset URLs to fold
    into the crawl frontier. Best-effort — any failure yields fewer seeds, never
    an error.
    """
    seeds: list[str] = []
    seen: set[str] = set()
    seen_sitemaps: set[str] = set()

    def add_page(candidate: str) -> None:
        if len(seeds) >= cap or not candidate:
            return
        if same_site(candidate, root_host) and not _is_asset(candidate):
            key = _normalize_url(candidate)
            if key not in seen:
                seen.add(key)
                seeds.append(candidate)

    def _fetchable_sitemap(candidate: str) -> bool:
        # A sitemap URL is only followed if it is http(s) AND on the target
        # site. Without this, a target-controlled robots.txt ``Sitemap:`` line
        # or a nested ``<loc>`` could point the crawler at internal IPs / cloud
        # metadata / arbitrary hosts (SSRF).
        if not candidate:
            return False
        try:
            if urlsplit(candidate).scheme not in ("http", "https"):
                return False
        except ValueError:
            return False
        return same_site(candidate, root_host)

    throttle()
    robots = _fetch_text(session, urljoin(root_url, "/robots.txt"), timeout) or ""
    sitemaps: list[str] = []
    for line in robots.splitlines():
        stripped = line.strip()
        low = stripped.lower()
        if low.startswith("sitemap:"):
            candidate = stripped.split(":", 1)[1].strip()
            if _fetchable_sitemap(candidate):
                sitemaps.append(candidate)
        elif low.startswith(("disallow:", "allow:")):
            path = stripped.split(":", 1)[1].strip()
            if path and path not in ("/",) and "*" not in path:
                add_page(urljoin(root_url, path))

    if not sitemaps:
        sitemaps = [urljoin(root_url, "/sitemap.xml")]

    to_fetch = list(dict.fromkeys(sitemaps))[:5]
    fetched = 0
    while to_fetch and fetched < 12 and len(seeds) < cap:
        sitemap_url = to_fetch.pop(0)
        key = _normalize_url(sitemap_url)
        if key in seen_sitemaps:  # never re-fetch (self-referencing loop guard)
            continue
        seen_sitemaps.add(key)
        fetched += 1
        throttle()
        xml = _fetch_text(session, sitemap_url, timeout)
        if not xml:
            continue
        for match in _SITEMAP_LOC.finditer(xml):
            loc = match.group(1).strip()
            if loc.lower().endswith(".xml"):
                # A nested sitemap-index entry — only follow it if it is on the
                # target site and not already queued/seen.
                if (
                    _fetchable_sitemap(loc)
                    and _normalize_url(loc) not in seen_sitemaps
                    and len(to_fetch) < 30
                ):
                    to_fetch.append(loc)
            else:
                add_page(loc)

    return seeds


def _extract_links(html: str, base_url: str, root_host: str) -> Iterator[str]:
    """Yield absolute, on-site, non-asset http(s) links from a page.

    Order is preserved as they appear in the document; deduplication and
    depth/priority handling are the caller's job.
    """
    try:
        soup = BeautifulSoup(html, "html.parser")
    except Exception as exc:  # pragma: no cover — bs4 is very tolerant
        log.debug("live: parse failed for %s (%s)", base_url, exc)
        return
    for anchor in soup.find_all("a", href=True):
        href = anchor["href"].strip()
        if not href or href.startswith("#"):
            continue
        absolute = urljoin(base_url, href)
        scheme = urlsplit(absolute).scheme.lower()
        if scheme not in _HTTP_SCHEMES:
            continue
        if _is_asset(absolute):
            continue
        if not same_site(absolute, root_host):
            continue
        yield absolute


def crawl_live(
    start: str,
    *,
    depth: int = 1,
    session: requests.Session | None = None,
    rate_limit_per_sec: float = 4.0,
    max_pages: int = 300,
    timeout: int = 15,
    on_progress: Callable[[str, int], None] | None = None,
) -> Iterator[tuple[str, str]]:
    """Breadth-first crawl the live site at ``start``, yielding ``(url, html)``.

    Parameters
    ----------
    start:
        Bare domain (``"theranos.com"``) or full URL. Normalized to an
        ``https://`` root (falling back to ``http://`` if https fails and the
        scheme was inferred).
    depth:
        Number of link-hops from the start page. ``0`` fetches only the start
        page; ``1`` adds pages directly linked from it; and so on. Clamped to
        ``0..10``.
    session:
        Optional :class:`requests.Session`. A new one is created if omitted.
    rate_limit_per_sec:
        Global politeness cap — at most this many fetches per second, enforced
        with a monotonic-clock sleep between requests.
    max_pages:
        Hard cap on the number of fetches performed.
    timeout:
        Per-request timeout in seconds.
    on_progress:
        Optional ``callback(url, index)`` invoked once per successfully
        yielded page (``index`` is 1-based).

    Yields
    ------
    ``(url, html)`` for every fetched HTML page, in GLOBAL best-first order:
    contact/team/about pages first (regardless of link-hop depth), generic
    pages next, and low-value tag/category/search pages last — all within the
    ``depth`` hop bound and ``max_pages`` budget.
    """
    depth = max(MIN_DEPTH, min(MAX_DEPTH, int(depth)))
    root_url, root_host, scheme_defaulted = _root_url(start)
    if not root_host:
        return

    sess = session or requests.Session()
    sess.headers.setdefault("User-Agent", DEFAULT_USER_AGENT)

    min_interval = 1.0 / rate_limit_per_sec if rate_limit_per_sec > 0 else 0.0
    last_fetch = [0.0]  # mutable closure cell

    def _throttle() -> None:
        if min_interval <= 0:
            return
        elapsed = time.monotonic() - last_fetch[0]
        if elapsed < min_interval:
            time.sleep(min_interval - elapsed)
        last_fetch[0] = time.monotonic()

    visited: set[str] = {_normalize_url(root_url)}
    order = itertools.count()  # FIFO tie-breaker within a priority tier
    # Min-heap of ``(-score, hop, seq, url)``: highest contact-likelihood first,
    # then shallower before deeper, then discovery order. This is a GLOBAL
    # best-first frontier — a /contact page discovered at hop 3 outranks a
    # generic page at hop 1, so the max_pages budget always lands on the
    # identifier-rich pages before wandering into blog/tag/search noise.
    heap: list[tuple[int, int, int, str]] = []

    def _enqueue(url: str, hop: int) -> None:
        key = _normalize_url(url)
        if key in visited:
            return
        visited.add(key)
        heapq.heappush(heap, (-_priority_score(url), hop, next(order), url))

    fetches = 0
    page_index = 0

    # --- Entry page first -----------------------------------------------------
    # The homepage is the hub that links the nav/footer contact pages, so it is
    # always fetched before we spend budget elsewhere — even a max_pages=1 crawl
    # must see it. This is also where the inferred-https → http fallback applies:
    # the failed https probe and the http retry count as ONE entry fetch (the
    # retry is NOT gated on max_pages), so an http-only bare domain gets the same
    # page budget as an https-reachable one and max_pages=1 still yields the root.
    root_used = root_url
    root_html: str | None = None
    if max_pages >= 1:
        _throttle()
        root_html = _fetch(sess, root_url, timeout)
        fetches += 1
        if root_html is None and scheme_defaulted and root_url.startswith("https://"):
            alt = "http://" + root_url[len("https://") :]
            _throttle()
            alt_html = _fetch(sess, alt, timeout)
            if alt_html is not None:
                root_html, root_used = alt_html, alt
    if root_html is not None:
        # Record the URL we ACTUALLY used (may be the http fallback) so a "/"
        # self-link doesn't re-fetch the homepage — visited was seeded with the
        # https key only, which wouldn't match an http root_used.
        visited.add(_normalize_url(root_used))
        page_index += 1
        if on_progress is not None:
            on_progress(root_used, page_index)
        yield root_used, root_html
        if depth >= 1:
            for link in _extract_links(root_html, root_used, root_host):
                _enqueue(link, 1)

    # Seed unlinked pages from robots.txt / sitemap.xml so the crawl reaches
    # identifier-rich pages the homepage never links to (depth>=1 only). Kept at
    # the root's hop so their own children are still explored; best-first
    # ordering pops a /contact seed early and a /blog/tag seed last.
    if depth >= 1:
        for seed in _seed_urls(root_url, root_host, sess, timeout, _throttle):
            _enqueue(seed, 0)

    # --- Best-first drain -----------------------------------------------------
    while heap and fetches < max_pages:
        _neg_score, hop, _seq, url = heapq.heappop(heap)
        _throttle()
        html = _fetch(sess, url, timeout)
        fetches += 1
        if html is None:
            continue
        page_index += 1
        if on_progress is not None:
            on_progress(url, page_index)
        yield url, html
        if hop < depth:
            for link in _extract_links(html, url, root_host):
                _enqueue(link, hop + 1)
