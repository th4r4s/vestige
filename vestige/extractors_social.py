"""Social-media / messenger profile extraction from archived HTML.

Pages accumulate links to their owners' accounts in a handful of predictable
places: ``<a href>`` icons in the header/footer, ``og:url`` / ``twitter:site``
meta tags, and a JSON-LD ``sameAs`` array for the SEO crowd. This module scans
all three plus the visible text, then normalizes each hit to a canonical
``<platform>:<handle>`` pair.

The hard part isn't recognising ``twitter.com/<name>`` — it's *rejecting* the
mountain of look-alike navigation URLs a real page carries: share/intent
widgets, individual posts (``/p/…``, ``/reel/…``, ``/status/…`` is fine because
the leading segment is still the author), hashtag/explore/search pages and the
bare platform homepage. Each platform therefore gets a small reserved-word set
and, where its URL grammar differs (Facebook ``profile.php?id=``, WhatsApp
``wa.me/<phone>``, LinkedIn ``/in/``, Reddit ``/u/`` vs ``/r/``), a dedicated
handler.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Callable
from urllib.parse import parse_qs, urljoin, urlparse

from bs4 import BeautifulSoup

from vestige.entities import Contact

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Host → platform map and reserved-word sets
# ---------------------------------------------------------------------------

# Leading host labels that are pure device/CDN prefixes and carry no meaning
# for identity resolution. Stripped once before host lookup. Deliberately does
# NOT include arbitrary subdomains because ``<name>.medium.com`` is meaningful.
_HOST_PREFIXES = ("www.", "m.", "mobile.", "l.", "web.", "de.", "en.")

# Direct host → canonical platform short-name.
_HOST_PLATFORM: dict[str, str] = {
    "twitter.com": "twitter",
    "x.com": "twitter",
    "instagram.com": "instagram",
    "facebook.com": "facebook",
    "fb.com": "facebook",
    "fb.me": "facebook",
    "linkedin.com": "linkedin",
    "youtube.com": "youtube",
    "tiktok.com": "tiktok",
    "vk.com": "vk",
    "vk.ru": "vk",
    "ok.ru": "ok",
    "odnoklassniki.ru": "ok",
    "t.me": "telegram",
    "telegram.me": "telegram",
    "telegram.dog": "telegram",
    "wa.me": "whatsapp",
    "api.whatsapp.com": "whatsapp",
    "github.com": "github",
    "gitlab.com": "gitlab",
    "reddit.com": "reddit",
    "pinterest.com": "pinterest",
    "medium.com": "medium",
    "discord.gg": "discord",
    "discord.com": "discord",
    "discordapp.com": "discord",
}

# Query-string keys that are pure tracking / attribution noise. Stripped from
# WhatsApp/Facebook query lookups so they never leak into a handle.
_TRACKING_PARAMS = frozenset({
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "igshid", "igsh", "ref", "ref_src", "ref_url",
    "source", "src", "s", "feature", "si", "share",
})

# Segments that are never a real account slug on a "first path segment is the
# handle" platform. Shared base; each platform adds its own.
_COMMON_RESERVED = frozenset({
    "share", "sharer", "sharer.php", "intent", "dialog", "plugins",
    "explore", "search", "hashtag", "hashtags", "tag", "tags", "about",
    "help", "home", "login", "log-in", "signin", "sign-in", "signup",
    "sign-up", "register", "settings", "privacy", "terms", "tos", "press",
    "jobs", "careers", "developers", "developer", "api", "docs", "blog",
    "status", "download", "apps", "legal", "policies", "support", "contact",
    "i", "p", "reel", "reels", "tv", "stories", "story", "live", "watch",
    "media", "photo", "photos", "video", "videos",
})

_TWITTER_RESERVED = _COMMON_RESERVED | {
    "messages", "notifications", "compose", "who_to_follow", "account",
    "hashtag", "i", "intent", "share", "home", "explore",
}
_INSTAGRAM_RESERVED = _COMMON_RESERVED | {
    "accounts", "directory", "emails", "challenge", "web",
}
_FACEBOOK_RESERVED = _COMMON_RESERVED | {
    "sharer.php", "sharer", "share.php", "dialog", "plugins", "login.php",
    "home.php", "story.php", "permalink.php", "photo.php", "media",
    "marketplace", "events", "groups", "gaming", "watch", "bookmarks",
    "pages", "pg", "profile.php",
}
_VK_RESERVED = _COMMON_RESERVED | {
    "share.php", "away.php", "feed", "im", "widget_comments.php", "widget",
    "wall", "video_ext.php",
}
_OK_RESERVED = _COMMON_RESERVED | {"dk", "web-api", "live"}
_TELEGRAM_RESERVED = _COMMON_RESERVED | {
    "s", "joinchat", "proxy", "socks", "iv", "addstickers", "addtheme",
    "setlanguage", "confirmphone", "bg",
}
_GITHUB_RESERVED = _COMMON_RESERVED | {
    "features", "pricing", "marketplace", "topics", "sponsors", "orgs",
    "team", "enterprise", "join", "new", "security", "site", "readme",
    "collections", "trending", "events", "dashboard", "notifications",
    "customer-stories", "sessions", "settings", "pulls", "issues",
}
_GITLAB_RESERVED = _COMMON_RESERVED | {
    "users", "dashboard", "public", "sign_in", "-", "help", "explore",
    "projects", "groups",
}
_PINTEREST_RESERVED = _COMMON_RESERVED | {
    "pin", "categories", "ideas", "today", "business", "news", "discover",
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

# A permissive URL matcher for scanning bare text (not attributes).
_TEXT_URL_RE = re.compile(r"https?://[^\s\"'<>()\[\]]+", re.IGNORECASE)

# Mastodon "webfinger" handle in prose: ``@user@instance.tld``.
_MASTODON_TEXT_RE = re.compile(
    r"(?<![\w@./])@([A-Za-z0-9_]{1,60})@([A-Za-z0-9.-]+\.[A-Za-z]{2,})"
)

# Telegram handle in prose — only trusted when a telegram/tg cue sits next to
# it (a bare ``@name`` is far more often a Twitter/Instagram mention).
_TELEGRAM_TEXT_RE = re.compile(
    r"(?:telegram|tg)\b[^\n@]{0,15}@([A-Za-z0-9_]{4,32})",
    re.IGNORECASE,
)

# A path/handle segment that is actually a filename (``profile.html``) — never
# an account slug. ``.php`` handlers are matched explicitly per platform.
_FILE_EXT_RE = re.compile(r"\.(?:html?|php|aspx?|jsp|json|xml|rss)$", re.IGNORECASE)

# What a real handle may contain. Mastodon (``user@instance``) is validated
# separately; everything else is a single slug token.
_HANDLE_OK_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,79}$")


def _norm_host(netloc: str) -> str:
    """Lowercase a netloc, drop a port and one device/CDN label prefix."""
    host = netloc.lower().split("@")[-1].split(":")[0]
    for pref in _HOST_PREFIXES:
        if host.startswith(pref):
            host = host[len(pref):]
            break
    return host


def _path_parts(path: str) -> list[str]:
    return [seg for seg in path.split("/") if seg]


def _first_param(query: str, key: str) -> str | None:
    values = parse_qs(query).get(key)
    return values[0] if values else None


def _clean_slug(slug: str) -> str | None:
    """Normalize a single account slug: strip ``@``/slashes, validate, lower."""
    slug = slug.strip().strip("/").lstrip("@")
    if not slug or _FILE_EXT_RE.search(slug) or not _HANDLE_OK_RE.match(slug):
        return None
    return slug.lower()


# ---------------------------------------------------------------------------
# Per-platform handle extraction
# ---------------------------------------------------------------------------
#
# Each handler receives (host, path_parts, query) and returns a canonical
# handle string or None if the URL is navigation / not a profile.


def _first_segment(reserved: frozenset[str]) -> Callable[[str, list[str], str], str | None]:
    def handler(host: str, parts: list[str], query: str) -> str | None:
        if not parts:
            return None
        if parts[0].lower() in reserved:
            return None
        return _clean_slug(parts[0])
    return handler


def _twitter(host: str, parts: list[str], query: str) -> str | None:
    return _first_segment(_TWITTER_RESERVED)(host, parts, query)


def _instagram(host: str, parts: list[str], query: str) -> str | None:
    return _first_segment(_INSTAGRAM_RESERVED)(host, parts, query)


def _facebook(host: str, parts: list[str], query: str) -> str | None:
    if not parts:
        return None
    seg0 = parts[0].lower()
    if seg0 == "profile.php":
        pid = _first_param(query, "id")
        return f"id:{pid}" if pid and pid.isdigit() else None
    if seg0 == "people" and len(parts) >= 3 and parts[-1].isdigit():
        return f"id:{parts[-1]}"
    if seg0 in _FACEBOOK_RESERVED:
        return None
    return _clean_slug(parts[0])


def _linkedin(host: str, parts: list[str], query: str) -> str | None:
    if len(parts) >= 2 and parts[0].lower() in {"in", "company", "school", "pub"}:
        return _clean_slug(parts[1])
    return None


def _youtube(host: str, parts: list[str], query: str) -> str | None:
    if not parts:
        return None
    if parts[0].startswith("@"):
        return _clean_slug(parts[0])
    if parts[0].lower() in {"channel", "user", "c"} and len(parts) >= 2:
        return _clean_slug(parts[1])
    return None


def _tiktok(host: str, parts: list[str], query: str) -> str | None:
    if parts and parts[0].startswith("@"):
        return _clean_slug(parts[0])
    return None


def _vk(host: str, parts: list[str], query: str) -> str | None:
    return _first_segment(_VK_RESERVED)(host, parts, query)


def _ok(host: str, parts: list[str], query: str) -> str | None:
    if not parts:
        return None
    if parts[0].lower() in {"profile", "group"} and len(parts) >= 2:
        return _clean_slug(parts[1])
    return _first_segment(_OK_RESERVED)(host, parts, query)


def _telegram(host: str, parts: list[str], query: str) -> str | None:
    return _first_segment(_TELEGRAM_RESERVED)(host, parts, query)


def _whatsapp(host: str, parts: list[str], query: str) -> str | None:
    if host == "wa.me" and parts:
        digits = re.sub(r"\D", "", parts[0])
        return digits or None
    # api.whatsapp.com/send?phone=<digits>
    phone = _first_param(query, "phone")
    if phone:
        digits = re.sub(r"\D", "", phone)
        return digits or None
    return None


def _github(host: str, parts: list[str], query: str) -> str | None:
    return _first_segment(_GITHUB_RESERVED)(host, parts, query)


def _gitlab(host: str, parts: list[str], query: str) -> str | None:
    return _first_segment(_GITLAB_RESERVED)(host, parts, query)


def _reddit(host: str, parts: list[str], query: str) -> str | None:
    if len(parts) >= 2 and parts[0].lower() in {"u", "user"}:
        slug = _clean_slug(parts[1])
        return f"u/{slug}" if slug else None
    if len(parts) >= 2 and parts[0].lower() == "r":
        slug = _clean_slug(parts[1])
        return f"r/{slug}" if slug else None
    return None


def _pinterest(host: str, parts: list[str], query: str) -> str | None:
    return _first_segment(_PINTEREST_RESERVED)(host, parts, query)


def _medium(host: str, parts: list[str], query: str) -> str | None:
    # Subdomain publications: ``<name>.medium.com``.
    if host.endswith(".medium.com"):
        sub = host[: -len(".medium.com")]
        if sub and sub not in {"www", "help", "policy", "blog"}:
            return _clean_slug(sub)
        return None
    if parts and parts[0].startswith("@"):
        return _clean_slug(parts[0])
    return None


def _discord(host: str, parts: list[str], query: str) -> str | None:
    if host == "discord.gg" and parts:
        return _clean_slug(parts[0])
    if host in {"discord.com", "discordapp.com"} and len(parts) >= 2:
        if parts[0].lower() == "invite":
            return _clean_slug(parts[1])
        if parts[0].lower() == "users":
            return _clean_slug(parts[1])
    return None


_PLATFORM_HANDLERS: dict[str, Callable[[str, list[str], str], str | None]] = {
    "twitter": _twitter,
    "instagram": _instagram,
    "facebook": _facebook,
    "linkedin": _linkedin,
    "youtube": _youtube,
    "tiktok": _tiktok,
    "vk": _vk,
    "ok": _ok,
    "telegram": _telegram,
    "whatsapp": _whatsapp,
    "github": _github,
    "gitlab": _gitlab,
    "reddit": _reddit,
    "pinterest": _pinterest,
    "medium": _medium,
    "discord": _discord,
}


def _classify_url(url: str, trusted: bool = False) -> tuple[str, str] | None:
    """Map a single URL to ``(platform, handle)`` or ``None``.

    Handles the ``<name>.medium.com`` subdomain case and a Mastodon fallback for
    ``https://<instance>/@user`` on an unknown host — but ONLY when ``trusted``
    (i.e. the URL came from a ``rel="me"`` link or a JSON-LD ``sameAs`` array,
    the standard identity signals). A bare ``/@name`` anchor on an arbitrary host
    (``threads.net/@zuck``, ``acme-corp.com/@careers``) is a common vanity route,
    not a fediverse account, so it must NOT be guessed as Mastodon.
    """
    url = url.strip().strip(".,;)]}\"'")
    try:
        parsed = urlparse(url)
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https", ""):
        return None
    host = _norm_host(parsed.netloc)
    if not host:
        return None
    parts = _path_parts(parsed.path)

    platform = _HOST_PLATFORM.get(host)
    if platform is None and host.endswith(".medium.com"):
        platform = "medium"

    if platform is not None:
        handle = _PLATFORM_HANDLERS[platform](host, parts, parsed.query)
        return (platform, handle) if handle else None

    # Mastodon fallback — only from a trusted identity signal (rel=me / sameAs),
    # never from a plain anchor, to avoid mislabelling ordinary /@name routes.
    if trusted and len(parts) == 1 and parts[0].startswith("@") and "." in host:
        user = _clean_slug(parts[0])
        if user:
            return ("mastodon", f"{user}@{host}")
    return None


# ---------------------------------------------------------------------------
# Candidate collection
# ---------------------------------------------------------------------------


def _walk_sameas(obj: object, out: list[str]) -> None:
    """Recursively collect every string under a ``sameAs`` key in JSON-LD."""
    if isinstance(obj, dict):
        for key, val in obj.items():
            if key.lower() == "sameas":
                if isinstance(val, str):
                    out.append(val)
                elif isinstance(val, list):
                    out.extend(v for v in val if isinstance(v, str))
            else:
                _walk_sameas(val, out)
    elif isinstance(obj, list):
        for item in obj:
            _walk_sameas(item, out)


def _collect_urls(soup: BeautifulSoup, base_url: str | None) -> list[tuple[str, bool]]:
    """Gather candidate ``(url, trusted)`` from anchors, meta, link[rel], JSON-LD.

    ``trusted`` is True only for identity signals (``rel="me"`` links, JSON-LD
    ``sameAs``); those are the sources allowed to drive the Mastodon fallback in
    :func:`_classify_url`.
    """
    urls: list[tuple[str, bool]] = []

    def add(raw: str | None, trusted: bool = False) -> None:
        if not raw:
            return
        raw = raw.strip()
        if not raw:
            return
        if base_url:
            raw = urljoin(base_url, raw)
        urls.append((raw, trusted))

    for a in soup.find_all("a", href=True):
        # ``<a rel="me">`` is the standard Mastodon/IndieWeb identity markup
        # (more common than ``<link rel="me">``), so it counts as a trusted
        # source for the Mastodon fallback.
        rel = " ".join(a.get("rel") or []).lower()
        add(a["href"], trusted="me" in rel.split())

    # ``rel="me"`` links are the standard Mastodon/IndieWeb identity signal
    # (trusted); canonical/author merely point at the entity's own page.
    for link in soup.find_all("link", href=True):
        rel = " ".join(link.get("rel") or []).lower()
        if "me" in rel.split():
            add(link["href"], trusted=True)
        elif rel in {"canonical", "author"}:
            add(link["href"])

    for meta in soup.find_all("meta"):
        prop = (meta.get("property") or meta.get("name") or "").lower()
        if prop in {"og:url", "og:see_also", "al:web:url"}:
            add(meta.get("content"))

    for script in soup.find_all("script", attrs={"type": "application/ld+json"}):
        payload = script.string or script.get_text()
        if not payload:
            continue
        # Catch RecursionError (RuntimeError, not ValueError) from json.loads /
        # _walk_sameas on a pathologically deep JSON-LD blob too.
        try:
            data = json.loads(payload)
            found: list[str] = []
            _walk_sameas(data, found)
        except (json.JSONDecodeError, ValueError, TypeError, RecursionError):
            logger.debug("skipping malformed JSON-LD block")
            continue
        for u in found:
            add(u, trusted=True)  # sameAs is an explicit identity signal

    return urls


#: Platform names we can recognize from an element's aria-label / title / class
#: / id even when the element carries no usable link.
_LABEL_PLATFORMS = (
    "whatsapp", "facebook", "instagram", "telegram", "youtube", "tiktok",
    "linkedin", "twitter", "viber", "vk", "pinterest",
)


def _iter_linkless_platform_buttons(soup: BeautifulSoup) -> "Iterator[str]":
    """Yield platform names for social buttons that carry NO usable link.

    Many sites render a footer of social buttons whose ``href`` is ``#`` (or a
    ``<button>``) with the real target injected by client-side JS — so the
    handle never reaches the served HTML. The button still self-identifies via
    ``aria-label`` / ``title`` / ``class`` / ``id`` (e.g. ``aria-label="WhatsApp"``),
    which lets us surface the platform's PRESENCE even though we can't capture
    the account. Each platform is yielded at most once.
    """
    emitted: set[str] = set()
    for el in soup.find_all(["a", "button"]):
        href = (el.get("href") or "").strip().lower()
        # A real link is already handled by the URL path — only linkless buttons.
        if href and href != "#" and not href.startswith(("javascript:", "mailto:", "tel:")):
            continue
        signals = " ".join(
            [
                el.get("aria-label") or "",
                el.get("title") or "",
                " ".join(el.get("class") or []),
                el.get("id") or "",
            ]
        ).lower()
        if not signals.strip():
            continue
        for platform in _LABEL_PLATFORMS:
            if re.search(r"(?<![a-z])" + re.escape(platform) + r"(?![a-z])", signals):
                if platform not in emitted:
                    emitted.add(platform)
                    yield platform
                break


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def extract_social(html: str, *, base_url: str | None = None) -> list[Contact]:
    """Extract social-media / messenger profiles from an HTML page.

    Scans every ``<a href>``, the ``og:url`` / ``rel=me`` meta, JSON-LD
    ``sameAs`` arrays, and the visible text for profile links and handles.
    Each hit is normalized to ``Contact(kind="social",
    value="<platform>:<handle>", raw=<matched url/text>, label="<platform>")``.

    Results are de-duplicated by ``value`` (platform + handle), preserving
    first-seen order. Navigation / share / post / homepage URLs are dropped.

    Parameters
    ----------
    html:
        Raw HTML (or plain text) to scan.
    base_url:
        If given, relative ``href``/``content`` values are resolved against it.
    """
    soup = BeautifulSoup(html, "html.parser")

    results: list[Contact] = []
    seen: set[str] = set()

    def emit(platform: str, handle: str, raw: str) -> None:
        value = f"{platform}:{handle}"
        if value in seen:
            return
        seen.add(value)
        results.append(
            Contact(kind="social", value=value, raw=raw, label=platform)
        )

    # 1. Structured candidates (anchors, meta, link, JSON-LD) first so their
    #    first-seen order wins over loose text matches.
    for url, trusted in _collect_urls(soup, base_url):
        hit = _classify_url(url, trusted=trusted)
        if hit:
            emit(hit[0], hit[1], url)

    # 2. Bare URLs sitting in visible text (not wrapped in an anchor).
    text = soup.get_text(" ", strip=True)
    for match in _TEXT_URL_RE.finditer(text):
        raw = match.group(0)
        hit = _classify_url(raw)
        if hit:
            emit(hit[0], hit[1], raw)

    # 3. Prose handles that never appear as URLs: Mastodon webfinger and
    #    Telegram @handles guarded by a telegram/tg cue.
    for m in _MASTODON_TEXT_RE.finditer(text):
        user, instance = m.group(1).lower(), m.group(2).lower()
        emit("mastodon", f"{user}@{instance}", m.group(0))
    for m in _TELEGRAM_TEXT_RE.finditer(text):
        handle = _clean_slug(m.group(1))
        if handle:
            emit("telegram", handle, m.group(0))

    # 4. Platform buttons with no usable link (href="#" / JS-set target) — surface
    #    the platform's PRESENCE (value has an empty handle) so the analyst sees
    #    the site links out to it, unless we already captured a real handle there.
    have_handle = {c.value.split(":", 1)[0] for c in results if c.value.partition(":")[2]}
    for platform in _iter_linkless_platform_buttons(soup):
        if platform not in have_handle:
            emit(platform, "", f"<{platform} button (link set client-side)>")

    return results
