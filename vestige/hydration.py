"""Recover client-rendered (SPA) content without a browser.

Modern sites — Next.js, Nuxt, Vue/Redux, Apollo — render on the client. The
email and phone a visitor sees are injected by JavaScript from a hydration
payload that ships *inside* the served HTML, in a ``<script>`` tag. A plain
``requests`` fetch gets that payload but never executes the JS, so
``BeautifulSoup.get_text()`` never surfaces the data and the extractors miss it.

This module mines those payloads with pure Python (honoring Vestige's no-JS
constraint) and returns a flat text buffer of every string literal it finds, so
the existing email / phone / social / crypto extractors can see the data as if
it had been rendered. It handles:

- ``<script id="__NEXT_DATA__" type="application/json">`` (Next.js Pages Router)
- ``self.__next_f.push([...])`` streaming flight chunks (Next.js App Router / RSC)
- ``window.__NUXT__`` / ``__INITIAL_STATE__`` / ``__APOLLO_STATE__`` /
  ``__PRELOADED_STATE__`` assignments (Nuxt, Vuex, Redux, Apollo)
- any ``<script type="application/json">`` / ``application/ld+json`` blob

The approach is format-agnostic on purpose: rather than parse each framework's
structure, it pulls every JSON string literal out of the relevant scripts and
JSON-unescapes it. Noise strings (CSS classes, keys) simply don't match any
extractor's pattern, so they cost nothing; the payoff is that emails, phones and
URLs buried in the state become visible.
"""

from __future__ import annotations

import json
import logging
import re

from bs4 import BeautifulSoup

log = logging.getLogger(__name__)

#: Substrings that mark an inline ``<script>`` as carrying framework state.
_STATE_MARKERS = (
    "__next_f",
    "__NEXT_DATA__",
    "__NUXT__",
    "__INITIAL_STATE__",
    "__APOLLO_STATE__",
    "__PRELOADED_STATE__",
    "__remixContext",
    "__sveltekit",
)

#: A JSON string literal, honoring backslash escapes. Used to lift every quoted
#: value out of a state script regardless of the surrounding structure.
_JSON_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')

#: Cap on how much recovered text we return — a very large Redux/RSC tree could
#: otherwise balloon the buffer we hand to the extractors.
_MAX_BUFFER_CHARS = 2_000_000


def _unescape(token: str) -> str:
    """JSON-unescape one string-literal body (``a\\u0040b`` → ``a@b``)."""
    try:
        return json.loads('"' + token + '"')
    except (ValueError, TypeError):
        return token


def inline_state_text(html: str) -> str:
    """Return a newline-joined buffer of string values from SPA state scripts.

    Empty string when the page carries no recognizable hydration payload (a
    normal server-rendered page), so callers can cheaply skip the append.
    """
    if not html or "<script" not in html:
        return ""

    soup = BeautifulSoup(html, "html.parser")
    out: list[str] = []
    total = 0

    for script in soup.find_all("script"):
        text = script.string or script.get_text() or ""
        if not text.strip():
            continue
        stype = (script.get("type") or "").lower()
        script_id = script.get("id") or ""
        is_json = "json" in stype or script_id == "__NEXT_DATA__"
        is_state = any(marker in text for marker in _STATE_MARKERS)
        if not (is_json or is_state):
            continue

        for match in _JSON_STRING.finditer(text):
            token = match.group(1)
            if not token:
                continue
            value = _unescape(token)
            # A single flight chunk can itself be an escaped JSON document; one
            # unescape exposes the inner text (with real emails/phones) as one
            # buffer entry, which is all the downstream regexes need.
            out.append(value)
            total += len(value)
            if total >= _MAX_BUFFER_CHARS:
                log.debug("inline_state_text hit buffer cap (%d chars)", total)
                return "\n".join(out)

    return "\n".join(out)
