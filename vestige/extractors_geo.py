"""Geographic-coordinate extraction (a mappable physical-location lead).

The phone extractor deliberately *blanks* decimal coordinates as noise, because a
bare ``55.75, 37.61`` collides with prices, versions and aspect ratios. But a
coordinate tied to an explicit geo context is a strong, instantly-mappable field
lead — an office, a registered address, a photo location. This module reclaims
those, staying conservative to keep false positives low: it only accepts
coordinates that arrive with an unambiguous geo anchor —

- ``<meta name="geo.position">`` / ``<meta name="ICBM">`` / Open-Graph
  ``place:location:latitude|longitude``,
- Google-Maps URL forms (``@lat,lng``, ``?q=lat,lng``, ``ll=``, ``center=``,
  ``!3dlat!4dlng`` place links, and ``/maps/embed?pb=…!2dlng!3dlat`` iframes —
  the form a store's "find us" map almost always uses),
- schema.org ``GeoCoordinates`` JSON-LD blocks,

and requires ≥3 decimal places (real coordinates carry precision; version
numbers don't). Bare in-prose decimals are intentionally NOT matched.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Iterator

from bs4 import BeautifulSoup

from vestige.entities import Contact

log = logging.getLogger(__name__)

_PAIR = r"(-?\d{1,3}\.\d{3,})"
_META_PAIR = re.compile(_PAIR + r"\s*[;,]\s*" + _PAIR)
_URL_PARAM = re.compile(r"[@?&/](?:q|ll|sll|center|destination|daddr|saddr)=" + _PAIR + r"," + _PAIR)
_URL_AT = re.compile(r"@" + _PAIR + r"," + _PAIR)
_URL_3D4D = re.compile(r"!3d" + _PAIR + r"!4d" + _PAIR)
#: Google-Maps *embed* iframe (``pb=…!1d<zoom>!2d<lng>!3d<lat>…``). Note this
#: form puts LONGITUDE first (``!2d``) then LATITUDE (``!3d``) — the opposite of
#: the ``!3d<lat>!4d<lng>`` place-share link above — so lat/lng are swapped when
#: reading it. This is the map almost every "how to find our store" page embeds.
_URL_2D3D = re.compile(r"!2d" + _PAIR + r"!3d" + _PAIR)


#: Explicit address labels, multilingual (AZ/TR/RU/EN). The whole extractor is
#: anchored on one of these — a bare street-looking string in prose is NOT
#: matched, which is what keeps false positives near zero.
_ADDR_LABEL = (
    r"(?:"
    # --- Latin-script labels ---
    r"ünvan(?:ımız|ınız|ı)?|unvan(?:imiz)?|"                    # Azerbaijani
    r"adres(?:imiz|iniz|i)?|adresse|adressen|adresa|adresă|"    # tr/nl/pl · de/da/no/sv · cz/sk/hr · ro
    r"address|anschrift|standort|"                             # en · de
    r"indirizzo|direcci[oó]n|endere[çc]o|morada|"              # it · es · pt
    r"osoite|cím|"                                             # fi · hu
    r"alamat|"                                                 # id/ms
    r"địa\s*chỉ|"                                              # vi
    # --- Non-Latin scripts ---
    r"адрес(?:а|и)?|"                                          # ru/uk/bg/sr/mk
    r"διεύθυνση|"                                              # el
    r"العنوان|عنوان|آدرس|نشانی|"                                # ar · fa
    r"כתובת|"                                                  # he
    r"地址|所在地|住所|주소|"                                   # zh · ja · ko
    r"მისამართი|հասցե[նի]?|"                                    # ka · hy
    r"पता|ที่อยู่"                                             # hi · th
    r")"
)

#: Field labels (or markup boundaries) that END an address value — the address
#: text runs from the label up to the first of these.
_ADDR_STOP = (
    r"\b(?:tel(?:efon|éphone|efono|efoon)?|phone|fon|faks|fax|"
    r"mob(?:il|ile)?|cep|gsm|whatsapp|viber|telegram|email|"
    r"e[-\s]?(?:poçt|mail)|iş\s+saat|work\s+hour|"
    r"тел(?:ефон)?|факс|моб(?:ильный)?|почт\w*|вайбер|"
    r"téléphone|teléfono|telefono|telefone|telefoon|correo|courriel)\b"
    r"|هاتف|جوال|بريد|تلفن|ایمیل|电话|邮箱|電話|メール|전화|이메일|"
    r"טלפון|ტელეფონი|հեռախոս|"
    r"©|https?://|www\.|[\r\n|•·]|\Z"
)

_ADDRESS_RE = re.compile(
    _ADDR_LABEL + r"\s*[:：]\s*(?P<val>.{6,160}?)\s*(?=" + _ADDR_STOP + r")",
    re.IGNORECASE | re.DOTALL,
)

#: An address value must carry at least one of these signals — a house/postal
#: number, a postal code, or a street/city keyword — so a label followed by a
#: stray word ("Ünvan: yoxdur") is rejected.
_ADDR_SIGNAL = re.compile(
    r"\d"                                                        # any number — nearly every address carries one
    r"|küç|prospekt|\bpr\.|\bmkr\b|məhəllə|şəhər|mahalla|"       # az
    r"sokak|cadde|bulvar|mah\.|"                                # tr
    r"street|\bst\.|\bstr\.|avenue|\bave\b|\broad\b|\brd\b|lane|drive|square|"  # en
    r"stra[sß]e|platz|\bweg\b|"                                 # de
    r"\brue\b|boulevard|"                                       # fr
    r"calle|avenida|"                                          # es/pt
    r"\bvia\b|piazza|"                                          # it
    r"улиц|проспект|переулок|шоссе|\bдом\b|площад|"             # ru
    r"вул|майдан|"                                              # uk
    r"شارع|خیابان|جاده|"                                         # ar/fa
    r"街|路|号|市|区|町|丁目|"                                    # zh/ja
    r"거리|"                                                     # ko
    r"οδός|jalan|đường",                                        # el/id/vi
    re.IGNORECASE,
)


def extract_addresses(html: str) -> list[Contact]:
    """Capture a labelled postal address (``Ünvan: …`` / ``Adres: …`` /
    ``Address: …`` / ``Адрес: …``) as a text location lead.

    This is the fallback for contact pages that carry a real street address but
    NO map coordinates (no geo ``<meta>``, no Maps embed) — very common on small
    business sites. It is anchored on an explicit address label and validated to
    contain an address signal, so it stays high-precision. Emitted as a ``geo``
    Contact with ``label="address"`` and the address string as ``value``.
    """
    if not html:
        return []
    try:
        text = BeautifulSoup(html, "html.parser").get_text(" ", strip=True)
    except Exception:  # noqa: BLE001 — malformed markup must never break extraction
        text = html
    out: list[Contact] = []
    seen: set[str] = set()
    for m in _ADDRESS_RE.finditer(text):
        val = re.sub(r"\s+", " ", m.group("val")).strip(" ,;·|-–—")
        if len(val) < 6 or not _ADDR_SIGNAL.search(val):
            continue
        key = val.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(
            Contact(kind="geo", value=val, raw=m.group(0).strip()[:200], label="address")
        )
    return out


def _walk(node: object) -> Iterator[dict]:
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from _walk(value)
    elif isinstance(node, list):
        for item in node:
            yield from _walk(item)


def extract_geo(html: str, *, base_url: str | None = None) -> list[Contact]:
    """Return geo-coordinate :class:`Contact` objects (kind ``geo``).

    ``value`` is ``"lat,lng"`` (6-dp rounded, deduplicated); the report renders it
    as a Google-Maps link.
    """
    if not html:
        return []
    found: dict[tuple[float, float], str] = {}

    def add(lat: object, lng: object, raw: str) -> None:
        try:
            la, lo = float(lat), float(lng)
        except (TypeError, ValueError):
            return
        if not (-90.0 <= la <= 90.0 and -180.0 <= lo <= 180.0):
            return
        if la == 0.0 and lo == 0.0:  # "null island" placeholder
            return
        found.setdefault((round(la, 6), round(lo, 6)), raw)

    soup = BeautifulSoup(html, "html.parser")

    # <meta name="geo.position"/"ICBM"> and OG place lat/long.
    for meta in soup.find_all("meta"):
        name = (meta.get("name") or meta.get("property") or "").lower()
        content = meta.get("content") or ""
        if name in ("geo.position", "icbm"):
            m = _META_PAIR.search(content)
            if m:
                add(m.group(1), m.group(2), content)
    lat_meta = soup.find("meta", attrs={"property": "place:location:latitude"})
    lng_meta = soup.find("meta", attrs={"property": "place:location:longitude"})
    if lat_meta and lng_meta:
        add(lat_meta.get("content"), lng_meta.get("content"), "og:place")

    # Google-Maps URL forms, matched across the raw markup. These all carry
    # LATITUDE first, LONGITUDE second.
    for rx in (_URL_PARAM, _URL_AT, _URL_3D4D):
        for m in rx.finditer(html):
            add(m.group(1), m.group(2), m.group(0))
    # The embed iframe (pb=…!2d<lng>!3d<lat>) carries them the other way round.
    for m in _URL_2D3D.finditer(html):
        add(m.group(2), m.group(1), m.group(0))

    # schema.org GeoCoordinates JSON-LD.
    for script in soup.find_all("script", attrs={"type": "application/ld+json"}):
        # RecursionError (a RuntimeError, NOT a ValueError) can come from
        # json.loads OR _walk on a pathologically deep JSON-LD blob — catch it
        # so one crafted page can't crash extraction.
        try:
            data = json.loads(script.string or script.get_text() or "")
            for node in _walk(data):
                if str(node.get("@type", "")).rsplit("/", 1)[-1] == "GeoCoordinates":
                    add(node.get("latitude"), node.get("longitude"), "json-ld")
        except (ValueError, TypeError, RecursionError):
            continue

    return [
        Contact(kind="geo", value=f"{lat},{lng}", raw=str(raw), label="geo")
        for (lat, lng), raw in found.items()
    ]
