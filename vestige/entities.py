"""Shared data model for extracted identifiers.

``Contact`` used to live in :mod:`vestige.extractors`. It was moved here so
the newer identifier extractors (social handles, crypto wallets, team members)
can import it without creating a circular dependency on ``extractors`` (which
in turn imports *them* to build the combined :func:`extract_contacts`).

The three original fields (``kind``, ``value``, ``raw``) are unchanged so every
existing consumer keeps working. A single optional ``label`` field was added to
carry a sub-type hint (the social platform, the crypto network, or a team
member's role) without needing a metadata dict — the dataclass stays frozen and
hashable, and old positional/keyword constructions still work.
"""

from __future__ import annotations

from dataclasses import dataclass

#: The canonical set of identifier kinds the tool can surface. ``email`` and
#: ``phone`` are the originals; ``social`` and ``crypto`` were added when the
#: tool grew from a contact scraper into an identifier & pivot engine.
KINDS = ("email", "phone", "social", "crypto", "geo")


@dataclass(frozen=True)
class Contact:
    """A single identifier datum extracted from a page.

    Attributes
    ----------
    kind:
        One of :data:`KINDS` — ``email``, ``phone``, ``social`` or ``crypto``.
    value:
        The canonical / normalized form. Conventions per kind:

        - ``email``  → lowercased address
        - ``phone``  → E.164
        - ``social`` → ``"<platform>:<handle-or-url>"`` (e.g. ``"twitter:durov"``)
        - ``crypto`` → ``"<network> <address>"`` (e.g. ``"BTC bc1q…"``)
    raw:
        The exact substring / href that triggered the match.
    label:
        Optional sub-type hint: the social platform or the crypto network.
        Empty for email/phone.
    """

    kind: str
    value: str
    raw: str
    label: str = ""
