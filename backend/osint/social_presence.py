"""
Social-presence discovery — passive and ToS-safe.

We do NOT scrape platforms or automate registration/reset flows (that breaks
their terms and crosses into grey-area abuse). Instead we generate the exact
verification links an analyst opens by hand. The human clicks and reads the
result; nothing is harvested automatically.

Honesty matters here: every link is labelled with what it OPENS and what to
expect, so an officer is never misled into thinking a "Facebook" button
queries Facebook (it opens a Google search — Facebook removed phone-number
search in 2019).
"""
from __future__ import annotations

import urllib.parse


def _q(s: str) -> str:
    return urllib.parse.quote_plus(s)


def messaging_links(digits: str, e164: str) -> list[dict]:
    """Browser-openable messenger links (tool targets laptops/iPads).

    Only links that actually resolve in a desktop browser are included —
    app-only deep-links (Viber/Signal) are omitted because they do nothing
    on a laptop and would look broken.
    """
    return [
        {
            "platform": "WhatsApp",
            "via": "Opens WhatsApp",
            "url": f"https://wa.me/{digits}",
            "method": "shows the profile/photo if the number is registered",
        },
        {
            "platform": "Telegram",
            "via": "Opens Telegram",
            "url": f"https://t.me/+{digits}",
            "method": "best-effort; may need in-app contact add to resolve",
        },
    ]


def directory_links(digits: str, region: str) -> list[dict]:
    """Reverse caller-ID directories — the real 'number -> name' lookups."""
    reg = (region or "us").lower()
    return [
        {
            "platform": "Truecaller",
            "via": "Opens Truecaller",
            "url": f"https://www.truecaller.com/search/{reg}/{digits}",
            "method": "number -> name (crowd-sourced; login may be required)",
        },
        {
            "platform": "Sync.me",
            "via": "Opens Sync.me",
            "url": f"https://sync.me/search/?number={digits}",
            "method": "reverse caller-ID lookup",
        },
        {
            "platform": "Spam check",
            "via": "Opens WhoCallsMe",
            "url": f"https://whocallsme.com/Phone-Number.aspx/{digits}",
            "method": "community spam/scam reports for the number",
        },
    ]


def _number_forms(intel: dict) -> str:
    """OR-block of the string forms a number gets posted as (cc, 0-prefix, spaced)."""
    e164 = intel.get("e164", "")
    digits = intel.get("digits", "")
    nsn = intel.get("national_significant", "")

    forms: set[str] = set()
    if e164:
        forms.add(e164)
    if digits:
        forms.add(digits)
    if nsn:
        forms.add(nsn)
        forms.add("0" + nsn)
        if len(nsn) > 5:
            mid = len(nsn) // 2
            forms.add(f"{nsn[:mid]} {nsn[mid:]}")
    return " OR ".join(f'"{f}"' for f in sorted(forms))


def search_dorks(intel: dict) -> list[dict]:
    """Google searches for public mentions of the number.

    Every one of these OPENS GOOGLE (not the platform). They find a number
    only if it was publicly posted somewhere Google indexes. Labelled clearly
    as 'Google:' and ordered by real-world yield.
    """
    or_block = _number_forms(intel)

    # Only broad searches that can actually surface a posted number. Removed the
    # site-scoped social dorks (Facebook/Instagram/LinkedIn) — those platforms
    # strip numbers from indexing, so they always returned nothing and only
    # misled the analyst into thinking the tool was broken.
    sites = [
        ("Whole web", "", "anywhere the number was publicly posted"),
        ("Documents", "filetype:pdf OR filetype:xlsx OR filetype:csv OR filetype:txt",
         "public PDFs/sheets containing the number"),
        ("Paste sites", "site:pastebin.com OR site:ghostbin.com",
         "leaked dumps / paste sites"),
    ]
    dorks = []
    for label, scope, method in sites:
        q = f"({or_block})"
        if scope:
            q += f" {scope}"
        dorks.append(
            {
                "platform": f"Google: {label}",
                "via": "Opens Google",
                "url": f"https://www.google.com/search?q={_q(q)}",
                "method": method,
            }
        )
    return dorks


def collect(intel: dict) -> dict:
    digits = intel.get("digits", "")
    e164 = intel.get("e164", "")
    region = intel.get("region", "")
    return {
        "messaging": messaging_links(digits, e164),
        "directories": directory_links(digits, region),
        "search": search_dorks(intel),
    }
