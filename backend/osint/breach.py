"""
Breach correlation — the real "phone -> email" path.

Leaked databases store phone + email + username + password in the same
record. A breach-search API lets us look up the number and read back the
emails/usernames it co-occurred with. This is where hits come from when
plain search dorks are empty.

Providers (pick one via env):
  IntelX  (free tier)   INTELX_KEY=...            BREACH_PROVIDER=intelx
  DeHashed (paid, best) DEHASHED_EMAIL=...        BREACH_PROVIDER=dehashed
                        DEHASHED_KEY=...

With no key set, this returns {"enabled": False} and the rest of the app
works exactly as before. Authorized investigations only.
"""
from __future__ import annotations

import os

import httpx

_TIMEOUT = 25.0


def _empty(reason: str) -> dict:
    return {
        "enabled": False,
        "provider": None,
        "emails": [],
        "usernames": [],
        "breaches": [],
        "note": reason,
    }


# --------------------------------------------------------------------------
# IntelX  (https://intelx.io)  — phonebook search returns "selectors"
# (emails/domains) associated with a search term. Free tier available.
# --------------------------------------------------------------------------
def _intelx(number: str) -> dict:
    key = os.getenv("INTELX_KEY")
    if not key:
        return _empty("INTELX_KEY not set")

    base = os.getenv("INTELX_BASE", "https://2.intelx.io")
    headers = {"x-key": key, "User-Agent": "phone-osint/0.1"}

    try:
        with httpx.Client(timeout=_TIMEOUT, headers=headers) as c:
            start = c.post(
                f"{base}/phonebook/search",
                json={
                    "term": number,
                    "maxresults": 1000,
                    "media": 0,
                    "target": 0,
                    "timeout": 20,
                },
            )
            start.raise_for_status()
            search_id = start.json().get("id")
            if not search_id:
                return _empty("IntelX returned no search id")

            # Poll the result endpoint until it stops returning new data.
            selectors: list[dict] = []
            for _ in range(6):
                r = c.get(
                    f"{base}/phonebook/search/result",
                    params={"id": search_id, "limit": 1000},
                )
                r.raise_for_status()
                body = r.json()
                selectors.extend(body.get("selectors", []) or [])
                # status: 0 = results returned, 1 = no more results
                if body.get("status", 1) == 1:
                    break
    except httpx.HTTPStatusError as e:
        return _empty(f"IntelX HTTP {e.response.status_code}")
    except Exception as e:  # network / parse
        return _empty(f"IntelX error: {type(e).__name__}")

    emails, usernames, srcs = set(), set(), set()
    for s in selectors:
        val = s.get("selectorvalue", "")
        stype = s.get("selectortype")
        if stype == 1 and "@" in val:        # email selector
            emails.add(val.lower())
        elif stype in (3, 4) and val:        # username / handle selectors
            usernames.add(val)
        bucket = s.get("bucket") or s.get("storageid")
        if bucket:
            srcs.add(str(bucket))

    return {
        "enabled": True,
        "provider": "IntelX",
        "emails": sorted(emails),
        "usernames": sorted(usernames),
        "breaches": sorted(srcs),
        "note": "IntelX phonebook selectors associated with the number.",
    }


# --------------------------------------------------------------------------
# DeHashed (https://dehashed.com) — direct record search. Paid; best
# phone -> email coverage. Basic-auth with account email + API key.
# --------------------------------------------------------------------------
def _dehashed(number: str, digits: str) -> dict:
    email = os.getenv("DEHASHED_EMAIL")
    key = os.getenv("DEHASHED_KEY")
    if not (email and key):
        return _empty("DEHASHED_EMAIL / DEHASHED_KEY not set")

    # search several number forms; DeHashed field-search syntax: phone:"..."
    query = f'phone:"{number}" OR phone:"{digits}"'
    try:
        with httpx.Client(timeout=_TIMEOUT) as c:
            r = c.get(
                "https://api.dehashed.com/search",
                params={"query": query, "size": 100},
                headers={"Accept": "application/json", "User-Agent": "phone-osint/0.1"},
                auth=(email, key),
            )
            r.raise_for_status()
            entries = r.json().get("entries") or []
    except httpx.HTTPStatusError as e:
        return _empty(f"DeHashed HTTP {e.response.status_code}")
    except Exception as e:
        return _empty(f"DeHashed error: {type(e).__name__}")

    emails, usernames, srcs = set(), set(), set()
    for e in entries:
        if e.get("email"):
            emails.add(e["email"].lower())
        if e.get("username"):
            usernames.add(e["username"])
        if e.get("database_name"):
            srcs.add(e["database_name"])

    return {
        "enabled": True,
        "provider": "DeHashed",
        "emails": sorted(emails),
        "usernames": sorted(usernames),
        "breaches": sorted(srcs),
        "note": f"{len(entries)} leaked record(s) matched the number.",
    }


def lookup(intel: dict) -> dict:
    """Run the configured breach provider against the parsed number."""
    provider = os.getenv("BREACH_PROVIDER", "intelx").lower()
    number = intel.get("e164", "")
    digits = intel.get("digits", "")
    if not number:
        return _empty("no valid number to search")

    if provider == "dehashed":
        return _dehashed(number, digits)
    if provider == "intelx":
        return _intelx(number)
    return _empty(f"unknown BREACH_PROVIDER '{provider}'")
