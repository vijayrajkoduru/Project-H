"""
Automated social-account enrichment via a licensed OSINT data feed.

This is the "type a number -> get the social profiles" capability, done the
way real law-enforcement OSINT tools do it: by calling a licensed third-party
API (which legally aggregates the data), NOT by scraping platforms ourselves.
Scraping WhatsApp/Telegram with your own account violates their ToS and gets
the account banned — unacceptable for a product sold to government.

Provider (selectable via env):
    SOCIAL_PROVIDER=osint_industries   OSINT_INDUSTRIES_KEY=...

With no key set, returns {"enabled": False} and the app works unchanged.

IMPORTANT: "100%" is impossible by design — a person who hides their number
in a platform's privacy settings is undiscoverable. This returns whatever the
feed can legally see, clearly flagged found/not-found per platform.
Authorized investigations only.
"""
from __future__ import annotations

import os

import httpx

_TIMEOUT = 30.0


def _empty(reason: str) -> dict:
    return {"enabled": False, "provider": None, "accounts": [], "note": reason}


# --------------------------------------------------------------------------
# Schema-tolerant normaliser (pure function — unit-tested without a key).
# OSINT-feed responses nest values in varied shapes; we scan for the useful
# fields (profile url, display name, photo) rather than hard-coding one schema.
# --------------------------------------------------------------------------
def _unwrap(v):
    """OSINT feeds often wrap values as {"value": X, "type": ...}."""
    if isinstance(v, dict) and "value" in v:
        return v["value"]
    return v


def _find(obj, keys: tuple[str, ...], exclude: tuple[str, ...] = ()):
    """Recursively return the first scalar whose key contains any of `keys`
    and none of `exclude`. Lets us pick a profile url without grabbing a
    'picture_url', or a display name without grabbing a 'username'."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if any(s in kl for s in keys) and not any(x in kl for x in exclude):
                val = _unwrap(v)
                if isinstance(val, (str, int, float)) and str(val).strip():
                    return val
        for v in obj.values():
            r = _find(v, keys, exclude)
            if r is not None:
                return r
    elif isinstance(obj, list):
        for item in obj:
            r = _find(item, keys, exclude)
            if r is not None:
                return r
    return None


_PIC = ("picture", "photo", "image", "avatar", "thumb")


def _extract_url(item, photo):
    url = (
        _find(item, ("profile_url", "permalink"))
        or _find(item, ("profile", "link"), exclude=_PIC)
        or _find(item, ("url",), exclude=_PIC)
    )
    return None if url == photo else url


def _extract_name(item):
    return (
        _find(item, ("display_name", "full_name"))
        or _find(item, ("name",), exclude=("user", "file", "host", "domain"))
        or _find(item, ("username", "handle"))
    )


def _is_found(item: dict) -> bool:
    status = str(item.get("status", "")).lower()
    if status in ("not_found", "notfound", "none", "error"):
        return False
    reg = _find(item, ("registered", "exists", "found"))
    if reg is False or str(reg).lower() in ("false", "no", "0"):
        return False
    # default: treat presence in the response as found unless told otherwise
    return True


def normalize(data) -> list[dict]:
    """Turn a provider response into a list of {platform, found, url, name, photo}."""
    items = data if isinstance(data, list) else data.get("results") or data.get("data") or []
    accounts = []
    for item in items:
        if not isinstance(item, dict):
            continue
        platform = (
            item.get("module") or item.get("platform") or item.get("name")
            or item.get("site") or "unknown"
        )
        if not _is_found(item):
            accounts.append({"platform": str(platform), "found": False,
                             "url": None, "name": None, "photo": None})
            continue
        photo = _find(item, _PIC)
        accounts.append({
            "platform": str(platform),
            "found": True,
            "url": _extract_url(item, photo),
            "name": _extract_name(item),
            "photo": photo,
        })
    return accounts


# --------------------------------------------------------------------------
# Provider: OSINT Industries (https://osint.industries) — phone -> accounts.
# --------------------------------------------------------------------------
def _osint_industries(number: str) -> dict:
    key = os.getenv("OSINT_INDUSTRIES_KEY")
    if not key:
        return _empty("OSINT_INDUSTRIES_KEY not set")
    base = os.getenv("OSINT_INDUSTRIES_BASE", "https://api.osint.industries/v2")
    try:
        with httpx.Client(timeout=_TIMEOUT, headers={"api-key": key, "accept": "application/json"}) as c:
            r = c.get(f"{base}/request", params={"type": "phone", "query": number})
            r.raise_for_status()
            data = r.json()
    except httpx.HTTPStatusError as e:
        return _empty(f"OSINT Industries HTTP {e.response.status_code}")
    except Exception as e:
        return _empty(f"OSINT Industries error: {type(e).__name__}")

    accounts = normalize(data)
    found = [a for a in accounts if a["found"]]
    return {
        "enabled": True,
        "provider": "OSINT Industries",
        "accounts": accounts,
        "note": f"{len(found)} platform(s) with a discoverable account.",
    }


def lookup(intel: dict) -> dict:
    """Run the configured social-enrichment provider against the number.

    Default is 'telegram' — self-hosted, free, no third party. Set
    SOCIAL_PROVIDER=osint_industries to use the paid multi-platform feed.
    """
    provider = os.getenv("SOCIAL_PROVIDER", "telegram").lower()
    number = intel.get("e164", "")
    if not number:
        return _empty("no valid number to search")
    if provider == "telegram":
        from osint import telegram_osint
        return telegram_osint.lookup(intel)
    if provider == "osint_industries":
        return _osint_industries(number)
    return _empty(f"unknown SOCIAL_PROVIDER '{provider}'")
