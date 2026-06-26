"""
Email OSINT — self-hosted, free, no third party.

Given an email, finds where it is registered online:
  * holehe  — checks 120+ sites (Instagram, Twitter, Spotify, Adobe, ...) by
              reading each site's own signup/reset response. Free, no API key.
  * Gravatar — the email's public avatar + profile, if any (free).

holehe is imported lazily; if it isn't installed the app still runs and the
Email Accounts card shows it as disabled (Gravatar still works).

    pip install holehe

Authorized investigations only.
"""
from __future__ import annotations

import asyncio
import hashlib
import re

import httpx

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def valid_email(email: str) -> bool:
    return bool(_EMAIL_RE.match(email or ""))


def gravatar(email: str) -> dict:
    """Free email -> public avatar/profile check (no key)."""
    h = hashlib.md5(email.strip().lower().encode()).hexdigest()
    try:
        r = httpx.get(f"https://www.gravatar.com/avatar/{h}?d=404", timeout=8)
        found = r.status_code == 200
    except Exception:
        found = False
    return {
        "found": found,
        "avatar": f"https://www.gravatar.com/avatar/{h}" if found else None,
        "profile": f"https://gravatar.com/{h}" if found else None,
    }


def _discover_holehe_funcs() -> list:
    """Import each holehe site-checker defensively.

    holehe's own import_submodules() aborts the whole set if any single module
    fails to import (e.g. holehe.modules.osint.breach under Python 3.14). We
    walk and import one-by-one, skipping failures, so a broken module never
    takes down the other ~120 checks.
    """
    import importlib
    import pkgutil

    import holehe.modules

    funcs = []
    for _finder, name, ispkg in pkgutil.walk_packages(
        holehe.modules.__path__, prefix="holehe.modules."
    ):
        if ispkg:
            continue
        try:
            mod = importlib.import_module(name)
        except Exception:
            continue  # skip a module that won't import on this Python
        fn = getattr(mod, name.split(".")[-1], None)
        if callable(fn):
            funcs.append(fn)
    return funcs


def _holehe(email: str) -> dict:
    try:
        import holehe.modules  # noqa: F401  (presence check)
    except ImportError:
        return {"enabled": False, "provider": None, "accounts": [],
                "note": "holehe not installed (pip install holehe)"}

    out: list[dict] = []

    async def run():
        funcs = _discover_holehe_funcs()
        sem = asyncio.Semaphore(30)
        async with httpx.AsyncClient(timeout=10) as client:
            async def safe(f):
                async with sem:
                    try:
                        await f(email, client, out)
                    except Exception:
                        pass
            try:
                await asyncio.wait_for(
                    asyncio.gather(*[safe(f) for f in funcs]), timeout=35
                )
            except asyncio.TimeoutError:
                pass  # keep whatever `out` collected before the deadline

    try:
        asyncio.run(run())
    except Exception as e:
        return {"enabled": True, "provider": "holehe", "accounts": [],
                "note": f"holehe error: {type(e).__name__}"}

    accounts = [
        {"platform": r.get("name"), "domain": r.get("domain"), "found": True}
        for r in out if r.get("exists")
    ]
    accounts.sort(key=lambda a: (a["platform"] or ""))
    return {
        "enabled": True, "provider": "holehe", "accounts": accounts,
        "note": f"{len(accounts)} site(s) have an account with this email "
                f"(checked {len(out)} sites).",
    }


def analyze(email: str) -> dict:
    email = (email or "").strip().lower()
    if not valid_email(email):
        return {"ok": False, "email": email, "note": "invalid email format",
                "gravatar": None, "accounts": None}
    return {
        "ok": True,
        "email": email,
        "gravatar": gravatar(email),
        "accounts": _holehe(email),
    }
