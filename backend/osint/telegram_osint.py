"""
Self-hosted Telegram resolver — number -> Telegram profile.

No third party: this uses Telegram's OWN official API with YOUR OWN API
credentials (api_id/api_hash from https://my.telegram.org) and YOUR OWN
logged-in session. Telegram resolves a phone number to a user account if
that user's privacy allows "find me by my number" (the default).

Setup (one time):
    pip install telethon
    1) create an app at https://my.telegram.org -> get api_id + api_hash
    2) put TELEGRAM_API_ID / TELEGRAM_API_HASH in backend/.env
    3) python telegram_setup.py   (logs in once, creates the session file)

With no session/creds, returns {"enabled": False} and nothing breaks.
Telethon is imported lazily so the app runs without it installed.

Use responsibly and at low volume — bulk contact import can get an account
flagged. Authorized investigations only.
"""
from __future__ import annotations

import asyncio
import os
import threading

import db

SESSION_PATH = str(db.DATA_DIR / "telegram.session")
_LOCK = threading.Lock()  # session files are not safe for concurrent use


def _empty(reason: str) -> dict:
    return {"enabled": False, "provider": None, "accounts": [], "note": reason}


def _creds():
    api_id = os.getenv("TELEGRAM_API_ID")
    api_hash = os.getenv("TELEGRAM_API_HASH")
    if api_id and api_hash:
        try:
            return int(api_id), api_hash
        except ValueError:
            return None
    return None


async def _resolve(number: str, api_id: int, api_hash: str) -> dict:
    try:
        from telethon import TelegramClient
        from telethon.tl.functions.contacts import (
            ImportContactsRequest,
            DeleteContactsRequest,
        )
        from telethon.tl.types import InputPhoneContact
    except ImportError:
        return _empty("telethon not installed (pip install telethon)")

    client = TelegramClient(SESSION_PATH, api_id, api_hash)
    await client.connect()
    try:
        if not await client.is_user_authorized():
            return _empty("telegram session not authorized — run telegram_setup.py")

        res = await client(ImportContactsRequest(
            [InputPhoneContact(client_id=0, phone=number, first_name="osint", last_name="")]
        ))
        users = list(getattr(res, "users", []) or [])

        accounts = []
        if not users:
            accounts.append({"platform": "telegram", "found": False,
                             "url": None, "name": None, "photo": None})
        for u in users:
            name = " ".join(filter(None, [getattr(u, "first_name", None),
                                          getattr(u, "last_name", None)])) or None
            uname = getattr(u, "username", None)
            accounts.append({
                "platform": "telegram",
                "found": True,
                "url": f"https://t.me/{uname}" if uname else None,
                "name": name or (f"@{uname}" if uname else None),
                "photo": None,  # photo download is bytes; deferred to roadmap
            })

        # clean up the temporary imported contact
        if users:
            try:
                await client(DeleteContactsRequest(id=[u.id for u in users]))
            except Exception:
                pass

        found = [a for a in accounts if a["found"]]
        return {
            "enabled": True,
            "provider": "Telegram (self-hosted)",
            "accounts": accounts,
            "note": f"{len(found)} Telegram account matched the number."
                    if found else "number is not on Telegram (or hidden by privacy).",
        }
    finally:
        await client.disconnect()


def lookup(intel: dict) -> dict:
    creds = _creds()
    if not creds:
        return _empty("TELEGRAM_API_ID / TELEGRAM_API_HASH not set")
    number = intel.get("e164", "")
    if not number:
        return _empty("no valid number to search")
    api_id, api_hash = creds
    try:
        with _LOCK:
            return asyncio.run(_resolve(number, api_id, api_hash))
    except Exception as e:
        return _empty(f"telegram error: {type(e).__name__}")
