"""
One-time Telegram login — creates the session file the resolver uses.

Prerequisites:
    pip install telethon
    1) go to https://my.telegram.org -> API development tools -> create an app
    2) put the values in backend/.env:
         TELEGRAM_API_ID=123456
         TELEGRAM_API_HASH=abcdef0123...

Then run:
    python telegram_setup.py

It will ask for your phone number and the login code Telegram sends you
(and your 2FA password if you have one). On success it writes
data/telegram.session and you're done — the app can now resolve numbers.
"""
import os
from pathlib import Path

# load backend/.env so TELEGRAM_API_ID / HASH are available
env = Path(__file__).resolve().parent / ".env"
if env.is_file():
    for line in env.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, _, v = line.partition("=")
            os.environ.setdefault(k.strip(), v.strip())

import db  # noqa: E402

api_id = os.getenv("TELEGRAM_API_ID")
api_hash = os.getenv("TELEGRAM_API_HASH")
if not (api_id and api_hash):
    raise SystemExit("Set TELEGRAM_API_ID and TELEGRAM_API_HASH in backend/.env first.")

try:
    from telethon.sync import TelegramClient
except ImportError:
    raise SystemExit("Telethon not installed. Run: pip install telethon")

db.DATA_DIR.mkdir(exist_ok=True)
session_path = str(db.DATA_DIR / "telegram.session")

print("Starting Telegram login (you'll get a code in your Telegram app)...")
with TelegramClient(session_path, int(api_id), api_hash) as client:
    me = client.get_me()
    print(f"Logged in as: {me.first_name} (@{me.username}) — id {me.id}")
    print(f"Session saved to: {session_path}")
    print("Done. The app can now resolve numbers against Telegram.")
