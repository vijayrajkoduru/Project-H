# OSINT Investigation Platform

A govt/law-enforcement OSINT investigation tool. **Passive** phone-number
intelligence (number intel, social-presence links, exposure risk, breach
correlation), wrapped in the trust layer government buyers require:

- **Officer login** — every action is attributed to a signed-in officer.
- **Case binding** — no search runs unless it is tied to an OPEN case with an
  authorization reference (warrant / court order). Unauthorized searches are
  refused *and logged*.
- **Tamper-evident audit log** — every action is appended to a SHA-256
  hash-chained log. Editing or deleting any entry breaks the chain and is
  detectable via the integrity check. Court-grade accountability.

> Authorized use only. Investigate numbers you own or are authorized to look
> into. This tool does **not** scrape platforms, automate registration/reset
> flows, or attempt any account takeover. Social-presence results are
> click-to-verify links a human opens by hand — nothing is queried
> automatically.

## What it does

| Module | Source | Network |
|--------|--------|---------|
| Number intelligence | Google libphonenumber (offline) | none |
| Linked accounts (auto) | **Telegram self-hosted** (free, your own API creds) or OSINT Industries feed (paid) | API |
| Breach correlation | IntelX / DeHashed — phone -> email | API (needs key) |
| Email accounts | **holehe self-hosted** (free) — checks 120+ sites for an email + Gravatar | direct (no key) |
| Social presence | generated deep-links + search dorks | none (you click) |
| Exposure risk | derived from line type / carrier / region | none |

**Email OSINT (free, self-hosted).** Enter an email -> finds which of 120+
sites it is registered on (via each site's own signup/reset response) plus its
Gravatar profile. Enable with `pip install holehe` (no key, no third party).

**Automated vs manual:** *Linked accounts* is the automatic "number -> their
social profiles" lookup. *Social presence* is the manual fallback
(click-to-verify links).

**Self-hosted Telegram (free, no third party) — default.** Uses Telegram's
own official API with *your* credentials to resolve a number to a Telegram
profile (name, username, t.me link). Setup:

```bash
pip install telethon
# create an app at https://my.telegram.org -> api_id + api_hash
# put TELEGRAM_API_ID / TELEGRAM_API_HASH in backend/.env
python telegram_setup.py          # one-time login (code sent to your Telegram)
```

Then every lookup auto-resolves Telegram. Set `SOCIAL_PROVIDER=osint_industries`
to instead use the paid multi-platform feed.

**Honest limits.** Self-hosted covers **Telegram** cleanly (and WhatsApp, but
that risks your number being banned — not enabled by default). Facebook /
Instagram / X / LinkedIn removed phone-number lookup years ago and **cannot**
be resolved self-hosted — only leaked breach data or a paid feed has them.
"100%" is impossible by design: a person who hides their number in privacy
settings is undiscoverable. We never scrape platforms with throwaway scripts.

It does **not** (by design): hack the phone, read messages, geolocate live,
or reveal anyone's private data. A phone number alone cannot do those things —
see the risk report for what it realistically exposes.

## Run

```bash
cd backend
pip install -r requirements.txt
python -m uvicorn main:app --reload --port 8077
```

Open http://localhost:8077

**First run** seeds a bootstrap admin. Get the one-time password from
`backend/data/BOOTSTRAP_ADMIN.txt`, log in as `admin`, create officer
accounts, then delete that file.

**Workflow:** sign in → select or create a case (with its authorization ref)
→ run searches (each is bound to the case and logged) → review the **Audit
log** tab (supervisor/admin) and run the chain-integrity check.

Enter numbers in international form (e.g. `+14155550132`); if you omit the
`+country` code, set the 2-letter Region (e.g. `US`, `IN`).

## Structure

```
Project-H/
  backend/
    main.py              FastAPI app: auth, cases, case-bound lookup, audit
    db.py                SQLite schema + connection (on-prem, no DB server)
    auth.py              officer auth (PBKDF2, stdlib) + sessions
    cases.py             case management (authorization-bound)
    audit.py             tamper-evident hash-chained audit log
    osint/
      number_intel.py    offline libphonenumber parsing
      social_presence.py deep-link + dork generation (passive)
      risk.py            exposure-risk scoring + remediation
      breach.py          phone->email breach correlation (IntelX/DeHashed)
    data/                SQLite DB + bootstrap creds (gitignored)
    requirements.txt
  frontend/
    index.html  style.css  app.js
```

## Roles

| Role | Can |
|------|-----|
| officer | log in, manage cases, run searches |
| supervisor | + view audit log, run integrity check |
| admin | + create officer accounts |

## Roadmap

- Court-grade PDF case report (chain of custody)
- Entity link-graph (connect number → email → account → person)
- Email / username / image OSINT collectors
- On-prem / air-gapped packaging
- DPDP / ISO 27001 compliance hardening
