"""
Number intelligence — offline parsing via Google libphonenumber.

Everything here is computed locally from the number itself. No network
calls, no third-party lookups. Fully passive and legal.
"""
from __future__ import annotations

import phonenumbers
from phonenumbers import (
    carrier,
    geocoder,
    timezone,
    number_type,
    PhoneNumberType,
    NumberParseException,
)

_LINE_TYPE = {
    PhoneNumberType.MOBILE: "MOBILE",
    PhoneNumberType.FIXED_LINE: "FIXED_LINE",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "FIXED_LINE_OR_MOBILE",
    PhoneNumberType.VOIP: "VOIP",
    PhoneNumberType.TOLL_FREE: "TOLL_FREE",
    PhoneNumberType.PREMIUM_RATE: "PREMIUM_RATE",
    PhoneNumberType.SHARED_COST: "SHARED_COST",
    PhoneNumberType.PERSONAL_NUMBER: "PERSONAL_NUMBER",
    PhoneNumberType.PAGER: "PAGER",
    PhoneNumberType.UAN: "UAN",
    PhoneNumberType.VOICEMAIL: "VOICEMAIL",
    PhoneNumberType.UNKNOWN: "UNKNOWN",
}


def analyze(raw: str, default_region: str | None = None) -> dict:
    """Parse a raw number string into structured intelligence.

    Returns a dict with `valid` plus, when valid, the parsed details.
    `default_region` (ISO-3166 e.g. "US", "IN") is used only when the
    number has no leading +country code.
    """
    raw = (raw or "").strip()
    if not raw:
        return {"valid": False, "error": "empty input"}

    try:
        num = phonenumbers.parse(raw, default_region)
    except NumberParseException as exc:
        return {"valid": False, "error": f"parse error: {exc._msg}"}

    valid = phonenumbers.is_valid_number(num)
    possible = phonenumbers.is_possible_number(num)

    e164 = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.E164)
    intl = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    national = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.NATIONAL)
    region = phonenumbers.region_code_for_number(num) or default_region or ""

    return {
        "valid": valid,
        "possible": possible,
        "e164": e164,
        "digits": e164.lstrip("+"),
        "international": intl,
        "national": national,
        "country_code": num.country_code,
        "national_significant": str(num.national_number),
        "region": region,
        "country": geocoder.country_name_for_number(num, "en") or "",
        "location": geocoder.description_for_number(num, "en") or "",
        "carrier": carrier.name_for_number(num, "en") or "",
        "line_type": _LINE_TYPE.get(number_type(num), "UNKNOWN"),
        "timezones": list(timezone.time_zones_for_number(num)),
    }
