"""
Exposure-risk assessment.

Scores how exposed the *owner* of a number is to the realistic threats a
leaked number enables — SIM-swap/OTP theft and targeted phishing — and
returns plain-language remediation. This is the defensive payoff of the
whole tool: not "how to attack" but "how exposed am I and how to fix it".
"""
from __future__ import annotations


def assess(intel: dict) -> dict:
    factors: list[str] = []
    recommendations: list[str] = []
    score = 0

    if not intel.get("valid"):
        return {
            "score": 0,
            "level": "N/A",
            "factors": ["number is not valid — no assessment"],
            "recommendations": [],
        }

    line = intel.get("line_type", "UNKNOWN")

    # Mobile numbers are the SMS-OTP / SIM-swap attack surface.
    if line in ("MOBILE", "FIXED_LINE_OR_MOBILE"):
        score += 40
        factors.append(
            "Mobile line — usable as an SMS-OTP target, so it is exposed to "
            "SIM-swap and OTP-interception account takeover."
        )
        recommendations.append(
            "Move two-factor auth off SMS to an authenticator app or passkeys."
        )
        recommendations.append(
            "Set a carrier port-out / SIM-swap PIN with your mobile operator."
        )

    # VoIP numbers are cheap, disposable, and trusted less by anti-fraud.
    if line == "VOIP":
        score += 25
        factors.append(
            "VoIP line — commonly used for fraud and burner accounts; some "
            "services block or distrust it."
        )

    if intel.get("carrier"):
        score += 10
        factors.append(
            f"Carrier is publicly identifiable ({intel['carrier']}) — aids "
            "social-engineering of the support desk."
        )

    if intel.get("location"):
        score += 10
        factors.append(
            f"Geographic region is derivable ({intel['location']}) — adds "
            "context for targeted phishing."
        )

    # Baseline: any valid, reachable number can be enumerated on messengers.
    score += 15
    factors.append(
        "Number can be checked against messaging apps (WhatsApp/Telegram/"
        "Signal) to confirm it is active and tie it to a profile."
    )
    recommendations.append(
        "Lock down number visibility in WhatsApp/Telegram privacy settings "
        "(hide 'last seen', profile photo, and who can find you by number)."
    )
    recommendations.append(
        "Use unique passwords + enable breach monitoring for accounts tied "
        "to this number."
    )

    score = min(score, 100)
    if score >= 70:
        level = "HIGH"
    elif score >= 40:
        level = "MEDIUM"
    elif score > 0:
        level = "LOW"
    else:
        level = "INFO"

    return {
        "score": score,
        "level": level,
        "factors": factors,
        "recommendations": recommendations,
    }
