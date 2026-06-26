"""
One-time builder: fetch the official MITRE ATT&CK Enterprise STIX bundle and
reduce it to a compact attack_techniques.json the platform ships with.

Run:  python redteam/build_attack_data.py
Re-run to update to the latest ATT&CK release.
"""
import json
import os
import ssl
import urllib.request

# Pinned STABLE release from the official attack-stix-data repo (canonical
# 14-tactic Enterprise matrix). Bump the version to update.
URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-16.1.json"

KILLCHAIN_ORDER = [
    "reconnaissance", "resource-development", "initial-access", "execution",
    "persistence", "privilege-escalation", "defense-evasion", "credential-access",
    "discovery", "lateral-movement", "collection", "command-and-control",
    "exfiltration", "impact",
]


def mitre_ref(obj):
    for e in obj.get("external_references", []):
        if e.get("source_name") == "mitre-attack":
            return e
    return None


def main():
    print("Downloading MITRE ATT&CK Enterprise bundle (~35 MB)...")
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(URL, context=ctx, timeout=180) as r:
        bundle = json.load(r)
    objs = bundle.get("objects", [])

    tactics = {}
    for o in objs:
        if o.get("type") == "x-mitre-tactic":
            ref = mitre_ref(o)
            sn = o.get("x_mitre_shortname")
            if sn:
                tactics[sn] = {"id": ref["external_id"] if ref else "",
                               "name": o["name"], "shortname": sn}

    techniques = []
    for o in objs:
        if o.get("type") != "attack-pattern":
            continue
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        if o.get("x_mitre_is_subtechnique"):
            continue  # top-level techniques only
        ref = mitre_ref(o)
        if not ref:
            continue
        tac = [p["phase_name"] for p in o.get("kill_chain_phases", [])
               if p.get("kill_chain_name") == "mitre-attack"]
        techniques.append({
            "id": ref["external_id"],
            "name": o["name"],
            "tactics": tac,
            "url": ref.get("url", ""),
            "description": (o.get("description", "") or "").strip()[:300],
        })

    tactic_list = []
    for i, sn in enumerate(KILLCHAIN_ORDER):
        if sn in tactics:
            t = dict(tactics[sn]); t["order"] = i
            tactic_list.append(t)

    out = {
        "source": "MITRE ATT&CK Enterprise",
        "tactics": tactic_list,
        "techniques": sorted(techniques, key=lambda x: x["id"]),
    }
    path = os.path.join(os.path.dirname(__file__), "attack_techniques.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=0)
    print(f"Wrote {path}")
    print(f"tactics: {len(tactic_list)}  techniques: {len(techniques)}")


if __name__ == "__main__":
    main()
