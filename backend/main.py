"""
Phone OSINT — govt/LE investigation platform (case + audit core).

Every search must bind to an OPEN case (lawful-authorization gate) and every
sensitive action is written to a tamper-evident, hash-chained audit log.

Run:
    cd backend
    pip install -r requirements.txt
    uvicorn main:app --reload --port 8077
Then open http://localhost:8077  (a bootstrap admin password prints on first run)
"""
from __future__ import annotations

import os
from pathlib import Path


def _load_env() -> None:
    """Minimal .env loader (no extra dependency). Loads backend/.env if present."""
    env_path = Path(__file__).resolve().parent / ".env"
    if not env_path.is_file():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        os.environ.setdefault(key.strip(), val.strip())


_load_env()

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import audit
import auth
import cases
import db
from osint import number_intel, social_presence, risk, breach, social_enrich, email_osint
from redteam import attack as attack_mod, store as rt_store, recon as rt_recon

app = FastAPI(title="Phone OSINT — Investigation Platform", version="0.2.0")
FRONTEND = Path(__file__).resolve().parent.parent / "frontend"


@app.on_event("startup")
def _startup() -> None:
    db.init()
    auth.seed_admin_if_empty()


# ----------------------------- auth plumbing ------------------------------
def _token(authorization: str | None) -> str | None:
    if authorization and authorization.startswith("Bearer "):
        return authorization[7:]
    return None


def current_officer(authorization: str | None = Header(None)) -> dict:
    officer = auth.officer_for_token(_token(authorization))
    if not officer:
        raise HTTPException(status_code=401, detail="authentication required")
    return officer


def require_role(*roles: str):
    def dep(officer: dict = Depends(current_officer)) -> dict:
        if officer["role"] not in roles:
            raise HTTPException(status_code=403, detail="insufficient privilege")
        return officer
    return dep


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


# ----------------------------- models -------------------------------------
class LoginRequest(BaseModel):
    username: str
    password: str


class CaseRequest(BaseModel):
    case_number: str
    title: str
    fir_number: str | None = None
    authorization_ref: str | None = None
    authority: str | None = None


class OfficerRequest(BaseModel):
    username: str
    full_name: str
    password: str
    badge_no: str | None = ""
    role: str = "officer"


class LookupRequest(BaseModel):
    number: str
    region: str | None = None
    case_id: int


class EmailLookupRequest(BaseModel):
    email: str
    case_id: int


class TechniqueStatusRequest(BaseModel):
    technique_id: str
    status: str
    notes: str | None = ""


class FindingRequest(BaseModel):
    title: str
    severity: str
    technique_id: str | None = None
    asset: str | None = None
    description: str | None = None
    poc: str | None = None
    remediation: str | None = None


class FindingStatusRequest(BaseModel):
    status: str


class ReconRequest(BaseModel):
    target: str
    case_id: int


# ----------------------------- auth routes --------------------------------
@app.post("/api/auth/login")
def login(req: LoginRequest, request: Request) -> dict:
    res = auth.login(req.username, req.password, _client_ip(request))
    if not res:
        audit.append(action="login_failed", target_type="username",
                     target_value=req.username, ip=_client_ip(request))
        raise HTTPException(status_code=401, detail="invalid credentials")
    o = res["officer"]
    audit.append(officer_id=o["id"], officer_name=o["full_name"],
                 action="login", ip=_client_ip(request))
    return res


@app.post("/api/auth/logout")
def logout(authorization: str | None = Header(None), officer: dict = Depends(current_officer)) -> dict:
    audit.append(officer_id=officer["id"], officer_name=officer["full_name"], action="logout")
    auth.logout(_token(authorization))
    return {"ok": True}


@app.get("/api/auth/me")
def me(officer: dict = Depends(current_officer)) -> dict:
    return officer


@app.post("/api/officers")
def add_officer(req: OfficerRequest, officer: dict = Depends(require_role("admin"))) -> dict:
    try:
        created = auth.create_officer(
            req.username, req.full_name, req.password, req.badge_no or "", req.role
        )
    except Exception:
        raise HTTPException(status_code=400, detail="username already exists")
    audit.append(officer_id=officer["id"], officer_name=officer["full_name"],
                 action="officer_create", target_type="username", target_value=req.username)
    return created


# ----------------------------- case routes --------------------------------
@app.get("/api/cases")
def list_cases(status: str | None = None, officer: dict = Depends(current_officer)) -> dict:
    return {"cases": cases.list_all(status)}


@app.post("/api/cases")
def create_case(req: CaseRequest, officer: dict = Depends(current_officer)) -> dict:
    if cases.number_exists(req.case_number):
        raise HTTPException(status_code=400, detail="case number already exists")
    c = cases.create(
        case_number=req.case_number, title=req.title, fir_number=req.fir_number,
        authorization_ref=req.authorization_ref, authority=req.authority,
        created_by=officer["id"],
    )
    audit.append(officer_id=officer["id"], officer_name=officer["full_name"],
                 case_id=c["id"], case_number=c["case_number"], action="case_create",
                 detail={"title": req.title, "authorization_ref": req.authorization_ref})
    return c


@app.get("/api/cases/{case_id}")
def case_detail(case_id: int, officer: dict = Depends(current_officer)) -> dict:
    c = cases.get(case_id)
    if not c:
        raise HTTPException(status_code=404, detail="case not found")
    return {"case": c, "audit": audit.recent(limit=500, case_id=case_id)}


@app.post("/api/cases/{case_id}/close")
def close_case(case_id: int, officer: dict = Depends(current_officer)) -> dict:
    c = cases.get(case_id)
    if not c:
        raise HTTPException(status_code=404, detail="case not found")
    c = cases.close(case_id)
    audit.append(officer_id=officer["id"], officer_name=officer["full_name"],
                 case_id=case_id, case_number=c["case_number"], action="case_close")
    return c


# ----------------------------- lookup (case-bound) ------------------------
@app.post("/api/lookup")
def lookup(req: LookupRequest, request: Request, officer: dict = Depends(current_officer)) -> dict:
    case = cases.get(req.case_id)
    ip = _client_ip(request)

    # Authorization gate: no open case -> no search, and the refusal is logged.
    if not case or case["status"] != "open":
        audit.append(officer_id=officer["id"], officer_name=officer["full_name"],
                     case_id=req.case_id, action="lookup_denied",
                     target_type="phone", target_value=req.number,
                     detail={"reason": "no valid open case"}, ip=ip)
        raise HTTPException(status_code=400, detail="a valid OPEN case is required for any search")

    intel = number_intel.analyze(req.number, req.region or None)
    if not intel.get("valid") and not intel.get("possible"):
        audit.append(officer_id=officer["id"], officer_name=officer["full_name"],
                     case_id=case["id"], case_number=case["case_number"],
                     action="lookup", target_type="phone", target_value=req.number,
                     detail={"result": "unparseable"}, ip=ip)
        return {"ok": False, "intel": intel, "social": None, "risk": None,
                "breach": None, "note": intel.get("error", "could not parse number")}

    social = social_presence.collect(intel)
    exposure = risk.assess(intel)
    leaks = breach.lookup(intel)
    accounts = social_enrich.lookup(intel)

    audit.append(
        officer_id=officer["id"], officer_name=officer["full_name"],
        case_id=case["id"], case_number=case["case_number"],
        action="lookup", target_type="phone", target_value=intel["e164"],
        detail={
            "country": intel.get("country"), "carrier": intel.get("carrier"),
            "line_type": intel.get("line_type"), "risk": exposure.get("level"),
            "breach_provider": leaks.get("provider"),
            "emails_found": len(leaks.get("emails", []) or []),
            "accounts_found": len([a for a in (accounts.get("accounts") or []) if a.get("found")]),
        },
        ip=ip,
    )
    return {
        "ok": True, "intel": intel, "social": social, "risk": exposure,
        "breach": leaks, "accounts": accounts, "case": case,
        "note": "Search bound to case and written to the tamper-evident audit log.",
    }


# ----------------------------- email lookup (case-bound) ------------------
@app.post("/api/email_lookup")
def email_lookup(req: EmailLookupRequest, request: Request, officer: dict = Depends(current_officer)) -> dict:
    case = cases.get(req.case_id)
    ip = _client_ip(request)
    if not case or case["status"] != "open":
        audit.append(officer_id=officer["id"], officer_name=officer["full_name"],
                     case_id=req.case_id, action="lookup_denied",
                     target_type="email", target_value=req.email,
                     detail={"reason": "no valid open case"}, ip=ip)
        raise HTTPException(status_code=400, detail="a valid OPEN case is required for any search")

    result = email_osint.analyze(req.email)
    accounts = (result.get("accounts") or {}).get("accounts") or []
    audit.append(
        officer_id=officer["id"], officer_name=officer["full_name"],
        case_id=case["id"], case_number=case["case_number"],
        action="email_lookup", target_type="email", target_value=result.get("email"),
        detail={
            "valid": result.get("ok"),
            "accounts_found": len(accounts),
            "gravatar": bool((result.get("gravatar") or {}).get("found")),
        },
        ip=ip,
    )
    result["case"] = case
    return result


# ----------------------------- red team: ATT&CK methodology ---------------
def _require_open_engagement(case_id: int) -> dict:
    case = cases.get(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="engagement not found")
    if case["status"] != "open":
        raise HTTPException(status_code=400, detail="engagement is not open")
    return case


@app.get("/api/attack/matrix")
def attack_matrix(officer: dict = Depends(current_officer)) -> dict:
    return {"counts": attack_mod.counts(), "matrix": attack_mod.matrix()}


@app.get("/api/engagements/{engagement_id}/methodology")
def get_methodology(engagement_id: int, officer: dict = Depends(current_officer)) -> dict:
    cases.get(engagement_id) or _require_open_engagement(engagement_id)
    return {
        "matrix": attack_mod.matrix(),
        "status": rt_store.get_technique_status(engagement_id),
        "coverage": rt_store.coverage(engagement_id),
    }


@app.post("/api/engagements/{engagement_id}/methodology")
def set_methodology(engagement_id: int, req: TechniqueStatusRequest,
                    officer: dict = Depends(current_officer)) -> dict:
    case = _require_open_engagement(engagement_id)
    if req.status not in rt_store.STATUSES:
        raise HTTPException(status_code=400, detail="invalid status")
    rt_store.set_technique_status(engagement_id, req.technique_id, req.status, req.notes or "")
    audit.append(officer_id=officer["id"], officer_name=officer["full_name"],
                 case_id=engagement_id, case_number=case["case_number"],
                 action="technique_update", target_type="technique", target_value=req.technique_id,
                 detail={"status": req.status})
    return {"ok": True, "coverage": rt_store.coverage(engagement_id)}


# ----------------------------- red team: guided recon ---------------------
@app.get("/api/lab-targets")
def lab_targets(officer: dict = Depends(current_officer)) -> dict:
    return {"targets": rt_recon.lab_targets()}


@app.post("/api/recon")
def recon_run(req: ReconRequest, request: Request, officer: dict = Depends(current_officer)) -> dict:
    case = _require_open_engagement(req.case_id)
    ip = _client_ip(request)
    result = rt_recon.run(req.target)
    audit.append(
        officer_id=officer["id"], officer_name=officer["full_name"],
        case_id=case["id"], case_number=case["case_number"],
        action="recon", target_type="host", target_value=req.target,
        detail={"open_ports": result.get("open_ports", []),
                "steps": result.get("step_count", 0)},
        ip=ip,
    )
    return result


# ----------------------------- red team: findings -------------------------
@app.get("/api/engagements/{engagement_id}/findings")
def list_findings(engagement_id: int, officer: dict = Depends(current_officer)) -> dict:
    return {"findings": rt_store.list_findings(engagement_id)}


@app.post("/api/engagements/{engagement_id}/findings")
def add_finding(engagement_id: int, req: FindingRequest,
                officer: dict = Depends(current_officer)) -> dict:
    case = _require_open_engagement(engagement_id)
    if req.severity not in rt_store.SEVERITIES:
        raise HTTPException(status_code=400, detail="invalid severity")
    f = rt_store.add_finding(
        engagement_id=engagement_id, title=req.title, severity=req.severity,
        technique_id=req.technique_id, asset=req.asset, description=req.description,
        poc=req.poc, remediation=req.remediation,
    )
    audit.append(officer_id=officer["id"], officer_name=officer["full_name"],
                 case_id=engagement_id, case_number=case["case_number"],
                 action="finding_add", target_type="finding", target_value=req.title,
                 detail={"severity": req.severity, "technique": req.technique_id})
    return f


@app.post("/api/findings/{finding_id}/status")
def set_finding_status(finding_id: int, req: FindingStatusRequest,
                       officer: dict = Depends(current_officer)) -> dict:
    f = rt_store.get_finding(finding_id)
    if not f:
        raise HTTPException(status_code=404, detail="finding not found")
    return rt_store.update_finding_status(finding_id, req.status)


# ----------------------------- audit routes -------------------------------
@app.get("/api/audit")
def audit_recent(limit: int = 200, officer: dict = Depends(require_role("supervisor", "admin"))) -> dict:
    return {"entries": audit.recent(limit=limit)}


@app.get("/api/audit/verify")
def audit_verify(officer: dict = Depends(require_role("supervisor", "admin"))) -> dict:
    return audit.verify_chain()


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok"}


# ----------------------------- frontend -----------------------------------
if FRONTEND.is_dir():
    app.mount("/static", StaticFiles(directory=str(FRONTEND)), name="static")

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(str(FRONTEND / "index.html"))
