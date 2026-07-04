"""All API routers. Split into separate files as the codebase grows."""
import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel
from sqlalchemy import select, func
from sqlalchemy.orm import Session
from ..database import get_db
from .. import models
from ..auth import current_user, require_role, create_token, verify_password
from ..worker import run_control, encrypt_credentials

# ============================== AUTH =========================================
auth_router = APIRouter(prefix="/api/auth", tags=["auth"])


@auth_router.post("/login")
def login(form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.scalar(select(models.User).where(models.User.email == form.username.lower()))
    if not user or not user.password_hash or not verify_password(form.password, user.password_hash):
        raise HTTPException(401, "Invalid email or password")
    return {"access_token": create_token(user), "token_type": "bearer",
            "role": user.role, "name": user.full_name}


# ============================ CONTROLS =======================================
controls_router = APIRouter(prefix="/api/controls", tags=["controls"])


@controls_router.get("")
def list_controls(status: str | None = None, framework: str | None = None,
                  user=Depends(current_user), db: Session = Depends(get_db)):
    q = select(models.Control).where(models.Control.org_id == user.org_id)
    if status:
        q = q.where(models.Control.current_status == status)
    controls = db.scalars(q).all()
    out = []
    for c in controls:
        fws = [m.framework_id for m in c.frameworks]
        if framework and framework not in fws:
            continue
        out.append({"id": str(c.id), "code": c.code, "name": c.name,
                    "category": c.category, "status": c.current_status,
                    "source": c.source_integration, "frameworks": fws,
                    "last_checked_at": c.last_checked_at})
    return out


@controls_router.post("/{control_id}/retest")
def retest(control_id: uuid.UUID, user=Depends(require_role("compliance_manager")),
           db: Session = Depends(get_db)):
    c = db.get(models.Control, control_id)
    if not c or c.org_id != user.org_id:
        raise HTTPException(404, "Control not found")
    r = run_control(db, c, triggered_by="manual")
    return {"code": c.code, "status": r.status, "detail": r.detail}


@controls_router.get("/{control_id}/results")
def control_history(control_id: uuid.UUID, user=Depends(current_user),
                    db: Session = Depends(get_db)):
    c = db.get(models.Control, control_id)
    if not c or c.org_id != user.org_id:
        raise HTTPException(404, "Control not found")
    rows = db.scalars(select(models.TestResult)
                      .where(models.TestResult.control_id == control_id)
                      .order_by(models.TestResult.executed_at.desc()).limit(50)).all()
    return [{"status": r.status, "detail": r.detail, "evidence": r.evidence,
             "triggered_by": r.triggered_by, "executed_at": r.executed_at} for r in rows]


# ============================ DASHBOARD ======================================
dashboard_router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


def _posture(db: Session, org_id) -> dict:
    rows = db.execute(select(models.Control.current_status, func.count())
                      .where(models.Control.org_id == org_id, models.Control.is_enabled)
                      .group_by(models.Control.current_status)).all()
    counts = {s: n for s, n in rows}
    total = sum(counts.values()) or 1
    score = round(100 * (counts.get("pass", 0) + 0.5 * counts.get("warn", 0)) / total)
    return {"score": score, "counts": counts, "total": total}


@dashboard_router.get("")
def dashboard(user=Depends(current_user), db: Session = Depends(get_db)):
    return _posture(db, user.org_id)


# ============================== RISKS ========================================
risks_router = APIRouter(prefix="/api/risks", tags=["risks"])


class RiskIn(BaseModel):
    title: str
    description: str | None = None
    likelihood: int
    impact: int
    treatment_plan: str | None = None


@risks_router.get("")
def list_risks(user=Depends(current_user), db: Session = Depends(get_db)):
    rs = db.scalars(select(models.Risk).where(models.Risk.org_id == user.org_id)).all()
    return [{"id": str(r.id), "title": r.title, "likelihood": r.likelihood,
             "impact": r.impact, "score": r.likelihood * r.impact,
             "status": r.status, "treatment_plan": r.treatment_plan} for r in rs]


@risks_router.post("", status_code=201)
def create_risk(body: RiskIn, user=Depends(require_role("compliance_manager")),
                db: Session = Depends(get_db)):
    r = models.Risk(org_id=user.org_id, **body.model_dump())
    db.add(r)
    db.add(models.AuditLog(org_id=user.org_id, actor_user_id=user.id,
                           action="risk.create", entity_type="risk", meta={"title": body.title}))
    db.commit()
    return {"id": str(r.id)}


# ========================== INTEGRATIONS =====================================
integrations_router = APIRouter(prefix="/api/integrations", tags=["integrations"])


class IntegrationIn(BaseModel):
    provider: str
    credentials: dict          # received over TLS, encrypted at rest immediately
    config: dict = {}


@integrations_router.post("/connect")
def connect(body: IntegrationIn, user=Depends(require_role("admin")),
            db: Session = Depends(get_db)):
    integ = db.scalar(select(models.Integration).where(
        models.Integration.org_id == user.org_id,
        models.Integration.provider == body.provider))
    if not integ:
        integ = models.Integration(org_id=user.org_id, provider=body.provider)
        db.add(integ)
    integ.credentials_enc = encrypt_credentials(body.credentials)
    integ.config = body.config
    integ.status = "connected"
    db.add(models.AuditLog(org_id=user.org_id, actor_user_id=user.id,
                           action="integration.connect", entity_type="integration",
                           entity_id=body.provider))
    db.commit()
    return {"provider": body.provider, "status": "connected"}


# ========================= PUBLIC TRUST CENTER ===============================
# NOTE: no auth — this is the customer-facing endpoint. It exposes only
# aggregates (never control names, evidence, or failure details).
trust_router = APIRouter(prefix="/api/public/trust", tags=["trust-center"])


@trust_router.get("/{org_slug}")
def public_trust_page(org_slug: str, db: Session = Depends(get_db)):
    org = db.scalar(select(models.Organization).where(models.Organization.slug == org_slug))
    if not org:
        raise HTTPException(404, "Trust page not found")
    posture = _posture(db, org.id)
    cats = db.execute(
        select(models.Control.category,
               func.count().filter(models.Control.current_status == "pass"),
               func.count())
        .where(models.Control.org_id == org.id, models.Control.is_enabled)
        .group_by(models.Control.category)).all()
    subprocessors = db.scalars(select(models.Vendor).where(
        models.Vendor.org_id == org.id, models.Vendor.is_subprocessor)).all()
    return {
        "organization": org.name,
        "score": posture["score"],
        "categories": [{"category": c, "passing": p, "total": t} for c, p, t in cats],
        "subprocessors": [{"name": v.name, "service": v.service_type} for v in subprocessors],
        "generated_at": datetime.now(timezone.utc),
    }


ALL_ROUTERS = [auth_router, controls_router, dashboard_router,
               risks_router, integrations_router, trust_router]
