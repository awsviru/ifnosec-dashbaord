"""Continuous monitoring engine.

Every N seconds the scheduler wakes, finds controls whose check interval has
elapsed, dispatches them to the right connector, stores a TestResult with raw
evidence, and updates the control's current status. This is the 'automation'
core of the platform — the same path a manual 'Re-test' button hits.
"""
import json
import logging
from datetime import datetime, timedelta, timezone
from apscheduler.schedulers.background import BackgroundScheduler
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select
from .database import SessionLocal, settings
from . import models
from .connectors.base import CHECK_REGISTRY
from .connectors.aws import AWSConnector
from .connectors.okta_github import OktaConnector, GitHubConnector

log = logging.getLogger("aegis.monitor")

CONNECTOR_CLASSES = {
    "aws": AWSConnector,
    "okta": OktaConnector,
    "github": GitHubConnector,
    # 'kandji', 'hris', ... add as implemented
}


# --------------------------- credential handling -----------------------------
def decrypt_credentials(blob: bytes) -> dict:
    """AES-256-GCM envelope: [12-byte nonce][ciphertext]. Master key comes from
    KMS/secret manager via settings — never hardcoded, never logged."""
    key = bytes.fromhex(settings.credential_master_key)
    nonce, ct = blob[:12], blob[12:]
    return json.loads(AESGCM(key).decrypt(nonce, ct, None))


def encrypt_credentials(creds: dict) -> bytes:
    import os
    key = bytes.fromhex(settings.credential_master_key)
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, json.dumps(creds).encode(), None)


# ------------------------------ execution ------------------------------------
def run_control(db, control: models.Control, triggered_by: str = "scheduler") -> models.TestResult:
    """Execute one control's check and persist the result."""
    status, detail, evidence = "unknown", "No connector available", {}

    if control.test_type == "automated" and control.source_integration:
        integ = db.scalar(select(models.Integration).where(
            models.Integration.org_id == control.org_id,
            models.Integration.provider == control.source_integration,
            models.Integration.status == "connected"))
        cls = CONNECTOR_CLASSES.get(control.source_integration)
        if integ and cls:
            creds = decrypt_credentials(integ.credentials_enc) if integ.credentials_enc else {}
            connector = cls(credentials=creds, config=integ.config or {})
            status, detail, evidence = connector.run_check(control.code)
            integ.last_synced_at = datetime.now(timezone.utc)
    elif control.test_type in ("manual", "policy"):
        # Manual controls keep their last human-attested status; flag if stale.
        status, detail = control.current_status, "Manual control — awaiting periodic attestation"

    result = models.TestResult(control_id=control.id, status=status,
                               detail=detail, evidence=evidence, triggered_by=triggered_by)
    db.add(result)
    control.current_status = status
    control.last_checked_at = datetime.now(timezone.utc)
    db.add(models.AuditLog(org_id=control.org_id, action="control.test",
                           entity_type="control", entity_id=control.code,
                           meta={"status": status, "trigger": triggered_by}))
    db.commit()
    log.info("control %s -> %s (%s)", control.code, status, triggered_by)
    return result


def monitoring_tick():
    """One scheduler pass: run every enabled control whose interval elapsed."""
    db = SessionLocal()
    try:
        now = datetime.now(timezone.utc)
        due = db.scalars(select(models.Control).where(models.Control.is_enabled)).all()
        for c in due:
            interval = timedelta(minutes=c.check_interval_minutes)
            if c.last_checked_at is None or now - c.last_checked_at >= interval:
                run_control(db, c, triggered_by="scheduler")
    except Exception:
        log.exception("monitoring tick failed")
        db.rollback()
    finally:
        db.close()


def start_scheduler() -> BackgroundScheduler:
    sched = BackgroundScheduler(timezone="UTC")
    sched.add_job(monitoring_tick, "interval",
                  seconds=settings.scheduler_interval_seconds,
                  id="continuous-monitoring", max_instances=1, coalesce=True)
    sched.start()
    log.info("continuous monitoring started (every %ss)", settings.scheduler_interval_seconds)
    return sched
