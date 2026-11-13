from datetime import datetime, timezone

from fastapi import Depends, FastAPI, HTTPException, Query
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from .database import session
from .detection import evaluate_process
from .models import Alert, AuditLog, DetectionRule, Endpoint, ProcessEvent
from .schemas import AlertPatch, BatchIn, Registration, RuleCreate, RulePatch
from .security import agent, analyst, new_agent_token, provision, token_hash

app = FastAPI(title="SentinelEDR API", version="0.1.0")


@app.get("/health")
def health():
    return {"status": "alive"}


@app.get("/ready")
def ready(db: Session = Depends(session)):
    db.execute(text("SELECT 1"))
    return {"status": "ready"}


@app.post("/api/v1/agents/register", dependencies=[Depends(provision)])
def register(body: Registration, db: Session = Depends(session)):
    token = new_agent_token()
    endpoint = Endpoint(**body.model_dump(), token_hash=token_hash(token))
    db.add(endpoint)
    db.add(
        AuditLog(
            actor="enrollment",
            action="agent.register",
            target=body.hostname,
            outcome="success",
            details={"architecture": body.architecture},
        )
    )
    db.commit()
    return {"endpoint_id": endpoint.id, "agent_token": token}


@app.post("/api/v1/agents/heartbeat")
def heartbeat(endpoint: Endpoint = Depends(agent), db: Session = Depends(session)):
    endpoint.last_seen = datetime.now(timezone.utc)
    endpoint.status = "online"
    db.commit()
    return {"status": "ok"}


@app.post("/api/v1/events/batch")
def batch(
    body: BatchIn, endpoint: Endpoint = Depends(agent), db: Session = Depends(session)
):
    for event in body.events:
        if event.endpoint_id != endpoint.id:
            raise HTTPException(403, "Event endpoint does not match credential")
    rules = db.scalars(
        select(DetectionRule).where(DetectionRule.enabled.is_(True))
    ).all()
    accepted = duplicate = 0
    for event in body.events:
        existing = db.get(ProcessEvent, event.id)
        if existing is not None:
            if existing.endpoint_id != endpoint.id:
                raise HTTPException(409, "Event ID belongs to another endpoint")
            duplicate += 1
            continue
        row = ProcessEvent(**event.model_dump(exclude={"process_name"}))
        db.add(row)
        for rule in rules:
            alert = evaluate_process(row, rule)
            if alert is not None:
                db.add(alert)
        accepted += 1
    endpoint.last_seen = datetime.now(timezone.utc)
    endpoint.status = "online"
    db.commit()
    return {"accepted": accepted, "duplicate": duplicate}


@app.get("/api/v1/agents", dependencies=[Depends(analyst)])
def agents(
    db: Session = Depends(session),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    rows = db.scalars(
        select(Endpoint)
        .order_by(Endpoint.registration_time.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return [
        {
            "id": e.id,
            "hostname": e.hostname,
            "operating_system": e.operating_system,
            "architecture": e.architecture,
            "agent_version": e.agent_version,
            "last_seen": e.last_seen,
            "status": e.status,
        }
        for e in rows
    ]


@app.get("/api/v1/agents/{agent_id}", dependencies=[Depends(analyst)])
def agent_detail(agent_id: str, db: Session = Depends(session)):
    e = db.get(Endpoint, agent_id)
    if e is None:
        raise HTTPException(404, "Endpoint not found")
    return {
        "id": e.id,
        "hostname": e.hostname,
        "operating_system": e.operating_system,
        "architecture": e.architecture,
        "agent_version": e.agent_version,
        "last_seen": e.last_seen,
        "status": e.status,
    }


@app.get("/api/v1/events", dependencies=[Depends(analyst)])
def events(
    db: Session = Depends(session),
    endpoint_id: str | None = None,
    event_type: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    stmt = select(ProcessEvent)
    if endpoint_id:
        stmt = stmt.where(ProcessEvent.endpoint_id == endpoint_id)
    if event_type:
        stmt = stmt.where(ProcessEvent.event_type == event_type)
    rows = db.scalars(
        stmt.order_by(ProcessEvent.timestamp.desc()).limit(limit).offset(offset)
    ).all()
    return [
        {
            "id": e.id,
            "endpoint_id": e.endpoint_id,
            "timestamp": e.timestamp,
            "event_type": e.event_type,
            "pid": e.pid,
            "ppid": e.ppid,
            "boot_id": e.boot_id,
            "process_start_ticks": e.process_start_ticks,
            "executable": e.executable,
            "command_line": e.command_line,
            "uid": e.uid,
            "gid": e.gid,
        }
        for e in rows
    ]


@app.get("/api/v1/events/{event_id}", dependencies=[Depends(analyst)])
def event_detail(event_id: str, db: Session = Depends(session)):
    e = db.get(ProcessEvent, event_id)
    if e is None:
        raise HTTPException(404, "Event not found")
    return {
        "id": e.id,
        "endpoint_id": e.endpoint_id,
        "timestamp": e.timestamp,
        "event_type": e.event_type,
        "pid": e.pid,
        "ppid": e.ppid,
        "boot_id": e.boot_id,
        "process_start_ticks": e.process_start_ticks,
        "executable": e.executable,
        "command_line": e.command_line,
        "uid": e.uid,
        "gid": e.gid,
        "parent_executable": e.parent_executable,
        "collection_source": e.collection_source,
    }


@app.get("/api/v1/processes/{process_id}/tree", dependencies=[Depends(analyst)])
def process_tree(process_id: str, db: Session = Depends(session)):
    current = db.get(ProcessEvent, process_id)
    if current is None:
        raise HTTPException(404, "Process event not found")
    ancestry = []
    seen = set()
    while current and current.id not in seen and len(ancestry) < 32:
        ancestry.append(
            {
                "event_id": current.id,
                "pid": current.pid,
                "ppid": current.ppid,
                "executable": current.executable,
                "timestamp": current.timestamp,
                "process_start_ticks": current.process_start_ticks,
            }
        )
        seen.add(current.id)
        if current.ppid is None or current.ppid == 0:
            break
        if current.parent_start_ticks is None:
            current = None
            break
        current = db.scalar(
            select(ProcessEvent)
            .where(
                ProcessEvent.endpoint_id == current.endpoint_id,
                ProcessEvent.boot_id == current.boot_id,
                ProcessEvent.pid == current.ppid,
                ProcessEvent.process_start_ticks == current.parent_start_ticks,
                ProcessEvent.event_type == "PROCESS_START",
                ProcessEvent.timestamp <= current.timestamp,
            )
            .order_by(ProcessEvent.timestamp.desc())
            .limit(1)
        )
    return {"ancestry": list(reversed(ancestry)), "incomplete": current is None}


@app.get("/api/v1/alerts", dependencies=[Depends(analyst)])
def alerts(
    db: Session = Depends(session),
    status: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    stmt = select(Alert)
    if status:
        stmt = stmt.where(Alert.status == status)
    rows = db.scalars(
        stmt.order_by(Alert.timestamp.desc()).limit(limit).offset(offset)
    ).all()
    return [
        {
            "id": a.id,
            "endpoint_id": a.endpoint_id,
            "rule_id": a.rule_id,
            "severity": a.severity,
            "title": a.title,
            "timestamp": a.timestamp,
            "status": a.status,
            "evidence": a.evidence,
            "mitre_techniques": a.mitre_techniques,
        }
        for a in rows
    ]


@app.get("/api/v1/alerts/statistics", dependencies=[Depends(analyst)])
def statistics(db: Session = Depends(session)):
    return {
        "endpoints": db.scalar(select(func.count()).select_from(Endpoint)),
        "events": db.scalar(select(func.count()).select_from(ProcessEvent)),
        "active_alerts": db.scalar(
            select(func.count()).select_from(Alert).where(Alert.status == "open")
        ),
    }


@app.get("/api/v1/rules", dependencies=[Depends(analyst)])
def rules(db: Session = Depends(session)):
    rows = db.scalars(select(DetectionRule).order_by(DetectionRule.id)).all()
    return [
        {
            "id": r.id,
            "name": r.name,
            "description": r.description,
            "severity": r.severity,
            "enabled": r.enabled,
            "rule_definition": r.rule_definition,
        }
        for r in rows
    ]


@app.post("/api/v1/rules", dependencies=[Depends(analyst)])
def create_rule(body: RuleCreate, db: Session = Depends(session)):
    if db.get(DetectionRule, body.id):
        raise HTTPException(409, "Rule already exists")
    if any(
        not p.startswith("/") or ".." in p.split("/") for p in body.executable_prefixes
    ):
        raise HTTPException(422, "Prefixes must be absolute paths")
    rule = DetectionRule(
        id=body.id,
        name=body.name,
        description=body.description,
        severity=body.severity,
        enabled=body.enabled,
        rule_definition={
            "event_types": body.event_types,
            "executable_prefixes": body.executable_prefixes,
            "mitre_techniques": body.mitre_techniques,
        },
    )
    db.add(rule)
    db.add(
        AuditLog(
            actor="analyst",
            action="rule.create",
            target=body.id,
            outcome="success",
            details={},
        )
    )
    db.commit()
    return {"id": rule.id}


@app.patch("/api/v1/rules/{rule_id}", dependencies=[Depends(analyst)])
def patch_rule(rule_id: str, body: RulePatch, db: Session = Depends(session)):
    rule = db.get(DetectionRule, rule_id)
    if rule is None:
        raise HTTPException(404, "Rule not found")
    rule.enabled = body.enabled
    db.add(
        AuditLog(
            actor="analyst",
            action="rule.update",
            target=rule_id,
            outcome="success",
            details={"enabled": body.enabled},
        )
    )
    db.commit()
    return {"id": rule.id, "enabled": rule.enabled}


@app.patch("/api/v1/alerts/{alert_id}", dependencies=[Depends(analyst)])
def patch_alert(alert_id: str, body: AlertPatch, db: Session = Depends(session)):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(404, "Alert not found")
    if body.status is None and body.notes is None:
        raise HTTPException(422, "Provide status or notes")
    if body.status is not None:
        alert.status = body.status
    if body.notes is not None:
        alert.notes = body.notes
    db.add(
        AuditLog(
            actor="analyst",
            action="alert.update",
            target=alert_id,
            outcome="success",
            details={"status": body.status, "notes_updated": body.notes is not None},
        )
    )
    db.commit()
    return {"id": alert.id, "status": alert.status, "notes": alert.notes}


@app.get("/api/v1/alerts/{alert_id}", dependencies=[Depends(analyst)])
def alert_detail(alert_id: str, db: Session = Depends(session)):
    a = db.get(Alert, alert_id)
    if a is None:
        raise HTTPException(404, "Alert not found")
    ids = [item["event_id"] for item in a.evidence if "event_id" in item]
    events = (
        db.scalars(select(ProcessEvent).where(ProcessEvent.id.in_(ids))).all()
        if ids
        else []
    )
    return {
        "id": a.id,
        "endpoint_id": a.endpoint_id,
        "rule_id": a.rule_id,
        "severity": a.severity,
        "title": a.title,
        "description": a.description,
        "timestamp": a.timestamp,
        "status": a.status,
        "notes": a.notes,
        "evidence": a.evidence,
        "mitre_techniques": a.mitre_techniques,
        "process_events": [
            {
                "id": e.id,
                "pid": e.pid,
                "executable": e.executable,
                "timestamp": e.timestamp,
            }
            for e in events
        ],
    }
