from datetime import datetime, timezone

from app.detection import evaluate_process
from app.models import DetectionRule, ProcessEvent
from app.rules import parse_rule_file
from pathlib import Path


def test_default_rule_positive_and_negative():
    path = Path(__file__).resolve().parents[2] / "rules/process_rules.yaml"
    spec = parse_rule_file(path)[0]
    rule = DetectionRule(
        id=spec["id"],
        name=spec["name"],
        description=spec["description"],
        severity=spec["severity"],
        enabled=True,
        rule_definition={
            "event_types": spec["event_types"],
            "executable_prefixes": spec["executable_prefixes"],
            "mitre_techniques": spec["mitre_techniques"],
        },
    )
    event = ProcessEvent(
        id="a" * 32,
        endpoint_id="host",
        timestamp=datetime.now(timezone.utc),
        event_type="PROCESS_START",
        pid=1,
        executable="/tmp/demo",
        collection_source="proc_connector",
    )
    assert evaluate_process(event, rule) is not None
    event.executable = "/usr/bin/demo"
    assert evaluate_process(event, rule) is None
    event.executable = "/tmp2/demo"
    assert evaluate_process(event, rule) is None
    event.executable = "/tmp/demo"
    rule.enabled = False
    assert evaluate_process(event, rule) is None


def test_rule_api_and_audit(client):
    from app.database import session
    from app.main import app
    from app.models import AuditLog
    from sqlalchemy import select

    headers = {"Authorization": "Bearer test-analyst"}
    rules = client.get("/api/v1/rules", headers=headers)
    assert rules.status_code == 200 and rules.json()[0]["id"] == "EDR-001"
    update = client.patch(
        "/api/v1/rules/EDR-001", headers=headers, json={"enabled": False}
    )
    assert update.status_code == 200 and update.json()["enabled"] is False
    db = next(app.dependency_overrides[session]())
    assert (
        db.scalar(select(AuditLog).where(AuditLog.action == "rule.update")) is not None
    )
    db.close()
