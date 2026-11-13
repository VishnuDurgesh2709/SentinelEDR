from datetime import datetime, timezone


def test_enrollment_ingestion_detection_and_idempotency(client):
    register = client.post(
        "/api/v1/agents/register",
        headers={"Authorization": "Bearer test-enroll"},
        json={
            "hostname": "vm",
            "operating_system": "Ubuntu",
            "architecture": "arm64",
            "agent_version": "0.1",
        },
    )
    assert register.status_code == 200, register.text
    identity = register.json()
    event = {
        "id": "a" * 32,
        "endpoint_id": identity["endpoint_id"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "PROCESS_START",
        "collection_source": "proc_connector",
        "boot_id": "boot",
        "pid": 123,
        "process_start_ticks": 99,
        "executable": "/tmp/demo",
    }
    headers = {"Authorization": "Bearer " + identity["agent_token"]}
    first = client.post(
        "/api/v1/events/batch", headers=headers, json={"events": [event]}
    )
    assert first.status_code == 200, first.text
    assert first.json() == {"accepted": 1, "duplicate": 0}
    second = client.post(
        "/api/v1/events/batch", headers=headers, json={"events": [event]}
    )
    assert second.json() == {"accepted": 0, "duplicate": 1}
    analyst = {"Authorization": "Bearer test-analyst"}
    assert len(client.get("/api/v1/events", headers=analyst).json()) == 1
    alerts = client.get("/api/v1/alerts", headers=analyst).json()
    assert len(alerts) == 1 and alerts[0]["rule_id"] == "EDR-001"
    assert client.get("/api/v1/alerts/statistics", headers=analyst).json() == {
        "endpoints": 1,
        "events": 1,
        "active_alerts": 1,
    }


def test_auth_and_endpoint_binding(client):
    assert client.post("/api/v1/agents/register", json={}).status_code == 401
    assert client.get("/api/v1/agents").status_code == 401
    register = client.post(
        "/api/v1/agents/register",
        headers={"Authorization": "Bearer test-enroll"},
        json={
            "hostname": "vm",
            "operating_system": "Ubuntu",
            "architecture": "arm64",
            "agent_version": "0.1",
        },
    ).json()
    event = {
        "id": "b" * 32,
        "endpoint_id": "another",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "PROCESS_START",
        "collection_source": "proc_connector",
        "pid": 1,
    }
    headers = {"Authorization": "Bearer " + register["agent_token"]}
    assert (
        client.post(
            "/api/v1/events/batch", headers=headers, json={"events": [event]}
        ).status_code
        == 403
    )
    event["endpoint_id"] = register["endpoint_id"]
    event["pid"] = -1
    assert (
        client.post(
            "/api/v1/events/batch", headers=headers, json={"events": [event]}
        ).status_code
        == 422
    )


def test_process_tree_uses_parent_start_ticks(client):
    register = client.post(
        "/api/v1/agents/register",
        headers={"Authorization": "Bearer test-enroll"},
        json={
            "hostname": "vm",
            "operating_system": "Ubuntu",
            "architecture": "arm64",
            "agent_version": "0.1",
        },
    ).json()
    endpoint = register["endpoint_id"]
    base = {
        "endpoint_id": endpoint,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "PROCESS_START",
        "collection_source": "proc_connector",
        "boot_id": "boot",
    }
    parent = dict(
        base, id="c" * 32, pid=20, process_start_ticks=100, executable="/usr/bin/parent"
    )
    child = dict(
        base,
        id="d" * 32,
        pid=21,
        ppid=20,
        process_start_ticks=101,
        parent_start_ticks=100,
        executable="/usr/bin/child",
    )
    headers = {"Authorization": "Bearer " + register["agent_token"]}
    assert (
        client.post(
            "/api/v1/events/batch", headers=headers, json={"events": [parent, child]}
        ).status_code
        == 200
    )
    tree = client.get(
        "/api/v1/processes/" + child["id"] + "/tree",
        headers={"Authorization": "Bearer test-analyst"},
    )
    assert [n["pid"] for n in tree.json()["ancestry"]] == [20, 21]


def test_alert_update_and_audit(client):
    from app.database import session
    from app.main import app
    from app.models import AuditLog
    from sqlalchemy import select

    register = client.post(
        "/api/v1/agents/register",
        headers={"Authorization": "Bearer test-enroll"},
        json={
            "hostname": "vm",
            "operating_system": "Ubuntu",
            "architecture": "arm64",
            "agent_version": "0.1",
        },
    ).json()
    event = {
        "id": "e" * 32,
        "endpoint_id": register["endpoint_id"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "PROCESS_START",
        "collection_source": "proc_connector",
        "pid": 23,
        "executable": "/tmp/demo",
    }
    assert (
        client.post(
            "/api/v1/events/batch",
            headers={"Authorization": "Bearer " + register["agent_token"]},
            json={"events": [event]},
        ).status_code
        == 200
    )
    headers = {"Authorization": "Bearer test-analyst"}
    alert_id = client.get("/api/v1/alerts", headers=headers).json()[0]["id"]
    update = client.patch(
        f"/api/v1/alerts/{alert_id}",
        headers=headers,
        json={"status": "investigating", "notes": "Reviewed process lineage"},
    )
    assert (
        update.status_code == 200
        and update.json()["notes"] == "Reviewed process lineage"
    )
    detail = client.get(f"/api/v1/alerts/{alert_id}", headers=headers).json()
    assert (
        detail["status"] == "investigating"
        and detail["notes"] == "Reviewed process lineage"
    )
    db = next(app.dependency_overrides[session]())
    assert (
        db.scalar(select(AuditLog).where(AuditLog.action == "alert.update")) is not None
    )
    db.close()
