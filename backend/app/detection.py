from pathlib import PurePosixPath

from .models import Alert, DetectionRule, ProcessEvent


def evaluate_process(event: ProcessEvent, rule: DetectionRule) -> Alert | None:
    definition = rule.rule_definition
    if not rule.enabled or event.event_type not in definition.get("event_types", []):
        return None
    prefixes = definition.get("executable_prefixes", [])
    if not prefixes or not event.executable:
        return None
    path = PurePosixPath(event.executable)
    if not any(
        path.is_relative_to(PurePosixPath(prefix)) and path != PurePosixPath(prefix)
        for prefix in prefixes
    ):
        return None
    return Alert(
        endpoint_id=event.endpoint_id,
        rule_id=rule.id,
        severity=rule.severity,
        title=rule.name,
        description=rule.description,
        evidence=[{"event_id": event.id, "timestamp": event.timestamp.isoformat()}],
        mitre_techniques=definition.get("mitre_techniques", []),
        dedup_key=f"{rule.id}:{event.id}",
    )
