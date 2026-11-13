import argparse
from pathlib import Path

import yaml
from sqlalchemy.orm import Session

from .database import SessionLocal
from .models import DetectionRule


def parse_rule_file(path: Path) -> list[dict]:
    data = yaml.safe_load(path.read_text())
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
        raise ValueError("rule file requires a rules list")
    rules = data["rules"]
    seen = set()
    for rule in rules:
        if not isinstance(rule, dict):
            raise ValueError("each rule must be an object")
        for key in (
            "id",
            "name",
            "description",
            "severity",
            "enabled",
            "event_types",
            "executable_prefixes",
            "mitre_techniques",
            "false_positive",
            "example_alert",
        ):
            if key not in rule:
                raise ValueError(f"rule missing {key}")
        if rule["id"] in seen or not isinstance(rule["id"], str):
            raise ValueError("duplicate or invalid rule ID")
        if rule["severity"] not in ("low", "medium", "high", "critical"):
            raise ValueError("invalid severity")
        if not isinstance(rule["enabled"], bool):
            raise ValueError("enabled must be boolean")
        if not isinstance(rule["event_types"], list) or not all(
            x in ("PROCESS_START", "PROCESS_EXIT") for x in rule["event_types"]
        ):
            raise ValueError("unsupported event type")
        if not isinstance(rule["executable_prefixes"], list) or not all(
            isinstance(x, str) and x.startswith("/")
            for x in rule["executable_prefixes"]
        ):
            raise ValueError("invalid executable prefixes")
        seen.add(rule["id"])
    return rules


def install_rules(db: Session, rules: list[dict]) -> int:
    created = 0
    for spec in rules:
        if db.get(DetectionRule, spec["id"]) is not None:
            continue
        definition = {
            key: spec[key]
            for key in ("event_types", "executable_prefixes", "mitre_techniques")
        }
        db.add(
            DetectionRule(
                id=spec["id"],
                name=spec["name"],
                description=spec["description"],
                severity=spec["severity"],
                enabled=spec["enabled"],
                rule_definition=definition,
            )
        )
        created += 1
    db.commit()
    return created


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    with SessionLocal() as db:
        print(f"installed {install_rules(db, parse_rule_file(args.path))} rules")
