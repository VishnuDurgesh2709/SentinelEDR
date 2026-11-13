import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.database import session
from app.main import app
from app.rules import install_rules, parse_rule_file


@pytest.fixture
def client(tmp_path, monkeypatch):
    backend = Path(__file__).resolve().parents[1]
    url = f"sqlite:///{tmp_path / 'test.db'}"
    env = dict(os.environ, DATABASE_URL=url)
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=backend,
        env=env,
        check=True,
        capture_output=True,
    )
    engine = create_engine(url)
    with Session(engine) as db:
        install_rules(db, parse_rule_file(backend.parent / "rules/process_rules.yaml"))

    def test_session():
        with Session(engine) as db:
            yield db

    app.dependency_overrides[session] = test_session
    monkeypatch.setenv("ENROLLMENT_TOKEN", "test-enroll")
    monkeypatch.setenv("ANALYST_TOKEN", "test-analyst")
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()
    engine.dispose()
