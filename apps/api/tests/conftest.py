from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from ares_api import (
    models,  # noqa: F401
    routes,
)
from ares_api.database import Base, get_db
from ares_api.main import app


@pytest.fixture
def api_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[TestClient, sessionmaker[Session]]]:
    engine = create_engine(
        "sqlite+pysqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    test_sessions = sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)

    def override_db() -> Iterator[Session]:
        session = test_sessions()
        try:
            yield session
        finally:
            session.close()

    monkeypatch.setattr(routes, "check_rate_limit", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(routes.settings, "evidence_path", str(tmp_path / "evidence"))
    app.dependency_overrides[get_db] = override_db
    with TestClient(app) as client:
        yield client, test_sessions
    app.dependency_overrides.clear()
    engine.dispose()
