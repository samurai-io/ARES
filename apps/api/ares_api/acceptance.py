"""Staging-only checks run by scripts/staging-acceptance.sh."""

from __future__ import annotations

import sys
import time
import uuid
from datetime import UTC, datetime

from sqlalchemy import delete, select, text
from sqlalchemy.exc import DBAPIError

from ares_api.database import engine
from ares_api.models import (
    DefenderSyncState,
    DetectionTestRun,
    Engagement,
    NetworkEvent,
    Tenant,
    User,
)
from ares_api.settings import get_settings

settings = get_settings()
ACK = "I_ACKNOWLEDGE_STAGING_ONLY"


def _guard() -> None:
    import os

    if settings.environment != "production" or os.getenv("ARES_STAGING_CONFIRM") != ACK:
        raise SystemExit(
            "Refusing acceptance checks: use the production Compose overlay and explicitly "
            "confirm this is a disposable staging workspace."
        )


def verify_rls() -> None:
    _guard()
    tenant_a, tenant_b = uuid.uuid4(), uuid.uuid4()
    user_a, user_b = uuid.uuid4(), uuid.uuid4()
    engagement_a, engagement_b = uuid.uuid4(), uuid.uuid4()
    run_a, run_b = uuid.uuid4(), uuid.uuid4()
    marker_a = f"ares-rls-acceptance-{uuid.uuid4()}-a"
    marker_b = f"ares-rls-acceptance-{uuid.uuid4()}-b"
    now = datetime.now(UTC)

    with engine.begin() as connection:
        role = connection.execute(
            text(
                "SELECT current_user, rolbypassrls, rolsuper FROM pg_roles "
                "WHERE rolname = current_user"
            )
        ).one()
        if role[1] or role[2]:
            raise RuntimeError(f"RLS check must run as a non-superuser role; got {role[0]}")
        if role[0] != settings.db_user:
            raise RuntimeError(
                "RLS check connected as "
                f"{role[0]}, expected configured runtime role {settings.db_user}"
            )
        for table_name in (
            "engagements",
            "entra_groups",
            "entra_group_memberships",
            "zeek_observations",
            "detection_test_runs",
            "defender_sync_state",
        ):
            table_policy = connection.execute(
                text(
                    "SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                    "WHERE oid = to_regclass(:table_name)"
                ),
                {"table_name": f"public.{table_name}"},
            ).one_or_none()
            policy_count = connection.scalar(
                text(
                    "SELECT count(*) FROM pg_policies "
                    "WHERE schemaname = 'public' AND tablename = :table_name "
                    "AND policyname = 'tenant_isolation'"
                ),
                {"table_name": table_name},
            )
            if table_policy != (True, True) or policy_count != 1:
                raise RuntimeError(
                    f"The {table_name} table does not force its tenant isolation policy"
                )

        connection.execute(
            Tenant.__table__.insert(),
            [
                {"id": tenant_a, "name": marker_a},
                {"id": tenant_b, "name": marker_b},
            ],
        )
        connection.execute(
            User.__table__.insert(),
            [
                {
                    "id": user_a,
                    "tenant_id": tenant_a,
                    "email": f"{tenant_a}@invalid.local",
                    "entra_object_id": None,
                    "password_hash": "not-a-login-acceptance-fixture",
                    "role": "viewer",
                    "is_active": True,
                    "provisioned_by_scim": False,
                    "created_at": now,
                    "updated_at": now,
                },
                {
                    "id": user_b,
                    "tenant_id": tenant_b,
                    "email": f"{tenant_b}@invalid.local",
                    "entra_object_id": None,
                    "password_hash": "not-a-login-acceptance-fixture",
                    "role": "viewer",
                    "is_active": True,
                    "provisioned_by_scim": False,
                    "created_at": now,
                    "updated_at": now,
                },
            ],
        )
        connection.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": str(tenant_a)},
        )
        connection.execute(
            Engagement.__table__.insert(),
            {
                "id": engagement_a,
                "tenant_id": tenant_a,
                "name": marker_a,
                "client_name": "",
                "description": "staging-only RLS check",
                "authorization_status": "not_authorized",
                "authorization_reference": "",
                "authorization_expires_at": None,
                "created_by": user_a,
                "created_at": now,
                "updated_at": now,
            },
        )
        connection.execute(
            DetectionTestRun.__table__.insert(),
            {
                "id": run_a,
                "tenant_id": tenant_a,
                "rule_id": marker_a,
                "rule_version": "acceptance",
                "rule_title": marker_a,
                "technique_ids": ["T1059.001"],
                "test_case_id": marker_a,
                "source": "manual",
                "result": "passed",
                "events_evaluated": 1,
                "detections_generated": 1,
                "false_positives": 0,
                "notes": "acceptance fixture",
                "evidence_reference": "",
                "tested_at": now,
                "created_by": user_a,
                "created_at": now,
            },
        )
        connection.execute(DefenderSyncState.__table__.insert(), {"tenant_id": tenant_a})
        connection.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": str(tenant_b)},
        )
        connection.execute(
            Engagement.__table__.insert(),
            {
                "id": engagement_b,
                "tenant_id": tenant_b,
                "name": marker_b,
                "client_name": "",
                "description": "staging-only RLS check",
                "authorization_status": "not_authorized",
                "authorization_reference": "",
                "authorization_expires_at": None,
                "created_by": user_b,
                "created_at": now,
                "updated_at": now,
            },
        )
        connection.execute(
            DetectionTestRun.__table__.insert(),
            {
                "id": run_b,
                "tenant_id": tenant_b,
                "rule_id": marker_b,
                "rule_version": "acceptance",
                "rule_title": marker_b,
                "technique_ids": ["T1059.001"],
                "test_case_id": marker_b,
                "source": "manual",
                "result": "passed",
                "events_evaluated": 1,
                "detections_generated": 1,
                "false_positives": 0,
                "notes": "acceptance fixture",
                "evidence_reference": "",
                "tested_at": now,
                "created_by": user_b,
                "created_at": now,
            },
        )
        connection.execute(DefenderSyncState.__table__.insert(), {"tenant_id": tenant_b})

        observed: dict[str, set[str]] = {}
        for label, tenant_id in (("a", tenant_a), ("b", tenant_b)):
            connection.execute(
                text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
                {"tenant_id": str(tenant_id)},
            )
            observed[label] = set(
                connection.scalars(
                    select(Engagement.name).where(Engagement.name.in_([marker_a, marker_b]))
                )
            )
        if observed != {"a": {marker_a}, "b": {marker_b}}:
            raise RuntimeError(f"Cross-tenant RLS visibility failed: {observed}")

        observed_runs: dict[str, set[uuid.UUID]] = {}
        for label, tenant_id in (("a", tenant_a), ("b", tenant_b)):
            connection.execute(
                text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
                {"tenant_id": str(tenant_id)},
            )
            observed_runs[label] = set(
                connection.scalars(
                    select(DetectionTestRun.id).where(DetectionTestRun.id.in_([run_a, run_b]))
                )
            )
        if observed_runs != {"a": {run_a}, "b": {run_b}}:
            raise RuntimeError(f"Detection coverage cross-tenant RLS failed: {observed_runs}")

        observed_sync_states: dict[str, set[uuid.UUID]] = {}
        for label, tenant_id in (("a", tenant_a), ("b", tenant_b)):
            connection.execute(
                text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
                {"tenant_id": str(tenant_id)},
            )
            observed_sync_states[label] = set(
                connection.scalars(
                    select(DefenderSyncState.tenant_id).where(
                        DefenderSyncState.tenant_id.in_([tenant_a, tenant_b])
                    )
                )
            )
        if observed_sync_states != {"a": {tenant_a}, "b": {tenant_b}}:
            raise RuntimeError(
                f"Defender sync-state cross-tenant RLS failed: {observed_sync_states}"
            )

        connection.execute(text("SELECT set_config('ares.tenant_id', '', true)"))
        if (
            connection.scalar(
                select(Engagement.id).where(Engagement.id.in_([engagement_a, engagement_b]))
            )
            is not None
        ):
            raise RuntimeError("An unset tenant context can read tenant-owned rows")

        blocked = False
        try:
            with connection.begin_nested():
                connection.execute(
                    text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
                    {"tenant_id": str(tenant_a)},
                )
                connection.execute(
                    Engagement.__table__.insert(),
                    {
                        "id": uuid.uuid4(),
                        "tenant_id": tenant_b,
                        "name": f"{marker_b}-forbidden-write",
                        "client_name": "",
                        "description": "must be rejected by RLS",
                        "authorization_status": "not_authorized",
                        "authorization_reference": "",
                        "authorization_expires_at": None,
                        "created_by": user_a,
                        "created_at": now,
                        "updated_at": now,
                    },
                )
        except DBAPIError:
            blocked = True
        if not blocked:
            raise RuntimeError("RLS allowed a cross-tenant write")

        for tenant_id in (tenant_a, tenant_b):
            connection.execute(
                text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
                {"tenant_id": str(tenant_id)},
            )
            connection.execute(delete(Engagement).where(Engagement.tenant_id == tenant_id))
            connection.execute(
                delete(DetectionTestRun).where(DetectionTestRun.tenant_id == tenant_id)
            )
        connection.execute(delete(User).where(User.id.in_([user_a, user_b])))
        connection.execute(delete(Tenant).where(Tenant.id.in_([tenant_a, tenant_b])))
    print("PASS: runtime role is non-superuser; RLS blocks cross-tenant reads and writes.")


def verify_sensor_event(signature: str, timeout_seconds: int = 60) -> None:
    _guard()
    tenant_id = settings.sensor_tenant_id
    if tenant_id is None or not settings.sensor_enabled:
        raise SystemExit("Sensor acceptance requires ARES_SENSOR_ENABLED and a workspace UUID")
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        with engine.connect() as connection:
            with connection.begin():
                connection.execute(
                    text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
                    {"tenant_id": str(tenant_id)},
                )
                event_id = connection.scalar(
                    select(NetworkEvent.id).where(
                        NetworkEvent.tenant_id == tenant_id,
                        NetworkEvent.signature == signature,
                    )
                )
                if event_id:
                    connection.execute(
                        delete(NetworkEvent).where(
                            NetworkEvent.id == event_id,
                            NetworkEvent.tenant_id == tenant_id,
                        )
                    )
                    print(
                        "PASS: synthetic staging EVE alert reached the ARES database "
                        "and was removed."
                    )
                    return
        time.sleep(2)
    raise RuntimeError("The synthetic EVE alert did not reach ARES within the timeout")


def show_migration() -> None:
    _guard()
    with engine.connect() as connection:
        version = connection.scalar(text("SELECT version_num FROM alembic_version"))
    if not version:
        raise RuntimeError("Alembic migration state is missing")
    print(f"PASS: API database is at Alembic revision {version}.")


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "rls":
        verify_rls()
    elif len(sys.argv) == 2 and sys.argv[1] == "migration":
        show_migration()
    elif len(sys.argv) == 3 and sys.argv[1] == "sensor":
        verify_sensor_event(sys.argv[2])
    else:
        raise SystemExit("Usage: python -m ares_api.acceptance {rls|migration|sensor <signature>}")
