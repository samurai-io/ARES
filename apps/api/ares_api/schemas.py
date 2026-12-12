from datetime import datetime
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

Role = Literal[
    "platform_admin", "security_admin", "operator", "analyst", "researcher", "auditor", "viewer"
]
Severity = Literal["info", "low", "medium", "high", "critical"]


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class BootstrapRequest(BaseModel):
    tenant_name: str = Field(min_length=2, max_length=160)
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=14, max_length=256)


class LoginRequest(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=1, max_length=256)


class SignupRequest(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=14, max_length=256)


class EmailCodeRequest(BaseModel):
    challenge_id: UUID
    code: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")


class UserCreate(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=14, max_length=256)
    role: Role


class UserRoleUpdate(BaseModel):
    role: Role


class UserRead(ORMModel):
    id: UUID
    tenant_id: UUID
    email: str
    role: str
    is_active: bool
    created_at: datetime
    email_verified_at: datetime | None = None
    approved_at: datetime | None = None


class MeResponse(UserRead):
    tenant_name: str


class EngagementCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    client_name: str = Field(default="", max_length=160)
    description: str = Field(default="", max_length=2000)


class EngagementRead(ORMModel):
    id: UUID
    name: str
    client_name: str
    description: str
    authorization_status: str
    authorization_reference: str
    authorization_expires_at: datetime | None
    created_at: datetime
    updated_at: datetime


class AuthorizationRequest(BaseModel):
    reference: str = Field(min_length=4, max_length=300)
    expires_at: datetime


class ScopeCreate(BaseModel):
    entry_type: Literal["domain", "hostname", "ipv4", "ipv6", "cidr", "url"]
    value: str = Field(min_length=1, max_length=400)
    effect: Literal["include", "exclude"]

    @field_validator("value")
    @classmethod
    def clean_scope(cls, value: str) -> str:
        value = value.strip()
        if any(char in value for char in "\r\n\x00"):
            raise ValueError("Scope must be a single value")
        return value


class ScopeRead(ORMModel):
    id: UUID
    engagement_id: UUID
    entry_type: str
    value: str
    effect: str
    created_at: datetime


class ApprovalRead(ORMModel):
    id: UUID
    engagement_id: UUID
    action: str
    rationale: str
    status: str
    requested_by: UUID
    decided_by: UUID | None
    decision_note: str
    created_at: datetime
    decided_at: datetime | None


class ApprovalDecision(BaseModel):
    decision: Literal["approved", "rejected"]
    note: str = Field(default="", max_length=600)


class FindingVerification(BaseModel):
    decision: Literal["approved", "rejected"]
    note: str = Field(min_length=5, max_length=600)


class AgentAnalyzeRequest(BaseModel):
    finding_id: UUID
    agent_id: str = Field(min_length=1, max_length=48)


class AgentTaskRead(ORMModel):
    id: UUID
    engagement_id: UUID
    finding_id: UUID
    agent_id: str
    model: str
    prompt_version: str
    status: str
    output: dict[str, object] | None
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class NetworkEventRead(ORMModel):
    id: UUID
    captured_at: datetime
    event_kind: str
    severity: str
    is_suspicious: bool
    source_ip: str | None
    source_port: int | None
    destination_ip: str | None
    destination_port: int | None
    protocol: str
    app_protocol: str
    flow_id: str | None
    signature_id: int | None
    signature: str
    category: str
    suppressed: bool = False
    suppression_expires_at: datetime | None = None
    suppression_id: UUID | None = None


class NetworkSummaryResponse(BaseModel):
    capture_status: str
    interface: str | None
    last_heartbeat: datetime | None
    alerts_last_24h: int
    elevated_alerts_last_24h: int
    capture_enabled: bool = False
    zeek_enabled: bool = False
    recent_events: list[NetworkEventRead]


class AssetCreate(BaseModel):
    name: str = Field(min_length=1, max_length=253)
    asset_type: Literal["domain", "hostname", "ipv4", "ipv6", "url", "repository", "other"]
    criticality: Literal["low", "medium", "high", "critical"] = "medium"

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        value = value.strip()
        if any(char in value for char in "\r\n\x00"):
            raise ValueError("Asset name must be a single value")
        return value


class AssetRead(ORMModel):
    id: UUID
    engagement_id: UUID
    name: str
    asset_type: str
    criticality: str
    source: str
    created_at: datetime


class EvidenceCreate(BaseModel):
    title: str = Field(min_length=2, max_length=180)
    source: str = Field(min_length=2, max_length=120)
    collection_method: str = Field(default="operator_supplied", max_length=40)
    content: str = Field(min_length=1)
    asset_id: UUID | None = None


class EvidenceRead(ORMModel):
    id: UUID
    engagement_id: UUID
    asset_id: UUID | None
    title: str
    source: str
    collection_method: str
    content_hash: str
    original_filename: str | None = None
    media_type: str | None = None
    byte_size: int | None = None
    integrity_status: str
    collected_at: datetime


class FindingCreate(BaseModel):
    title: str = Field(min_length=3, max_length=180)
    description: str = Field(min_length=5, max_length=1800)
    severity: Severity
    evidence_id: UUID
    asset_id: UUID | None = None
    remediation: str = Field(default="", max_length=1200)
    cve_id: str | None = Field(default=None, max_length=20, pattern=r"^CVE-\d{4}-\d{4,}$")


class FindingRead(ORMModel):
    id: UUID
    engagement_id: UUID
    asset_id: UUID | None
    evidence_id: UUID
    title: str
    description: str
    severity: str
    confidence: str
    status: str
    remediation: str
    cve_id: str | None = None
    known_exploited: bool = False
    kev_date_added: datetime | None = None
    kev_due_date: datetime | None = None
    created_by: UUID
    created_at: datetime


class SummaryResponse(BaseModel):
    active_engagements: int
    assets: int
    findings: dict[str, int]
    verified_findings: int
    pending_approvals: int
    recent_events: list[dict[str, object]]


class CaseCreate(BaseModel):
    title: str = Field(min_length=3, max_length=180)
    description: str = Field(default="", max_length=1800)
    severity: Severity = "medium"
    network_event_id: UUID | None = None
    finding_id: UUID | None = None
    evidence_id: UUID | None = None


class CaseUpdate(BaseModel):
    status: (
        Literal["acknowledged", "investigating", "false_positive", "confirmed", "closed"] | None
    ) = None
    assigned_to_id: UUID | None = None


class CaseRead(ORMModel):
    id: UUID
    network_event_id: UUID | None
    finding_id: UUID | None
    evidence_id: UUID | None
    title: str
    description: str
    external_provider: str | None
    external_id: str | None
    external_url: str | None
    external_updated_at: datetime | None
    severity: str
    status: str
    assigned_to_id: UUID | None
    created_by: UUID
    confirmed_by: UUID | None
    created_at: datetime
    updated_at: datetime


class CaseCommentCreate(BaseModel):
    content: str = Field(min_length=1, max_length=2000)


class CaseCommentRead(ORMModel):
    id: UUID
    case_id: UUID
    user_id: UUID
    content: str
    created_at: datetime


class SuppressionCreate(BaseModel):
    signature_id: int | None = Field(default=None, ge=0, le=2_147_483_647)
    source_ip: str | None = Field(default=None, max_length=45)
    reason: str = Field(min_length=5, max_length=500)
    expires_in_hours: int = Field(default=24, ge=1, le=2160)


class SuppressionRead(ORMModel):
    id: UUID
    signature_id: int | None
    source_ip: str | None
    reason: str
    expires_at: datetime
    created_by: UUID
    created_at: datetime


class CaptureCreate(BaseModel):
    network_event_id: UUID
    reason: str = Field(min_length=10, max_length=500)
    duration_seconds: int = Field(default=15, ge=1, le=60)
    byte_limit: int = Field(default=1_048_576, ge=4096, le=10_485_760)


class CaptureDecision(BaseModel):
    decision: Literal["approved", "rejected"]
    note: str = Field(default="", max_length=500)


class CaptureRead(ORMModel):
    id: UUID
    network_event_id: UUID
    requested_by: UUID
    approved_by: UUID | None
    status: str
    duration_seconds: int
    byte_limit: int
    reason: str
    expires_at: datetime
    created_at: datetime
    completed_at: datetime | None
    analysis_status: str = "waiting"
    analysis_started_at: datetime | None = None
    packet_count: int = 0
    analysis_protocols: list[str] = Field(default_factory=list)
    analysis_summary: str | None = None


class CaptureAnalysisPayload(BaseModel):
    packet_count: int = Field(ge=0, le=100)
    protocols: list[str] = Field(max_length=32)
    summary: str = Field(max_length=20_000)

    @field_validator("protocols")
    @classmethod
    def bound_protocols(cls, value: list[str]) -> list[str]:
        return [" ".join(item.split())[:64] for item in value[:32] if item.strip()]


class CaptureAnalysisRead(BaseModel):
    capture_id: UUID
    packet_count: int
    protocols: list[str]
    summary: str


class SysmonEvent(BaseModel):
    event_id: int = Field(ge=1, le=65535)
    host_name: str = Field(min_length=1, max_length=253)
    observed_at: datetime
    summary: str = Field(min_length=1, max_length=500)
    details: dict[str, object] = Field(default_factory=dict, max_length=40)

    @field_validator("details")
    @classmethod
    def bound_details(cls, value: dict[str, object]) -> dict[str, object]:
        if any(len(key) > 80 or len(str(item)) > 1024 for key, item in value.items()):
            raise ValueError("Sysmon event detail fields must be bounded")
        return value


class SysmonBatch(BaseModel):
    events: list[SysmonEvent] = Field(min_length=1, max_length=100)


class HostHealth(BaseModel):
    host_name: str = Field(min_length=1, max_length=253)
    platform: str = Field(min_length=1, max_length=80)
    agent_version: str = Field(min_length=1, max_length=24)
    cpu_percent: float = Field(ge=0, le=100)
    memory_percent: float = Field(ge=0, le=100)
    disk_percent: float = Field(ge=0, le=100)
    heartbeat_at: datetime


class WazuhAlert(BaseModel):
    alert_id: str = Field(min_length=1, max_length=128)
    observed_at: datetime
    rule_id: str = Field(min_length=1, max_length=64)
    rule_level: int = Field(ge=0, le=16)
    description: str = Field(min_length=1, max_length=500)
    host_name: str = Field(min_length=1, max_length=253)
    agent_id: str = Field(default="", max_length=32)
    manager_name: str = Field(min_length=1, max_length=253)
    location: str = Field(default="", max_length=500)
    groups: list[str] = Field(default_factory=list, max_length=20)

    @field_validator(
        "alert_id", "rule_id", "description", "host_name", "agent_id", "manager_name", "location"
    )
    @classmethod
    def clean_alert_text(cls, value: str) -> str:
        value = " ".join(value.split())
        if any(ord(char) < 32 for char in value):
            raise ValueError("Wazuh alert fields must not contain control characters")
        return value

    @field_validator("observed_at")
    @classmethod
    def observed_at_must_include_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("observed_at must include a timezone")
        return value

    @field_validator("groups")
    @classmethod
    def clean_groups(cls, value: list[str]) -> list[str]:
        cleaned = [" ".join(item.split())[:80] for item in value[:20] if item.strip()]
        if any(any(ord(char) < 32 for char in item) for item in cleaned):
            raise ValueError("Wazuh alert groups must not contain control characters")
        return cleaned


class WazuhIntegrationStatus(BaseModel):
    configured: bool
    imported_alerts: int
    latest_alert_at: datetime | None


class KevStatus(BaseModel):
    catalog_version: str | None
    synced_at: datetime | None
    entries_count: int


class DetectionTestRunCreate(BaseModel):
    rule_id: str = Field(min_length=1, max_length=64)
    rule_version: str = Field(min_length=1, max_length=64)
    rule_title: str = Field(min_length=3, max_length=180)
    technique_ids: list[str] = Field(default_factory=list, max_length=32)
    test_case_id: str = Field(min_length=1, max_length=160)
    source: Literal["sigma_replay", "atomic_red_team", "manual"] = "manual"
    result: Literal["passed", "failed", "skipped", "error"]
    events_evaluated: int = Field(default=0, ge=0, le=10_000_000)
    detections_generated: int = Field(default=0, ge=0, le=10_000_000)
    false_positives: int = Field(default=0, ge=0, le=10_000_000)
    notes: str = Field(default="", max_length=1200)
    evidence_reference: str = Field(default="", max_length=500)
    tested_at: datetime

    @field_validator("rule_id", "rule_version", "rule_title", "test_case_id")
    @classmethod
    def clean_detection_reference(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Detection rule and test references cannot be blank")
        return value

    @field_validator("technique_ids")
    @classmethod
    def validate_technique_ids(cls, value: list[str]) -> list[str]:
        import re

        normalized = [item.strip().upper() for item in value]
        if any(not re.fullmatch(r"T\d{4}(?:\.\d{3})?", item) for item in normalized):
            raise ValueError("ATT&CK technique IDs must look like T1059 or T1059.001")
        return list(dict.fromkeys(normalized))

    @field_validator("tested_at")
    @classmethod
    def tested_at_must_include_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("tested_at must include a timezone")
        return value

    @field_validator("evidence_reference")
    @classmethod
    def evidence_reference_must_be_https(cls, value: str) -> str:
        value = value.strip()
        if value:
            parsed = urlsplit(value)
            if (
                parsed.scheme != "https"
                or not parsed.hostname
                or parsed.username
                or parsed.password
            ):
                raise ValueError("Evidence references must be HTTPS URLs")
        return value


class DetectionTestRunRead(ORMModel):
    id: UUID
    rule_id: str
    rule_version: str
    rule_title: str
    technique_ids: list[str]
    test_case_id: str
    source: str
    result: str
    events_evaluated: int
    detections_generated: int
    false_positives: int
    notes: str
    evidence_reference: str
    tested_at: datetime
    created_by: UUID
    created_at: datetime


class DefenderXdrStatus(BaseModel):
    enabled: bool
    imported_cases: int
    last_import_at: datetime | None
    last_sync_at: datetime | None
    last_error_at: datetime | None
    last_error_code: str | None
    sync_interval_seconds: int


class DefenderXdrSyncResult(BaseModel):
    incidents_received: int
    alerts_received: int
    cases_created: int
    cases_updated: int
    cases_already_present: int
