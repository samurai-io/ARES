import base64
import binascii
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import quote, urlsplit, urlunsplit
from uuid import UUID

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="ARES_", env_file=".env", extra="ignore", env_ignore_empty=True
    )

    environment: str = "development"
    host: str = "0.0.0.0"
    port: int = 8000
    secret_key: SecretStr = SecretStr("development-only-change-this-secret-before-deploying")
    session_hours: int = 12
    auth_mfa_required: bool = False
    smtp_host: str = ""
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_username: str = ""
    smtp_password: SecretStr = SecretStr("")
    smtp_from: str = ""
    smtp_starttls: bool = True
    smtp_implicit_tls: bool = False
    secure_cookie: bool = False
    cookie_samesite: Literal["strict", "lax", "none"] = "strict"
    db_host: str = "127.0.0.1"
    db_port: int = 5432
    db_name: str = "ares"
    db_user: str = "ares"
    db_password: SecretStr = SecretStr("ares-development-only")
    app_db_password: SecretStr = SecretStr("")
    redis_url: str = "redis://127.0.0.1:6379/0"
    redis_password: SecretStr = SecretStr("")
    evidence_path: str = "./data/evidence"
    ollama_url: str = "http://127.0.0.1:11434"
    model: str = "qwen3:0.6b"
    allowed_hosts: list[str] = ["localhost", "127.0.0.1", "testserver", "web"]
    event_poll_seconds: float = 1.5
    max_evidence_bytes: int = 1_000_000
    max_artifact_bytes: int = 10_000_000
    host_monitor_ingest_key: SecretStr = SecretStr("")
    host_monitor_tenant_id: UUID | None = None
    sensor_enabled: bool = False
    sensor_tenant_id: UUID | None = None
    sensor_interface: str = ""
    sensor_eve_path: str = "/var/log/suricata/eve-*.json"
    sensor_heartbeat_path: str = "/var/log/suricata/sensor-heartbeat"
    sensor_retention_days: int = 30
    zeek_enabled: bool = False
    zeek_tenant_id: UUID | None = None
    zeek_log_path: str = "/var/log/zeek"
    zeek_heartbeat_path: str = "/var/log/zeek/zeek-heartbeat"
    zeek_retention_days: int = 7
    sysmon_ingest_key: SecretStr = SecretStr("")
    sysmon_tenant_id: UUID | None = None
    wazuh_ingest_key: SecretStr = SecretStr("")
    wazuh_tenant_id: UUID | None = None
    wazuh_sync_user_id: UUID | None = None
    capture_enabled: bool = False
    capture_agent_key: SecretStr = SecretStr("")
    capture_analyzer_key: SecretStr = SecretStr("")
    capture_encryption_key: SecretStr = SecretStr("")
    capture_retention_hours: int = 24
    entra_enabled: bool = False
    entra_required: bool = False
    entra_tenant_id: str = ""
    entra_client_id: str = ""
    entra_client_secret: SecretStr = SecretStr("")
    entra_redirect_uri: str = ""
    scim_enabled: bool = False
    scim_tenant_id: UUID | None = None
    scim_token: SecretStr = SecretStr("")
    scim_group_role_map: dict[str, str] = Field(default_factory=dict)
    defender_xdr_enabled: bool = False
    defender_entra_tenant_id: str = ""
    defender_client_id: str = ""
    defender_client_secret: SecretStr = SecretStr("")
    defender_ares_tenant_id: UUID | None = None
    defender_sync_user_id: UUID | None = None
    defender_sync_interval_seconds: int = Field(default=300, ge=60, le=3600)
    defender_sync_overlap_minutes: int = Field(default=15, ge=1, le=1440)
    defender_sync_initial_lookback_hours: int = Field(default=24, ge=1, le=720)

    @field_validator("allowed_hosts", mode="before")
    @classmethod
    def parse_allowed_hosts(cls, value: object) -> object:
        if isinstance(value, str) and not value.lstrip().startswith("["):
            return [host.strip() for host in value.split(",") if host.strip()]
        return value

    @field_validator("sensor_interface")
    @classmethod
    def validate_sensor_interface(cls, value: str) -> str:
        value = value.strip()
        if value and not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", value):
            raise ValueError("ARES_SENSOR_INTERFACE contains unsupported characters")
        return value

    @field_validator("cookie_samesite", mode="before")
    @classmethod
    def validate_cookie_samesite(cls, value: object) -> object:
        if not isinstance(value, str):
            return value
        value = value.lower()
        if value not in {"strict", "lax", "none"}:
            raise ValueError("ARES_COOKIE_SAMESITE must be strict, lax, or none")
        return value

    @field_validator("sensor_retention_days")
    @classmethod
    def validate_sensor_retention(cls, value: int) -> int:
        if not 1 <= value <= 365:
            raise ValueError("ARES_SENSOR_RETENTION_DAYS must be between 1 and 365")
        return value

    @field_validator("zeek_retention_days")
    @classmethod
    def validate_zeek_retention(cls, value: int) -> int:
        if not 1 <= value <= 90:
            raise ValueError("ARES_ZEEK_RETENTION_DAYS must be between 1 and 90")
        return value

    @model_validator(mode="after")
    def production_secrets(self) -> "Settings":
        smtp_fields = (
            self.smtp_host,
            self.smtp_from,
            self.smtp_username,
            self.smtp_password.get_secret_value(),
        )
        if any(smtp_fields) and not (self.smtp_host and self.smtp_from):
            raise ValueError("ARES_SMTP_HOST and ARES_SMTP_FROM are both required for email OTP")
        if bool(self.smtp_username) != bool(self.smtp_password.get_secret_value()):
            raise ValueError(
                "Set both ARES_SMTP_USERNAME and ARES_SMTP_PASSWORD, or leave both empty"
            )
        if self.smtp_implicit_tls and self.smtp_starttls:
            raise ValueError("Choose implicit TLS or STARTTLS for SMTP, not both")
        if self.auth_mfa_required and not (self.smtp_host and self.smtp_from):
            raise ValueError(
                "Production requires SMTP email MFA for initial administrator bootstrap"
            )
        redis_password = self.redis_password.get_secret_value()
        if redis_password:
            redis_parts = urlsplit(self.redis_url)
            if not redis_parts.scheme.startswith("redis") or not redis_parts.hostname:
                raise ValueError(
                    "ARES_REDIS_URL must be a Redis URL when using ARES_REDIS_PASSWORD"
                )
            if redis_parts.password:
                raise ValueError(
                    "Set ARES_REDIS_URL without credentials when ARES_REDIS_PASSWORD is supplied"
                )
            userinfo = (
                f"{quote(redis_parts.username or '', safe='')}:{quote(redis_password, safe='')}@"
            )
            host = redis_parts.hostname
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            netloc = f"{userinfo}{host}"
            if redis_parts.port is not None:
                netloc += f":{redis_parts.port}"
            self.redis_url = urlunsplit(
                (
                    redis_parts.scheme,
                    netloc,
                    redis_parts.path,
                    redis_parts.query,
                    redis_parts.fragment,
                )
            )
        if not 1 <= self.capture_retention_hours <= 72:
            raise ValueError("ARES_CAPTURE_RETENTION_HOURS must be between 1 and 72")
        if self.capture_enabled:
            try:
                key = base64.b64decode(
                    self.capture_encryption_key.get_secret_value(), validate=True
                )
            except (binascii.Error, ValueError) as exc:
                raise ValueError("Capture encryption key must be base64 encoded") from exc
            if (
                not self.sensor_enabled
                or self.sensor_tenant_id is None
                or not self.sensor_interface
                or not self.capture_agent_key.get_secret_value()
                or not self.capture_analyzer_key.get_secret_value()
                or len(key) != 32
            ):
                raise ValueError(
                    "Packet capture requires an enabled sensor, interface, agent key, "
                    "and 32-byte base64 encryption key"
                )
        if self.zeek_enabled and (self.zeek_tenant_id is None or not self.sensor_interface):
            raise ValueError("Zeek requires a workspace UUID and an authorized sensor interface")
        if self.entra_required and not self.entra_enabled:
            raise ValueError("ARES_ENTRA_REQUIRED needs ARES_ENTRA_ENABLED=true")
        if self.entra_enabled and not all(
            (
                self.entra_tenant_id,
                self.entra_client_id,
                self.entra_client_secret.get_secret_value(),
                self.entra_redirect_uri.startswith("https://"),
            )
        ):
            raise ValueError(
                "Entra SSO needs tenant ID, client ID, client secret, and an HTTPS redirect URI"
            )
        valid_scim_roles = {
            "security_admin",
            "operator",
            "analyst",
            "researcher",
            "auditor",
            "viewer",
        }
        normalized_group_map: dict[str, str] = {}
        for group_id, role in self.scim_group_role_map.items():
            try:
                normalized_id = str(UUID(group_id))
            except ValueError as exc:
                raise ValueError("ARES_SCIM_GROUP_ROLE_MAP keys must be Entra group UUIDs") from exc
            if role not in valid_scim_roles:
                raise ValueError(
                    "ARES_SCIM_GROUP_ROLE_MAP roles must be supported tenant roles; "
                    "platform_admin is reserved for local administration"
                )
            normalized_group_map[normalized_id] = role
        if len(normalized_group_map) > 100:
            raise ValueError("ARES_SCIM_GROUP_ROLE_MAP supports at most 100 group mappings")
        self.scim_group_role_map = normalized_group_map
        if self.scim_enabled and (
            not self.entra_enabled
            or self.scim_tenant_id is None
            or len(self.scim_token.get_secret_value()) < 32
        ):
            raise ValueError(
                "SCIM needs Entra sign-in enabled, a workspace UUID, and a token "
                "of at least 32 characters"
            )
        if self.defender_xdr_enabled:
            try:
                UUID(self.defender_entra_tenant_id)
            except ValueError as exc:
                raise ValueError("Defender XDR needs a Microsoft Entra tenant UUID") from exc
            if not all(
                (
                    self.defender_client_id,
                    self.defender_client_secret.get_secret_value(),
                    self.defender_ares_tenant_id,
                    self.defender_sync_user_id,
                )
            ):
                raise ValueError(
                    "Defender XDR needs a dedicated app client ID/secret, ARES workspace UUID, "
                    "and disabled service-user UUID"
                )
        wazuh_ingest_key = self.wazuh_ingest_key.get_secret_value()
        if wazuh_ingest_key or self.wazuh_tenant_id or self.wazuh_sync_user_id:
            if not (wazuh_ingest_key and self.wazuh_tenant_id and self.wazuh_sync_user_id):
                raise ValueError(
                    "Wazuh ingestion needs an ingest key, workspace UUID, and disabled "
                    "service-user UUID"
                )
            if len(wazuh_ingest_key) < 32:
                raise ValueError("Wazuh ingestion key must be at least 32 characters")
        if self.environment == "production":
            if self.db_password.get_secret_value() == "ares-development-only":
                raise ValueError("ARES_DB_PASSWORD is required for the production database role")
            if not self.app_db_password.get_secret_value():
                raise ValueError("ARES_APP_DB_PASSWORD is required for the production API role")
            if not redis_password:
                raise ValueError("ARES_REDIS_PASSWORD is required in production")
            if (
                len(self.secret_key.get_secret_value()) < 32
                or "development-only" in self.secret_key.get_secret_value()
            ):
                raise ValueError(
                    "ARES_SECRET_KEY must be a unique secret with at least 32 characters "
                    "in production"
                )
            if not self.secure_cookie:
                raise ValueError("ARES_SECURE_COOKIE must be true in production")
            if (
                not self.allowed_hosts
                or "*" in self.allowed_hosts
                or self.allowed_hosts == ["localhost", "127.0.0.1", "testserver", "web"]
            ):
                raise ValueError("Set ARES_ALLOWED_HOSTS to the production DNS name")
            if self.cookie_samesite == "none" and not self.secure_cookie:
                raise ValueError("Secure cookies are required when SameSite=None")
        if not 1 <= self.session_hours <= 168:
            raise ValueError("ARES_SESSION_HOURS must be between 1 and 168")
        return self

    @property
    def database_url(self) -> URL:
        return URL.create(
            "postgresql+psycopg",
            username=self.db_user,
            password=self.db_password.get_secret_value(),
            host=self.db_host,
            port=self.db_port,
            database=self.db_name,
        )


@lru_cache
def get_settings() -> Settings:
    file_values: dict[str, str] = {}
    for field_name, field_info in Settings.model_fields.items():
        if field_info.annotation is not SecretStr:
            continue
        env_name = f"ARES_{field_name.upper()}"
        file_name = f"{env_name}_FILE"
        path = os.environ.get(file_name, "").strip()
        if not path:
            continue
        if os.environ.get(env_name, "").strip():
            raise ValueError(f"Set either {env_name} or {file_name}, not both")
        try:
            value = Path(path).read_text(encoding="utf-8").rstrip("\r\n")
        except OSError as exc:
            raise ValueError(f"Could not read the configured secret file for {env_name}") from exc
        if len(value) > 65_536:
            raise ValueError(f"The configured secret file for {env_name} is too large")
        file_values[field_name] = value
    return Settings(**file_values)
