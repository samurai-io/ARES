"""Normalize saved assessment, inventory and SIEM records without contacting assets."""
import json
from datetime import timezone
from typing import Literal
from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

Kind = Literal["policy", "inventory", "finding", "incident", "telemetry", "advisory",
               "email", "wallet", "sandbox", "code", "report"]


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    kind: Kind
    title: str = Field(min_length=1, max_length=400)
    source: str = Field(min_length=1, max_length=160)
    observed: AwareDatetime | None = None
    asset: str = Field(default="", max_length=200)
    owner: str = Field(default="", max_length=120)
    state: str = Field(default="", max_length=80)
    approval: Literal["unknown", "approved", "missing", "denied"] = "unknown"
    sender_domain: str = Field(default="", max_length=253)
    reply_domain: str = Field(default="", max_length=253)
    mail_auth: Literal["unknown", "pass", "fail"] = "unknown"
    revision: str = Field(default="", max_length=160)
    behaviors: list[str] = Field(default_factory=list, max_length=32)
    severity: Literal["unknown", "info", "low", "medium", "high", "critical"] = "unknown"
    detail: str = Field(default="", max_length=2000)
    case: str = Field(default="", max_length=120)
    product: str = Field(default="", max_length=200)
    version: str = Field(default="", max_length=100)
    # Explicit affected versions from an approved advisory. Ranges are reviewed manually.
    affected: list[str] = Field(default_factory=list, max_length=64)
    indicators: list[str] = Field(default_factory=list, max_length=32)

    @field_validator("indicators", "affected", "behaviors")
    @classmethod
    def bounded_entries(cls, values):
        if any(not value or len(value) > 160 for value in values):
            raise ValueError("Invalid list entry")
        return sorted(set(values))

    @field_validator("observed")
    @classmethod
    def normalize_time(cls, value):
        return value.astimezone(timezone.utc) if value else None


def parse_artifact(body, fmt, source):
    if fmt in ("burp", "nmap"):
        try:
            root = ElementTree.fromstring(body)
        except (DefusedXmlException, ElementTree.ParseError) as exc:
            raise ValueError("Invalid assessment XML") from exc
        if fmt == "burp" and root.tag == "issues":
            for issue in root.findall("issue"):
                severity = issue.findtext("severity", "").lower()
                yield Record(kind="finding", title=issue.findtext("name", ""), source=source,
                             asset=issue.findtext("host", ""), severity=severity if severity in
                             {"high", "medium", "low"} else "info" if severity == "information" else "unknown")
        elif fmt == "nmap" and root.tag == "nmaprun":
            for host in root.findall("host"):
                address = host.find("address")
                if address is not None:
                    yield Record(kind="inventory", title="Host in inventory export", source=source,
                                 asset=address.get("addr", ""))
        else:
            raise ValueError("Unexpected XML export type")
        return
    if fmt == "eve":
        for line in body.splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            if row.get("event_type") == "alert":
                alert = row["alert"]
                yield Record(kind="telemetry", title=alert["signature"], source=source,
                             observed=row["timestamp"], asset=row.get("dest_ip", ""),
                             severity={1:"high", 2:"medium", 3:"low"}.get(alert.get("severity"), "unknown"))
        return
    raw = json.loads(body)
    if fmt == "records" and isinstance(raw, list):
        for row in raw:
            yield Record.model_validate({"source": source, **row})
    elif fmt == "cyclonedx" and raw.get("bomFormat") == "CycloneDX":
        for component in raw.get("components", []):
            yield Record(kind="inventory", source=source, title="SBOM component", product=component["name"],
                         version=component.get("version", ""), asset=raw.get("metadata", {}).get("component", {}).get("name", ""))
    elif fmt == "sarif" and raw.get("version") == "2.1.0":
        for run in raw["runs"]:
            for result in run.get("results", []):
                yield Record(kind="code", source=source, title=result.get("ruleId", "Static analysis finding"),
                             detail=result.get("message", {}).get("text", "")[:2000],
                             severity={"error":"high","warning":"medium","note":"info"}.get(result.get("level"), "unknown"))
    else:
        raise ValueError("Unexpected format or document shape")
