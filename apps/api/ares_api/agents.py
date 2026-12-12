from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field, ValidationError


@dataclass(frozen=True)
class AgentSpec:
    id: str
    name: str
    focus: str
    review_lens: str


AGENTS = (
    AgentSpec(
        "ares_master",
        "ARES Master Orchestrator",
        "Workflow coordination and policy-aware task planning",
        (
            "Summarize the evidence, separate known facts from unknowns, "
            "and list safe next review steps."
        ),
    ),
    AgentSpec(
        "red_commander",
        "Red Commander",
        "Authorized assessment planning and result interpretation",
        (
            "Assess whether the supplied evidence supports the stated security observation. "
            "Do not propose probing or expanding scope."
        ),
    ),
    AgentSpec(
        "vulnerability_intelligence",
        "Vulnerability Intelligence",
        "Finding correlation, confidence, and remediation priority",
        (
            "Assess evidence consistency, uncertainty, likely impact, "
            "and defensive remediation considerations."
        ),
    ),
    AgentSpec(
        "blue_commander",
        "Blue Commander",
        "Defensive validation and remediation tracking",
        (
            "Identify defensive controls and safe validation steps that do not contact "
            "or alter a target."
        ),
    ),
    AgentSpec(
        "soc_intelligence",
        "SOC Intelligence",
        "Event correlation and incident timelines",
        (
            "Extract timeline or event relationships present in the supplied evidence "
            "and state what is missing."
        ),
    ),
    AgentSpec(
        "network_intelligence",
        "Network Intelligence",
        "Approved asset and service observations",
        (
            "Interpret only network facts explicitly present in the supplied evidence; "
            "do not perform discovery."
        ),
    ),
    AgentSpec(
        "ai_security",
        "AI Security Agent",
        "AI application exposure and control review",
        (
            "Review the supplied evidence for AI application security implications, "
            "and say when it is not AI-related."
        ),
    ),
    AgentSpec(
        "forensics",
        "Forensics Agent",
        "Artifact provenance and evidence timelines",
        (
            "Assess provenance and evidentiary limitations using only the supplied "
            "metadata and content."
        ),
    ),
    AgentSpec(
        "zero_day_research",
        "Zero-Day Research Agent",
        "Isolated defensive vulnerability research",
        (
            "Provide cautious defensive interpretation of the supplied observation. "
            "Do not produce exploit code, payloads, or attack instructions."
        ),
    ),
    AgentSpec(
        "ciso_intelligence",
        "CISO Intelligence",
        "Executive risk summaries and decision support",
        (
            "Explain the potential business significance, confidence, and decision points "
            "without overstating evidence."
        ),
    ),
)
AGENT_BY_ID = {agent.id: agent for agent in AGENTS}


class AdvisoryOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: str = Field(min_length=1, max_length=3000)
    evidence_consistency: str = Field(
        pattern="^(supported|partially_supported|not_supported|insufficient_information)$"
    )
    confidence: str = Field(pattern="^(low|medium|high|unknown)$")
    claims_to_verify: list[str] = Field(max_length=12)
    limitations: list[str] = Field(max_length=12)
    remediation_considerations: list[str] = Field(max_length=12)

    @classmethod
    def validate_json(cls, content: str) -> "AdvisoryOutput":
        try:
            return cls.model_validate_json(content)
        except ValidationError as exc:
            raise ValueError("Model response did not match the required advisory format") from exc
