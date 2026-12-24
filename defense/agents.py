"""Role capabilities and deterministic evidence analyses shared by Commander and MCP."""
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import re

ALL = frozenset(("policy inventory finding incident telemetry advisory email wallet sandbox code report").split())


@dataclass(frozen=True)
class Agent:
    name: str
    group: str
    kinds: frozenset
    tools: tuple
    terms: tuple
    next_step: str


def role(name, group, kinds, tools, terms, next_step):
    return Agent(name, group, ALL if kinds == "*" else frozenset(kinds.split()),
                 tuple(tools.split()), tuple(terms.split("|")), next_step)


ROLES = {
    "architect": role("Architect","Governance","policy","evaluate_controls generate_gap_report","control|compliance|policy|governance","Request dated control tests and owner sign-off."),
    "assets": role("Asset Manager","Governance","inventory","list_assets get_asset_owner","inventory|assets|ownership","Reconcile missing or conflicting ownership with the inventory custodian."),
    "risk": role("Risk Analyst","Governance","finding incident code","draft_remediation_ticket generate_summary","priorit|risk|severity","Validate impact and assign an owner to the highest-priority finding."),
    "incident": role("Incident Commander","Governance","incident finding telemetry report","build_timeline draft_remediation_ticket","incident|containment|recovery","Verify containment and recovery with the incident owner."),
    "defender": role("Defender","Detection","telemetry incident","correlate_alerts search_events","log|authentication|sign-in|sign in|alert|siem","Verify grouped signals against account, host and time context."),
    "patch": role("Patch Analyst","Detection","advisory inventory","lookup_advisory list_assets","patch|advisory|advisories|installed|sbom","Check vendor version ranges for product matches without an exact affected version."),
    "email": role("Email Guardian","Detection","email","lookup_indicator retrieve_report","email|sender|phish|impersonation","Verify headers, authentication results and sender identity."),
    "crypto": role("Crypto Sentinel","Detection","wallet","correlate_alerts retrieve_report","wallet|transaction|ledger","Reconcile flagged activity against wallet approvals."),
    "malware": role("Malware Analyst","Analysis","sandbox","lookup_indicator retrieve_report","malware|sandbox|sample hash","Verify reported indicators against the original sandbox report."),
    "evidence": role("Evidence Analyst","Analysis","*","build_timeline retrieve_report","timeline|chronolog|contradict|evidence","Check conflicting observations and missing time zones with the source owner."),
    "code": role("Code Auditor","Analysis","code finding","retrieve_report draft_remediation_ticket","code|sarif|dependency|static analysis|remediation change","Review the affected revision and follow-up scan before confirming closure."),
    "assistant": role("Personal Assistant","Analysis","*","generate_summary retrieve_report","summary|summar|executive|report","Request owners and due dates for open follow-ups."),
}

SEVERITY = ["critical", "high", "medium", "low", "info", "unknown"]
SCHEDULES = {
    "Log correlation": ("defender", "5 minutes"), "Asset reconciliation": ("assets", "1 hour"),
    "Advisory synchronization": ("patch", "6 hours"), "Security posture assessment": ("risk", "1 day"),
    "Executive report": ("assistant", "1 week"), "Compliance assessment": ("architect", "1 month"),
}


def route(question):
    query = question.casefold()
    if "all agents" in query or "full review" in query:
        return list(ROLES)
    matches = [key for key, agent in ROLES.items() if agent.name.lower() in query
               or any(term in query for term in agent.terms)]
    return matches or ["assistant"]


def start_time(question):
    match = re.search(r"\b(?:last|past)\s+(\d{1,4})\s+(hour|minute|day)s?\b", question.lower())
    if match:
        return datetime.now(timezone.utc) - timedelta(**{match[2]+"s": int(match[1])})


def analyze(agent_id, tool, rows):
    agent = ROLES[agent_id]
    if tool not in agent.tools:
        raise PermissionError("Tool outside assigned role")
    rows = [r for r in rows if r["kind"] in agent.kinds]
    details = []
    if tool in ("list_assets", "get_asset_owner"):
        owners = defaultdict(set)
        for r in rows:
            if r["kind"] == "inventory":
                owners[r["asset"] or r["product"]].add(r["owner"])
        details = [f"{asset or 'Unidentified asset'} · {', '.join(sorted(o or 'owner missing' for o in names))}"
                   for asset, names in sorted(owners.items())]
    elif tool == "lookup_advisory":
        installed = defaultdict(list)
        for r in rows:
            if r["kind"] == "inventory" and r["product"]:
                installed[r["product"].casefold()].append(r)
        for adv in (r for r in rows if r["kind"] == "advisory"):
            for item in installed[adv["product"].casefold()]:
                finding = "listed affected version" if item["version"] in adv["affected"] else "verify version range"
                details.append(f"#{item['id']} × #{adv['id']} · {item['product']} {item['version']} · {finding}")
    elif agent_id == "crypto" and tool == "correlate_alerts":
        details = [f"#{r['id']} · {r['asset'] or 'Wallet unspecified'} · approval {r['approval']}"
                   for r in rows if r["approval"] != "approved"]
    elif tool == "correlate_alerts":
        groups = Counter((r["asset"], (r["observed"] or "")[:13]) for r in rows if r["asset"] and r["observed"])
        details = [f"{asset} · {hour}:00 UTC · {n} observations" for (asset,hour), n in groups.most_common() if n > 1]
    elif tool == "lookup_indicator":
        details = [f"#{r['id']} · {indicator}" for r in rows for indicator in r["indicators"]]
        if agent_id == "email":
            for r in rows:
                if r["mail_auth"] == "fail":
                    details.append(f"#{r['id']} · reported mail authentication failure")
                if r["sender_domain"] and r["reply_domain"] and r["sender_domain"].casefold() != r["reply_domain"].casefold():
                    details.append(f"#{r['id']} · sender and reply domains differ")
        if agent_id == "malware":
            details.extend(f"#{r['id']} · observed behavior: {label}" for r in rows for label in r["behaviors"])
    elif tool == "build_timeline":
        rows = sorted(rows, key=lambda r: (r["observed"] is None, r["observed"] or "", r["id"]))
        details = [f"{r['observed'] or 'Time unknown'} · #{r['id']} · {r['title']}" for r in rows]
        states = defaultdict(set)
        for r in rows:
            if r["case"] and r["state"] and r["observed"]:
                states[(r["case"],r["asset"],r["observed"])].add(r["state"])
        conflicts = [f"Reconcile {case} at {ts} · {', '.join(sorted(values))}"
                     for (case,asset,ts),values in states.items() if len(values)>1]
        details = conflicts + details
    elif tool in ("evaluate_controls", "generate_gap_report"):
        details = [f"#{r['id']} · {r['title']} · {r['state'] or 'control status missing'} · {r['owner'] or 'owner missing'}" for r in rows]
    elif tool == "draft_remediation_ticket":
        rows = sorted(rows, key=lambda r: SEVERITY.index(r["severity"]))
        details = [f"#{r['id']} · {r['severity']} · {r['title']} · {r['owner'] or 'unassigned'}" for r in rows]
    elif tool == "retrieve_report" and agent_id == "code":
        details = [f"#{r['id']} · {r['title']} · {r['revision'] or 'revision missing'} · {r['state'] or 'verification pending'}" for r in rows]
    else:
        details = [f"#{r['id']} · {r['title']}" for r in rows]
    return dict(agent=agent.name, tool=tool, records=len(rows), counts=dict(Counter(r["severity"] for r in rows)),
                observations=details[:30], total_observations=len(details), evidence=[r["id"] for r in rows[:50]],
                next_step=agent.next_step if rows else "Import relevant evidence to begin this review.")
