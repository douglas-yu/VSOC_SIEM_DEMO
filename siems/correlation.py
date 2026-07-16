from __future__ import annotations

from collections import defaultdict

from .models import AlertEvent, CorrelatedIncident


def correlate_alerts(alerts: list[AlertEvent]) -> list[CorrelatedIncident]:
    grouped: dict[tuple[str, str], list[AlertEvent]] = defaultdict(list)
    for alert in alerts:
        campaign = _campaign_for_alert(alert)
        grouped[(alert.vehicle_id, campaign)].append(alert)

    incidents: list[CorrelatedIncident] = []
    for index, ((vehicle_id, campaign), items) in enumerate(grouped.items(), start=1):
        items.sort(key=lambda alert: alert.timestamp)
        severity = _max_severity(items)
        title = f"{campaign} on {vehicle_id}"
        incidents.append(
            CorrelatedIncident(
                incident_id=f"I-{index:03d}",
                title=title,
                severity=severity,
                vehicle_id=vehicle_id,
                vin=items[0].vin,
                campaign=campaign,
                status=_incident_status(items),
                first_seen=items[0].timestamp,
                last_seen=items[-1].timestamp,
                hypothesis=_build_hypothesis(campaign, items),
                playbook=_playbook_for_campaign(campaign),
                alert_ids=[alert.alert_id for alert in items],
                key_findings=_key_findings(items),
                impact=_impact_for_campaign(campaign),
            )
        )
    incidents.sort(key=lambda item: (severity_rank(item.severity), item.last_seen), reverse=True)
    return incidents


def severity_rank(severity: str) -> int:
    return {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}.get(severity, 0)


def _campaign_for_alert(alert: AlertEvent) -> str:
    if alert.rule_id in {"R-002", "R-003", "R-009", "R-015", "R-018", "R-019"}:
        return "Remote account takeover leading to in-vehicle impact"
    if alert.rule_id in {"R-004", "R-006", "R-007", "R-011", "R-016"}:
        return "Physical-proximity or wireless intrusion attempt"
    if alert.rule_id in {"R-005", "R-008", "R-010", "R-012", "R-013", "R-014", "R-017", "R-020"}:
        return "Post-access persistence or firmware manipulation"
    if alert.rule_id in {"R-001"}:
        return "Supply-chain or OTA trust compromise"
    return "Unclassified campaign"


def _max_severity(alerts: list[AlertEvent]) -> str:
    return max((alert.severity for alert in alerts), key=severity_rank)


def _incident_status(alerts: list[AlertEvent]) -> str:
    statuses = {alert.status for alert in alerts}
    if "Escalated" in statuses:
        return "Escalated"
    if "Investigating" in statuses:
        return "Investigating"
    return "New"


def _build_hypothesis(campaign: str, alerts: list[AlertEvent]) -> str:
    if campaign == "Remote account takeover leading to in-vehicle impact":
        return "Cloud-side identity abuse likely enabled unsafe command execution and attempted in-vehicle follow-on activity. Validate token theft, session provenance, and command broker integrity."
    if campaign == "Physical-proximity or wireless intrusion attempt":
        return "An attacker near the vehicle may be using RF, charging, or sensor spoofing techniques to gain access or degrade trust in safety functions. Correlate by location and time window."
    if campaign == "Supply-chain or OTA trust compromise":
        return "Update or provisioning trust appears compromised. Confirm whether signing keys, deployment rings, or OTA approval workflows were abused before wider fleet impact occurs."
    return "The vehicle shows signs of local post-access activity aimed at diagnostics abuse, malicious downloads, or firmware rollback. Confirm whether access began through service tooling, infotainment compromise, or supply-chain exposure."


def _playbook_for_campaign(campaign: str) -> str:
    if campaign == "Remote account takeover leading to in-vehicle impact":
        return "Identity containment -> session revocation -> command history review -> VIN scoping -> customer notification"
    if campaign == "Physical-proximity or wireless intrusion attempt":
        return "Location correlation -> sensor validation -> nearby infrastructure review -> owner verification -> protective feature tuning"
    if campaign == "Supply-chain or OTA trust compromise":
        return "Freeze rollout -> verify signer chain -> scope target VINs -> preserve package evidence -> engage release engineering"
    return "Vehicle containment -> forensic preservation -> firmware and diagnostics triage -> fleet-wide hunting"


def _key_findings(alerts: list[AlertEvent]) -> list[str]:
    findings = []
    for alert in alerts:
        findings.append(f"{alert.alert_id}: {alert.title} ({alert.severity}, {alert.confidence}% confidence)")
    return findings


def _impact_for_campaign(campaign: str) -> str:
    if campaign == "Remote account takeover leading to in-vehicle impact":
        return "Potential unauthorized vehicle actuation, privacy exposure, and multi-VIN command abuse."
    if campaign == "Physical-proximity or wireless intrusion attempt":
        return "Potential theft enablement, safety-feature degradation, or local trust-boundary bypass."
    if campaign == "Supply-chain or OTA trust compromise":
        return "Potential broad fleet exposure through tampered updates, invalid trust anchors, or deployment workflow abuse."
    return "Potential persistence on vehicle systems, unsafe firmware state, or unauthorized service-level control."