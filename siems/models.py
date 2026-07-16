from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(slots=True)
class DetectionRule:
    rule_id: str
    name: str
    domain: str
    severity: str
    enabled: bool
    tactic: str
    technique: str
    description: str
    logic: str
    data_sources: list[str]
    response_guidance: str
    tags: list[str] = field(default_factory=list)


@dataclass(slots=True)
class AlertEvent:
    alert_id: str
    timestamp: datetime
    vehicle_id: str
    vin: str
    fleet: str
    region: str
    source: str
    category: str
    title: str
    severity: str
    confidence: int
    rule_id: str
    ecu: str
    protocol: str
    status: str
    summary: str
    analyst_notes: str
    raw_evidence: dict[str, str]
    related_observables: list[str]
    mitre_attack: str
    recommendations: list[str]


@dataclass(slots=True)
class CorrelatedIncident:
    incident_id: str
    title: str
    severity: str
    vehicle_id: str
    vin: str
    campaign: str
    status: str
    first_seen: datetime
    last_seen: datetime
    hypothesis: str
    playbook: str
    alert_ids: list[str]
    key_findings: list[str]
    impact: str