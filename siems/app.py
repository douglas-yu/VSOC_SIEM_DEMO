from __future__ import annotations

import sys
from dataclasses import asdict

from PySide6.QtCore import Qt
from PySide6.QtGui import QAction, QColor
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QStatusBar,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from .branding import build_app_icon, build_splash_screen
from .correlation import correlate_alerts, severity_rank
from .demo_data import load_alerts, load_detection_rules
from .models import AlertEvent, CorrelatedIncident, DetectionRule


APP_ID = "VSOC.VehicleSIEMS.Demo"


class RuleEditorDialog(QDialog):
    def __init__(self, rule: DetectionRule | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Detection Rule")
        self.resize(760, 560)
        self._rule = rule

        self.rule_id = QLineEdit(rule.rule_id if rule else "R-NEW")
        self.name = QLineEdit(rule.name if rule else "")
        self.domain = QLineEdit(rule.domain if rule else "")
        self.severity = QComboBox()
        self.severity.addItems(["Low", "Medium", "High", "Critical"])
        self.severity.setCurrentText(rule.severity if rule else "Medium")
        self.enabled = QCheckBox("Enabled")
        self.enabled.setChecked(rule.enabled if rule else True)
        self.tactic = QLineEdit(rule.tactic if rule else "")
        self.technique = QLineEdit(rule.technique if rule else "")
        self.description = QPlainTextEdit(rule.description if rule else "")
        self.logic = QPlainTextEdit(rule.logic if rule else "")
        self.sources = QPlainTextEdit(", ".join(rule.data_sources) if rule else "")
        self.response = QPlainTextEdit(rule.response_guidance if rule else "")
        self.tags = QPlainTextEdit(", ".join(rule.tags) if rule else "")

        form = QFormLayout()
        form.addRow("Rule ID", self.rule_id)
        form.addRow("Name", self.name)
        form.addRow("Domain", self.domain)
        form.addRow("Severity", self.severity)
        form.addRow("State", self.enabled)
        form.addRow("Tactic", self.tactic)
        form.addRow("Technique", self.technique)
        form.addRow("Description", self.description)
        form.addRow("Logic", self.logic)
        form.addRow("Data Sources", self.sources)
        form.addRow("Response Guidance", self.response)
        form.addRow("Tags", self.tags)

        buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)

        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(buttons)

    def to_rule(self) -> DetectionRule:
        return DetectionRule(
            rule_id=self.rule_id.text().strip() or "R-NEW",
            name=self.name.text().strip(),
            domain=self.domain.text().strip(),
            severity=self.severity.currentText(),
            enabled=self.enabled.isChecked(),
            tactic=self.tactic.text().strip(),
            technique=self.technique.text().strip(),
            description=self.description.toPlainText().strip(),
            logic=self.logic.toPlainText().strip(),
            data_sources=_split_csv(self.sources.toPlainText()),
            response_guidance=self.response.toPlainText().strip(),
            tags=_split_csv(self.tags.toPlainText()),
        )


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("Vehicle Cyber Security Incident Event Management System")
        self.setWindowIcon(build_app_icon())
        self.resize(1580, 980)

        self.rules = load_detection_rules()
        self.alerts = load_alerts()
        self.incidents = correlate_alerts(self.alerts)
        self.kpi_labels: dict[str, QLabel] = {}

        self.alert_filter = QComboBox()
        self.alert_filter.addItems(["All severities", "Critical", "High", "Medium", "Low"])
        self.alert_filter.currentTextChanged.connect(self.refresh_alert_table)
        self.vehicle_filter = QComboBox()
        self.vehicle_filter.addItems(["All vehicles"] + sorted({alert.vehicle_id for alert in self.alerts}))
        self.vehicle_filter.currentTextChanged.connect(self.refresh_alert_table)
        self.status_filter = QComboBox()
        self.status_filter.addItems(["All statuses", "New", "Investigating", "Escalated"])
        self.status_filter.currentTextChanged.connect(self.refresh_alert_table)
        self.alert_search = QLineEdit()
        self.alert_search.setPlaceholderText("Search alert title, category, source, rule, observable...")
        self.alert_search.textChanged.connect(self.refresh_alert_table)

        self.rule_filter = QComboBox()
        self.rule_filter.addItems(["All rules", "Enabled only", "Critical", "High", "Medium", "Low"])
        self.rule_filter.currentTextChanged.connect(self.refresh_rule_table)
        self.rule_search = QLineEdit()
        self.rule_search.setPlaceholderText("Search rule name, domain, technique, tag...")
        self.rule_search.textChanged.connect(self.refresh_rule_table)

        self.alert_table = QTableWidget(0, 9)
        self.alert_table.setHorizontalHeaderLabels([
            "Time", "Alert ID", "Severity", "Vehicle", "Title", "Category", "Source", "Rule", "Status"
        ])
        self.alert_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.alert_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.alert_table.itemSelectionChanged.connect(self.show_selected_alert)

        self.incident_table = QTableWidget(0, 8)
        self.incident_table.setHorizontalHeaderLabels([
            "Incident", "Severity", "Vehicle", "Campaign", "Status", "First Seen", "Last Seen", "Alerts"
        ])
        self.incident_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.incident_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.incident_table.itemSelectionChanged.connect(self.show_selected_incident)

        self.rule_table = QTableWidget(0, 7)
        self.rule_table.setHorizontalHeaderLabels([
            "Rule ID", "Name", "Domain", "Severity", "Enabled", "Technique", "Data Sources"
        ])
        self.rule_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.rule_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.rule_table.itemSelectionChanged.connect(self.show_selected_rule)

        self.alert_detail = QTextEdit()
        self.alert_detail.setReadOnly(True)
        self.incident_detail = QTextEdit()
        self.incident_detail.setReadOnly(True)
        self.rule_detail = QTextEdit()
        self.rule_detail.setReadOnly(True)

        self.training_overview = QTextEdit()
        self.training_overview.setReadOnly(True)
        self.fleet_posture = QTextEdit()
        self.fleet_posture.setReadOnly(True)
        self.main_tabs: QTabWidget | None = None

        self.kpi_widget = self._build_kpi_panel()
        self.setCentralWidget(self._build_layout())
        self.setStatusBar(QStatusBar())
        self.statusBar().showMessage("Loaded demo fleet, alerts, rules, and correlation views.")
        self._build_menu()

        self._refresh_training_views()
        self._refresh_kpis()
        self.refresh_alert_table()
        self.refresh_incident_table()
        self.refresh_rule_table()

    def _build_menu(self) -> None:
        add_rule = QAction("Add Rule", self)
        add_rule.triggered.connect(self.add_rule)
        edit_rule = QAction("Edit Selected Rule", self)
        edit_rule.triggered.connect(self.edit_selected_rule)
        reload_data = QAction("Re-run Correlation", self)
        reload_data.triggered.connect(self.rebuild_incidents)

        menu = self.menuBar().addMenu("Actions")
        menu.addAction(add_rule)
        menu.addAction(edit_rule)
        menu.addSeparator()
        menu.addAction(reload_data)

    def _build_kpi_panel(self) -> QWidget:
        widget = QWidget()
        layout = QHBoxLayout(widget)
        layout.setContentsMargins(0, 0, 0, 0)
        totals = {
            "Alerts": len(self.alerts),
            "Incidents": len(self.incidents),
            "Critical Alerts": len([alert for alert in self.alerts if alert.severity == "Critical"]),
            "Rules": len(self.rules),
        }
        for label, value in totals.items():
            box = QGroupBox(label)
            box_layout = QVBoxLayout(box)
            value_label = QLabel(str(value))
            value_label.setObjectName("kpiValue")
            value_label.setAlignment(Qt.AlignCenter)
            box_layout.addWidget(value_label)
            layout.addWidget(box)
            self.kpi_labels[label] = value_label
        return widget

    def _refresh_kpis(self) -> None:
        totals = {
            "Alerts": len(self.alerts),
            "Incidents": len(self.incidents),
            "Critical Alerts": len([alert for alert in self.alerts if alert.severity == "Critical"]),
            "Rules": len(self.rules),
        }
        for label, value in totals.items():
            if label in self.kpi_labels:
                self.kpi_labels[label].setText(str(value))
        self._refresh_tab_titles()

    def _refresh_tab_titles(self) -> None:
        if self.main_tabs is None:
            return
        self.main_tabs.setTabText(0, f"Alerts ({len(self.alerts)})")
        self.main_tabs.setTabText(1, f"Incidents ({len(self.incidents)})")
        self.main_tabs.setTabText(2, f"Rules ({len(self.rules)})")
        self.main_tabs.setTabText(3, "Training Guidance")
        self.main_tabs.setTabText(4, "Fleet Posture")

    def _build_layout(self) -> QWidget:
        root = QWidget()
        layout = QVBoxLayout(root)
        layout.addWidget(self.kpi_widget)

        alert_panel = QWidget()
        alert_layout = QVBoxLayout(alert_panel)
        alert_header = QHBoxLayout()
        alert_header.addWidget(QLabel("Alert Severity Filter"))
        alert_header.addWidget(self.alert_filter)
        alert_header.addWidget(QLabel("Vehicle"))
        alert_header.addWidget(self.vehicle_filter)
        alert_header.addWidget(QLabel("Status"))
        alert_header.addWidget(self.status_filter)
        alert_layout.addLayout(alert_header)
        alert_layout.addWidget(self.alert_search)
        alert_layout.addWidget(self.alert_table)
        alert_layout.addWidget(self.alert_detail)

        incident_panel = QWidget()
        incident_layout = QVBoxLayout(incident_panel)
        incident_layout.addWidget(QLabel("Correlated Incidents"))
        incident_layout.addWidget(self.incident_table)
        incident_layout.addWidget(self.incident_detail)

        tabs = QTabWidget()
        tabs.setDocumentMode(False)
        tabs.setElideMode(Qt.ElideNone)
        tabs.setUsesScrollButtons(False)
        tabs.addTab(alert_panel, "Alerts")
        tabs.addTab(incident_panel, "Incidents")

        rules_tab = QWidget()
        rules_layout = QVBoxLayout(rules_tab)
        rules_header = QHBoxLayout()
        rules_header.addWidget(QLabel("Rule View"))
        rules_header.addWidget(self.rule_filter)
        rules_header.addWidget(self.rule_search)
        add_button = QPushButton("Add Rule")
        add_button.clicked.connect(self.add_rule)
        edit_button = QPushButton("Edit Selected")
        edit_button.clicked.connect(self.edit_selected_rule)
        rules_header.addWidget(add_button)
        rules_header.addWidget(edit_button)
        rules_layout.addLayout(rules_header)
        rules_layout.addWidget(self.rule_table)
        rules_layout.addWidget(self.rule_detail)

        training_tab = QWidget()
        training_layout = QVBoxLayout(training_tab)
        training_layout.addWidget(self.training_overview)

        posture_tab = QWidget()
        posture_layout = QVBoxLayout(posture_tab)
        posture_layout.addWidget(self.fleet_posture)

        tabs.addTab(rules_tab, "Rules")
        tabs.addTab(training_tab, "Training Guidance")
        tabs.addTab(posture_tab, "Fleet Posture")
        self.main_tabs = tabs

        layout.addWidget(tabs)
        return root

    def refresh_alert_table(self) -> None:
        severity_filter = self.alert_filter.currentText()
        vehicle_filter = self.vehicle_filter.currentText()
        status_filter = self.status_filter.currentText()
        query = self.alert_search.text().strip().lower()
        items = []
        for alert in self.alerts:
            if severity_filter != "All severities" and alert.severity != severity_filter:
                continue
            if vehicle_filter != "All vehicles" and alert.vehicle_id != vehicle_filter:
                continue
            if status_filter != "All statuses" and alert.status != status_filter:
                continue
            haystack = " ".join([
                alert.title,
                alert.category,
                alert.source,
                alert.rule_id,
                alert.vehicle_id,
                alert.ecu,
                " ".join(alert.related_observables),
            ]).lower()
            if query and query not in haystack:
                continue
            items.append(alert)
        items.sort(key=lambda alert: alert.timestamp, reverse=True)
        self.alert_table.setRowCount(len(items))
        for row, alert in enumerate(items):
            values = [
                alert.timestamp.strftime("%Y-%m-%d %H:%M"),
                alert.alert_id,
                alert.severity,
                alert.vehicle_id,
                alert.title,
                alert.category,
                alert.source,
                alert.rule_id,
                alert.status,
            ]
            for col, value in enumerate(values):
                item = QTableWidgetItem(value)
                if col == 2:
                    item.setBackground(_severity_color(alert.severity))
                if col == 1:
                    item.setData(Qt.UserRole, alert)
                self.alert_table.setItem(row, col, item)
        self.alert_table.resizeColumnsToContents()
        if items:
            self.alert_table.selectRow(0)

    def refresh_incident_table(self) -> None:
        self.incident_table.setRowCount(len(self.incidents))
        for row, incident in enumerate(self.incidents):
            values = [
                incident.incident_id,
                incident.severity,
                incident.vehicle_id,
                incident.campaign,
                incident.status,
                incident.first_seen.strftime("%Y-%m-%d %H:%M"),
                incident.last_seen.strftime("%Y-%m-%d %H:%M"),
                str(len(incident.alert_ids)),
            ]
            for col, value in enumerate(values):
                item = QTableWidgetItem(value)
                if col == 1:
                    item.setBackground(_severity_color(incident.severity))
                if col == 0:
                    item.setData(Qt.UserRole, incident)
                self.incident_table.setItem(row, col, item)
        self.incident_table.resizeColumnsToContents()
        if self.incidents:
            self.incident_table.selectRow(0)

    def refresh_rule_table(self) -> None:
        mode = self.rule_filter.currentText()
        query = self.rule_search.text().strip().lower()
        items = []
        for rule in self.rules:
            if mode == "Enabled only" and not rule.enabled:
                continue
            if mode in {"Low", "Medium", "High", "Critical"} and rule.severity != mode:
                continue
            haystack = " ".join([rule.rule_id, rule.name, rule.domain, rule.technique, " ".join(rule.tags)]).lower()
            if query and query not in haystack:
                continue
            items.append(rule)
        items.sort(key=lambda rule: (severity_rank(rule.severity), rule.rule_id), reverse=True)
        self.rule_table.setRowCount(len(items))
        for row, rule in enumerate(items):
            values = [
                rule.rule_id,
                rule.name,
                rule.domain,
                rule.severity,
                "Yes" if rule.enabled else "No",
                rule.technique,
                ", ".join(rule.data_sources),
            ]
            for col, value in enumerate(values):
                item = QTableWidgetItem(value)
                if col == 3:
                    item.setBackground(_severity_color(rule.severity))
                if col == 0:
                    item.setData(Qt.UserRole, rule)
                self.rule_table.setItem(row, col, item)
        self.rule_table.resizeColumnsToContents()
        if items:
            self.rule_table.selectRow(0)

    def show_selected_alert(self) -> None:
        row = self.alert_table.currentRow()
        if row < 0:
            return
        alert = self.alert_table.item(row, 1).data(Qt.UserRole)
        self.alert_detail.setHtml(self._alert_html(alert))

    def show_selected_incident(self) -> None:
        row = self.incident_table.currentRow()
        if row < 0:
            return
        incident = self.incident_table.item(row, 0).data(Qt.UserRole)
        self.incident_detail.setHtml(self._incident_html(incident))

    def show_selected_rule(self) -> None:
        row = self.rule_table.currentRow()
        if row < 0:
            return
        rule = self.rule_table.item(row, 0).data(Qt.UserRole)
        self.rule_detail.setHtml(self._rule_html(rule))

    def add_rule(self) -> None:
        dialog = RuleEditorDialog(parent=self)
        if dialog.exec() == QDialog.Accepted:
            new_rule = dialog.to_rule()
            self.rules.append(new_rule)
            self.refresh_rule_table()
            self._refresh_training_views()
            self._refresh_kpis()
            self.statusBar().showMessage(f"Rule {new_rule.rule_id} added to the demo library.")

    def edit_selected_rule(self) -> None:
        row = self.rule_table.currentRow()
        if row < 0:
            QMessageBox.information(self, "Rule selection", "Select a rule first.")
            return
        current = self.rule_table.item(row, 0).data(Qt.UserRole)
        dialog = RuleEditorDialog(current, self)
        if dialog.exec() == QDialog.Accepted:
            updated = dialog.to_rule()
            for index, rule in enumerate(self.rules):
                if rule.rule_id == current.rule_id:
                    self.rules[index] = updated
                    break
            self.refresh_rule_table()
            self._refresh_training_views()
            self.statusBar().showMessage(f"Rule {updated.rule_id} updated.")

    def rebuild_incidents(self) -> None:
        self.incidents = correlate_alerts(self.alerts)
        self.refresh_incident_table()
        self._refresh_training_views()
        self._refresh_kpis()
        self.statusBar().showMessage("Correlation rebuilt from current alert set.")

    def _refresh_training_views(self) -> None:
        self.training_overview.setHtml(self._overview_html())
        self.fleet_posture.setHtml(self._fleet_posture_html())

    def _overview_html(self) -> str:
        domains = sorted({rule.domain for rule in self.rules})
        campaigns = sorted({incident.campaign for incident in self.incidents})
        return f"""
        <h2>VSOC Training Objectives</h2>
        <p>This demo simulates the workflow of a vehicle SIEMS platform used by VSOC analysts to triage fleet events, inspect raw evidence, validate rule logic, and understand correlation-based incidents.</p>
        <h3>Analyst drills</h3>
        <ul>
            <li>Prioritize critical alerts by business impact, safety implications, and confidence score.</li>
            <li>Pivot from a single alert into VIN, ECU, identity, wireless, or charging observables.</li>
            <li>Interpret why multiple weak signals are grouped into one incident hypothesis.</li>
            <li>Edit detection logic and discuss expected tuning impact on coverage and false positives.</li>
        </ul>
        <h3>Coverage domains</h3>
        <p>{", ".join(domains)}</p>
        <h3>Correlation storylines</h3>
        <p>{" | ".join(campaigns)}</p>
        <h3>Suggested walkthrough</h3>
        <ol>
            <li>Start with correlated incidents to understand storyline and scope.</li>
            <li>Open each constituent alert and inspect evidence, ECU/protocol, and recommendations.</li>
            <li>Review the underlying rule to understand data sources and detection logic.</li>
            <li>Discuss containment choices for cloud, vehicle, owner, and fleet-wide hunting.</li>
        </ol>
        <h3>Recommended training scenarios</h3>
        <ul>
            <li>Account takeover to vehicle actuation: follow alerts for VH-2042 and explain why identity, API, and CAN evidence belong together.</li>
            <li>Physical-proximity intrusion: contrast relay, charging, V2X, and GNSS anomalies on VH-1188.</li>
            <li>Workshop compromise and persistence: analyze USB, attestation, and CAN changes on VH-4410.</li>
        </ul>
        """

    def _fleet_posture_html(self) -> str:
        domain_counts: dict[str, int] = {}
        severity_counts: dict[str, int] = {}
        for alert in self.alerts:
            domain_counts[alert.category] = domain_counts.get(alert.category, 0) + 1
            severity_counts[alert.severity] = severity_counts.get(alert.severity, 0) + 1
        domain_rows = "".join(
            f"<tr><td>{domain}</td><td>{count}</td></tr>" for domain, count in sorted(domain_counts.items(), key=lambda item: item[1], reverse=True)
        )
        severity_rows = "".join(
            f"<tr><td>{severity}</td><td>{count}</td></tr>" for severity, count in sorted(severity_counts.items(), key=lambda item: severity_rank(item[0]), reverse=True)
        )
        incident_rows = "".join(
            f"<tr><td>{incident.incident_id}</td><td>{incident.vehicle_id}</td><td>{incident.campaign}</td><td>{len(incident.alert_ids)}</td></tr>"
            for incident in self.incidents
        )
        return f"""
        <h2>Fleet Posture Snapshot</h2>
        <p><b>Vehicles in demo:</b> {len({alert.vehicle_id for alert in self.alerts})} | <b>Alerts:</b> {len(self.alerts)} | <b>Incidents:</b> {len(self.incidents)} | <b>Rules:</b> {len(self.rules)}</p>
        <h3>Alert Distribution By Category</h3>
        <table border="1" cellspacing="0" cellpadding="4">
            <tr><th>Category</th><th>Count</th></tr>
            {domain_rows}
        </table>
        <h3>Alert Distribution By Severity</h3>
        <table border="1" cellspacing="0" cellpadding="4">
            <tr><th>Severity</th><th>Count</th></tr>
            {severity_rows}
        </table>
        <h3>Correlated Incident Inventory</h3>
        <table border="1" cellspacing="0" cellpadding="4">
            <tr><th>Incident</th><th>Vehicle</th><th>Campaign</th><th>Alerts</th></tr>
            {incident_rows}
        </table>
        """

    def _alert_html(self, alert: AlertEvent) -> str:
        evidence = "".join(f"<li><b>{key}</b>: {value}</li>" for key, value in alert.raw_evidence.items())
        observables = "".join(f"<li>{item}</li>" for item in alert.related_observables)
        recommendations = "".join(f"<li>{item}</li>" for item in alert.recommendations)
        related_vehicle_alerts = [candidate for candidate in self.alerts if candidate.vehicle_id == alert.vehicle_id and candidate.alert_id != alert.alert_id]
        related_rows = "".join(
            f"<li>{candidate.alert_id} | {candidate.timestamp:%H:%M} | {candidate.severity} | {candidate.title}</li>"
            for candidate in sorted(related_vehicle_alerts, key=lambda item: item.timestamp, reverse=True)[:6]
        ) or "<li>No additional alerts on this vehicle.</li>"
        return f"""
        <h2>{alert.title}</h2>
        <p><b>Alert ID:</b> {alert.alert_id} | <b>Severity:</b> {alert.severity} | <b>Confidence:</b> {alert.confidence}%</p>
        <p><b>Vehicle:</b> {alert.vehicle_id} | <b>VIN:</b> {alert.vin} | <b>Fleet:</b> {alert.fleet} | <b>Region:</b> {alert.region}</p>
        <p><b>Rule:</b> {alert.rule_id} | <b>Source:</b> {alert.source} | <b>ECU:</b> {alert.ecu} | <b>Protocol:</b> {alert.protocol}</p>
        <p><b>Status:</b> {alert.status} | <b>ATT&CK Mapping:</b> {alert.mitre_attack}</p>
        <h3>Summary</h3>
        <p>{alert.summary}</p>
        <h3>Analyst Notes</h3>
        <p>{alert.analyst_notes}</p>
        <h3>Raw Evidence</h3>
        <ul>{evidence}</ul>
        <h3>Related Observables</h3>
        <ul>{observables}</ul>
        <h3>Other Alerts On This Vehicle</h3>
        <ul>{related_rows}</ul>
        <h3>Recommended Next Actions</h3>
        <ul>{recommendations}</ul>
        """

    def _incident_html(self, incident: CorrelatedIncident) -> str:
        findings = "".join(f"<li>{item}</li>" for item in incident.key_findings)
        alert_titles = []
        by_id = {alert.alert_id: alert for alert in self.alerts}
        observables: list[str] = []
        for alert_id in incident.alert_ids:
            alert_titles.append(f"<li>{alert_id}: {by_id[alert_id].title}</li>")
            observables.extend(by_id[alert_id].related_observables)
        observable_rows = "".join(f"<li>{item}</li>" for item in sorted(set(observables))[:12])
        return f"""
        <h2>{incident.title}</h2>
        <p><b>Incident ID:</b> {incident.incident_id} | <b>Severity:</b> {incident.severity} | <b>Status:</b> {incident.status}</p>
        <p><b>Vehicle:</b> {incident.vehicle_id} | <b>VIN:</b> {incident.vin}</p>
        <p><b>Campaign:</b> {incident.campaign}</p>
        <p><b>Observed:</b> {incident.first_seen:%Y-%m-%d %H:%M} to {incident.last_seen:%Y-%m-%d %H:%M}</p>
        <h3>Hypothesis</h3>
        <p>{incident.hypothesis}</p>
        <h3>Impact</h3>
        <p>{incident.impact}</p>
        <h3>Playbook</h3>
        <p>{incident.playbook}</p>
        <h3>Key Findings</h3>
        <ul>{findings}</ul>
        <h3>Pivot Observables</h3>
        <ul>{observable_rows}</ul>
        <h3>Constituent Alerts</h3>
        <ul>{''.join(alert_titles)}</ul>
        """

    def _rule_html(self, rule: DetectionRule) -> str:
        details = asdict(rule)
        sources = "".join(f"<li>{item}</li>" for item in details["data_sources"])
        tags = "".join(f"<li>{item}</li>" for item in details["tags"])
        triggered = [alert for alert in self.alerts if alert.rule_id == rule.rule_id]
        triggered_rows = "".join(
            f"<li>{alert.alert_id} | {alert.vehicle_id} | {alert.severity} | {alert.title}</li>" for alert in triggered[:8]
        ) or "<li>No demo alerts currently mapped to this rule.</li>"
        return f"""
        <h2>{rule.name}</h2>
        <p><b>Rule ID:</b> {rule.rule_id} | <b>Severity:</b> {rule.severity} | <b>Enabled:</b> {rule.enabled}</p>
        <p><b>Domain:</b> {rule.domain} | <b>Tactic:</b> {rule.tactic} | <b>Technique:</b> {rule.technique}</p>
        <h3>Description</h3>
        <p>{rule.description}</p>
        <h3>Detection Logic</h3>
        <pre>{rule.logic}</pre>
        <h3>Data Sources</h3>
        <ul>{sources}</ul>
        <h3>Response Guidance</h3>
        <p>{rule.response_guidance}</p>
        <h3>Tags</h3>
        <ul>{tags}</ul>
        <h3>Mapped Demo Alerts</h3>
        <ul>{triggered_rows}</ul>
        """


def _severity_color(severity: str) -> QColor:
    return {
        "Critical": QColor("#f94144"),
        "High": QColor("#f8961e"),
        "Medium": QColor("#f9c74f"),
        "Low": QColor("#90be6d"),
    }.get(severity, QColor("#577590"))


def _split_csv(text: str) -> list[str]:
    return [part.strip() for part in text.split(",") if part.strip()]


def _configure_windows_identity() -> None:
    if not sys.platform.startswith("win"):
        return
    try:
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_ID)
    except Exception:
        return


def build_application() -> QApplication:
    _configure_windows_identity()
    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName("Vehicle SIEMS Demo")
    app.setApplicationDisplayName("Vehicle SIEMS Demo")
    app.setApplicationVersion("1.0")
    app.setOrganizationName("VSOC Demo")
    if hasattr(app, "setDesktopFileName"):
        app.setDesktopFileName(APP_ID)
    app.setWindowIcon(build_app_icon())
    app.setStyleSheet(
        """
        QWidget { background-color: #0f172a; color: #e2e8f0; font-family: 'Segoe UI'; font-size: 12px; }
        QMainWindow, QMenuBar, QMenu, QStatusBar, QTextEdit, QPlainTextEdit, QLineEdit, QComboBox, QTableWidget {
            background-color: #111827;
            color: #e5e7eb;
        }
        QTabWidget::pane {
            border: 1px solid #334155;
            top: -1px;
            background-color: #111827;
        }
        QTabBar::tab {
            background-color: #1f2937;
            color: #cbd5e1;
            border: 1px solid #334155;
            padding: 10px 18px;
            margin-right: 4px;
            min-width: 165px;
            min-height: 28px;
            font-size: 13px;
        }
        QTabBar::tab:selected {
            background-color: #0ea5e9;
            color: #08111f;
            font-weight: 700;
        }
        QTabBar::tab:hover:!selected {
            background-color: #334155;
            color: #f8fafc;
        }
        QHeaderView::section { background-color: #1f2937; color: #f8fafc; padding: 6px; border: 0px; }
        QGroupBox { border: 1px solid #334155; margin-top: 6px; padding: 10px; font-weight: bold; }
        QGroupBox::title { color: #94a3b8; }
        QPushButton { background-color: #1d4ed8; border: 1px solid #3b82f6; border-radius: 4px; padding: 6px 12px; }
        QPushButton:hover { background-color: #2563eb; }
        QTableWidget { gridline-color: #334155; selection-background-color: #0ea5e9; }
        QLabel#kpiValue { font-size: 24px; font-weight: 700; color: #38bdf8; }
        """
    )
    return app


def main() -> int:
    app = build_application()
    splash = build_splash_screen()
    splash.show()
    app.processEvents()
    window = MainWindow()
    window.show()
    splash.finish(window)
    return app.exec()