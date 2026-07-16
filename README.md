# Vehicle SIEMS Demo

This workspace contains a PySide6 desktop application that simulates a Vehicle Cyber Security Incident Event Management System for VSOC demos and analyst training.

## What it includes

- Detection rule library covering OTA, CAN, diagnostics, charging, telematics, wireless, infotainment, firmware integrity, and battery abuse scenarios.
- Demo alerts with detailed evidence, observables, ATT&CK-style mappings, and triage recommendations across multiple fleets and vehicles.
- Correlation logic that groups multiple alerts into higher-level incident storylines for analyst investigation, including remote takeover, wireless intrusion, persistence, and supply-chain scenarios.
- Editable rule dialog for training on rule tuning and detection engineering workflows.
- Fleet posture and training guidance views so analysts can practice top-down and bottom-up triage.
- Embedded application icon and splash screen generated in-code, so branding ships with the app without external image files.

## Run

```powershell
c:/Users/yztrfm/Documents/PythonAPP/VSOC_SIEM_DEMO/.venv/Scripts/python.exe main.py
```

## Training usage

1. Start in the correlated incidents panel to understand campaign-level context.
2. Click an alert to inspect raw evidence and related observables.
3. Open the rule library to review the logic and data sources behind the alert.
4. Use Fleet Posture to discuss category coverage and incident inventory.
5. Add or edit rules to discuss detection coverage and tuning decisions.