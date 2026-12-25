# Honeypot Interceptor

## 1. Project Name & One-Line Pitch
**Honeypot Interceptor** is an authorized-security-testing prototype that detects suspicious traffic, redirects activity to honeypots, serves decoy files, and fingerprints attacker behavior.

## 2. Core Architecture & Components
- CLI entry point: `main.py`
- Honeypot lifecycle: `core/honeypot_manager.py`
- Traffic interception: `core/interceptor.py`
- Detection: `core/attack_detector.py`
- Anomaly engine: `core/anomaly_engine.py`
- Tracking/dashboard/logging: `core/tracker.py`, `core/dashboard.py`
- Decoy replacement: `core/file_replacer.py`
- Web UI: `web_app.py`, `start_web_ui.py`, `templates/dashboard.html`
- Configuration and dependencies: `config.yaml`, `requirements.txt`

```mermaid
flowchart LR
  Attacker --> Interceptor
  Interceptor --> Detector[Attack Detector]
  Detector --> Honeypots[Honeypot Manager]
  Detector --> Tracker[Attacker Tracker]
  Honeypots --> Decoys[Decoy Files]
  Tracker --> Dashboard[Web/Dashboard UI]
```

## 3. Security Controls & Threat Model
The documented threat model is malicious traffic detection and identity/fingerprint collection. Enforcement points are in the interceptor and honeypot manager. Tests are in `test_honeypot.py`. Detection outcomes are persisted and displayed through the tracking/dashboard modules. No MITRE mapping or production deception policy is documented in the repository.

## 4. Working Demo / Run Steps
```bash
pip install -r requirements.txt
sudo python main.py --config config.yaml --mode intercept
python start_web_ui.py
```
Additional usage is in `USAGE.md` and `WEB_UI.md`. Use is limited to authorized environments.

## 5. Design Trade-offs, Gaps & Limitations
The README acknowledges offensive capabilities and network disruption potential. It is an interceptor prototype with privileged execution, SQLite tracking, and decoy replacement. Hardening, isolation, safe authorization, and legal controls are not represented in the code.

## 6. Enterprise Roadmap
Add isolated sensor infrastructure, signed rules, scope allowlists, RBAC, immutable evidence, consent and authorization records, EDR/SIEM integration, tamper-evident logs, and controlled deployment.

## 7. Resume-Ready Bullets
- Designed a honeypot interception prototype spanning detection, decoy deployment, tracking, and a monitoring UI.
- Implemented modular Python components for network interception, anomaly detection, decoy file replacement, and attacker tracking.
- Defined authorized-use boundaries and identified the controls needed for safer enterprise deception operations.
