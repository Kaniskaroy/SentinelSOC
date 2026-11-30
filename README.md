# SentinelSOC

### Security Monitoring & Incident Triage Workstation

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python)
![SQLite](https://img.shields.io/badge/Database-SQLite-003B57?logo=sqlite)
![JavaScript](https://img.shields.io/badge/JavaScript-Vanilla-F7DF1E?logo=javascript)
![Tests](https://img.shields.io/badge/Local%20Tests-9%20Passed-success)
![Security](https://img.shields.io/badge/Domain-Defensive%20Security-blue)
![Dependencies](https://img.shields.io/badge/External%20Dependencies-None-success)

## Overview

SentinelSOC is a lightweight, SIEM-inspired security monitoring and incident triage platform designed to simulate real-world Security Operations Centre (SOC) workflows.

The platform enables analysts to ingest structured security logs, detect suspicious activities, correlate authentication events, investigate security alerts, analyze phishing emails, manage incident dispositions and generate structured investigation reports.

Built with Python, SQLite and vanilla JavaScript, SentinelSOC provides an offline-first, dependency-free defensive cybersecurity laboratory with a professional analyst workstation.

## Problem Statement

Security analysts frequently need to review large volumes of security events, identify suspicious behaviour, prioritize alerts and document investigation findings.

SentinelSOC demonstrates how these responsibilities can be organized into a centralized security monitoring and incident response workflow.

## Core Features

- Structured JSON security log ingestion
- Rule-based threat detection
- Authentication event correlation
- Five-minute rolling detection window
- Severity-based alert classification
- Searchable and filterable alert queue
- Security incident investigation
- MITRE ATT&CK technique references
- Evidence-based alert triage
- Incident escalation and disposition tracking
- Persistent investigation history
- Static phishing email analysis
- Duplicate-event prevention
- CSV and JSON report generation
- Responsive enterprise-style dashboard
- Offline operation without external APIs

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python |
| HTTP Server | Python ThreadingHTTPServer |
| Database | SQLite |
| Frontend | HTML5, CSS3, JavaScript |
| Detection Engine | Deterministic Python Rules |
| Event Format | JSON |
| Email Analysis | Python Email Parser |
| Testing | Python unittest |
| Threat Classification | MITRE ATT&CK References |
| Version Control | Git and GitHub |

## System Architecture

```mermaid
flowchart TD
    A[Security Event Sources] --> B[JSON Log Ingestion]
    B --> C[Input Validation]
    C --> D[SQLite Event Storage]
    D --> E[Detection and Correlation Engine]
    E --> F[Severity Classification]
    F --> G[SOC Alert Queue]
    G --> H[Incident Investigation]
    H --> I[Evidence Review]
    I --> J[Analyst Disposition]
    J --> K[Incident History]
    K --> L[CSV and JSON Reports]

    M[Raw Email Source] --> N[Phishing Analysis Engine]
    N --> O[Indicator Extraction]
    O --> P[Heuristic Risk Assessment]
    P --> H
```

## Detection Engineering

SentinelSOC implements five deterministic security detection rules.

| Rule ID | Detection | Severity |
|---|---|---|
| AUTH-01 | Five failed authentication attempts within five minutes | High |
| AUTH-02 | Successful authentication following repeated login failures | High |
| END-01 | Suspicious process flagged by an endpoint source | High |
| END-02 | Malware detection reported by an endpoint source | High |
| NET-01 | Blocked outbound connection reported by a firewall | Medium |

Authentication events are correlated using the affected host, source IP address and user identity within a 300-second rolling time window.

Endpoint and firewall rules operate on reported security events rather than independently scanning devices or network traffic.

## MITRE ATT&CK References

| Technique | Description |
|---|---|
| T1110 | Brute Force |
| T1059 | Command and Scripting Interpreter |

Technique references provide investigation context and do not establish confirmed attacker attribution.

## Incident Response Workflow

```mermaid
flowchart LR
    A[Alert Generated] --> B[New]
    B --> C[Investigating]
    C --> D{Analyst Decision}
    D --> E[Escalated]
    D --> F[Closed - Benign]
    D --> G[Closed - Confirmed]
```

Analysts can inspect supporting evidence, document findings, update incident status and preserve investigation history.

## Phishing Email Analysis

The phishing analysis module performs static examination of raw email content.

Supported checks include:

- Sender and Reply-To domain mismatch
- Reported email authentication failures
- Urgency and credential-related language
- Suspicious or unencrypted URLs
- Potentially risky attachment extensions
- Heuristic risk classification

Suspicious links and attachments are never automatically opened or executed.

Risk classifications are heuristic indicators rather than confirmed malicious verdicts.

## Application Security

The application incorporates defensive software engineering practices, including:

- Localhost-only server binding
- Parameterized SQLite queries
- Structured input validation
- Request body size restrictions
- Content Security Policy
- Safe DOM text rendering
- CSV formula-injection mitigation
- Duplicate-event prevention
- Controlled local static asset delivery
- Deterministic database connection management
- No external JavaScript libraries
- No third-party API dependencies

These measures address specific application security risks but do not constitute a comprehensive security audit or production security certification.

## Repository Structure

```text
SentinelSOC/
├── app.py
├── engine.py
├── static/
│   ├── app.js
│   ├── favicon.svg
│   ├── index.html
│   └── style.css
├── data/
│   ├── sample_logs.json
│   └── sample.eml
├── tests/
│   └── test_soc.py
├── .gitignore
└── README.md
```

## Installation and Setup

### Prerequisites

- Python 3.10 or later
- Git
- Modern web browser

No third-party Python packages are required.

### Clone the Repository

```bash
git clone https://github.com/Kaniskaroy/SentinelSOC.git
cd SentinelSOC
```

### Run Automated Tests

```bash
python -m unittest discover -s tests -v
```

### Start the Application

```bash
python app.py
```

Open the following address in your browser:

```text
http://127.0.0.1:8000
```

If port 8000 is unavailable:

```bash
python app.py --port 8001
```

The SQLite database is automatically initialized locally.

## Demonstration Guide

1. Launch the SentinelSOC workstation.
2. Select Load Demo Events.
3. Review the security monitoring metrics.
4. Filter alerts by severity and incident status.
5. Investigate an authentication-related alert.
6. Examine the supporting security evidence.
7. Record investigation notes.
8. Escalate the incident.
9. Analyze the provided synthetic phishing email.
10. Export investigation reports.

## Testing and Validation

The project was tested locally on Windows using Python 3.12.

### Local Test Results

| Metric | Result |
|---|---|
| Automated Tests Passed | 9 |
| Synthetic Security Events | 15 |
| Generated Security Alerts | 5 |
| High-Severity Alerts | 4 |
| Medium-Severity Alerts | 1 |
| Duplicate Ingestion | Verified |
| Incident Persistence | Verified |
| Phishing Analysis | Verified |
| CSV and JSON Export | Verified |

The baseline browser and HTTP smoke tests verified alert investigation, incident escalation, persistent case history, duplicate ingestion and report generation.

These results describe synthetic laboratory scenarios, not production detection accuracy.

## Engineering Challenge

During Windows testing, a SQLite connection lifecycle issue caused database file handles to remain open during temporary database cleanup.

The issue was resolved by implementing deterministic connection closing through a Python context manager, improving database resource management and test reliability.

## Learning Outcomes

This project demonstrates practical understanding of:

- Security Operations Centre workflows
- SIEM fundamentals
- Security log analysis
- Detection engineering
- Authentication threat detection
- Event correlation
- Phishing investigation
- Alert prioritization and triage
- Incident documentation and escalation
- MITRE ATT&CK concepts
- Secure application development
- Automated regression testing

## Future Improvements

- Authorized Windows Event Log integration
- Sysmon telemetry ingestion
- Wazuh and other SIEM integrations
- Expanded detection rules
- IOC enrichment
- MITRE ATT&CK coverage visualization
- Role-based access control
- Analyst authentication
- Advanced security analytics

## Limitations

SentinelSOC is an educational defensive cybersecurity project designed for local laboratory environments.

It uses synthetic or appropriately authorized security telemetry and does not provide production endpoint monitoring, automated threat containment or a complete enterprise SIEM implementation.

Do not expose this unauthenticated laboratory application directly to the public internet or ingest confidential security data.

## Author

**Kaniska Roy**

B.Sc. Cybersecurity Student

- GitHub: https://github.com/Kaniskaroy
- LinkedIn: https://www.linkedin.com/in/kaniska-roy-138710249/
- Email: kaniskaroy333@gmail.com

---

**SentinelSOC — From Security Events to Actionable Incident Insights.**
