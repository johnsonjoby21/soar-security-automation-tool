# Automated SOAR Tool (Security Orchestration, Automation and Response)

A modular Python tool that parses security logs, detects suspicious activity, enriches it with threat intelligence and triggers an automated (simulated) response.

Built as part of the **TCS iON Industry Project (Cybersecurity Virtual Internship)** with Yenepoya University, December 2025 to January 2026.

## What it does

1. **Ingestion:** reads SSH `auth.log` and web `access.log` files.
2. **Parsing:** extracts the source IP and event type with regular expressions.
3. **Detection:** counts events per IP and flags any IP that reaches the configured threshold.
4. **Enrichment:** looks up flagged IPs in a threat intelligence source (simulated list, with a placeholder for a real API such as AbuseIPDB).
5. **Response:** if the risk score is above 50, it blocks the IP (simulated firewall action).
6. **Reporting:** writes a JSON summary of events and actions.

## Project structure

```
.
├── main.py                  # Orchestrates the full workflow
├── config/settings.json     # Log paths, threshold, threat intel mode, output path
├── modules/
│   ├── log_parser.py        # LogParser base class, AuthLogParser, WebLogParser
│   ├── threat_intel.py      # Threat intelligence lookup (simulated or API placeholder)
│   ├── responder.py         # Block IP and disable user actions (simulated)
│   └── reporter.py          # JSON report writer
├── sample_logs/             # Sample SSH and web logs used for the demo
├── output/                  # Generated report.json goes here
└── docs/Industry_Project_Report.pdf   # Full project report
```

## How to run

Requires Python 3.

```bash
git clone https://github.com/johnsonjoby21/soar-security-automation-tool.git
cd soar-security-automation-tool
pip install -r requirements.txt
python main.py
```

## Example output

```
--- Step 2: Anomaly Detection ---
[ALERT] High volume of events from 203.0.113.10 (Count: 9)
--- Step 3: TI Enrichment ---
Checking 203.0.113.10... Risk Score: 100 (Botnet/BruteForce)
--- Step 4: Automated Response ---
[>>> ACTION REQUIRED <<<] BLOCK IP: 203.0.113.10 | Reason: High Risk TI Score: 100 - Botnet/BruteForce
[REPORT] Report generated at output/report.json
```

## Configuration

Edit `config/settings.json`:

| Setting | Meaning |
|---|---|
| `log_paths.auth` / `log_paths.web` | Paths to the log files |
| `thresholds.failed_logins` | Events from one IP needed to flag it |
| `threat_intel.mode` | `simulated` (default) or `api` (placeholder) |
| `threat_intel.api_key` | Leave empty. Never commit real keys |
| `output_path` | Where the JSON report is saved |

## Limitations

- Threat intelligence and response actions are **simulated**. Nothing is actually blocked on a firewall.
- Only SSH and web (404 scan) logs are supported.
- Event timestamps use the run time, not the log timestamp.

## Future improvements

- Support Windows Event Logs
- Real firewall integration (iptables or Windows Firewall)
- Real threat intelligence API (AbuseIPDB or VirusTotal)
- Flask or Django dashboard, SQLite or PostgreSQL storage
- Scikit-learn anomaly detection to replace fixed thresholds
- Email alerting

## Tech stack

Python 3, `re`, `json`, `requests`, VS Code

## Author

Johnson Joby, [LinkedIn](https://linkedin.com/in/johnsonjoby), [Portfolio](https://johnsonjoby21.github.io/)
