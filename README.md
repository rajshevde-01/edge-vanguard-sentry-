# Edge Vanguard Sentry

## Overview
Edge Vanguard Sentry (EVS) is a high-fidelity monitoring and forensic triage tool focused on edge appliance security. It specifically targets patterns associated with hard-coded credential abuse (e.g., CVE-2020-29583) and malicious file uploads (e.g., CVE-2019-8394, CVE-2020-10189).

## Features
- **Credential Anomaly Detection**: Monitors for logins using known hard-coded or sensitive accounts from non-whitelisted IP ranges.
- **Upload Forensic Sifter**: Analyzes web logs for POST requests to sensitive upload endpoints with suspicious file extensions (.jsp, .war, .sh).
- **Threat Intel Integration**: Automatically enriches source IPs using reputation services.
- **Multi-Vendor Support**: Pluggable parsers for Zyxel, Zoho ManageEngine, and generic Syslog.

## Setup
1. Install dependencies: `pip install -r requirements.txt`
2. Configure `config.yaml` with your appliance IP ranges and threat intel API keys.
3. Run the monitor: `python src/cli.py --config config.yaml --logs /var/log/syslog`

## CLI Usage
```bash
python src/cli.py --mode monitor --source syslog --input /path/to/logs
```