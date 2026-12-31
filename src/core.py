import re
import logging
from pydantic import BaseModel
from typing import List, Optional

class Alert(BaseModel):
    timestamp: str
    source_ip: str
    category: str
    severity: str
    message: str
    metadata: dict

class LogProcessor:
    def __init__(self, config):
        self.config = config
        self.rules = config.get('detection_rules', {})

    def analyze_line(self, line: str) -> Optional[Alert]:
        # Detect Hardcoded/Sensitive Credential Abuse (CVE-2020-29583 pattern)
        for account in self.rules.get('sensitive_accounts', []):
            if f"login" in line.lower() and account in line:
                ip_match = re.search(r'(\d{1,3}\.){3}\d{1,3}', line)
                return Alert(
                    timestamp="N/A",
                    source_ip=ip_match.group(0) if ip_match else "unknown",
                    category="Credential Abuse",
                    severity="CRITICAL",
                    message=f"Sensitive account '{account}' login attempt detected.",
                    metadata={"account": account, "raw": line.strip()}
                )

        # Detect Unauthorized File Uploads (CVE-2019-8394 pattern)
        for path in self.rules.get('suspicious_upload_paths', []):
            if path in line and "POST" in line:
                ext_match = any(ext in line for ext in self.rules.get('malicious_extensions', []))
                if ext_match:
                    ip_match = re.search(r'(\d{1,3}\.){3}\d{1,3}', line)
                    return Alert(
                        timestamp="N/A",
                        source_ip=ip_match.group(0) if ip_match else "unknown",
                        category="Malicious Upload",
                        severity="HIGH",
                        message=f"Suspicious file upload attempt to {path}.",
                        metadata={"path": path, "raw": line.strip()}
                    )
        return None