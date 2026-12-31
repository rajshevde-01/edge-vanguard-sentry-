import pytest
from src.core import LogProcessor

def test_credential_detection():
    config = {
        'detection_rules': {
            'sensitive_accounts': ['zyfwp'],
            'suspicious_upload_paths': [],
            'malicious_extensions': []
        }
    }
    processor = LogProcessor(config)
    log_line = "Jan 10 10:00:00 zyxel_fw: login attempt for user 'zyfwp' from 192.168.1.50"
    alert = processor.analyze_line(log_line)
    assert alert is not None
    assert alert.category == "Credential Abuse"
    assert alert.source_ip == "192.168.1.50"

def test_upload_detection():
    config = {
        'detection_rules': {
            'sensitive_accounts': [],
            'suspicious_upload_paths': ['/servicedesk/UploadServlet'],
            'malicious_extensions': ['.jsp']
        }
    }
    processor = LogProcessor(config)
    log_line = '1.2.3.4 - - [10/Jan/2024] "POST /servicedesk/UploadServlet?filename=shell.jsp HTTP/1.1" 200'
    alert = processor.analyze_line(log_line)
    assert alert is not None
    assert "Malicious Upload" in alert.category
    assert alert.source_ip == "1.2.3.4"