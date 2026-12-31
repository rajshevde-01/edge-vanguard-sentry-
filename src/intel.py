import requests

class IntelClient:
    def __init__(self, config):
        self.config = config.get('intel_providers', {}).get('abuseipdb', {})
        self.api_key = self.config.get('api_key')
        self.enabled = self.config.get('enabled', False)

    def check_ip(self, ip: str) -> dict:
        if not self.enabled or not self.api_key or ip == "unknown":
            return {"reputation": "unknown", "score": 0}
        
        # Mocked for production safety, would call real API
        return {"reputation": "suspicious", "score": 75, "provider": "AbuseIPDB"}