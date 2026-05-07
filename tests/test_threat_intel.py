#!/usr/bin/env python3

import os
import tempfile
import unittest

from core.api_keys import APIKeyManager
from modules.threat_intel import ProviderResult, ThreatIntelEnricher


class APIKeyManagerTests(unittest.TestCase):
    def test_reads_supported_backup_key_names_without_printing_values(self):
        with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8") as handle:
            handle.write("otx-api key= otx-secret-value\n")
            handle.write("shodankey: shodan-secret-value\n")
            handle.write("virustotal-- vt-secret-value Request rate 4/min\n")
            path = handle.name

        try:
            manager = APIKeyManager(secret_paths=[path])
            self.assertEqual(manager.get("ALIENVAULT_OTX_API_KEY"), "otx-secret-value")
            self.assertEqual(manager.get("SHODAN_API_KEY"), "shodan-secret-value")
            self.assertEqual(manager.get("VIRUSTOTAL_API_KEY"), "vt-secret-value")
            status = manager.redacted_status()
            self.assertTrue(status["SHODAN_API_KEY"]["configured"])
            self.assertNotIn("shodan-secret-value", str(status))
        finally:
            os.unlink(path)


class ThreatIntelScoringTests(unittest.TestCase):
    def test_scores_multiple_passive_provider_signals(self):
        enricher = ThreatIntelEnricher(APIKeyManager(secret_paths=[]))
        result = type("Result", (), {})()
        result.providers = {
            "shodan": ProviderResult("shodan", True, True, summary={"vuln_count": 2, "ports": [22, 80, 443]}),
            "alienvault_otx": ProviderResult("alienvault_otx", True, True, summary={"pulse_count": 3, "tags": ["botnet"]}),
            "virustotal": ProviderResult("virustotal", True, True, summary={"malicious": 1, "suspicious": 1}),
            "github": ProviderResult("github", True, True, summary={"code_hits": 4}),
        }
        result.tags = []
        result.risk_score = 0
        result.recommendations = []

        enricher._score(result)

        self.assertGreaterEqual(result.risk_score, 40)
        self.assertIn("known-exposed-vulnerabilities", result.tags)
        self.assertIn("otx-pulse-match", result.tags)
        self.assertIn("vt-detections", result.tags)
        self.assertIn("github-code-reference", result.tags)


if __name__ == "__main__":
    unittest.main()
