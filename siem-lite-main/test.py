"""
SIEM-Lite | Functional & Integration Test Suite
Validates log parsing, all five MITRE ATT&CK detection rules,
VirusTotal enrichment handling, SQLite persistence, feedback multipliers,
attack-chain correlation, and Flask dashboard endpoints.
"""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.parser.log_parser import parse_auth_log, parse_firewall_log, load_all_logs
from src.detector.detection_engine import DetectionEngine
from src.enrichment.vt_enrichment import get_ip_report
from src.storage.db import SIEMDatabase
import app as flask_app


class TestLogParser(unittest.TestCase):
    def test_auth_log_parsing(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as tmp:
            tmp.write(
                "Dec 03 10:15:00 host sshd[101]: Failed password for invalid user admin from 192.168.1.15 port 5000 ssh2\n"
                "Dec 03 10:16:00 host sshd[102]: Accepted password for ubuntu from 192.168.1.50 port 5001 ssh2\n"
                "Dec 03 10:17:00 host sudo[103]:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/apt update\n"
            )
            path = tmp.name

        try:
            df = parse_auth_log(path)
            self.assertEqual(len(df), 3)
            self.assertEqual(list(df["event_type"]), ["AUTH_FAILED", "AUTH_SUCCESS", "SUDO_EXEC"])
            self.assertEqual(df.iloc[0]["source_ip"], "192.168.1.15")
            self.assertEqual(df.iloc[0]["user"], "admin")
            self.assertIn("Failed SSH login", df.iloc[0]["details"])
        finally:
            Path(path).unlink(missing_ok=True)

    def test_firewall_log_parsing(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as tmp:
            tmp.write(
                "Dec 03 08:10:00 host kernel: [123.4] [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.42 DST=10.0.2.15 LEN=44 PROTO=TCP SPT=54001 DPT=22 WINDOW=1024\n"
            )
            path = tmp.name

        try:
            df = parse_firewall_log(path)
            self.assertEqual(len(df), 1)
            self.assertEqual(df.iloc[0]["event_type"], "FW_BLOCK")
            self.assertEqual(df.iloc[0]["source_ip"], "203.0.113.42")
            self.assertEqual(df.iloc[0]["dst_port"], 22)
            self.assertEqual(df.iloc[0]["protocol"], "TCP")
        finally:
            Path(path).unlink(missing_ok=True)


class TestDetectionEngine(unittest.TestCase):
    def setUp(self):
        sample_dir = Path(__file__).parent / "logs" / "samples"
        self.logs = load_all_logs(str(sample_dir))
        self.engine = DetectionEngine()
        self.alerts = self.engine.run(self.logs)

    def test_ssh_brute_force_rule(self):
        bf = [a for a in self.alerts if a.alert_type == "BRUTE_FORCE"]
        self.assertGreaterEqual(len(bf), 1)
        self.assertTrue(all(a.severity == "HIGH" and a.mitre_id == "T1110" for a in bf))

    def test_port_scan_rule(self):
        ps = [a for a in self.alerts if a.alert_type == "PORT_SCAN"]
        self.assertGreaterEqual(len(ps), 1)
        self.assertEqual(ps[0].severity, "MEDIUM")
        self.assertEqual(ps[0].mitre_id, "T1046")

    def test_privilege_escalation_rule(self):
        pe = [a for a in self.alerts if a.alert_type == "PRIVILEGE_ESCALATION"]
        self.assertGreaterEqual(len(pe), 1)
        self.assertEqual(pe[0].severity, "CRITICAL")
        self.assertEqual(pe[0].mitre_id, "T1548")

    def test_credential_access_rule(self):
        cd = [a for a in self.alerts if a.alert_type == "CREDENTIAL_DUMP"]
        self.assertGreaterEqual(len(cd), 1)
        self.assertEqual(cd[0].severity, "CRITICAL")
        self.assertEqual(cd[0].mitre_id, "T1003")

    def test_off_hours_login_rule(self):
        sl = [a for a in self.alerts if a.alert_type == "SUSPICIOUS_LOGIN"]
        self.assertGreaterEqual(len(sl), 1)
        self.assertEqual(sl[0].severity, "MEDIUM")
        self.assertEqual(sl[0].mitre_id, "T1078")

    def test_attack_chain_correlation(self):
        chains = self.engine.correlate_attack_chains(window_minutes=120)
        self.assertGreaterEqual(len(chains), 1)
        self.assertEqual(chains[0]["source_ip"], "203.0.113.42")
        self.assertIn("PORT_SCAN", chains[0]["narrative"])
        self.assertIn("BRUTE_FORCE", chains[0]["narrative"])


class TestEnrichmentAndStorage(unittest.TestCase):
    def test_ip_enrichment_private_and_mocked(self):
        priv = get_ip_report("192.168.1.15", api_key="dummy")
        self.assertEqual(priv.verdict, "PRIVATE")

        with patch("src.enrichment.vt_enrichment.requests.get") as mock_get:
            mock_get.return_value.status_code = 200
            mock_get.return_value.json.return_value = {
                "data": {
                    "attributes": {
                        "country": "DE",
                        "asn": 60729,
                        "as_owner": "Test Org",
                        "reputation": -16,
                        "last_analysis_stats": {
                            "malicious": 11,
                            "suspicious": 2,
                            "harmless": 50,
                            "undetected": 10,
                        },
                    }
                }
            }
            rep = get_ip_report("185.220.101.5", api_key="test-key")
            self.assertEqual(rep.verdict, "MALICIOUS")
            self.assertEqual(rep.malicious, 11)
            self.assertEqual(rep.country, "DE")

    def test_sqlite_feedback_and_baselines(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db = SIEMDatabase(str(Path(tmpdir) / "test_siem.db"))
            logs = load_all_logs(str(Path(__file__).parent / "logs" / "samples"))
            alerts = DetectionEngine().run(logs)

            persisted = db.sync_alerts([a.to_dict() for a in alerts])
            self.assertEqual(len(persisted), len(alerts))

            baselines = db.update_user_baselines(logs["auth"])
            self.assertTrue(any(b["username"] == "ubuntu" for b in baselines))

            target = next(a for a in persisted if a["source_ip"] == "192.168.1.15")
            tp = db.record_feedback(target["id"], "TRUE_POSITIVE")
            self.assertEqual(tp["risk_multiplier"], 1.25)
            self.assertGreater(tp["risk_score"], target["base_score"])

            blk = db.record_response(target["id"], "BLOCKED")
            self.assertEqual(blk["response_status"], "BLOCKED")


class TestFlaskDashboard(unittest.TestCase):
    def test_dashboard_and_api_routes(self):
        client = flask_app.app.test_client()
        resp = client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"SIEM-LITE", resp.data)

        api_resp = client.get("/api/alerts")
        self.assertEqual(api_resp.status_code, 200)
        payload = api_resp.get_json()
        self.assertEqual(payload["stats"]["total_alerts"], 8)
        self.assertGreaterEqual(len(payload["attack_chains"]), 1)
        self.assertGreaterEqual(len(payload["baselines"]), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
