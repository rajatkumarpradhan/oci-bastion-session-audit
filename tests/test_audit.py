import json
import unittest

from bastion_audit import audit

GOOD = {
    "client_cidrs": ["10.20.0.0/16"],
    "max_session_ttl_seconds": 3600,
    "allowed_session_types": ["MANAGED_SSH"],
    "sessions": [{"name": "ops-ssh", "session_type": "MANAGED_SSH", "port": 22, "ttl_seconds": 1800}],
}


def good():
    return json.loads(json.dumps(GOOD))


class TestHandle(unittest.TestCase):
    def test_invalid_json(self):
        self.assertEqual(audit.handle("{")["error"], "invalid JSON")

    def test_non_object(self):
        self.assertEqual(audit.handle("[]")["error"], "document must be a JSON object")

    def test_good_passes(self):
        out = audit.handle(json.dumps(GOOD))
        self.assertEqual(out["verdict"], "pass")
        self.assertEqual(out["findings"], [])

    def test_sample_file_passes(self):
        with open("samples/bastion_policy.json", encoding="utf-8") as handle:
            self.assertEqual(audit.handle(handle.read())["verdict"], "pass")


class TestClientCidrs(unittest.TestCase):
    def test_empty(self):
        doc = good()
        doc["client_cidrs"] = []
        self.assertTrue(any("accepts nobody" in f for f in audit.audit_document(doc)))

    def test_internet_is_rejected(self):
        doc = good()
        doc["client_cidrs"] = ["0.0.0.0/0"]
        self.assertTrue(any("whole internet" in f for f in audit.audit_document(doc)))

    def test_malformed(self):
        doc = good()
        doc["client_cidrs"] = ["10.20.0.0"]
        self.assertTrue(any("not a valid IPv4 CIDR" in f for f in audit.audit_document(doc)))

    def test_octet_out_of_range(self):
        self.assertFalse(audit._check_cidr("10.20.300.0/16"))

    def test_prefix_out_of_range(self):
        self.assertFalse(audit._check_cidr("10.20.0.0/33"))

    def test_valid_single_host(self):
        self.assertTrue(audit._check_cidr("192.168.1.7/32"))


class TestTtl(unittest.TestCase):
    def test_zero(self):
        doc = good()
        doc["max_session_ttl_seconds"] = 0
        self.assertTrue(any("greater than zero" in f for f in audit.audit_document(doc)))

    def test_over_ceiling(self):
        doc = good()
        doc["max_session_ttl_seconds"] = 20000
        self.assertTrue(any("exceeds the" in f for f in audit.audit_document(doc)))

    def test_not_an_integer(self):
        doc = good()
        doc["max_session_ttl_seconds"] = "3600"
        self.assertTrue(any("must be an integer" in f for f in audit.audit_document(doc)))

    def test_session_ttl_over_cap(self):
        doc = good()
        doc["sessions"][0]["ttl_seconds"] = 7200
        self.assertTrue(any("ttl_seconds 7200 exceeds" in f for f in audit.audit_document(doc)))


class TestSessions(unittest.TestCase):
    def test_empty_sessions(self):
        doc = good()
        doc["sessions"] = []
        self.assertIn("sessions must be a non-empty list", audit.audit_document(doc))

    def test_unknown_type(self):
        doc = good()
        doc["sessions"][0]["session_type"] = "TELNET"
        self.assertTrue(any("unknown session_type" in f for f in audit.audit_document(doc)))

    def test_type_not_allowed(self):
        doc = good()
        doc["sessions"][0] = {"name": "fwd", "session_type": "PORT_FORWARDING", "port": 5432, "ttl_seconds": 600}
        self.assertTrue(any("not in the allowed session types" in f for f in audit.audit_document(doc)))

    def test_managed_ssh_wrong_port(self):
        doc = good()
        doc["sessions"][0]["port"] = 2222
        self.assertTrue(any("target SSH on 22" in f for f in audit.audit_document(doc)))

    def test_port_forward_rdp(self):
        doc = good()
        doc["allowed_session_types"] = ["PORT_FORWARDING"]
        doc["sessions"][0] = {"name": "rdp", "session_type": "PORT_FORWARDING", "port": 3389, "ttl_seconds": 600}
        self.assertTrue(any("forwards RDP" in f for f in audit.audit_document(doc)))

    def test_bad_port(self):
        doc = good()
        doc["sessions"][0]["port"] = 0
        self.assertTrue(any("port between 1 and 65535" in f for f in audit.audit_document(doc)))

    def test_session_not_object(self):
        doc = good()
        doc["sessions"] = ["ops-ssh"]
        self.assertTrue(any("must be a JSON object" in f for f in audit.audit_document(doc)))


if __name__ == "__main__":
    unittest.main()
