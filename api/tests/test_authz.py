import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.domain.authz import validate_approvals, validate_bearer, validate_export_limit, validate_forensics_headers


class AuthzTests(unittest.TestCase):
    def test_bearer_required_and_valid(self):
        self.assertEqual(validate_bearer({}, "secret").http_status, 401)
        self.assertEqual(validate_bearer({"Authorization": "Bearer wrong"}, "secret").http_status, 403)
        self.assertTrue(validate_bearer({"Authorization": "Bearer secret"}, "secret").ok)

    def test_forensics_headers_validation(self):
        base = {"X-HK-Role": "investigator", "X-HK-Case-ID": "CASE-1", "X-HK-Reason": "x" * 20}
        self.assertTrue(validate_forensics_headers(base).ok)
        bad_role = dict(base); bad_role["X-HK-Role"] = "viewer"
        bad_case = dict(base); bad_case["X-HK-Case-ID"] = " "
        short_reason = dict(base); short_reason["X-HK-Reason"] = "x" * 19
        long_reason = dict(base); long_reason["X-HK-Reason"] = "x" * 301
        self.assertEqual(validate_forensics_headers(bad_role).reason, "role")
        self.assertEqual(validate_forensics_headers(bad_case).reason, "case")
        self.assertEqual(validate_forensics_headers(short_reason).reason, "reason")
        self.assertEqual(validate_forensics_headers(long_reason).reason, "reason")

    def test_double_approval_required(self):
        self.assertEqual(validate_approvals({"X-HK-Approval-A": "A"}, "A", "B").reason, "approval")
        self.assertFalse(validate_approvals({"X-HK-Approval-A": "A", "X-HK-Approval-B": "B"}, "A", "X").ok)
        self.assertTrue(validate_approvals({"X-HK-Approval-A": "A", "X-HK-Approval-B": "B"}, "A", "B").ok)

    def test_export_limits(self):
        self.assertTrue(validate_export_limit(limit=100, offset=0).ok)
        self.assertEqual(validate_export_limit(limit=101, offset=0).http_status, 429)
        self.assertEqual(validate_export_limit(limit=10, offset=-1).http_status, 403)


if __name__ == "__main__":
    unittest.main()
