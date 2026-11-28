import unittest
from http_headers_audit import audit_headers, SECURITY_HEADERS

class TestHeaderAudit(unittest.TestCase):
    def test_all_headers_present(self):
        # Test when all recommended security headers are present
        mock_headers = {
            'Strict-Transport-Security': 'max-age=31536000',
            'Content-Security-Policy': "default-src 'self'",
            'X-Frame-Options': 'DENY',
            'X-Content-Type-Options': 'nosniff'
        }
        result = audit_headers(mock_headers)
        self.assertEqual(result['score'], 100)
        for check in result['checks']:
            self.assertEqual(check['status'], 'PASS')

    def test_missing_headers(self):
        # Test when security headers are missing
        mock_headers = {
            'X-Frame-Options': 'DENY'
        }
        result = audit_headers(mock_headers)
        self.assertEqual(result['score'], 25)
        failed_checks = [c for c in result['checks'] if c['status'] == 'FAIL']
        self.assertEqual(len(failed_checks), 3)

if __name__ == '__main__':
    unittest.main()
