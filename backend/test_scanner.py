"""
Unit Tests - Security Scanner
==============================

Yeh file security scanner ke liye unit tests contain karti hai.
Tests verify karte hain ki scanner sahi se kaam karta hai.

Test Cases:
1. Hardcoded passwords detect ho rahe hain
2. SQL injection patterns detect ho rahe hain
3. Safe code pe koi findings nahi aani chahiye
4. Duplicate findings filter ho rahe hain
5. Empty code handle ho rahi hai
6. Risk score sahi calculate ho raha hai
7. Flask API endpoints kaam kar rahe hain

Kaise chalayein:
    cd backend/
    python -m pytest tests/test_scanner.py -v

Ya directly:
    python tests/test_scanner.py
"""

import sys
import os
import json
import unittest

# Backend folder ko path mein add karo taaki imports kaam karein
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from security_scanner import (
    scan_code,
    scan_code_full,
    get_scan_summary,
    get_risk_score,
    is_duplicate,
    format_rule_name,
    RULES
)


class TestSecurityScanner(unittest.TestCase):
    """
    Security Scanner ke liye main test class.

    Har test method ek specific vulnerability ya feature test karta hai.
    unittest.TestCase se inherit karta hai jo built-in Python test framework hai.
    """

    # -----------------------------------------------------------------------
    # TEST: Hardcoded Password Detection
    # -----------------------------------------------------------------------

    def test_hardcoded_password_detection(self):
        """
        Test: Hardcoded password detect hona chahiye.

        Agar code mein 'password = "abc123"' hai toh
        scanner ko High severity finding deni chahiye.
        """
        code = 'password = "admin123"'
        findings = scan_code(code)

        # Kam se kam 1 finding honi chahiye
        self.assertGreater(len(findings), 0, "Should detect hardcoded password")

        # Finding ka type "Hardcoded Password" hona chahiye
        issues = [f["issue"] for f in findings]
        self.assertIn("Hardcoded Password", issues)

        # Severity High honi chahiye
        password_finding = [f for f in findings if f["issue"] == "Hardcoded Password"][0]
        self.assertEqual(password_finding["severity"], "High")

    def test_hardcoded_password_with_pass_keyword(self):
        """Test: 'pass = secret' bhi detect hona chahiye"""
        code = 'pass = "mySecretPassword"'
        findings = scan_code(code)
        issues = [f["issue"] for f in findings]
        self.assertIn("Hardcoded Password", issues)

    def test_hardcoded_password_with_secret_keyword(self):
        """Test: 'secret = "xyz"' bhi detect hona chahiye"""
        code = 'secret = "topsecret"'
        findings = scan_code(code)
        issues = [f["issue"] for f in findings]
        self.assertIn("Hardcoded Password", issues)

    # -----------------------------------------------------------------------
    # TEST: API Key Detection
    # -----------------------------------------------------------------------

    def test_api_key_detection(self):
        """Test: Hardcoded API key detect hona chahiye"""
        code = 'api_key = "sk-1234567890abcdefghij"'
        findings = scan_code(code)
        issues = [f["issue"] for f in findings]
        self.assertIn("Hardcoded Api Key", issues)

    # -----------------------------------------------------------------------
    # TEST: AWS Key Detection
    # -----------------------------------------------------------------------

    def test_aws_key_detection(self):
        """Test: AWS Access Key detect hona chahiye"""
        code = 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"'
        findings = scan_code(code)
        issues = [f["issue"] for f in findings]
        self.assertIn("Aws Access Key", issues)

        # AWS key Critical severity honi chahiye
        aws_finding = [f for f in findings if f["issue"] == "Aws Access Key"][0]
        self.assertEqual(aws_finding["severity"], "Critical")

    # -----------------------------------------------------------------------
    # TEST: SQL Injection Detection
    # -----------------------------------------------------------------------

    def test_sql_injection_detection(self):
        """Test: SQL injection pattern detect hona chahiye"""
        code = 'cursor.execute("SELECT * FROM users WHERE id = " + user_id)'
        findings = scan_code(code)
        issues = [f["issue"] for f in findings]
        self.assertIn("Sql Injection", issues)

    def test_sql_injection_concat(self):
        """Test: SQL concatenation pattern detect hona chahiye"""
        code = '"SELECT * FROM users WHERE name = " + username'
        findings = scan_code(code)
        issues = [f["issue"] for f in findings]
        self.assertIn("Sql Injection Concat", issues)
    # -----------------------------------------------------------------------
    # TEST: Command Injection Detection
    # -----------------------------------------------------------------------

    def test_os_system_detection(self):
        """Test: os.system() detect hona chahiye"""
        code = 'os.system("echo " + user_input)'
        findings = scan_code(code)
        issues = [f["issue"] for f in findings]
        self.assertIn("Os System Usage", issues)

    def test_subprocess_shell_true_detection(self):
        """Test: subprocess with shell=True detect hona chahiye"""
        code = 'subprocess.call("ls " + path, shell=True)'
        findings = scan_code(code)
        issues = [f["issue"] for f in findings]
        self.assertIn("subprocess With shell=True detected - potential command injection.", 
                       [f["message"] for f in findings])

    # -----------------------------------------------------------------------
    # TEST: eval() and exec() Detection
    # -----------------------------------------------------------------------

    def test_eval_detection(self):
        """Test: eval() detect hona chahiye"""
        code = 'result = eval(user_input)'
        findings = scan_code(code)
        issues = [f["issue"] for f in findings]
        self.assertIn("Eval Usage", issues)

        # eval Critical severity hona chahiye
        eval_finding = [f for f in findings if f["issue"] == "Eval Usage"][0]
        self.assertEqual(eval_finding["severity"], "Critical")

    def test_exec_detection(self):
        """Test: exec() detect hona chahiye"""
        code = 'exec("print(\'hello\')")'
        

        findings = scan_code(code)
        issues= [f["issue"] for f in findings]
        self.assertIn("Exec Usage", issues)

    # -----------------------------------------------------------------------
    # TEST: Deserialization Detection
    # -----------------------------------------------------------------------

    def test_pickle_loads_detection(self):
        """Test: pickle.loads() detect hona chahiye"""
        code = 'data = pickle.loads(user_data)'
        findings = scan_code(code)
        issues = [f["issue"] for f in findings]
        self.assertIn("Pickle Loads", issues)

    def test_yaml_load_detection(self):
        """Test: yaml.load() detect hona chahiye"""
        code = 'config = yaml.load(data)'
        findings = scan_code(code)
        issues = [f["issue"] for f in findings]
        self.assertIn("Yaml Load", issues)

    # -----------------------------------------------------------------------
    # TEST: Weak Cryptography Detection
    # -----------------------------------------------------------------------

    def test_md5_detection(self):
        """Test: MD5 usage detect hona chahiye"""
        code = 'hashed = hashlib.md5(password.encode())'
        findings = scan_code(code)
        issues = [f["issue"] for f in findings]
        self.assertIn("Weak Crypto Md5", issues)

    def test_sha1_detection(self):
        """Test: SHA1 usage detect hona chahiye"""
        code = 'hashed = hashlib.sha1(data.encode())'
        findings = scan_code(code)
        issues = [f["issue"] for f in findings]
        self.assertIn("Weak Crypto Sha1", issues)

    def test_insecure_random_detection(self):
        """Test: random.randint() detect hona chahiye"""
        code = 'token = random.randint(100000, 999999)'
        findings = scan_code(code)
        issues = [f["issue"] for f in findings]
        self.assertIn("Insecure Random", issues)

    # -----------------------------------------------------------------------
    # TEST: Configuration Issues
    # -----------------------------------------------------------------------

    def test_debug_mode_detection(self):
        """Test: DEBUG = True detect hona chahiye"""
        code = 'DEBUG = True'
        findings = scan_code(code)
        issues = [f["issue"] for f in findings]
        self.assertIn("Debug Mode", issues)

    def test_debug_mode_in_run(self):
        """Test: app.run(debug=True) detect hona chahiye"""
        code = "app.run(debug=True)"
        findings = scan_code(code)
        issues = [f["issue"] for f in findings]
        self.assertIn("Debug Mode", issues)

    # -----------------------------------------------------------------------
    # TEST: TODO Comments with Passwords
    # -----------------------------------------------------------------------

    def test_todo_password_comment(self):
        """Test: TODO comment with password detect hona chahiye"""
        code = '# TODO: password is admin123'
        findings = scan_code(code)
        issues = [f["issue"] for f in findings]
        self.assertIn("Todo Password Comment", issues)

    # -----------------------------------------------------------------------
    # TEST: Safe Code Should Have No Findings
    # -----------------------------------------------------------------------

    def test_safe_code_no_findings(self):
        """
        Test: Securely written code pe findings nahi aani chahiye.

        Agar safe code bhi vulnerabilities dikhata hai toh
        scanner false positive de raha hai.
        """
        safe_code = '''
import os
import json
import secrets

def safe_function():
    password = os.environ.get("DB_PASSWORD")
    data = json.loads('{"key": "value"}')
    token = secrets.token_hex(32)
    return password, data, token
'''
        findings = scan_code(safe_code)

        # Safe code pe High ya Critical findings nahi hone chahiye
        high_findings = [f for f in findings if f["severity"] in ("High", "Critical")]
        self.assertEqual(len(high_findings), 0,
                         f"Safe code should not have High/Critical findings. Got: {high_findings}")

    # -----------------------------------------------------------------------
    # TEST: Empty and Edge Cases
    # -----------------------------------------------------------------------

    def test_empty_code(self):
        """Test: Empty code handle honi chahiye"""
        findings = scan_code("")
        self.assertEqual(len(findings), 0)

    def test_whitespace_only_code(self):
        """Test: Sirf whitespace wali code handle honi chahiye"""
        findings = scan_code("   \n   \n   ")
        self.assertEqual(len(findings), 0)

    def test_single_line_code(self):
        """Test: Single line code scan honi chahiye"""
        code = 'x = 42'
        findings = scan_code(code)
        self.assertEqual(len(findings), 0)

    # -----------------------------------------------------------------------
    # TEST: Duplicate Filtering
    # -----------------------------------------------------------------------

    def test_no_duplicate_findings(self):
        """Test: Same line pe same vulnerability ek hi baar aani chahiye"""
        code = 'password = "admin123"\nsecret = "topsecret"'
        findings = scan_code(code)

        # Check: same type + same line = only one finding
        seen = set()
        for f in findings:
            key = (f["issue"], f["line"])
            self.assertNotIn(key, seen, f"Duplicate finding: {key}")
            seen.add(key)

    # -----------------------------------------------------------------------
    # TEST: Output Format
    # -----------------------------------------------------------------------

    def test_output_format(self):
        """Test: Output ka format sahi hona chahiye"""
        code = 'password = "admin123"'
        findings = scan_code(code)

        for finding in findings:
            # Har finding mein yeh fields honi chahiye
            self.assertIn("issue", finding)
            self.assertIn("severity", finding)
            self.assertIn("line", finding)
            self.assertIn("message", finding)
            self.assertIn("recommendation", finding)

            # Severity valid honi chahiye
            self.assertIn(finding["severity"], ["Critical", "High", "Medium", "Low"])

            # Line number positive integer hona chahiye
            self.assertIsInstance(finding["line"], int)
            self.assertGreater(finding["line"], 0)

    def test_findings_sorted_by_severity(self):
        """Test: Findings severity ke hisaab se sorted honi chahiye"""
        # Code with multiple vulnerabilities of different severities
        code = '''
password = "admin123"
DEBUG = True
eval(user_input)
'''
        findings = scan_code(code)

        severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
        severities = [severity_order[f["severity"]] for f in findings]

        # Check if sorted (non-decreasing)
        for i in range(len(severities) - 1):
            self.assertLessEqual(severities[i], severities[i + 1],
                                 "Findings should be sorted by severity")

    # -----------------------------------------------------------------------
    # TEST: Line Numbers
    # -----------------------------------------------------------------------

    def test_correct_line_numbers(self):
        """Test: Line numbers sahi hone chahiye"""
        code = '''line 1: x = 1
line 2: password = "secret"
line 3: y = 2
'''
        findings = scan_code(code)

        # Password finding line 2 pe honi chahiye
        password_findings = [f for f in findings if "Password" in f["issue"]]
        for f in password_findings:
            self.assertEqual(f["line"], 2)


class TestScanCodeFull(unittest.TestCase):
    """scan_code_full() function ke liye tests"""

    def test_returns_all_components(self):
        """Test: scan_code_full sab components return kare"""
        code = 'password = "admin123"'
        result = scan_code_full(code)

        self.assertIn("findings", result)
        self.assertIn("summary", result)
        self.assertIn("risk_score", result)

    def test_summary_structure(self):
        """Test: summary ka structure sahi hai"""
        code = 'password = "admin123"'
        result = scan_code_full(code)
        summary = result["summary"]

        self.assertIn("total_findings", summary)
        self.assertIn("severity_counts", summary)
        self.assertIn("top_issues", summary)

    def test_risk_score_structure(self):
        """Test: risk_score ka structure sahi hai"""
        code = 'password = "admin123"'
        result = scan_code_full(code)
        risk_score = result["risk_score"]

        self.assertIn("score", risk_score)
        self.assertIn("risk_level", risk_score)
        self.assertIsInstance(risk_score["score"], int)


class TestHelperFunctions(unittest.TestCase):
    """Helper functions ke liye tests"""

    def test_format_rule_name(self):
        """Test: rule name formatting sahi hai"""
        self.assertEqual(format_rule_name("hardcoded_password"), "Hardcoded Password")
        self.assertEqual(format_rule_name("sql_injection"), "Sql Injection")
        self.assertEqual(format_rule_name("eval_usage"), "Eval Usage")

    def test_is_duplicate(self):
        """Test: duplicate detection sahi kaam karta hai"""
        findings = [
            {"issue": "Hardcoded Password", "line": 5}
        ]
        new_finding = {"issue": "Hardcoded Password", "line": 5}
        self.assertTrue(is_duplicate(findings, new_finding))

        new_finding2 = {"issue": "Hardcoded Password", "line": 10}
        self.assertFalse(is_duplicate(findings, new_finding2))

    def test_get_risk_score(self):
        """Test: risk score calculation sahi hai"""
        # Empty findings = 0 score
        score = get_risk_score([])
        self.assertEqual(score["score"], 0)
        self.assertEqual(score["risk_level"], "No Risk")

    def test_get_risk_score_with_findings(self):
        """Test: risk score with findings"""
        findings = [
            {"issue": "Test", "severity": "Critical", "line": 1,
             "message": "test", "recommendation": "test"},
            {"issue": "Test", "severity": "High", "line": 2,
             "message": "test", "recommendation": "test"}
        ]
        score = get_risk_score(findings)
        # Critical=10 + High=7 = 17
        self.assertEqual(score["score"], 17)
        self.assertEqual(score["risk_level"], "Medium Risk")

    def test_get_scan_summary(self):
        """Test: summary sahi generate ho raha hai"""
        findings = [
            {"issue": "Hardcoded Password", "severity": "High", "line": 1,
             "message": "test", "recommendation": "test"},
            {"issue": "SQL Injection", "severity": "Critical", "line": 2,
             "message": "test", "recommendation": "test"},
        ]
        summary = get_scan_summary(findings)
        self.assertEqual(summary["total_findings"], 2)
        self.assertEqual(summary["severity_counts"]["High"], 1)
        self.assertEqual(summary["severity_counts"]["Critical"], 1)


class TestRules(unittest.TestCase):
    """Rules dictionary ke liye tests"""

    def test_rules_not_empty(self):
        """Test: RULES dictionary empty nahi hai"""
        self.assertGreater(len(RULES), 0)

    def test_all_rules_have_required_fields(self):
        """Test: Har rule mein required fields hain"""
        required_fields = ["pattern", "severity", "message", "recommendation"]

        for rule_name, rule_config in RULES.items():
            for field in required_fields:
                self.assertIn(
                    field, rule_config,
                    f"Rule '{rule_name}' missing field: {field}"
                )

    def test_all_rules_have_valid_severity(self):
        """Test: Har rule ki severity valid hai"""
        valid_severities = ["Critical", "High", "Medium", "Low"]

        for rule_name, rule_config in RULES.items():
            self.assertIn(
                rule_config["severity"], valid_severities,
                f"Rule '{rule_name}' has invalid severity: {rule_config['severity']}"
            )

    def test_all_rules_have_compiled_pattern(self):
        """Test: Har rule ka pattern compiled regex hai"""
        for rule_name, rule_config in RULES.items():
            self.assertTrue(
                hasattr(rule_config["pattern"], "search"),
                f"Rule '{rule_name}' pattern is not a compiled regex"
            )


class TestFlaskAPI(unittest.TestCase):
    """Flask API endpoints ke liye tests"""

    def setUp(self):
        """Test client setup karo"""
        # Import app here to avoid circular imports
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from app import app
        app.config['TESTING'] = True
        self.client = app.test_client()

    def test_health_endpoint(self):
        """Test: /api/health endpoint kaam karta hai"""
        response = self.client.get('/api/health')
        self.assertEqual(response.status_code, 200)

        data = json.loads(response.data)
        self.assertEqual(data["status"], "ok")

    def test_scan_endpoint_with_valid_code(self):
        """Test: /api/scan endpoint valid code ke saath kaam karta hai"""
        response = self.client.post(
            '/api/scan',
            data=json.dumps({"code": 'password = "admin123"'}),
            content_type='application/json'
        )
        self.assertEqual(response.status_code, 200)

        data = json.loads(response.data)
        self.assertTrue(data["success"])
        self.assertGreater(len(data["findings"]), 0)

    def test_scan_endpoint_with_empty_code(self):
        """Test: /api/scan empty code handle karta hai"""
        response = self.client.post(
            '/api/scan',
            data=json.dumps({"code": ""}),
            content_type='application/json'
        )
        self.assertEqual(response.status_code, 400)

    def test_scan_endpoint_without_json(self):
        """Test: /api/scan non-JSON request handle karta hai"""
        response = self.client.post(
            '/api/scan',
            data="not json",
            content_type='text/plain'
        )
        self.assertEqual(response.status_code, 400)

    def test_scan_endpoint_without_code_field(self):
        """Test: /api/scan bina code field ke handle karta hai"""
        response = self.client.post(
            '/api/scan',
            data=json.dumps({"not_code": "something"}),
            content_type='application/json'
        )
        self.assertEqual(response.status_code, 400)

    def test_rules_endpoint(self):
        """Test: /api/rules endpoint kaam karta hai"""
        response = self.client.get('/api/rules')
        self.assertEqual(response.status_code, 200)

        data = json.loads(response.data)
        self.assertTrue(data["success"])
        self.assertGreater(data["total_rules"], 0)

    def test_404_handler(self):
        """Test: Unknown endpoint 404 return karta hai"""
        response = self.client.get('/api/nonexistent')
        self.assertEqual(response.status_code, 404)


# ============================================================================
# TEST RUNNER
# ============================================================================

if __name__ == "__main__":
    print("=" * 60)
    print("Running Security Scanner Unit Tests")
    print("=" * 60)
    print()

    # Verbose mode mein tests chalao
    unittest.main(verbosity=2)
