"""
=========================================
Security Detection Rules
AI Vulnerability Analyzer
=========================================
"""

RULES = {

    "HARDCODED_PASSWORD": {
        "pattern": r'password\s*=\s*["\'].*?["\']',
        "name": "Hardcoded Password",
        "severity": "High",
        "owasp": "A02:2021 - Cryptographic Failures",
        "recommendation": "Store passwords in environment variables or a secrets manager."
    },

    "API_KEY": {
        "pattern": r'api[_-]?key\s*=\s*["\'].*?["\']',
        "name": "Hardcoded API Key",
        "severity": "Critical",
        "owasp": "A02:2021 - Cryptographic Failures",
        "recommendation": "Move API keys to environment variables."
    },

    "AWS_ACCESS_KEY": {
        "pattern": r'AKIA[0-9A-Z]{16}',
        "name": "AWS Access Key",
        "severity": "Critical",
        "owasp": "A02:2021",
        "recommendation": "Rotate exposed AWS credentials immediately."
    },

    "JWT_SECRET": {
        "pattern": r'jwt[_-]?secret\s*=\s*["\'].*?["\']',
        "name": "JWT Secret",
        "severity": "Critical",
        "owasp": "A02:2021",
        "recommendation": "Store JWT secrets securely."
    },

    "SQL_INJECTION": {
        "pattern": r'SELECT.*\+|INSERT.*\+|UPDATE.*\+|DELETE.*\+',
        "name": "Possible SQL Injection",
        "severity": "Critical",
        "owasp": "A03:2021 - Injection",
        "recommendation": "Use parameterized queries."
    },

    "XSS": {
        "pattern": r'innerHTML\s*=',
        "name": "Potential Cross Site Scripting",
        "severity": "High",
        "owasp": "A03:2021 - Injection",
        "recommendation": "Sanitize user input before rendering."
    },

    "EVAL": {
        "pattern": r'\beval\s*\(',
        "name": "Dangerous eval()",
        "severity": "High",
        "owasp": "A03:2021",
        "recommendation": "Avoid eval()."
    },

    "EXEC": {
        "pattern": r'\bexec\s*\(',
        "name": "Dangerous exec()",
        "severity": "High",
        "owasp": "A03:2021",
        "recommendation": "Avoid exec()."
    },

    "OS_SYSTEM": {
        "pattern": r'os\.system\s*\(',
        "name": "Command Execution",
        "severity": "High",
        "owasp": "A03:2021",
        "recommendation": "Use subprocess safely with validated inputs."
    },

    "SUBPROCESS": {
        "pattern": r'subprocess\.(Popen|call|run)\s*\(.*shell\s*=\s*True',
        "name": "Subprocess Execution",
        "severity": "High",
        "owasp": "A03:2021",
        "recommendation": "Avoid shell=True or validate command arguments."
    },

    "MD5": {
        "pattern": r'hashlib\.md5',
        "name": "Weak Hash Algorithm",
        "severity": "Medium",
        "owasp": "A02:2021",
        "recommendation": "Use SHA-256 or bcrypt."
    },

    "SHA1": {
        "pattern": r'hashlib\.sha1',
        "name": "Weak SHA1 Hash",
        "severity": "Medium",
        "owasp": "A02:2021",
        "recommendation": "Use SHA-256."
    },

    "DEBUG_TRUE": {
        "pattern": r'debug\s*=\s*True',
        "name": "Debug Mode Enabled",
        "severity": "Medium",
        "owasp": "A05:2021 - Security Misconfiguration",
        "recommendation": "Disable debug mode in production."
    },

    "HTTP_URL": {
        "pattern": r'http://',
        "name": "Insecure HTTP",
        "severity": "Low",
        "owasp": "A02:2021",
        "recommendation": "Use HTTPS."
    },

    "PICKLE": {
        "pattern": r'pickle\.load(s)?\s*\(' ,
        "name": "Unsafe Deserialization",
        "severity": "High",
        "owasp": "A08:2021 - Software and Data Integrity Failures",
        "recommendation": "Avoid untrusted pickle data."
    },

    "YAML_LOAD": {
        "pattern": r'yaml\.load',
        "name": "Unsafe YAML Loading",
        "severity": "Medium",
        "owasp": "A08:2021",
        "recommendation": "Use yaml.safe_load()."
    },
    "WEAK_RANDOM": {
    "pattern": r'random\.(randint|randrange|choice|choices|random)\s*\(',
    "name": "Weak Random Generator",
    "severity": "Medium",
    "owasp": "A02:2021",
    "recommendation": "Use the secrets module for security-sensitive randomness."
    },

    "HARDCODED_SECRET": {
        "pattern": r'(?:secret|token|auth[_-]?token|access[_-]?token)\s*=\s*["\'][^"\']{6,}["\']',
        "name": "Hardcoded Secret / Token",
        "severity": "High",
        "owasp": "A02:2021 - Cryptographic Failures",
        "recommendation": "Store secrets in environment variables or a secrets manager."
    },

    "HARDCODED_DB_PASSWORD": {
        "pattern": r'(?:db|database|mysql|postgres|mongo)?[_-]?(?:password|passwd|pwd)\s*=\s*["\'][^"\']+["\']',
        "name": "Hardcoded Database Password",
        "severity": "High",
        "owasp": "A02:2021 - Cryptographic Failures",
        "recommendation": "Load database passwords from environment variables."
    },

    "PRIVATE_KEY": {
        "pattern": r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        "name": "Private Key in Source",
        "severity": "Critical",
        "owasp": "A02:2021 - Cryptographic Failures",
        "recommendation": "Never commit private keys. Rotate the key and use a secrets store."
    },

    "SHELL_TRUE": {
        "pattern": r"shell\s*=\s*True",
        "name": "Shell=True Execution",
        "severity": "High",
        "owasp": "A03:2021 - Injection",
        "recommendation": "Avoid shell=True; pass argument lists to subprocess."
    },

}