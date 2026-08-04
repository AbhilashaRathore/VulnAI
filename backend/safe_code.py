"""
Safe Code Sample - Testing ke liye
====================================

Yeh file securely written code contain karti hai
taaki security scanner ko verify kiya ja sake ki
yeh code clean hai (koi vulnerabilities nahi).

Yeh code best practices follow karta hai:
- Environment variables for secrets
- Parameterized queries for SQL
- subprocess with shell=False
- Proper input validation
- Strong cryptography
"""

import os
import subprocess
import hashlib
import secrets
import logging

# ============================================================================
# 1. SECRETS VIA ENVIRONMENT VARIABLES (SAFE)
# ============================================================================

# Safe: secrets from environment variables
password = os.environ.get('DB_PASSWORD')
api_key = os.environ.get('API_KEY')
secret_token = os.environ.get('AUTH_TOKEN')

# Safe: using python-dotenv
from dotenv import load_dotenv
load_dotenv()
database_url = os.environ.get('DATABASE_URL')

# ============================================================================
# 2. SQL INJECTION PREVENTION (SAFE)
# ============================================================================

import sqlite3

def safe_login(username, password):
    """Safe login with parameterized query"""
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()

    # Safe: parameterized query - user input is never directly in SQL
    query = "SELECT * FROM users WHERE username = ?"
    cursor.execute(query, (username,))

    # Safe: using ORM like SQLAlchemy
    # user = User.query.filter_by(username=username).first()

    return cursor.fetchone()

# ============================================================================
# 3. COMMAND INJECTION PREVENTION (SAFE)
# ============================================================================

def safe_command(user_input):
    """Safe command execution"""
    # Safe: subprocess.run with shell=False and argument list
    result = subprocess.run(
        ["echo", user_input],
        capture_output=True,
        text=True,
        shell=False
    )

    # Safe: input validation before use
    if user_input.isalnum():
        result = subprocess.run(
            ["ls", "-la", user_input],
            capture_output=True,
            text=True
        )

    return result

# ============================================================================
# 4. SAFE EVALUATION (SAFE)
# ============================================================================

import ast

def safe_eval(data):
    """Safe data evaluation"""
    # Safe: ast.literal_eval only evaluates literals
    # It cannot execute arbitrary code
    try:
        result = ast.literal_eval(data)
        return result
    except (ValueError, SyntaxError):
        return None

# ============================================================================
# 5. SAFE DESERIALIZATION (SAFE)
# ============================================================================

import json

def safe_deserialize(data):
    """Safe deserialization using JSON"""
    # Safe: JSON is a safe format for data exchange
    try:
        obj = json.loads(data)
        return obj
    except json.JSONDecodeError:
        return None

# Safe YAML loading
import yaml

def safe_yaml_load(data):
    """Safe YAML loading"""
    # Safe: using SafeLoader
    config = yaml.load(data, Loader=yaml.SafeLoader)
    return config

# ============================================================================
# 6. STRONG CRYPTOGRAPHY (SAFE)
# ============================================================================

def safe_crypto(password):
    """Strong cryptography usage"""
    # Safe: SHA-256 for hashing (not for passwords)
    hashed = hashlib.sha256(password.encode()).hexdigest()

    # Safe: bcrypt for password hashing
    # import bcrypt
    # hashed_password = bcrypt.hashpw(password.encode(), bcrypt.gensalt())

    # Safe: secrets module for cryptographic random
    token = secrets.token_hex(32)
    secure_random = secrets.randbelow(1000000)

    return hashed, token, secure_random

# ============================================================================
# 7. INPUT VALIDATION (SAFE)
# ============================================================================

from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route('/api/user', methods=['GET'])
def get_user():
    """Safe endpoint with input validation"""
    # Safe: validate input before use
    user_id = request.args.get('id')

    if not user_id:
        return jsonify({"error": "ID required"}), 400

    # Safe: type validation
    try:
        user_id = int(user_id)
    except ValueError:
        return jsonify({"error": "Invalid ID"}), 400

    # Safe: range validation
    if user_id < 1 or user_id > 10000:
        return jsonify({"error": "ID out of range"}), 400

    return jsonify({"id": user_id})

# ============================================================================
# 8. DEBUG MODE OFF (SAFE)
# ============================================================================

DEBUG = False

# ============================================================================
# 9. SAFE REDIRECT (SAFE)
# ============================================================================

from urllib.parse import urlparse

ALLOWED_DOMAINS = ['example.com', 'myapp.com']

def safe_redirect(url):
    """Safe redirect with domain whitelist"""
    parsed = urlparse(url)

    # Safe: only allow redirects to whitelisted domains
    if parsed.netloc in ALLOWED_DOMAINS:
        return url
    else:
        return '/'

# ============================================================================
# 10. SAFE SUBPROCESS (SAFE)
# ============================================================================

def safe_subprocess(directory):
    """Safe subprocess usage"""
    # Safe: shell=False with argument list
    result = subprocess.run(
        ["find", directory, "-name", "*.py"],
        capture_output=True,
        text=True,
        shell=False
    )
    return result.stdout

# ============================================================================
# 11. LOGGING INSTEAD OF PRINTING SECRETS (SAFE)
# ============================================================================

logger = logging.getLogger(__name__)

def safe_logging(sensitive_data):
    """Safe logging - never log secrets"""
    # Safe: mask sensitive data in logs
    masked = sensitive_data[:2] + '*' * (len(sensitive_data) - 2)
    logger.info(f"Processing data: {masked}")
