"""
Vulnerable Code Sample - Testing ke liye
==========================================

Yeh file intentionally vulnerable code contain karti hai
taaki security scanner ko test kiya ja sake.

WARNING: Yeh code RUN MAT KARO! Yeh sirf testing ke liye hai.
"""

# ============================================================================
# 1. HARDCODED CREDENTIALS
# ============================================================================

# Password directly code mein likha hai
password = "admin123"

# API key hardcode ki hai
api_key = "sk-1234567890abcdefghij"

# Secret token
auth_token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123"

# Database credentials
db_password = "supersecretpass"

# AWS Access Key
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"

# JWT Token
token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"

# ============================================================================
# 2. SQL INJECTION
# ============================================================================

def unsafe_login(username, password):
    """SQL Injection vulnerable function"""
    import sqlite3
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()

    # Dangerous: string concatenation in SQL query
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)

    # Another dangerous pattern
    cursor.execute("SELECT * FROM users WHERE id = " + username)

# ============================================================================
# 3. COMMAND INJECTION
# ============================================================================

import os
import subprocess

def unsafe_command(user_input):
    """Command injection vulnerable function"""
    # Dangerous: direct user input in os.system
    os.system("echo " + user_input)

    # Dangerous: subprocess with shell=True
    subprocess.call("ls " + user_input, shell=True)

    # Dangerous: subprocess.Popen with shell=True
    subprocess.Popen("cat " + user_input, shell=True)

# ============================================================================
# 4. CODE EXECUTION
# ============================================================================

def unsafe_eval(data):
    """eval() and exec() usage"""
    # Dangerous: eval can execute any Python expression
    result = eval(data)

    # Dangerous: exec can execute any Python code
    exec(data)

    return result

# ============================================================================
# 5. DESERIALIZATION
# ============================================================================

import pickle
import yaml

def unsafe_deserialize(data):
    """Unsafe deserialization"""
    # Dangerous: pickle.loads can execute arbitrary code
    obj = pickle.loads(data)

    # Dangerous: yaml.load without SafeLoader
    config = yaml.load(data)

    return obj

# ============================================================================
# 6. WEAK CRYPTOGRAPHY
# ============================================================================

import hashlib
import random

def unsafe_crypto(password):
    """Weak cryptography usage"""
    # Dangerous: MD5 is broken
    hashed = hashlib.md5(password.encode())

    # Dangerous: SHA1 is weak
    hashed_sha1 = hashlib.sha1(password.encode())

    # Dangerous: random is not cryptographically secure
    token = random.randint(100000, 999999)

    return hashed, hashed_sha1, token

# ============================================================================
# 7. XSS VULNERABILITY
# ============================================================================

def unsafe_render(user_input):
    """XSS vulnerable rendering"""
    # These patterns would be dangerous in JavaScript contexts
    # innerHTML = userInput  (JavaScript pattern)
    # document.write(userInput)  (JavaScript pattern)
    pass

# ============================================================================
# 8. DEBUG MODE
# ============================================================================

DEBUG = True

# ============================================================================
# 9. TODO WITH PASSWORD
# ============================================================================

# TODO: password is admin123
# FIXME: secret key = sk-abc123

# ============================================================================
# 10. OPEN REDIRECT
# ============================================================================

from flask import redirect, request

def unsafe_redirect():
    """Open redirect vulnerability"""
    url = request.args.get('url')
    return redirect(url)

# ============================================================================
# 11. HARDCODED IP
# ============================================================================

server_ip = "192.168.1.100"
host = "127.0.0.1"

# ============================================================================
# 12. SUBPROCESS WITHOUT SHELL=True
# ============================================================================

def unsafe_subprocess(path):
    """Subprocess usage"""
    result = subprocess.call("find " + path, shell=True)
    proc = subprocess.Popen("grep -r 'password' " + path, shell=True)
