"""
==========================================
Configuration File
Project : AI Vulnerability Analyzer
Author  : Abhilasha
==========================================
"""

import os
from pathlib import Path
from dotenv import load_dotenv

# ==========================================
# Base Directories
# ==========================================

BASE_DIR = Path(__file__).resolve().parent

UPLOAD_FOLDER = BASE_DIR / "uploads"
REPORT_FOLDER = BASE_DIR / "reports"
TEMP_FOLDER = BASE_DIR / "temp"
LOG_FOLDER = BASE_DIR / "logs"

# Automatically create required folders
for folder in [
    UPLOAD_FOLDER,
    REPORT_FOLDER,
    TEMP_FOLDER,
    LOG_FOLDER,
]:
    folder.mkdir(parents=True, exist_ok=True)

# ==========================================
# Environment Variables
# ==========================================

load_dotenv(BASE_DIR / ".env")
load_dotenv(BASE_DIR.parent / ".env")  # project root .env

OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY", "")

OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"

AI_MODEL = os.getenv(
    "AI_MODEL",
    "meta-llama/llama-3.1-8b-instruct"
)

# ==========================================
# Flask Configuration
# ==========================================

SECRET_KEY = os.getenv(
    "SECRET_KEY",
    "change_this_secret_key"
)

MAX_CONTENT_LENGTH = 100 * 1024 * 1024   # 100 MB

DEBUG = os.getenv(
    "DEBUG",
    "False"
).lower() == "true"

HOST = os.getenv(
    "HOST",
    "0.0.0.0"
)

PORT = int(
    os.getenv(
        "PORT",
        5000
    )
)

# ==========================================
# Upload Settings
# ==========================================

SUPPORTED_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".java",
    ".c",
    ".cpp",
    ".cs",
    ".go",
    ".rb",
    ".php",
    ".swift",
    ".kt",
    ".kts",
    ".html",
    ".css",
    ".scss",
    ".json",
    ".xml",
    ".yaml",
    ".yml",
    ".env",
    ".txt",
    ".sql"
}

SUPPORTED_ARCHIVES = {
    ".zip"
}

# ==========================================
# Ignore Directories
# ==========================================

IGNORE_DIRECTORIES = {
    "__pycache__",
    ".git",
    ".idea",
    ".vscode",
    "node_modules",
    "venv",
    ".venv",
    "env",
    "dist",
    "build",
    "coverage",
    ".pytest_cache",
    ".next",
    ".nuxt",
    "target"
}

# ==========================================
# Severity Weights
# ==========================================

SEVERITY_WEIGHTS = {
    "Critical": 10,
    "High": 7,
    "Medium": 4,
    "Low": 1,
    "Info": 0
}

# ==========================================
# Risk Score Levels
# ==========================================

RISK_LEVELS = {
    (0, 20): "Low",
    (21, 40): "Medium",
    (41, 60): "High",
    (61, 100): "Critical"
}

# ==========================================
# AI Configuration
# ==========================================

AI_MAX_TOKENS = 2500

AI_TEMPERATURE = 0.2

AI_TIMEOUT = 120

# ==========================================
# Report Configuration
# ==========================================

REPORT_NAME = "Security_Report"

REPORT_VERSION = "1.0"

# ==========================================
# Logging
# ==========================================

LOG_FILE = LOG_FOLDER / "backend.log"

LOG_LEVEL = "INFO"