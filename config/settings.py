"""Runtime paths and limits. No secrets belong in this file."""

from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
PROJECTS = DATA / "projects"
REPORTS = DATA / "reports"
TMP = DATA / "tmp"
AUDIT_LOG = DATA / "audit.jsonl"
EXAMPLES = ROOT / "examples"

HOST = "0.0.0.0"
PORT = int(os.environ.get("REDFORGE_PORT", "8080"))

MAX_UPLOAD_BYTES = 32 * 1024 * 1024
MAX_ARCHIVE_FILES = 2000
MAX_UNCOMPRESSED_BYTES = 80 * 1024 * 1024
MAX_COMPRESSION_RATIO = 80
MAX_SINGLE_FILE_BYTES = 8 * 1024 * 1024
MAX_SCAN_TEXT_BYTES = 1_000_000
MAX_PROJECTS = 40
RETENTION_DAYS = 7

MAX_ACTIVE_SESSIONS = int(os.environ.get("REDFORGE_MAX_ACTIVE_SESSIONS", "20"))
if MAX_ACTIVE_SESSIONS < 1:
    raise ValueError("REDFORGE_MAX_ACTIVE_SESSIONS must be a positive integer")
LOGIN_URL = os.environ.get("REDFORGE_LOGIN_URL", "").strip()

SESSION_COOKIE = "rf_session"
CSRF_COOKIE = "rf_csrf"
CSRF_HEADER = "x-csrf-token"
