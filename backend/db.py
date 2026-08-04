"""
SQLite database — users + per-user chat history.
"""

import sqlite3
import json
from pathlib import Path
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash

DB_PATH = Path(__file__).resolve().parent / "vulnai.db"


def get_connection():
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS chats (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            title TEXT NOT NULL DEFAULT 'New Analysis',
            messages TEXT NOT NULL DEFAULT '[]',
            attachments TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
        """
    )

    # Migration: add user_id column if DB was created before auth
    try:
        cur.execute("SELECT user_id FROM chats LIMIT 1")
    except sqlite3.OperationalError:
        try:
            cur.execute("ALTER TABLE chats ADD COLUMN user_id INTEGER")
        except sqlite3.OperationalError:
            pass

    conn.commit()
    conn.close()


# ==========================================
# USERS
# ==========================================

def create_user(name, email, password):
    email = email.strip().lower()
    if not name or not email or not password:
        return None, "Name, email and password are required."
    if len(password) < 6:
        return None, "Password must be at least 6 characters."
    if "@" not in email:
        return None, "Invalid email address."

    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            INSERT INTO users (name, email, password_hash, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (
                name.strip(),
                email,
                generate_password_hash(password),
                datetime.utcnow().isoformat(),
            ),
        )
        conn.commit()
        user_id = cur.lastrowid
    except sqlite3.IntegrityError:
        conn.close()
        return None, "Email already registered."
    conn.close()
    return get_user_by_id(user_id), None


def get_user_by_id(user_id):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT id, name, email, created_at FROM users WHERE id = ?",
        (user_id,),
    )
    row = cur.fetchone()
    conn.close()
    return dict(row) if row else None


def get_user_by_email(email):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT id, name, email, password_hash, created_at FROM users WHERE email = ?",
        (email.strip().lower(),),
    )
    row = cur.fetchone()
    conn.close()
    return dict(row) if row else None


def authenticate_user(email, password):
    user = get_user_by_email(email)
    if not user:
        return None, "Invalid email or password."
    if not check_password_hash(user["password_hash"], password):
        return None, "Invalid email or password."
    # Never return password hash to caller
    return {
        "id": user["id"],
        "name": user["name"],
        "email": user["email"],
        "created_at": user["created_at"],
    }, None


# ==========================================
# CHATS (per user)
# ==========================================

def list_chats(user_id):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT id, title, created_at, updated_at
        FROM chats
        WHERE user_id = ?
        ORDER BY updated_at DESC
        """,
        (user_id,),
    )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_chat(chat_id, user_id=None):
    conn = get_connection()
    cur = conn.cursor()
    if user_id is not None:
        cur.execute(
            "SELECT * FROM chats WHERE id = ? AND user_id = ?",
            (chat_id, user_id),
        )
    else:
        cur.execute("SELECT * FROM chats WHERE id = ?", (chat_id,))
    row = cur.fetchone()
    conn.close()
    if not row:
        return None
    data = dict(row)
    data["messages"] = json.loads(data["messages"] or "[]")
    data["attachments"] = json.loads(data["attachments"] or "[]")
    return data


def create_chat(user_id, title="New Analysis", messages=None, attachments=None):
    now = datetime.utcnow().isoformat()
    chat_id = int(datetime.utcnow().timestamp() * 1000)
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO chats (id, user_id, title, messages, attachments, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            chat_id,
            user_id,
            title,
            json.dumps(messages or []),
            json.dumps(attachments or []),
            now,
            now,
        ),
    )
    conn.commit()
    conn.close()
    return get_chat(chat_id, user_id)


def update_chat(chat_id, user_id, title=None, messages=None, attachments=None):
    chat = get_chat(chat_id, user_id)
    if not chat:
        return None
    now = datetime.utcnow().isoformat()
    new_title = title if title is not None else chat["title"]
    new_messages = messages if messages is not None else chat["messages"]
    new_attachments = attachments if attachments is not None else chat["attachments"]
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        """
        UPDATE chats
        SET title = ?, messages = ?, attachments = ?, updated_at = ?
        WHERE id = ? AND user_id = ?
        """,
        (
            new_title,
            json.dumps(new_messages),
            json.dumps(new_attachments),
            now,
            chat_id,
            user_id,
        ),
    )
    conn.commit()
    conn.close()
    return get_chat(chat_id, user_id)


def delete_chat(chat_id, user_id):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "DELETE FROM chats WHERE id = ? AND user_id = ?",
        (chat_id, user_id),
    )
    deleted = cur.rowcount > 0
    conn.commit()
    conn.close()
    return deleted


def make_title_from_text(text, max_words=6):
    if not text or not str(text).strip():
        return "New Analysis"
    cleaned = " ".join(str(text).strip().split())
    words = cleaned.split()
    title = cleaned if len(words) <= max_words else " ".join(words[:max_words])
    if len(title) > 48:
        title = title[:45].rsplit(" ", 1)[0] + "..."
    return title


init_db()
